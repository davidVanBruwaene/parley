// Checks Alice's MCP server on the people network: starts a throwaway store and world on spare ports, registers Alice, Bob and Carol with soft passkeys, and plays Bob's agent. Usage: node network-check.mjs [case ...]
import { spawn, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js'

const HERE = fileURLToPath(new URL('.', import.meta.url))
const STORE_DIR = fileURLToPath(new URL('../../store/', import.meta.url))
const PROXY = join(HERE, 'proxy.mjs')
const TMP = mkdtempSync(join(tmpdir(), 'network-check-'))
const STORE_PORT = 4690
const STORE = `http://127.0.0.1:${STORE_PORT}`
// The passkey signs for this origin, which must be one of the store's RP_ORIGINS.
const STORE_ORIGIN = `http://localhost:${STORE_PORT}`
const WORLD = {
  AAUTH_PS: 'https://ps.aauth.test', AAUTH_RESOURCE: 'https://alice.aauth.test', AAUTH_AGENT: 'https://bob-agent.aauth.test',
  AAUTH_PS_PORT: '4601', AAUTH_RESOURCE_PORT: '4602', AAUTH_AGENT_PORT: '4603',
  AAUTH_DATA_DIR: join(TMP, 'data'), STORE_URL: STORE, STORE_INTERNAL_TOKEN: randomBytes(18).toString('base64url'),
}
// Before the spike's modules load: config.mjs reads hosts and ports once. Missions are rules only, so Jev is never asked.
Object.assign(process.env, WORLD)
delete process.env.OPENROUTER_API_KEY

const { AGENT, PS } = await import('./config.mjs')
const { agentSession } = await import('./agent.mjs')
const { consoleToken } = await import('./alice-state.mjs')
const { psApi } = await import('./ps-api.mjs')
const { requestMission } = await import('./missions.mjs')
const { witnessedLogKey, witnessedLogName } = await import('./keys.mjs')
const { noteKey } = await import('./note.mjs')
const { stubWitness } = await import('./stub-witness.mjs')
const { SoftPasskey } = await import('../../store/test/authenticator.ts')

const ALICE_API = `http://127.0.0.1:${WORLD.AAUTH_RESOURCE_PORT}/api`
const ps = psApi(`http://127.0.0.1:${WORLD.AAUTH_PS_PORT}/api`)
const aliceToken = consoleToken()
const sleep = ms => new Promise(r => setTimeout(r, ms))
const check = (ok, what) => { if (!ok) throw new Error(what) }
const failsWith = promise => promise.then(() => null, err => err.message)

const logs = []
const keep = (tag, data) => {
  for (const line of String(data).split('\n')) if (line.trim()) logs.push(`[${tag}] ${line}`)
  logs.splice(0, Math.max(0, logs.length - 400))
}
const children = []
const alive = child => child.exitCode === null && child.signalCode === null
function run(tag, args, cwd, env) {
  const child = spawn(process.execPath, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] })
  child.stdout.on('data', d => keep(tag, d))
  child.stderr.on('data', d => keep(tag, d))
  child.on('exit', code => keep(tag, `exited with ${code}`))
  children.push(child)
  return child
}
process.on('exit', () => {
  for (const c of children) c.kill()
  rmSync(TMP, { recursive: true, force: true })
})
process.on('SIGINT', () => process.exit(130))

async function until(what, child, ready, ms = 20_000) {
  for (const end = Date.now() + ms; Date.now() < end && alive(child); await sleep(200)) {
    if (await ready().catch(() => false)) return
  }
  throw new Error(`${what} did not come up:\n${logs.slice(-30).join('\n')}`)
}

// A member's browser: the store's session cookie, and the Origin header the store's guard wants on writes.
function browser() {
  const jar = new Map()
  const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
  async function call(method, path, body) {
    const headers = { origin: STORE_ORIGIN, ...(body ? { 'content-type': 'application/json' } : {}), ...(jar.size ? { cookie: cookie() } : {}) }
    const res = await fetch(`${STORE}${path}`, { method, headers, body: body ? JSON.stringify(body) : undefined })
    for (const line of res.headers.getSetCookie()) {
      const [pair, ...attrs] = line.split('; ')
      const [k, v] = pair.split('=')
      if (/max-age=0/i.test(attrs.join(';')) || !v) jar.delete(k)
      else jar.set(k, v)
    }
    const json = await res.json().catch(() => null)
    if (!res.ok) throw new Error(`store ${method} ${path}: ${res.status} ${JSON.stringify(json)}`)
    return json
  }
  return { call, cookie }
}

async function signUp(first, last, items) {
  const b = browser()
  const options = await b.call('POST', '/auth/register/options', { first_name: first, last_name: last })
  const { user } = await b.call('POST', '/auth/register/verify', new SoftPasskey().create(options, STORE_ORIGIN))
  for (const [label, value, rule] of items) await b.call('POST', '/me/items', { label, value, rule })
  return { ...b, id: user.id, name: `${first} ${last}` }
}

// An owner at Alice's /api: a member signed in to the store, or the console token, for one owner when given.
async function ownerApi(as, path, body) {
  const auth = as.cookie ? { cookie: as.cookie() } : { authorization: `Bearer ${aliceToken}`, ...(as.owner ? { 'x-owner': as.owner } : {}) }
  const res = await fetch(`${ALICE_API}${path}`, {
    method: body ? 'POST' : 'GET',
    headers: { ...auth, ...(body ? { 'content-type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  })
  return { status: res.status, json: await res.json().catch(() => null) }
}

async function waitAsk(as, itemId) {
  for (let i = 0; i < 150; i++) {
    const ask = (await ownerApi(as, '/state')).json?.asks?.find(a => a.item_id === itemId && a.mission_s256 === mission.s256 && a.status === 'pending')
    if (ask) return ask
    await sleep(200)
  }
  throw new Error(`no ask for ${itemId} reached its owner`)
}

async function answer(as, itemId, decision) {
  const ask = await waitAsk(as, itemId)
  const res = await ownerApi(as, `/asks/${ask.id}`, { decision, remember: false })
  check(res.status === 200, `answering ${itemId} got ${res.status}`)
  return ask
}


// Stands in for Bob answering what his supervisor holds under this run's mission: deny when a scope ends in one of these, else allow.
const bobDenies = new Set()
function bobAllows(s256) {
  let running = true
  const loop = (async () => {
    while (running) {
      for (const r of (await ps.state(bob.id)).reviews.filter(r => r.mission_s256 === s256 && r.status === 'pending')) {
        const deny = r.scopes.some(sc => [...bobDenies].some(end => sc.endsWith(end)))
        await ps.call(`/reviews/${r.id}`, { decision: deny ? 'deny' : 'approve', member: { id: bob.id, name: 'Bob' } })
      }
      await sleep(250)
    }
  })()
  return async () => { running = false; await loop.catch(() => {}) }
}

// Bob's agent: proxy.mjs under this run's mission, one per case so a refusal cannot leave state behind.
async function agent(fn, { name, s256 } = {}) {
  const transport = new StdioClientTransport({
    command: process.execPath, args: [PROXY], env: { ...process.env, AAUTH_MISSION_S256: s256 ?? mission.s256, ...(name ? { AAUTH_AGENT_NAME: name } : {}) }, stderr: 'pipe',
  })
  transport.stderr?.on('data', d => keep('proxy', d))
  const client = new Client({ name: 'network-check', version: '0.0.1' })
  await client.connect(transport)
  const tool = async (name, args) => {
    const r = await client.callTool({ name, arguments: args })
    const text = r.content?.[0]?.text ?? ''
    if (r.isError) throw new Error(text)
    return JSON.parse(text)
  }
  try {
    return await fn(tool)
  } finally {
    await client.close()
  }
}

const SITE = 'https://alice.example.org'
const CASES = {
  async find_people() {
    return agent(async tool => {
      const { people } = await tool('find_people', { query: 'Alice' })
      const a = people.find(p => p.person === alice.id)
      const access = Object.fromEntries((a?.items ?? []).map(i => [i.id, i.access]))
      check(people.length === 1 && a?.name === alice.name, `"Alice" found [${people.map(p => p.name).join(', ')}]`)
      check(access['personal-site'] === 'shared' && access.calendar === 'ask' && access.email === 'ask', `Alice's items read ${JSON.stringify(access)}`)
      check(!('home-address' in access), 'the Only-me item is listed')
      check(!/https?:|mailto:/.test(JSON.stringify(people)), 'find_people gave out values')
      check(!(await tool('find_people', { query: 'Okafor' })).people.length, 'Bob found himself')
      return `found ${a.name} with ${JSON.stringify(access)}, no values, and Bob not listed to himself`
    })
  },

  async shared() {
    return agent(async tool => {
      const r = await tool('search_context', { person: alice.id, ids: ['personal-site'] })
      check(r.shared['personal-site']?.url === SITE, `shared ${JSON.stringify(r.shared)}`)
      check(r.person === alice.id && r.owner === alice.name, `answered as ${r.owner} (${r.person})`)
      return `personal-site came back at once from ${r.owner}`
    })
  },

  async ask_approve() {
    return agent(async tool => {
      const reason = 'To find 30 minutes to meet.'
      const [r, ask] = await Promise.all([
        tool('search_context', { person: alice.id, ids: ['calendar'], reason }),
        answer(alice, `${alice.id}/calendar`, 'approve'),
      ])
      const view = (await ownerApi(alice, '/state')).json
      check(r.shared.calendar?.url === 'https://cal.example.org/alice', `shared ${JSON.stringify(r.shared)}`)
      check(view.me?.id === alice.id, `the store session named ${view.me?.id}`)
      check(ask.reason === reason && ask.item_label === 'Calendar' && ask.owner === alice.id, `the ask read ${JSON.stringify(ask)}`)
      return 'Alice approved her calendar from her store session while the call waited'
    })
  },

  async ask_deny() {
    return agent(async tool => {
      const [r] = await Promise.all([
        tool('search_context', { person: alice.id, ids: ['email'], reason: 'To send the invite.' }),
        answer({ owner: alice.id }, `${alice.id}/email`, 'deny'),
      ])
      check(r.declined.includes('email') && !r.shared.email, `declined [${r.declined}] shared ${JSON.stringify(r.shared)}`)
      return 'Alice declined email through the console token with x-owner'
    })
  },

  async only_me() {
    return agent(async tool => {
      const { receipt, ...r } = await tool('search_context', { person: alice.id, query: 'home address' })
      check(!r.not_found.length && !Object.keys(r.shared).length && !JSON.stringify(r).includes('home-address'), `searching by words said ${JSON.stringify(r)}`)
      const named = await tool('search_context', { person: alice.id, ids: ['nope', 'home-address'] })
      check(named.not_found.join() === 'nope,home-address', `by id, not_found [${named.not_found}]`)
      const logged = (await ownerApi(alice, '/state')).json.disclosures.find(d => d.query === 'home address')
      check(logged?.withheld.some(id => id.endsWith('home-address')), `Alice's log shows ${JSON.stringify(logged?.withheld)}`)
      return 'words matching an Only-me item find nothing; its id reads like one nobody has; Alice still sees both in her log'
    })
  },

  async person_rule() {
    const rule = (item_id, value) => alice.call('POST', `/me/people/${bob.id}/rules`, { item_id, rule: value })
    await rule('projects', 'everyone')
    await rule('personal-site', 'only_me')
    try {
      return await agent(async tool => {
        const r = await tool('search_context', { person: alice.id, ids: ['projects', 'personal-site'] })
        const listed = (await tool('find_people', { query: 'Alice' })).people[0]?.items.map(i => i.id) ?? []
        const asked = (await ownerApi(alice, '/state')).json.asks.some(a => a.item_id === `${alice.id}/projects`)
        check(r.shared.projects && !asked, `projects shared ${!!r.shared.projects}, asked ${asked}`)
        check(r.not_found.includes('personal-site') && !listed.includes('personal-site'), `personal-site not_found [${r.not_found}], listed [${listed}]`)
        return "Alice's rules for Bob alone: projects shared with no ask, personal-site gone"
      })
    } finally {
      await rule('projects', null)
      await rule('personal-site', null)
    }
  },

  async isolation() {
    return agent(async tool => {
      const [r, seen] = await Promise.all([
        tool('search_context', { person: carol.id, ids: ['calendar'], reason: 'To compare free times.' }),
        (async () => {
          const ask = await waitAsk(carol, `${carol.id}/calendar`)
          const byAlice = await ownerApi(alice, `/asks/${ask.id}`, { decision: 'approve' })
          const aliceSees = (await ownerApi(alice, '/state')).json.asks.some(a => a.id === ask.id)
          const byCarol = await ownerApi(carol, `/asks/${ask.id}`, { decision: 'deny' })
          return { byAlice: byAlice.status, aliceSees, byCarol: byCarol.status }
        })(),
      ])
      const carolView = (await ownerApi(carol, '/state')).json
      check(seen.byAlice === 404 && !seen.aliceSees && seen.byCarol === 200, `Alice answering Carol's ask got ${seen.byAlice}, saw it ${seen.aliceSees}; Carol got ${seen.byCarol}`)
      check(carolView.asks.every(a => a.owner === carol.id) && carolView.disclosures.every(d => d.owner === carol.id), "Carol's view holds another owner's entries")
      check(r.declined.includes('calendar') && r.owner === carol.name, `declined [${r.declined}] from ${r.owner}`)
      return "Alice can neither see nor answer Carol's ask; Carol's answer stands"
    })
  },

  async refused() {
    bobDenies.add('/phone')
    try {
      return await agent(async tool => {
        const r = await tool('search_context', { person: carol.id, ids: ['site', 'phone'], reason: 'To call Carol about the meetup.' })
        const view = (await ownerApi(carol, '/state')).json
        check(r.shared.site && r.refused.includes('phone') && !r.shared.phone, `shared ${JSON.stringify(r.shared)}, refused [${r.refused}]`)
        check(/declined the request/.test(r.refused_why ?? ''), `refused_why: ${r.refused_why}`)
        check(!view.asks.some(a => a.item_id === `${carol.id}/phone`), 'Carol was asked about an item Bob refused')
        check(!JSON.stringify(view).includes('hackathon'), "Bob's mission text reached Carol's side")
        return "Bob declined phone: site still came back, phone came back as refused with Bob's reason, and Carol saw neither the ask nor the mission"
      })
    } finally {
      bobDenies.delete('/phone')
    }
  },

  // What Alice does while a call waits for her counts, not how things stood when it started.
  async changed_while_waiting() {
    const rule = (id, value) => alice.call('POST', `/me/items/${id}`, { rule: value })
    try {
      return await agent(async tool => {
        const [r] = await Promise.all([
          tool('search_context', { person: alice.id, ids: ['personal-site', 'projects'], reason: 'To see your work.' }),
          (async () => {
            const ask = await waitAsk(alice, `${alice.id}/projects`)
            await rule('personal-site', 'only_me')
            await rule('projects', 'only_me')
            await ownerApi(alice, `/asks/${ask.id}`, { decision: 'approve' })
          })(),
        ])
        check(!Object.keys(r.shared).length && r.not_found.includes('personal-site') && r.not_found.includes('projects'), `shared ${JSON.stringify(r.shared)}, not_found [${r.not_found}]`)
        return 'items Alice made Only me while the call waited did not leave, though one was Everyone and one approved'
      })
    } finally {
      await rule('personal-site', 'everyone')
      await rule('projects', 'ask')
    }
  },

  async revoked_while_waiting() {
    let rid
    try {
      return await agent(async tool => {
        const [err] = await Promise.all([
          failsWith(tool('search_context', { person: carol.id, ids: ['site', 'blog'], reason: 'To read it.' })),
          (async () => {
            const ask = await waitAsk(carol, `${carol.id}/blog`)
            rid = ask.requester
            await ownerApi(carol, `/requesters/${rid}`, { status: 'revoked' })
          })(),
        ])
        check(/requester_revoked/.test(err ?? ''), `the waiting call got ${err ?? 'an answer'}`)
        return 'revoking Bob while his call waits refuses the whole call, her Everyone item included'
      })
    } finally {
      if (rid) await ownerApi(carol, `/requesters/${rid}`, { status: 'active' })
    }
  },

  async answered_once() {
    const view = (await ownerApi(alice, '/state')).json
    const denied = view.asks.find(a => a.item_id === `${alice.id}/email` && a.status === 'denied')
    check(denied, 'run ask_deny first')
    const again = await ownerApi(alice, `/asks/${denied.id}`, { decision: 'approve' })
    const now = (await ownerApi(alice, '/state')).json.asks.find(a => a.id === denied.id)
    check(again.status === 409 && now.status === 'denied', `approving a denied ask got ${again.status}, and it is ${now.status}`)
    const same = await ownerApi(alice, `/asks/${denied.id}`, { decision: 'deny' })
    check(same.status === 200, `repeating the same answer got ${same.status}`)
    return 'a second, different answer to an ask gets 409 and changes nothing'
  },

  async requester_label() {
    const mine = async who => (await ownerApi(who, '/state')).json.requesters.find(r => r.member === bob.id)
    const before = await mine(carol)
    check(before && !('sub' in before) && !('ps' in before), `Carol's view of Bob reads ${JSON.stringify(before)}`)
    await ownerApi(alice, `/requesters/${before.id}`, { status: 'active', label: 'Someone else' })
    const after = await mine(carol)
    check(after.label === before.label, `Alice renamed Bob to ${after.label} for Carol`)
    return 'one owner cannot rename a requester for another, and no owner sees its person-server identity'
  },

  async console_auth() {
    const none = await fetch(`${ALICE_API}/state`)
    const bogus = await ownerApi({ cookie: () => 'sid=not-a-session' }, '/state')
    const items = await ownerApi({}, '/items', { label: 'Site', url: SITE })
    const admin = (await ownerApi({}, '/state')).json
    check(!('items' in admin) && !('owner' in admin) && admin.asks.some(a => a.owner === carol.id) && admin.asks.some(a => a.owner === alice.id), `the console token alone saw ${Object.keys(admin)}`)
    const form = await fetch(`${ALICE_API}/asks/any`, {
      method: 'POST', headers: { cookie: alice.cookie(), 'content-type': 'text/plain' }, body: '{"decision":"approve"}',
    })
    check(none.status === 401 && bogus.status === 401, `no credentials got ${none.status}, a bad session ${bogus.status}`)
    check(items.status === 409, `adding an item at /api got ${items.status}`)
    check(form.status === 415, `a cookie post without a JSON body got ${form.status}`)
    return "no or bad session 401; the token alone sees every owner's asks and no alice.json items; /api/items 409; cookie form post 415"
  },

  async revoked() {
    const before = await agent(async tool => {
      await tool('search_context', { person: alice.id, ids: ['personal-site'] })
      return tool('search_context', { person: carol.id })
    })
    const rid = (await ownerApi(alice, '/state')).json.requesters.find(r => r.member === bob.id)?.id
    check(rid && before.shared.site, `Bob as Alice's requester ${rid}; Carol's site ${!!before.shared.site}`)
    check((await ownerApi(alice, `/requesters/${rid}`, { status: 'revoked' })).status === 200, 'revoking failed')
    try {
      const carolSays = (await ownerApi(carol, '/state')).json.requesters.find(r => r.id === rid)?.status
      check(carolSays === 'active', `Carol sees Bob as ${carolSays}`)
      await agent(async tool => {
        const listed = (await tool('find_people', {})).people.map(p => p.person)
        const fromCarol = await tool('search_context', { person: carol.id })
        const refused = await failsWith(tool('search_context', { person: alice.id, ids: ['personal-site'] }))
        check(!listed.includes(alice.id) && listed.includes(carol.id), `find_people listed [${listed}]`)
        check(fromCarol.shared.site, "Carol's site was withheld")
        check(/requester_revoked/.test(refused ?? ''), `Alice's site: ${refused ?? 'answered'}`)
      })
    } finally {
      await ownerApi(alice, `/requesters/${rid}`, { status: 'active' })
    }
    const after = await agent(tool => tool('search_context', { person: alice.id, ids: ['personal-site'] }))
    check(after.shared['personal-site'], 'restoring Bob did not restore access')
    return "Alice's revocation refuses Bob at Alice only, hides her from find_people, and lifts cleanly"
  },

  // Another agent, whose member the person server names but the store does not know, as when that account is gone.
  async not_a_member() {
    const stranger = await requestMission(`A stranger's mission (network-check ${Date.now().toString(36)})`, {
      session: await agentSession(`aauth:stranger@${new URL(AGENT).hostname}`),
      onInteraction: (url, code) => ps.answerCode(code, 'approve', { id: 'not-a-member', name: 'Zed' }, { supervisor: 'rules' }),
    })
    return agent(async tool => {
      const find = await failsWith(tool('find_people', {}))
      const search = await failsWith(tool('search_context', { person: alice.id }))
      check(/not_a_member/.test(find ?? '') && /not_a_member/.test(search ?? ''), `find_people: ${find}; search_context: ${search}`)
      return 'an agent whose member the store does not know gets not_a_member from both tools'
    }, { name: 'stranger', s256: stranger.s256 })
  },

  async unknown_person() {
    return agent(async tool => {
      const err = await failsWith(tool('search_context', { person: 'no-such-member', ids: ['calendar'] }))
      check(/unknown_person/.test(err ?? ''), `got ${err ?? 'an answer'}`)
      return 'a person id nobody has gets unknown_person'
    })
  },

  // An auditor handed the data files checks them against each server's signed checkpoint, with verify-log.mjs.
  async checkpoints() {
    const seen = []
    for (const [server, file] of [[WORLD.AAUTH_RESOURCE, 'alice-state.json'], [PS, 'bob-state.json']]) {
      const body = await (await fetch(`${server}/log/checkpoint`)).json()
      check(typeof body.checkpoint === 'string' && body.length > 0, `${server}/log/checkpoint answered ${JSON.stringify(body)}`)
      const verify = (path, cp) => spawnSync(process.execPath, ['verify-log.mjs', server, path, cp], { cwd: HERE, env: process.env, encoding: 'utf8' })
      const r = verify(join(TMP, 'data', file), body.checkpoint)
      check(r.status === 0 && /✓ the log matches every checkpoint/.test(r.stdout), `verify-log on ${file} exited ${r.status}: ${r.stdout}${r.stderr}`)
      writeFileSync(join(TMP, `checkpoint-${file}`), JSON.stringify(body))
      const kept = verify(join(TMP, 'data', file), join(TMP, `checkpoint-${file}`))
      check(kept.status === 0 && /✓ the log matches every checkpoint$/m.test(kept.stdout), `verify-log on a saved checkpoint body exited ${kept.status}: ${kept.stdout}${kept.stderr}`)
      const forged = verify(join(TMP, 'data', file), `${body.checkpoint.split('.').slice(0, 2).join('.')}.AAAA`)
      check(forged.status === 1 && /does not verify/.test(forged.stdout), `verify-log accepted a forged checkpoint: ${forged.stdout}`)
      const saved = JSON.parse(readFileSync(join(TMP, 'data', file), 'utf8'))
      saved[body.log] = saved[body.log].slice(0, body.length - 1)
      writeFileSync(join(TMP, `cut-${file}`), JSON.stringify(saved))
      const cut = verify(join(TMP, `cut-${file}`), body.checkpoint)
      check(cut.status === 1 && /fewer than/.test(cut.stdout), `verify-log accepted a log cut short: ${cut.stdout}`)
      seen.push(`${body.log} ${body.length} entries`)
    }
    return `both data files match their server's signed checkpoint (${seen.join(', ')}); a forged checkpoint and a log cut short are refused`
  },

  // An answer's receipt leads to a checkpoint a quorum of outside witnesses signed, with verify-log.mjs and no log.
  async witnessed() {
    const path = join(TMP, 'witnessed-answer.json')
    const ms = await agent(async tool => {
      const started = Date.now()
      writeFileSync(path, JSON.stringify(await tool('search_context', { person: alice.id, ids: ['personal-site'] })))
      return Date.now() - started
    })
    check(ms < 5000, `the answer took ${ms} ms while a witness hung`)
    const verify = (policy, file = path) => spawnSync(process.execPath, ['verify-log.mjs', WORLD.AAUTH_RESOURCE, '--proofs', '--witnesses', policy, file], { cwd: HERE, env: process.env, encoding: 'utf8' })
    let r
    // The hung witness holds each round for its 10 s timeout.
    for (const end = Date.now() + 30_000; Date.now() < end; await sleep(500)) { r = verify(join(TMP, 'policy.json')); if (r.status === 0) break }
    check(r.status === 0 && /cosigned by 2 of your 3 witnesses \(2 required\)/.test(r.stdout), `verify-log --witnesses exited ${r.status}: ${r.stdout}${r.stderr}`)
    const stripped = join(TMP, 'stripped.json')
    for (const [what, cut, want] of [['with no receipt but a checkpoint', a => ({ ...a, receipt: undefined, checkpoint: a.receipt.checkpoint }), /holds no receipt/], ['whose receipt is a bare checkpoint', a => ({ ...a, receipt: a.receipt.checkpoint }), /malformed/], ['with no receipt', a => ({ ...a, receipt: undefined }), /does not verify/]]) {
      writeFileSync(stripped, JSON.stringify(cut(JSON.parse(readFileSync(path, 'utf8')))))
      const s = verify(join(TMP, 'policy.json'), stripped)
      check(s.status === 1 && want.test(s.stdout), `verify-log on an answer ${what} exited ${s.status}: ${s.stdout}`)
    }
    const strict = join(TMP, 'strict.json')
    writeFileSync(strict, JSON.stringify({ ...JSON.parse(readFileSync(join(TMP, 'policy.json'), 'utf8')), quorum: 3 }))
    const short = verify(strict)
    check(short.status === 1 && /fewer than the 3 you require/.test(short.stdout), `verify-log took 2 cosignatures for 3: ${short.stdout}`)
    return `an answer in ${ms} ms, with one witness of three hung; its receipt leads to a checkpoint two of them cosigned, and a checker who wants all three is told no`
  },

  async store_down() {
    store.kill()
    if (alive(store)) await new Promise(r => store.once('exit', r))
    return agent(async tool => {
      const err = await failsWith(tool('search_context', { person: alice.id, ids: ['personal-site'] }))
      check(/store_unavailable|502/.test(err ?? ''), `got ${err ?? 'an answer'}`)
      return `with the store down the call fails: ${err.slice(0, 120)}`
    })
  },
}

const names = process.argv.slice(2).length ? process.argv.slice(2) : Object.keys(CASES)
const unknown = names.filter(n => !CASES[n])
if (unknown.length) { console.log(`unknown case ${unknown.join(', ')}; cases: ${Object.keys(CASES).join(', ')}`); process.exit(1) }

const store = run('store', ['src/server.ts'], STORE_DIR, {
  ...process.env, STORE_PORT: String(STORE_PORT), STORE_DB: join(TMP, 'store.db'),
  RP_ID: 'localhost', RP_ORIGINS: STORE_ORIGIN, PUBLIC_URL: STORE_ORIGIN, STORE_DEV_PAGE: '0',
})
await until('the store', store, async () => (await fetch(`${STORE}/health`)).ok)

const alice = await signUp('Alice', 'Martin', [
  ['Personal site', SITE, 'everyone'],
  ['Calendar', 'https://cal.example.org/alice', 'ask'],
  ['Projects', 'https://code.example.org/alice', 'ask'],
  ['Email', 'mailto:alice@example.org', 'ask'],
  ['Home address', 'https://maps.example.org/alice-home', 'only_me'],
])
const bob = await signUp('Bob', 'Okafor', [['Personal site', 'https://bob.example.org', 'everyone']])
const carol = await signUp('Carol', 'Nguyen', [
  ['Site', 'https://carol.example.org', 'everyone'],
  ['Calendar', 'https://cal.example.org/carol', 'ask'],
  ['Phone', 'tel:+15550100', 'ask'],
  ['Blog', 'https://blog.example.org/carol', 'ask'],
])

// Two witnesses of three sign and the third never answers, which no tool call may notice.
const ORIGIN = `network-check-${process.pid}.example/log`
process.on('exit', () => { for (const end of ['json', 'state.json']) rmSync(new URL(`./.keys/${witnessedLogName('alice', ORIGIN)}.${end}`, import.meta.url), { force: true }) })
const logVkey = noteKey(ORIGIN, await witnessedLogKey('alice', ORIGIN)).vkey
const witnesses = await Promise.all(['w0.example', 'w1.example', 'w2.example'].map(n => stubWitness(n, logVkey)))
witnesses[2].mode = 'hang'
process.env.ALICE_WITNESSES = join(TMP, 'witnesses.json')
writeFileSync(process.env.ALICE_WITNESSES, JSON.stringify({ origin: ORIGIN, data_dir: WORLD.AAUTH_DATA_DIR, every_s: 1, quorum: 2, witnesses: witnesses.map(w => ({ vkey: w.vkey, url: w.url })) }))
writeFileSync(join(TMP, 'policy.json'), JSON.stringify({ log: logVkey, quorum: 2, witnesses: witnesses.map(w => ({ vkey: w.vkey })) }))

const world = run('world', ['world.mjs'], HERE, process.env)
const wellKnown = `http://127.0.0.1:${WORLD.AAUTH_RESOURCE_PORT}/.well-known/aauth-resource.json`
await until('the world', world, async () => (await (await fetch(wellKnown)).json()).name === 'The people network')

const mission = await requestMission(`I met Alice at the hackathon. Find her in the people network, check whether we should talk, and if so book 30 minutes. (network-check ${Date.now().toString(36)})`, {
  onInteraction: async (url, code) => {
    await ps.answerCode(code, 'approve', { id: bob.id, name: 'Bob' }, { supervisor: 'rules' })
  },
})
console.log(`store ${STORE} and world on ${WORLD.AAUTH_PS_PORT}-${WORLD.AAUTH_RESOURCE_PORT}; members Alice, Bob (through ${PS}), Carol; mission ${mission.s256.slice(0, 8)}… approved by Bob, rules only`)

const stopBob = bobAllows(mission.s256)
let failed = 0
for (const name of names) {
  try {
    console.log(`✓ ${name}: ${await CASES[name]()}`)
  } catch (err) {
    failed++
    console.log(`✗ ${name}: ${err.message}`)
  }
}
await stopBob()
if (failed) console.log(`last output from the store, world and proxies:\n${logs.slice(-40).join('\n')}`)
console.log(failed ? `${failed} of ${names.length} failed` : `all ${names.length} passed`)
process.exit(failed ? 1 : 0)
