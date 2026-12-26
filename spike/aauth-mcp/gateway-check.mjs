// Checks the hosted MCP endpoint end to end: a throwaway store, world and console server, an MCP client that registers and connects with OAuth, a member who signs in with a soft passkey and approves in the console. Usage: node gateway-check.mjs
import { spawn, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, request } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js'

const HERE = fileURLToPath(new URL('.', import.meta.url))
const STORE_DIR = fileURLToPath(new URL('../../store/', import.meta.url))
const TMP = mkdtempSync(join(tmpdir(), 'gateway-check-'))
const STORE_PORT = 4790
const STORE = `http://127.0.0.1:${STORE_PORT}`
const STORE_ORIGIN = `http://localhost:${STORE_PORT}`
const RELAY_PORT = 4791
const CONSOLE_PORT = 4731
const ORIGIN = `http://127.0.0.1:${CONSOLE_PORT}`
const REDIRECT = 'http://127.0.0.1:9/callback'
const WORLD = {
  AAUTH_PS: 'https://ps.aauth.test', AAUTH_RESOURCE: 'https://alice.aauth.test', AAUTH_AGENT: 'https://bob-agent.aauth.test',
  AAUTH_PS_PORT: '4701', AAUTH_RESOURCE_PORT: '4702', AAUTH_AGENT_PORT: '4703',
  AAUTH_DATA_DIR: join(TMP, 'data'), STORE_URL: `http://127.0.0.1:${RELAY_PORT}`, STORE_INTERNAL_TOKEN: randomBytes(18).toString('base64url'),
  RP_ID: '', PUBLIC_URL: ORIGIN, BOB_CONSOLE_TOKEN: randomBytes(18).toString('base64url'),
}
Object.assign(process.env, WORLD)
delete process.env.OPENROUTER_API_KEY

const { PS } = await import('./config.mjs')
const { SoftPasskey } = await import('../../store/test/authenticator.ts')
const { sha256 } = await import('./store.mjs')

const sleep = ms => new Promise(r => setTimeout(r, ms))
const check = (ok, what) => { if (!ok) throw new Error(what) }

const logs = []
const children = []
const alive = child => child.exitCode === null && child.signalCode === null
function run(tag, args, cwd, env) {
  const child = spawn(process.execPath, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] })
  for (const s of [child.stdout, child.stderr]) s.on('data', d => { for (const l of String(d).split('\n')) if (l.trim()) logs.push(`[${tag}] ${l}`) })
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

// The servers reach the store through here, so a case can act after Alice's server has read an item and before its change arrives.
let beforeChange = null
const relay = createServer(async (req, res) => {
  const act = req.method === 'POST' && /^\/internal\/users\/[^/]+\/items\/[^/]+$/.test(req.url) ? beforeChange : null
  if (act) { beforeChange = null; await act().catch(err => logs.push(`[relay] ${err.message}`)) }
  const on = request(`${STORE}${req.url}`, { method: req.method, headers: req.headers }, r => { res.writeHead(r.statusCode, r.headers); r.pipe(res) })
  on.on('error', () => res.writeHead(502).end())
  req.pipe(on)
}).listen(RELAY_PORT, '127.0.0.1')
relay.unref()

// A member's browser at the store: its session cookie, and the Origin the store's guard wants on writes.
function browser() {
  const jar = new Map()
  const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
  async function call(method, path, body) {
    const res = await fetch(`${STORE}${path}`, {
      method, headers: { origin: STORE_ORIGIN, ...(body ? { 'content-type': 'application/json' } : {}), ...(jar.size ? { cookie: cookie() } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    })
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
  return { ...b, id: user.id, first }
}

// The console page, as the member's browser calls it: their store cookie, and the console's own Origin on writes.
async function asMember(m, path, body) {
  const res = await fetch(`${ORIGIN}${path}`, {
    method: body ? 'POST' : 'GET',
    headers: { cookie: m.cookie(), ...(body ? { 'content-type': 'application/json', origin: ORIGIN } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  })
  return { status: res.status, json: await res.json().catch(() => null) }
}

// The MCP client side of OAuth: discovery, registration, the authorize redirect, and the token endpoint.
async function connect(member, name = 'Test agent') {
  const prm = await (await fetch(`${ORIGIN}/.well-known/oauth-protected-resource`)).json()
  const as = await (await fetch(`${prm.authorization_servers[0]}/.well-known/oauth-authorization-server`)).json()
  const reg = await fetch(as.registration_endpoint, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: name, redirect_uris: [REDIRECT], token_endpoint_auth_method: 'none' }) })
  check(reg.status === 201, `registration got ${reg.status}`)
  const { client_id } = await reg.json()
  const verifier = randomBytes(32).toString('base64url')
  const auth = new URL(as.authorization_endpoint)
  for (const [k, v] of Object.entries({ response_type: 'code', client_id, redirect_uri: REDIRECT, code_challenge: sha256(verifier), code_challenge_method: 'S256', state: 'st8', resource: prm.resource })) auth.searchParams.set(k, v)
  const go = await fetch(auth, { redirect: 'manual' })
  const id = new URL(go.headers.get('location')).searchParams.get('connect')
  check(go.status === 303 && id, `authorize answered ${go.status} ${go.headers.get('location')}`)
  const shown = await asMember(member, `/oauth/connect/${id}`)
  check(shown.status === 200 && shown.json.client_name === name, `the connect screen showed ${JSON.stringify(shown.json)}`)
  const yes = await asMember(member, `/oauth/connect/${id}`, { decision: 'approve' })
  const back = new URL(yes.json.redirect)
  check(back.searchParams.get('state') === 'st8' && back.searchParams.get('iss') === ORIGIN, `redirect ${yes.json.redirect}`)
  const code = back.searchParams.get('code')
  const token = form => fetch(as.token_endpoint, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(form) })
  const bad = await token({ grant_type: 'authorization_code', code, client_id, redirect_uri: REDIRECT, code_verifier: 'wrong' })
  check(bad.status === 400 && (await bad.json()).error === 'invalid_grant', `a wrong verifier got ${bad.status}`)
  return { client_id, token, as, verifier, ...(await fresh()) }

  async function fresh() {
    // The wrong verifier above used the code up, so connect again: the member's connection for this client is reused.
    const again = await fetch(auth, { redirect: 'manual' })
    const id2 = new URL(again.headers.get('location')).searchParams.get('connect')
    const code2 = new URL((await asMember(member, `/oauth/connect/${id2}`, { decision: 'approve' })).json.redirect).searchParams.get('code')
    const ok = await token({ grant_type: 'authorization_code', code: code2, client_id, redirect_uri: REDIRECT, code_verifier: verifier })
    check(ok.status === 200, `the token endpoint answered ${ok.status}`)
    const tokens = await ok.json()
    const replay = await token({ grant_type: 'authorization_code', code: code2, client_id, redirect_uri: REDIRECT, code_verifier: verifier })
    check(replay.status === 400, `a used code got ${replay.status}`)
    return { tokens }
  }
}

async function mcpClient(accessToken) {
  const c = new Client({ name: 'gateway-check', version: '0.1.0' })
  await c.connect(new StreamableHTTPClientTransport(new URL(`${ORIGIN}/mcp`), { requestInit: { headers: { authorization: `Bearer ${accessToken}` } } }))
  return c
}
const parsed = r => { try { return JSON.parse(r.content[0].text) } catch { return r.content?.[0]?.text } }

const store = run('store', ['--disable-warning=ExperimentalWarning', 'src/server.ts'], STORE_DIR, {
  ...process.env, STORE_PORT: String(STORE_PORT), STORE_DB: join(TMP, 'store.db'),
  RP_ID: 'localhost', RP_ORIGINS: STORE_ORIGIN, PUBLIC_URL: STORE_ORIGIN, STORE_DEV_PAGE: '0',
})
await until('the store', store, async () => (await fetch(`${STORE}/health`)).ok)
const dana = await signUp('Dana', 'Reyes', [['Site', 'https://dana.example.org', 'everyone']])
const ana = await signUp('Ana', 'Silva', [['Personal site', 'https://ana.example.org', 'everyone'], ['Phone', 'tel:+15550123', 'only_me']])
const eli = await signUp('Eli', 'Park', [['Site', 'https://eli.example.org', 'everyone']])

const world = run('world', ['world.mjs'], HERE, process.env)
await until('the world', world, async () => (await (await fetch(`http://127.0.0.1:${WORLD.AAUTH_RESOURCE_PORT}/.well-known/aauth-resource.json`)).json()).name === 'The people network')
const consoleServer = run('console', ['agent-console.mjs', '--port', String(CONSOLE_PORT)], HERE, process.env)
await until('the console server', consoleServer, async () => (await fetch(`${ORIGIN}/.well-known/oauth-protected-resource`)).ok)

const results = []
async function step(name, fn) {
  try { results.push(`✓ ${name}: ${await fn()}`) } catch (err) { results.push(`✗ ${name}: ${err.message}`); throw err }
}

try {
  await step('unauthenticated', async () => {
    const res = await fetch(`${ORIGIN}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body: '{"jsonrpc":"2.0","id":1,"method":"ping"}' })
    const www = res.headers.get('www-authenticate') ?? ''
    check(res.status === 401 && www.includes(`resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource"`), `got ${res.status} ${www}`)
    return '401 names the protected resource metadata'
  })

  let conn, client, firstCode
  const missionText = 'Find Ana from the party and see what she shares.'
  await step('connect', async () => {
    conn = await connect(dana)
    return 'registered, Dana approved in the console, PKCE checked, a used code refused'
  })

  await step('tools', async () => {
    client = await mcpClient(conn.tokens.access_token)
    const names = (await client.listTools()).tools.map(t => t.name)
    check(['start_mission', 'find_people', 'search_context'].every(n => names.includes(n)), `listed ${names.join(', ')}`)
    return `listed ${names.join(', ')} before any mission`
  })

  await step('no_mission', async () => {
    const r = await client.callTool({ name: 'find_people', arguments: {} })
    check(r.isError && parsed(r).error === 'mission_required', `got ${JSON.stringify(parsed(r))}`)
    return 'mission_required until a mission is approved'
  })

  await step('mission', async () => {
    const text = missionText
    const answered = (async () => {
      for (let i = 0; i < 100; i++) {
        const st = await asMember(dana, '/agent/state')
        const m = st.json?.missions?.find(x => x.description === text)
        if (m) {
          firstCode = m.code
          const elis = await asMember(eli, '/agent/state')
          check(!elis.json.missions.some(x => x.id === m.id), "Eli saw Dana's agent's mission")
          const r = await asMember(dana, `/agent/missions/${m.id}`, { decision: 'approve', description: text, rules_only: true })
          check(r.status === 200, `approving got ${r.status} ${JSON.stringify(r.json)}`)
          return
        }
        await sleep(200)
      }
      throw new Error("the mission never reached Dana's console")
    })()
    const r = await client.callTool({ name: 'start_mission', arguments: { description: text } })
    await answered
    check(!r.isError && parsed(r).status === 'approved', `start_mission said ${JSON.stringify(parsed(r))}`)
    return "proposed; it reached Dana's console without a code, not Eli's; approved"
  })

  await step('ask_again', async () => {
    const used = await asMember(dana, `/agent/code/${encodeURIComponent(firstCode)}`)
    check(used.status === 410 && used.json.status === 'approved' && /^You approved this mission/.test(used.json.error_description), `Dana's used code got ${used.status} ${JSON.stringify(used.json)}`)
    const other = await asMember(eli, `/agent/code/${encodeURIComponent(firstCode)}`)
    check(other.status === 410 && !other.json.status, `Eli learned how Dana's mission ended: ${JSON.stringify(other.json)}`)
    const r = await client.callTool({ name: 'start_mission', arguments: { description: missionText } })
    check(!r.isError && parsed(r).status === 'approved', `asking again said ${JSON.stringify(parsed(r))}`)
    const open = (await asMember(dana, '/agent/state')).json?.missions ?? []
    check(!open.some(x => x.description === missionText), `asking again proposed it twice: ${JSON.stringify(open)}`)
    return 'the used code reads as approved to Dana only; asking again reports the mission without a second proposal'
  })

  await step('find_people', async () => {
    const r = await client.callTool({ name: 'find_people', arguments: { query: 'Ana' } })
    const people = parsed(r).people ?? []
    check(people.some(p => p.person === ana.id), `found ${JSON.stringify(parsed(r))}`)
    return `found ${people.map(p => p.name).join(', ')}`
  })

  await step('search_context', async () => {
    const r = await client.callTool({ name: 'search_context', arguments: { person: ana.id, ids: ['personal-site'], reason: 'To see her work before we talk.' } })
    const out = parsed(r)
    check(JSON.stringify(out.shared ?? {}).includes('ana.example.org'), `got ${JSON.stringify(out)}`)
    return "Ana's site came back"
  })

  await step('update_context', async () => {
    const alice = async (path, body) => {
      const res = await fetch(`http://127.0.0.1:${WORLD.AAUTH_RESOURCE_PORT}${path}`, {
        method: body ? 'POST' : 'GET', headers: { cookie: dana.cookie(), ...(body ? { 'content-type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined,
      })
      return { status: res.status, json: await res.json().catch(() => null) }
    }
    const answerNext = decision => (async () => {
      for (let i = 0; i < 100; i++) {
        const w = (await alice('/api/state')).json?.writes?.find(x => x.status === 'pending')
        if (w) return { w, r: await alice(`/api/writes/${w.id}`, { decision }) }
        await sleep(200)
      }
      throw new Error('the write never reached Dana\'s console')
    })()
    const call = args => client.callTool({ name: 'update_context', arguments: args }).then(parsed)

    const quiet = await call({ label: 'Notes', value: 'https://dana.example.org/notes', reason: 'Keep my notes link' })
    check(quiet.status === 'saved' && quiet.item.rule === 'only_me', `an Only me item said ${JSON.stringify(quiet)}`)
    // A repeated change answers from the same saved write, so its receipt names the same entry.
    const moved = await call({ id: 'notes', value: 'https://dana.example.org/notes/' })
    const movedAgain = await call({ id: 'notes', value: 'https://dana.example.org/notes/' })
    check(moved.status === 'saved' && Number.isInteger(moved.receipt?.index) && movedAgain.write_id === moved.write_id && movedAgain.receipt?.index === moved.receipt.index, `repeating a saved change said ${JSON.stringify(movedAgain)} after ${JSON.stringify(moved)}`)
    // There and back again within minutes: the first saved write no longer describes the item.
    await call({ id: 'notes', value: 'https://dana.example.org/notes' })
    const third = await call({ id: 'notes', value: 'https://dana.example.org/notes/' })
    const reads = (await dana.call('GET', '/me/items')).find(i => i.id === 'notes')?.value
    check(third.status === 'saved' && reads === 'https://dana.example.org/notes/', `after changing notes back and again, the answer was ${third.status} and notes reads ${reads}`)
    const bad = await call({ label: 'Bad', value: 'javascript:alert(1)' })
    check(bad.error === 'value_must_be_a_link', `a non-link said ${JSON.stringify(bad)}`)

    const approving = answerNext('approve')
    const shown = await call({ label: 'LinkedIn', value: 'https://linkedin.com/in/dana', rule: 'everyone', reason: 'So people I meet can find me' })
    const { w } = await approving
    check(w.after.value === 'https://linkedin.com/in/dana' && w.after.rule === 'everyone' && !w.before, `Dana's console showed ${JSON.stringify(w)}`)
    check(shown.status === 'saved' && shown.item.id === 'linkedin' && shown.write_id === w.id, `the approved write said ${JSON.stringify(shown)}`)
    const seen = await eli.call('GET', '/network/search?q=Dana')
    check(seen[0]?.items?.some(i => i.value === 'https://linkedin.com/in/dana'), `Eli sees ${JSON.stringify(seen)}`)
    const again = await call({ label: 'LinkedIn', value: 'https://linkedin.com/in/dana', rule: 'everyone', reason: 'So people I meet can find me' })
    check(again.status === 'saved' && again.item.id === 'linkedin', `repeating the saved add said ${JSON.stringify(again)}`)
    // A saved write was logged, so its answer carries a receipt for that entry; a repeat the member already has logs nothing.
    const disclosures = JSON.parse(readFileSync(join(TMP, 'data', 'alice-state.json'), 'utf8')).disclosures
    check(disclosures[shown.receipt?.index]?.write_id === w.id, `the saved write's receipt ${JSON.stringify(shown.receipt)} does not name its entry`)
    check(!again.receipt, `repeating an add the member already has carried a receipt: ${JSON.stringify(again)}`)
    writeFileSync(join(TMP, 'receipt.json'), JSON.stringify(shown))
    const verified = spawnSync(process.execPath, ['verify-log.mjs', WORLD.AAUTH_RESOURCE, join(TMP, 'data', 'alice-state.json'), join(TMP, 'receipt.json')], { cwd: HERE, env: process.env, encoding: 'utf8' })
    check(verified.status === 0 && /every checkpoint and receipt/.test(verified.stdout), `verify-log on the receipt exited ${verified.status}: ${verified.stdout}${verified.stderr}`)
    // The CLI's log-free mode, as an agent holding only the answer would run it.
    const proven = spawnSync(process.execPath, ['verify-log.mjs', WORLD.AAUTH_RESOURCE, '--proofs', join(TMP, 'receipt.json')], { cwd: HERE, env: process.env, encoding: 'utf8' })
    check(proven.status === 0 && /prefix of the server's current tree, and each receipt's leaf is in its checkpoint's tree/.test(proven.stdout), `verify-log --proofs on the receipt exited ${proven.status}: ${proven.stdout}${proven.stderr}`)
    const opened = (await alice('/api/state')).json?.writes?.filter(x => x.status === 'pending') ?? []
    check(!opened.length, `repeating the saved add opened ${JSON.stringify(opened)}`)
    const site = await call({ label: 'Site', value: 'https://dana.example.org', rule: 'everyone' })
    check(site.status === 'saved' && site.item.id === 'site' && !site.receipt, `adding an item Dana already has said ${JSON.stringify(site)}`)
    const mine = await dana.call('GET', '/me/items')
    check(mine.filter(i => i.label === 'LinkedIn').length === 1 && mine.filter(i => i.label === 'Site').length === 1, `Dana's items are ${JSON.stringify(mine)}`)

    const declining = answerNext('deny')
    const widen = await call({ id: 'notes', rule: 'ask', reason: 'Let people ask for my notes' })
    const d = await declining
    check(d.w.before?.rule === 'only_me' && d.w.after.rule === 'ask', `the widening showed ${JSON.stringify(d.w)}`)
    check(widen.status === 'declined' && widen.write_id === d.w.id && !widen.receipt, `the declined write said ${JSON.stringify(widen)}`)
    check(!JSON.stringify(widen).includes('dana.example.org/notes'), `changing only the rule returned the Only me link: ${JSON.stringify(widen)}`)
    const notes = (await dana.call('GET', '/me/items')).find(i => i.id === 'notes')
    check(notes?.rule === 'only_me', `after declining, notes is ${JSON.stringify(notes)}`)
    const twice = await alice(`/api/writes/${d.w.id}`, { decision: 'approve' })
    check(twice.status === 409 && twice.json?.error === 'not_pending', `approving the declined write again got ${twice.status} ${JSON.stringify(twice.json)}`)
    check((await dana.call('GET', '/me/items')).find(i => i.id === 'notes')?.rule === 'only_me', 'a second answer to a declined write saved it')

    const stale = (async () => {
      for (let i = 0; i < 100; i++) {
        const w = (await alice('/api/state')).json?.writes?.find(x => x.status === 'pending')
        if (w) {
          await dana.call('POST', '/me/items/notes', { rule: 'ask' })
          return { w, r: await alice(`/api/writes/${w.id}`, { decision: 'approve' }) }
        }
        await sleep(200)
      }
      throw new Error('the write never reached Dana\'s console')
    })()
    const widened = await call({ id: 'notes', rule: 'everyone', reason: 'Show my notes to everyone' })
    const s = await stale
    check(s.r.status === 409 && s.r.json?.error === 'item_changed', `approving after Dana changed notes got ${s.r.status} ${JSON.stringify(s.r.json)}`)
    check(widened.error === 'item_changed' && widened.write_id === s.w.id, `the stale write said ${JSON.stringify(widened)}`)
    // A write the store refused was logged too, so its answer carries a receipt for that entry.
    const logged = JSON.parse(readFileSync(join(TMP, 'data', 'alice-state.json'), 'utf8')).disclosures
    check(logged[widened.receipt?.index]?.write_id === s.w.id, `the refused write's receipt ${JSON.stringify(widened.receipt)} does not name its entry`)
    const kept = (await dana.call('GET', '/me/items')).find(i => i.id === 'notes')
    check(kept?.rule === 'ask', `a stale approval overwrote Dana's own change: notes is ${JSON.stringify(kept)}`)

    // Dana's own edit, then her delete, land after her approval was checked and before the change is saved.
    const raced = async (mine, change) => {
      beforeChange = mine
      const approved = answerNext('approve')
      const got = await call({ id: 'notes', reason: 'Show my notes', ...change })
      await approved
      check(!beforeChange, 'the change never reached the store')
      return got
    }
    const lost = await raced(() => dana.call('POST', '/me/items/notes', { rule: 'only_me' }), { rule: 'everyone' })
    const after = (await dana.call('GET', '/me/items')).find(i => i.id === 'notes')
    check(after?.rule === 'only_me', `an approved change overwrote Dana's edit made while it was being saved: notes is ${JSON.stringify(after)}`)
    check(lost.error === 'item_changed', `the change that lost to Dana's edit said ${JSON.stringify(lost)}`)
    const gone = await raced(() => dana.call('DELETE', '/me/items/notes'), { rule: 'ask' })
    check(gone.error === 'item_gone', `the change to the item Dana was deleting said ${JSON.stringify(gone)}`)

    const naming = answerNext('approve')
    const name = await call({ id: 'last', rule: 'ask', reason: 'Keep my last name to myself' })
    const n = await naming
    check(name.status === 'saved' && n.r.status === 200 && (await dana.call('GET', '/me/items')).find(i => i.id === 'last')?.rule === 'ask', `changing who sees a last name said ${JSON.stringify(name)}, the console ${n.r.status}`)
    await dana.call('POST', '/me/items/last', { rule: 'everyone' })

    const theirs = await call({ id: 'site-2', value: 'https://x.example' })
    check(theirs.error === 'not_found', `a missing id said ${JSON.stringify(theirs)}`)
    return 'Only me saved at once; Everyone saved after Dana confirmed the exact link; repeating a saved add reports its id; widening Only me declined and left alone; a second answer refused; an approval after Dana changed the item refused; a change that met Dana\'s own edit or delete while saving refused'
  })

  await step('two_members', async () => {
    const theirs = await connect(eli, "Eli's agent")
    const elis = await mcpClient(theirs.tokens.access_token)
    const text = 'See who else is on the network.'
    const approve = (async () => {
      for (let i = 0; i < 100; i++) {
        const m = (await asMember(eli, '/agent/state')).json?.missions?.find(x => x.description === text)
        if (m) return asMember(eli, `/agent/missions/${m.id}`, { decision: 'approve', description: text, rules_only: true })
        await sleep(200)
      }
      throw new Error("Eli's mission never reached his console")
    })()
    const started = await elis.callTool({ name: 'start_mission', arguments: { description: text } })
    await approve
    check(parsed(started).status === 'approved', `Eli's start_mission said ${JSON.stringify(parsed(started))}`)
    const seen = by => (parsed(by).people ?? []).map(p => p.person)
    const forEli = seen(await elis.callTool({ name: 'find_people', arguments: {} }))
    const forDana = seen(await client.callTool({ name: 'find_people', arguments: {} }))
    check(forEli.includes(dana.id) && !forEli.includes(eli.id), `Eli's agent saw ${forEli}`)
    check(forDana.includes(eli.id) && !forDana.includes(dana.id), `Dana's agent saw ${forDana}`)
    await elis.close()
    return "Eli's agent is Eli to the directory and Dana's is Dana: each sees the other, never themselves"
  })

  await step('member_deleted', async () => {
    const fay = await signUp('Fay', 'Okafor', [])
    const theirs = await connect(fay, "Fay's agent")
    const ping = () => fetch(`${ORIGIN}/mcp`, { method: 'POST', headers: { authorization: `Bearer ${theirs.tokens.access_token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body: '{"jsonrpc":"2.0","id":1,"method":"ping"}' })
    check((await ping()).status === 200, 'Fay could not reach /mcp before her account was deleted')
    const db = new DatabaseSync(join(TMP, 'store.db'))
    db.exec('PRAGMA foreign_keys = ON')
    db.prepare('DELETE FROM users WHERE id = ?').run(fay.id)
    db.close()
    check((await ping()).status === 401, 'after her account was deleted, /mcp still answered')
    const r = await theirs.token({ grant_type: 'refresh_token', refresh_token: theirs.tokens.refresh_token, client_id: theirs.client_id })
    check(r.status === 400, `after her account was deleted, refresh got ${r.status}`)
    return "Fay's connection is revoked on its first use after her store account is gone"
  })

  await step('refresh', async () => {
    const r = await conn.token({ grant_type: 'refresh_token', refresh_token: conn.tokens.refresh_token, client_id: conn.client_id })
    check(r.status === 200, `refresh got ${r.status}`)
    const next = await r.json()
    const old = await conn.token({ grant_type: 'refresh_token', refresh_token: conn.tokens.refresh_token, client_id: conn.client_id })
    check(old.status === 400, `the rotated refresh token still worked (${old.status})`)
    conn.tokens = next
    return 'rotated; the old refresh token is refused'
  })

  await step('revoke', async () => {
    const list = await asMember(dana, '/oauth/connections')
    const c = list.json.connections.find(x => x.client_name === 'Test agent')
    check(c?.mission, `the console lists ${JSON.stringify(list.json)}`)
    const byEli = await asMember(eli, `/oauth/connections/${c.id}/revoke`, {})
    check(byEli.status === 404, `Eli revoking Dana's connection got ${byEli.status}`)
    check((await asMember(dana, `/oauth/connections/${c.id}/revoke`, {})).status === 200, 'revoking failed')
    const res = await fetch(`${ORIGIN}/mcp`, { method: 'POST', headers: { authorization: `Bearer ${conn.tokens.access_token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body: '{"jsonrpc":"2.0","id":1,"method":"ping"}' })
    check(res.status === 401, `after revoking, /mcp answered ${res.status}`)
    return "Eli cannot; Dana can, and the token stops working"
  })

  await step('loopback_port', async () => {
    const as = conn.as
    const register = async uris => (await (await fetch(as.registration_endpoint, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: 'Port agent', redirect_uris: uris, token_endpoint_auth_method: 'none' }) })).json()).client_id
    const verifier = randomBytes(32).toString('base64url')
    const authorize = (client_id, redirect_uri) => {
      const u = new URL(as.authorization_endpoint)
      for (const [k, v] of Object.entries({ response_type: 'code', client_id, redirect_uri, code_challenge: sha256(verifier), code_challenge_method: 'S256', state: 'p1' })) u.searchParams.set(k, v)
      return fetch(u, { redirect: 'manual' })
    }
    const loop = await register(['http://localhost/callback'])
    const used = 'http://localhost:55023/callback'
    const go = await authorize(loop, used)
    const id = new URL(go.headers.get('location') ?? 'x:').searchParams.get('connect')
    check(go.status === 303 && id, `a registered portless loopback URI with port 55023 got ${go.status}`)
    const back = new URL((await asMember(dana, `/oauth/connect/${id}`, { decision: 'approve' })).json.redirect)
    check(back.origin === 'http://localhost:55023' && back.pathname === '/callback', `the code went to ${back.href}`)
    const form = redirect_uri => new URLSearchParams({ grant_type: 'authorization_code', code: back.searchParams.get('code'), client_id: loop, redirect_uri, code_verifier: verifier })
    const ok = await fetch(as.token_endpoint, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form(used) })
    check(ok.status === 200, `the token endpoint, with the port authorize used, answered ${ok.status}`)
    check((await authorize(loop, 'http://localhost:55023/other')).status === 400, 'another loopback path was accepted')
    check((await authorize(loop, 'http://127.0.0.1:55023/callback')).status === 400, 'another loopback host was accepted')
    const web = await register(['https://client.example.org/callback'])
    check((await authorize(web, 'https://client.example.org:8443/callback')).status === 400, 'an https URI on another port was accepted')
    return 'any port on a registered loopback URI; path, host and non-loopback ports still exact'
  })
} catch {
  console.log(logs.slice(-40).join('\n'))
}
console.log(results.join('\n'))
const failed = results.filter(r => r.startsWith('✗')).length
console.log(failed ? `${failed} failed` : `all ${results.length} passed`)
process.exit(failed ? 1 : 0)
