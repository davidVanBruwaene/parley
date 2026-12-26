// Alice's side: the AAuth-protected MCP server holding Alice's links, or every member's on the people network when STORE_URL is set, and the /api owner consoles call.
import { fileURLToPath } from 'node:url'
import { generateSignatureErrorHeader } from '@hellocoop/httpsig'
import { SignJWT } from 'jose'
import { z } from 'zod'
import { buildAAuthHeader, createResourceToken } from '@aauth/resource'
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js'
import { RULES, consoleToken, openState, requesterId, slug, tokenMatches } from './alice-state.mjs'
import { DATA_DIR, KEY_DIR, PORTS, PS, RESOURCE } from './config.mjs'
import { isMain, json, listen, logger, readBody, short } from './http.mjs'
import { CHECKPOINT_PATH, CONSISTENCY_PATH, INCLUSION_PATH, checkpointBody, proofAnswer, receiptTree } from './checkpoint.mjs'
import { logKey, resourceKey, witnessedLogKey, witnessedLogName } from './keys.mjs'
import { routeTestHostsToLoopback } from './loopback.mjs'
import { noteKey } from './note.mjs'
import { openPeople } from './people.mjs'
import { psApi } from './ps-api.mjs'
import { jsonFile } from './store.mjs'
import { verifySignedRequest } from './verify.mjs'
import { WITNESSED_PATH, openWitnessing, readWitnessConfig } from './witness.mjs'

const log = logger('alice')
// Kept under Cloudflare's 100 s origin timeout, so a held call answers before the tunnel drops it.
const ASK_WAIT_MS = Number(process.env.ALICE_ASK_WAIT_S || 55) * 1000
const BASE_SCOPE = 'context'
const WRITE_SCOPE = 'context:write'
const LINK = /^(https?:\/\/|mailto:|tel:)/i
const itemScope = item => `item:${item.scope_id ?? item.id}`

const state = openState(new URL('./alice.json', import.meta.url))
const first = state.owner.first_name
const ownerName = `${state.owner.first_name} ${state.owner.last_name}`
// The directory trusts this deployment's person server, which says which member each pairwise sub it issued is.
const people = openPeople(process.env, {
  resolve: (ps, sub) => (ps === PS
    ? psApi().call(`/subjects?aud=${encodeURIComponent(RESOURCE)}&sub=${encodeURIComponent(sub)}`).then(r => r.member?.id ?? null, err => {
      if (/answered 404/.test(err.message)) return null
      throw err
    })
    : null),
})
const aliceOnly = { items: undefined, owner: undefined, name: ownerName, first }

// mockin's auth token names the agent's key (cnf), not the agent, so remember who signed with each key.
const agentByKey = new Map()

// Descriptions here are fixed text: library errors can quote what a fetch of an attacker-named issuer returned.
const reject = (status, error, requirement, description, headers = {}) => ({
  ok: false,
  status,
  body: { error, ...(description ? { error_description: description } : {}) },
  headers: { ...(requirement ? { 'aauth-requirement': requirement } : {}), ...headers },
})

const DISCOVERY = new Set(['initialize', 'ping', 'tools/list'])
const discoveryOnly = message => [message].flat().every(m => typeof m?.method === 'string' && (DISCOVERY.has(m.method) || m.method.startsWith('notifications/')))
const toolCalls = (message, name) => (Array.isArray(message) ? message : [message])
  .filter(m => m?.method === 'tools/call' && m.params?.name === name)

// One owner's items as the store rules them for this member; first and last name come back as the owner's name, not as items.
async function listing(person, member) {
  if (typeof person !== 'string' || !person || !member) return null
  let rows
  try {
    rows = await people.itemsOf(person, member)
  } catch (err) {
    if (err.status === 404) return null
    throw err
  }
  const named = id => rows.find(r => r.id === id && r.rule === 'everyone')?.value
  const name = [named('first'), named('last')].filter(Boolean).join(' ') || 'This member'
  // Scopes show on Bob's page and to his supervisor, so they name the owner readably; the id prefix keeps namesakes apart.
  const handle = `${slug(name)}-${person.replace(/-/g, '').slice(0, 6)}`
  return {
    owner: person,
    name,
    first: named('first') || 'This member',
    items: rows.filter(r => r.id !== 'first' && r.id !== 'last').map(r => ({
      id: `${person}/${r.id}`, item_id: r.id, scope_id: `${handle}/${r.id}`, owner: person, label: r.label, url: r.value, rule: r.rule,
    })),
  }
}

// Each item an owner must answer for needs its own scope from Bob's person server; Everyone items are anyone's, and refused scopes are not asked for again.
async function requiredScopes(rid, member, message, refused) {
  const scopes = new Set()
  for (const m of toolCalls(message, 'search_context')) {
    const args = m.params.arguments ?? {}
    const items = people ? (await listing(args.person, member))?.items ?? [] : undefined
    for (const i of state.resolve(rid, args, items).items) if (i.rule !== 'everyone') scopes.add(itemScope(i))
  }
  if (people && toolCalls(message, 'update_context').length) scopes.add(WRITE_SCOPE)
  return [BASE_SCOPE, ...[...scopes].filter(s => !refused.has(s))]
}

async function aauthGate(req, url, raw, message, key, sign) {
  const v = await verifySignedRequest(req, url, raw, { resource: RESOURCE, accept: ['agent', 'person', 'auth'] })
  if (v.error === 'invalid_signature' && !v.signed) {
    log('✗ unsigned request', v.detail)
    return reject(401, 'agent_token_required', buildAAuthHeader('agent-token'))
  }
  if (v.error === 'invalid_signature') {
    log('✗ bad signature', v.detail)
    return reject(401, 'invalid_signature', undefined, 'The request signature did not verify; Signature-Error names why.', { 'signature-error': generateSignatureErrorHeader(v.signatureError ?? { error: 'invalid_signature' }) })
  }
  if (v.error) {
    log('✗ token rejected:', v.error, v.detail)
    return reject(401, v.error, buildAAuthHeader('agent-token'), 'The token in Signature-Key did not verify.')
  }
  const { sig, token, request } = v

  if (token.type === 'agent') {
    agentByKey.set(sig.thumbprint, token.sub)
    // Listing the tools says nothing about anyone, so an agent may do it before its member approves a mission.
    if (discoveryOnly(message)) {
      log(`agent ${token.sub} lists the tools → MCP ${[message].flat().map(m => m.method).join(', ')}`)
      return { ok: true, discovery: true, auth: token, requester: null, member: null, agent: token.sub, scopes: [], refused: new Set(), request }
    }
    log(`1. agent ${token.sub} signed in → asking for a person token`)
    return reject(401, 'person_token_required', buildAAuthHeader('person-token'))
  }

  const ps = token.type === 'person' ? token.iss : token.ps
  const rid = requesterId(ps, token.sub)
  const known = state.requester(rid)
  const member = (await people?.memberFor(ps, token.sub)) ?? null
  const revokedBy = people && toolCalls(message, 'search_context').map(m => m.params.arguments?.person).find(p => state.revokedBy(rid, p))
  if (known?.status === 'revoked' || revokedBy) {
    log(`✗ ${known.label} (${rid}) is revoked${revokedBy ? ` by ${short(revokedBy)}` : ''} → 403`)
    return reject(403, 'requester_revoked', undefined, `${people ? 'This member' : first} has revoked access for this requester`)
  }

  // Bob's proxy names the scopes his person server refused, so the call answers with the rest; naming a scope can only withhold its item.
  const refused = new Set(String(req.headers['x-refused-scopes'] ?? '').split(/\s+/).filter(s => s.startsWith('item:')))
  const needed = await requiredScopes(rid, member, message, refused)
  const held = token.type === 'auth' ? (token.scope ?? '').split(' ').filter(Boolean) : []
  const missing = needed.filter(s => !held.includes(s))
  if (token.type === 'person' || missing.length) {
    const scope = [...new Set([...held, ...needed])].join(' ')
    const resourceToken = await createResourceToken({
      resource: RESOURCE, audience: ps, presentedToken: token, agentJkt: sig.thumbprint, scope, kid: key.kid,
    }, sign)
    log(token.type === 'person'
      ? `2. person ${short(token.sub)} under mission ${short(token.mission_s256)} → resource token [${scope}], asking for an auth token`
      : `step-up: this call needs [${missing.join(' ')}] → resource token [${scope}], back to the person server`)
    return reject(401, 'auth_token_required', buildAAuthHeader('auth-token', { resourceToken }))
  }

  const agent = agentByKey.get(sig.thumbprint) ?? null
  const requester = state.seen({ id: rid, ps, sub: token.sub, label: token.claims?.name, agent, member })
  return { ok: true, auth: token, requester, agent, member, scopes: held, refused, request }
}

const text = body => ({ content: [{ type: 'text', text: JSON.stringify(body, null, 2) }] })
const failure = (error, description, extra = {}) => ({ ...text({ error, error_description: description, ...extra }), isError: true })

let checkpointKey
// The signed checkpoint covering the log entry at index, for the agent to keep: a later log without that entry contradicts it.
// The entry is already logged, so a failure here must not fail the answer.
async function receiptFor(index) {
  if (index < 0) return {}
  const body = await checkpointBody(checkpointKey, RESOURCE, 'disclosures', state.disclosureLog()).catch(err => { log(`✗ no receipt for entry ${index}: ${err.message}`); return null })
  if (!body) log(`✗ no receipt for entry ${index}: the disclosure log does not verify`)
  return body ? { receipt: { log: 'disclosures', index, ...receiptTree(state.disclosureLog(), index, body), checkpoint: body.checkpoint } } : {}
}

// search_context for one owner's items: alice.json's, or a member's from the store.
async function answerSearch({ requester, agent, mission, scopes, refused, ids, query, reason, list, reread, request }) {
  const key = item => item.item_id ?? item.id
  const revoked = () => state.requester(requester.id)?.status === 'revoked' || (list.owner && state.revokedBy(requester.id, list.owner))
  if (revoked()) return failure('requester_revoked', `${list.first} has revoked access for this requester.`)
  const found = state.resolve(requester.id, { ids, query }, list.items)
  const judge = item => ({
    item,
    ...(item.rule === 'everyone' || scopes.includes(itemScope(item))
      ? state.decision(requester.id, mission, item, { agent, reason })
      : { state: refused.has(itemScope(item)) ? 'refused' : 'unscoped' }),
  })
  let results = found.items.map(judge)

  const pending = results.filter(r => r.state === 'pending')
  if (pending.length) {
    log(`asking ${list.first} about [${pending.map(r => key(r.item)).join(', ')}] for ${requester.label}; holding the call up to ${ASK_WAIT_MS / 1000}s`)
    await state.waitDecided(pending.map(r => r.ask.id), ASK_WAIT_MS)
    // The owner may have edited, hidden or deleted items, or revoked the requester, while the call was held; what leaves is the item as it is now.
    const now = (await reread())?.items ?? []
    if (revoked()) return failure('requester_revoked', `${list.first} has revoked access for this requester.`)
    results = results.map(r => {
      const item = now.find(i => i.id === r.item.id)
      if (item && !state.hidden(requester.id, item)) return judge(item)
      return r.ask?.status === 'denied' ? { ...r, state: 'denied', by: r.ask.decided_by } : { item: r.item, state: 'gone', by: 'hidden' }
    })
  }

  const idsIn = st => results.filter(r => r.state === st).map(r => key(r.item))
  const shared = Object.fromEntries(results.filter(r => r.state === 'approved').map(r => [key(r.item), { label: r.item.label, url: r.item.url }]))
  const out = {
    owner: list.name,
    ...(list.owner ? { person: list.owner } : {}),
    shared,
    pending: idsIn('pending'),
    declined: idsIn('denied'),
    refused: idsIn('refused'),
    not_found: [...found.absent, ...idsIn('unscoped'), ...idsIn('gone')],
  }
  const notes = [
    out.pending.length && `${list.first} has not answered about ${out.pending.join(', ')} yet. Call search_context with those ids again later.`,
    out.declined.length && `${list.first} declined ${out.declined.join(', ')}.`,
    out.refused.length && `Your own person server refused ${out.refused.join(', ')} under your mission, so ${list.first} was never asked.`,
  ].filter(Boolean)
  if (notes.length) out.note = notes.join(' ')

  const decisions = Object.fromEntries([
    ...results.map(r => [key(r.item), r.by ?? r.state]),
    ...found.hidden.map(id => [id, 'hidden']),
  ])
  const index = state.disclose({
    ...(list.owner ? { owner: list.owner } : {}),
    requester: requester.id,
    agent,
    mission_s256: mission,
    tool: 'search_context',
    query: [query, ...(ids ?? [])].filter(Boolean).join(', '),
    disclosed: Object.keys(shared),
    withheld: [...out.declined, ...out.pending, ...out.refused, ...found.hidden, ...idsIn('gone')],
    decided_by: [...new Set(results.map(r => r.by).filter(Boolean))].join(', ') || 'rule',
    reason: reason ?? '',
    decisions,
    request,
  })
  log(`4. ${requester.label} from ${list.name}: shared [${Object.keys(shared).join(', ')}]; declined [${out.declined.join(', ')}]; refused by the requester's side [${out.refused.join(', ')}]; pending [${out.pending.join(', ')}]; hidden [${found.hidden.join(', ')}]`)
  return text({ ...out, ...await receiptFor(index) })
}

// Saves against the item as it is now: a repeat that already landed is not saved twice, and an item edited since it was asked is left alone.
async function saveWrite(w) {
  const mine = await people.itemsOf(w.owner, w.owner)
  if (!w.item_id) {
    const there = mine.find(i => i.label === w.after.label && i.value === w.after.value && i.network_rule === w.after.rule)
    return there ? { id: there.id } : people.addItem(w.owner, w.after)
  }
  const current = mine.find(i => i.id === w.item_id)
  if (!current) return { error: 'item_gone' }
  if (current.value === w.after.value && current.network_rule === w.after.rule) return { id: current.id }
  if (w.before && (current.value !== w.before.value || current.network_rule !== w.before.rule)) return { error: 'item_changed' }
  // The store compares again as it saves, since the member may edit or delete the item after it was read here.
  const expected = { value: current.value, rule: current.network_rule }
  // The store refuses any value for a name, so an unchanged one is left out.
  return people.changeItem(w.owner, w.item_id, { ...(w.after.value !== current.value ? { value: w.after.value } : {}), rule: w.after.rule, expected })
    .catch(err => { if (err.code === 'not_found') return { error: 'item_gone' }; throw err })
}

const WRITE_FAILURES = {
  item_changed: 'The item changed after this was asked, so nothing was saved.',
  item_gone: 'The item was deleted after this was asked, so nothing was saved.',
  interrupted: 'The server restarted while saving it; ask again and it will check what the store holds.',
}

// Saves a write in the store and records it; the store's answer is the item as saved, or why not.
async function applyWrite(w) {
  const r = await saveWrite(w).catch(err => ({ error: err.code ?? err.message }))
  const done = state.settleWrite(w.id, r)
  const name = writtenId(done) ?? w.after.label
  state.disclose({
    owner: w.owner, requester: w.requester, agent: w.agent, mission_s256: w.mission_s256, tool: 'update_context', write_id: w.id,
    query: `${w.item_id ? 'change' : 'add'} ${name}`, disclosed: [], withheld: [],
    decided_by: w.asked ? 'owner' : 'rule', reason: w.reason ?? '', decisions: { [name]: done.status }, request: w.request ?? null,
  })
  log(`${w.item_id ? 'changed' : 'added'} ${name} for ${short(w.owner)}: ${done.status}${done.error ? ` (${done.error})` : ''}`)
  return done
}

const writtenId = w => w.saved_id ?? w.item_id ?? null

// A saved or failed write was logged, so its answer carries that entry's receipt. A link the agent did not send is left out: the item may be Only me.
async function writeAnswer(w, sent) {
  const item = { id: writtenId(w), label: w.after.label, ...(sent ? { value: w.after.value } : {}), rule: w.after.rule }
  const r = w.status === 'saved' || w.status === 'failed' ? await receiptFor(state.disclosureLog().findLastIndex(d => d.write_id === w.id)) : {}
  if (w.status === 'saved') return text({ status: 'saved', write_id: w.id, item, ...r })
  if (w.status === 'denied') return text({ status: 'declined', write_id: w.id, item, note: 'Your member declined this change.' })
  if (w.status === 'expired') return text({ status: 'expired', write_id: w.id, item, note: 'Your member did not answer in time. Call update_context again to ask again.' })
  if (w.status === 'approved') return text({ status: 'approved', write_id: w.id, item, note: 'Your member approved this change and it is being saved. Call update_context again with the same arguments in a moment.' })
  if (w.status === 'failed') return failure(w.error ?? 'write_failed', WRITE_FAILURES[w.error] ?? `The store did not save it: ${w.error}.`, { write_id: w.id, ...r })
  return text({ status: 'pending', write_id: w.id, item, note: 'Your member has not answered in their Parley console yet. Call update_context again with the same arguments later.' })
}

function contextServer({ auth, requester, agent, scopes, refused, request }) {
  const server = new McpServer({ name: 'alice-context', version: '0.1.0' })
  const mission = auth.mission_s256 ?? ''

  server.registerTool('get_context_schema', {
    title: `What ${first} shares`,
    description: `Lists the items of ${ownerName}'s context you may request, without their values. "shared" items come back at once; for "ask" items ${first} is asked first.`,
  }, async () => {
    const items = state.visible(requester.id)
      .map(i => ({ id: i.id, label: i.label, access: state.shared(requester.id, i) ? 'shared' : 'ask' }))
    log(`schema for ${requester.label}: ${items.length} items visible`)
    return text({ owner: ownerName, items })
  })

  server.registerTool('search_context', {
    title: `Search ${first}'s context`,
    description: `Returns items of ${ownerName}'s context, by id or by words matched against their labels. With neither, returns the shared items. For items ${first} must answer, the call waits up to ${ASK_WAIT_MS / 1000} s; call again later for any still pending. Say why you need them in reason: ${first} reads it. In the answer, declined means ${first} said no; refused means your own person server refused the item under your mission, and ${first} was never asked.`,
    inputSchema: {
      ids: z.array(z.string().max(200)).max(60).optional().describe('Item ids from get_context_schema'),
      query: z.string().max(500).optional().describe('Words to match against item labels'),
      reason: z.string().max(2000).optional().describe(`Why you need these items; ${first} sees it when asked`),
    },
  }, ({ ids, query, reason }) => answerSearch({ requester, agent, mission, scopes, refused, ids, query, reason, list: aliceOnly, reread: () => ({ items: state.visible(requester.id) }), request }))
  return server
}

function networkServer({ auth, requester, member, agent, scopes, refused, request }) {
  const server = new McpServer({ name: 'people-network', version: '0.1.0' })
  const mission = auth.mission_s256 ?? ''
  const notMember = () => failure('not_a_member', `${requester.label}'s person server is not linked to a member of the network.`)

  server.registerTool('find_people', {
    title: 'Find people in the network',
    description: 'Finds members of the people network by name, or by words in what they share with everyone. Lists each person\'s items without their values: "shared" items come back at once from search_context; for "ask" items the person is asked first.',
    inputSchema: { query: z.string().max(500).optional().describe('A name, or words to match; leave it out to list everyone you can see') },
  }, async ({ query }) => {
    if (!member) return notMember()
    const access = (owner, i, rule) => {
      const item = { id: `${owner}/${i.id}`, rule }
      return state.hidden(requester.id, item) ? null : state.shared(requester.id, item) ? 'shared' : 'ask'
    }
    let members
    try {
      members = await people.search(member, query ?? '')
    } catch (err) {
      if (err.status === 404) return notMember()
      throw err
    }
    const found = members.filter(m => !state.revokedBy(requester.id, m.id))
    const out = found.map(m => ({
      person: m.id,
      name: `${m.first_name} ${m.last_name}`.trim(),
      items: [...m.items.map(i => ({ ...i, rule: 'everyone' })), ...m.ask.map(i => ({ ...i, rule: 'ask' }))]
        .map(i => ({ id: i.id, label: i.label, access: access(m.id, i, i.rule) }))
        .filter(i => i.access),
    }))
    log(`find_people for ${requester.label}: ${out.length} found for "${query ?? ''}"`)
    return text({ people: out })
  })

  server.registerTool('search_context', {
    title: "Get a person's items",
    description: `Returns items one member of the network shares, by id or by words matched against their labels. With neither, returns their shared items. Take the person id from find_people. For items the person must answer, the call waits up to ${ASK_WAIT_MS / 1000} s; call again later for any still pending. Say why you need them in reason: the person reads it. In the answer, declined means the person said no; refused means your own person server refused the item under your mission, and the person was never asked.`,
    inputSchema: {
      person: z.string().describe('The person id from find_people'),
      ids: z.array(z.string().max(200)).max(60).optional().describe('Item ids from find_people'),
      query: z.string().max(500).optional().describe('Words to match against item labels'),
      reason: z.string().max(2000).optional().describe('Why you need these items; the person sees it when asked'),
    },
  }, async ({ person, ids, query, reason }) => {
    if (!member) return notMember()
    const list = await listing(person, member)
    if (!list) return failure('unknown_person', `No member ${person} in the network.`)
    return answerSearch({ requester, agent, mission, scopes, refused, ids, query, reason, list, reread: () => listing(person, member), request })
  })

  server.registerTool('update_context', {
    title: 'Add to or change what your person shares',
    description: `Adds an item to the profile of the person you act for, or changes one of theirs, never anyone else's. Values are links (https:, mailto:, tel:). rule is who sees it: everyone, ask (they approve each request) or only_me, which is the default for a new item. A change that keeps the item visible to no one is saved at once; any other waits up to ${ASK_WAIT_MS / 1000} s for your person to confirm it in their Parley console, with exactly what you send. If it is still pending, call again with the same arguments later.`,
    inputSchema: {
      id: z.string().optional().describe('The id of one of your person\'s items, to change it; leave it out to add an item'),
      label: z.string().optional().describe('The new item\'s label, such as LinkedIn; required to add, ignored when changing'),
      value: z.string().optional().describe('The link: https://..., mailto:... or tel:...'),
      rule: z.enum(RULES).optional().describe('Who sees it: everyone, ask or only_me'),
      reason: z.string().max(2000).optional().describe('Why you are making this change; your person reads it'),
    },
  }, async ({ id, label, value, rule, reason }) => {
    if (!member) return notMember()
    if (!scopes.includes(WRITE_SCOPE)) return failure('scope_required', `Writing needs ${WRITE_SCOPE}, which your person server did not grant under this mission.`)
    const mine = await people.itemsOf(member, member)
    const before = id ? mine.find(i => i.id === id) : null
    if (id && !before) return failure('not_found', `Your person has no item ${id}. Leave id out to add one.`)
    if (id && value === undefined && rule === undefined) return failure('invalid_request', 'Give a new value or rule.')
    if (!id && (!label?.trim() || !value?.trim())) return failure('invalid_request', 'A new item needs a label and a value.')
    if (value !== undefined && !LINK.test(value.trim())) return failure('value_must_be_a_link', 'The value must start with https://, http://, mailto: or tel:.')
    const after = { label: before?.label ?? label.trim(), value: (value ?? before.value).trim(), rule: rule ?? before?.network_rule ?? 'only_me' }
    const same = !id && mine.find(i => i.label === after.label && i.value === after.value && i.network_rule === after.rule)
    if (same) return text({ status: 'saved', write_id: null, item: { id: same.id, ...after }, note: 'Your person already has this item.' })
    const quiet = after.rule === 'only_me' && (!before || before.network_rule === 'only_me')
    const w = state.proposeWrite({
      owner: member, requester: requester.id, agent, mission_s256: mission, item_id: before?.id ?? null,
      before: before ? { value: before.value, rule: before.network_rule } : null, after, reason: reason ?? '', asked: !quiet, request,
    })
    if (w.status === 'pending' && quiet) {
      const d = state.decideWrite(w.id, 'approve')
      return writeAnswer(d.status === 'approved' ? await applyWrite(d) : d, value !== undefined)
    }
    if (w.status === 'pending') {
      log(`asking ${short(member)} to confirm ${w.item_id ? `a change to ${w.item_id}` : `a new item ${after.label}`}; holding the call up to ${ASK_WAIT_MS / 1000}s`)
      await state.waitWrite(w.id, ASK_WAIT_MS)
    }
    return writeAnswer(state.write(w.id), value !== undefined)
  })
  return server
}

const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-headers': 'authorization, content-type',
  'access-control-allow-methods': 'GET, POST, OPTIONS',
}

// Carries no state, only a revision number: the console refetches /api/state, which needs the token.
function events(req, res) {
  res.writeHead(200, { ...CORS, 'content-type': 'text/event-stream', 'cache-control': 'no-cache', 'x-accel-buffering': 'no' })
  const send = rev => res.write(`event: changed\ndata: {"rev":${rev}}\n\n`)
  send(state.rev())
  const off = state.onChange(send)
  const ping = setInterval(() => res.write(': ping\n\n'), 20_000)
  req.on('close', () => { off(); clearInterval(ping) })
}

// The console token speaks for every owner, or for one named in x-owner; on the network, the store's session cookie speaks for its member.
async function consoleCaller(req, url, token) {
  if (tokenMatches(req.headers.authorization, token)) {
    return { ok: true, owner: people ? (req.headers['x-owner'] || url.searchParams.get('owner') || undefined) : undefined }
  }
  if (!people) return { ok: false }
  const user = await people.signedIn(req.headers.cookie).catch(err => { log('✗ store session check failed:', err.message); return null })
  return user ? { ok: true, owner: user.id, user } : { ok: false }
}

async function consoleApi(req, res, url, token) {
  if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end() }
  if (req.method === 'GET' && url.pathname === '/api/events') return events(req, res)
  const reply = (status, body) => json(res, status, body, CORS)
  const caller = await consoleCaller(req, url, token)
  if (!caller.ok) return reply(401, { error: 'unauthorized' })
  const { owner } = caller
  const who = caller.user?.first_name ?? (owner ? short(owner) : first)
  if (req.method === 'GET' && url.pathname === '/api/state') {
    const view = state.view(owner)
    // On the network, alice.json's owner and items are not what this server serves.
    if (people) { delete view.owner; delete view.items }
    return reply(200, { ...view, ...(caller.user ? { me: caller.user } : {}) })
  }
  if (req.method !== 'POST') return reply(404, { error: 'not_found' })
  // A cookie also rides on cross-site form posts; a cross-origin JSON post needs a preflight, and the preflight grants no credentials.
  if (caller.user && !/^application\/json\b/i.test(req.headers['content-type'] ?? '')) return reply(415, { error: 'json_required' })

  let body
  try { body = JSON.parse((await readBody(req)).toString('utf8') || '{}') } catch { return reply(400, { error: 'invalid_json' }) }
  const bad = description => reply(400, { error: 'invalid_request', error_description: description })
  const [, kind, id] = url.pathname.match(/^\/api\/(asks|requesters|items|writes)(?:\/([\w-]+))?$/) ?? []

  if (kind === 'writes' && id && people) {
    if (!['approve', 'deny'].includes(body.decision)) return bad('decision must be approve or deny')
    const open = state.write(id)
    if (!open || (owner !== undefined && open.owner !== owner)) return reply(404, { error: 'not_found' })
    if (open.status !== 'pending') {
      const expired = open.status === 'expired'
      return reply(409, {
        error: expired ? 'expired' : 'not_pending',
        status: open.status,
        error_description: expired ? 'This change expired before you answered. Your agent can ask again.' : `This change was already answered (${open.status}).`,
        write: open,
      })
    }
    const w = state.decideWrite(id, body.decision, owner)
    log(`${who} ${body.decision === 'approve' ? 'approved' : 'declined'} write ${id}`)
    const done = w.status === 'approved' ? await applyWrite(w) : w
    if (done.status === 'failed') {
      return reply(409, { error: done.error, status: 'failed', error_description: WRITE_FAILURES[done.error] ?? `Nothing was saved: ${done.error}. Your agent can ask again.`, write: done })
    }
    return reply(200, { ok: true, write: done, rev: state.rev() })
  }

  if (kind === 'asks') {
    const decisions = id ? [{ id, decision: body.decision, remember: body.remember }] : body.decisions
    if (!Array.isArray(decisions) || !decisions.every(d => ['approve', 'deny'].includes(d?.decision))) {
      return bad('decision must be approve or deny')
    }
    const { missing, answered } = state.decideAsks(decisions, owner)
    if (missing.length) return reply(404, { error: 'not_found', missing })
    if (answered.length) {
      return reply(409, { error: 'not_pending', error_description: `${answered.map(a => `${a.item_label} was already ${a.status}`).join('; ')}. Nothing was changed.` })
    }
    log(`${who} decided: ${decisions.map(d => `${d.id} ${d.decision}${d.remember ? ' (remember)' : ''}`).join(', ')}`)
    return reply(200, { ok: true, rev: state.rev() })
  }
  if (kind === 'requesters' && id) {
    if (body.status && !['active', 'revoked'].includes(body.status)) return bad('status must be active or revoked')
    if (!state.setRequester(id, body, owner)) return reply(404, { error: 'not_found' })
    log(`${who} set requester ${id}: ${body.status ?? ''} ${body.label ?? ''}`)
    return reply(200, { ok: true, rev: state.rev() })
  }
  if (kind === 'items' && people) {
    return reply(409, { error: 'items_live_in_the_store', error_description: 'On the people network, owners edit their items in the store at /me/items.' })
  }
  if (kind === 'items' && id) {
    if (!RULES.includes(body.rule)) return bad(`rule must be one of ${RULES.join(', ')}`)
    if (!state.setRule(id, body.rule)) return reply(404, { error: 'not_found' })
    return reply(200, { ok: true, rev: state.rev() })
  }
  if (kind === 'items') {
    if (typeof body.label !== 'string' || !body.label.trim() || typeof body.url !== 'string' || !body.url.trim()) {
      return bad('label and url are required')
    }
    if (body.rule && !RULES.includes(body.rule)) return bad(`rule must be one of ${RULES.join(', ')}`)
    return reply(200, { ok: true, item: state.addLink(body.label.trim(), body.url.trim(), body.rule), rev: state.rev() })
  }
  return reply(404, { error: 'not_found' })
}

// Null unless ALICE_WITNESSES names a file: the server then contacts no witness and makes no key for one.
async function openWitnesses() {
  if (!process.env.ALICE_WITNESSES) return null
  const config = readWitnessConfig(process.env.ALICE_WITNESSES)
  // A second world on this checkout, or on a copy of its data, must never sign as the real log.
  if (config.data_dir !== fileURLToPath(DATA_DIR)) {
    log(`! not witnessing: ${process.env.ALICE_WITNESSES} is for the log in ${config.data_dir}, and this server's is in ${fileURLToPath(DATA_DIR)}`)
    return null
  }
  const key = noteKey(config.origin, await witnessedLogKey('alice', config.origin))
  // Kept with the key, not the log, so restoring an older log does not also restore what was last signed.
  const file = jsonFile(`${witnessedLogName('alice', config.origin)}.state.json`, KEY_DIR)
  return openWitnessing({ config, key, list: state.disclosureLog, file, log })
}

export async function startAlice() {
  routeTestHostsToLoopback()
  const key = await resourceKey()
  checkpointKey = await logKey('alice')
  const jwks = { keys: [key.publicJwk, checkpointKey.publicJwk] }
  const sign = (payload, header) => new SignJWT(payload).setProtectedHeader(header).sign(key.privateKey)
  const token = consoleToken()
  const witnessing = await openWitnesses()

  await listen(PORTS.resource, async (req, res) => {
    const url = new URL(req.url ?? '/', RESOURCE)
    if (url.pathname === '/.well-known/aauth-resource.json') {
      return json(res, 200, { issuer: RESOURCE, name: people ? 'The people network' : `${first}'s context`, jwks_uri: `${RESOURCE}/jwks.json`, additional_signature_components: ['content-digest'] })
    }
    if (url.pathname === '/jwks.json') return json(res, 200, jwks)
    if (url.pathname === CHECKPOINT_PATH && req.method === 'GET') {
      const body = await checkpointBody(checkpointKey, RESOURCE, 'disclosures', state.disclosureLog())
      return body ? json(res, 200, body, { 'cache-control': 'no-store' }) : json(res, 500, { error: 'log_broken' })
    }
    if ((url.pathname === CONSISTENCY_PATH || url.pathname === INCLUSION_PATH) && req.method === 'GET') {
      const { status, body } = proofAnswer(url, state.disclosureLog())
      return json(res, status, body, { 'cache-control': 'no-store' })
    }
    if (witnessing && url.pathname === WITNESSED_PATH && req.method === 'GET') {
      const note = witnessing.witnessed()
      if (!note) return json(res, 404, { error: 'not_witnessed' }, { 'cache-control': 'no-store' })
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
      return res.end(note)
    }
    if (url.pathname.startsWith('/api/')) return consoleApi(req, res, url, token)
    if (url.pathname !== '/mcp') return json(res, 404, { error: 'not_found' })
    // Stateless MCP: no standalone SSE stream and no session to delete.
    if (req.method !== 'POST') return json(res, 405, { error: 'method_not_allowed' }, { allow: 'POST' })

    const raw = await readBody(req)
    let message
    try { message = JSON.parse(raw.toString('utf8')) } catch { return json(res, 400, { error: 'invalid_json' }) }
    let gate
    try {
      gate = await aauthGate(req, url, raw, message, key, sign)
    } catch (err) {
      log('✗ the people network did not answer:', err.message)
      return json(res, 502, { error: 'store_unavailable', error_description: err.message })
    }
    if (!gate.ok) return json(res, gate.status, gate.body, gate.headers)

    if (!gate.discovery) log(`3. auth token ok for ${gate.requester.label} [${gate.scopes.join(' ')}] → MCP ${message.method ?? 'response'}`)
    const server = people ? networkServer(gate) : contextServer(gate)
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true })
    res.on('close', () => { transport.close(); server.close() })
    await server.connect(transport)
    await transport.handleRequest(req, res, message)
  }, log)

  const where = people ? `people network ${people.url}` : `${first}'s links (alice.json)`
  log(`up: resource ${RESOURCE}/mcp serving ${where}, console API ${RESOURCE}/api (token: ${process.env.ALICE_CONSOLE_TOKEN ? 'ALICE_CONSOLE_TOKEN' : '.keys/alice-console-token'})`)
  if (witnessing) {
    witnessing.start()
    log(`witnessing ${witnessing.describe()}`)
  }
}

if (isMain(import.meta)) await startAlice()
