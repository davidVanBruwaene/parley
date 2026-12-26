// The MCP server's state: Alice's items from alice.json, the requesters, the asks waiting on Alice or on network members, and the disclosure log.
import { readFileSync } from 'node:fs'
import { bearerToken, jsonFile, now, randomId, sha256 } from './store.mjs'
import { checkChain, link } from './chain.mjs'

export { tokenMatches } from './store.mjs'
export const RULES = ['everyone', 'ask', 'only_me']
// How long a write waits for its member, whatever the mission's lifetime: the member's own approval is the consent, so expiry only retires old cards.
const pendingSeconds = Number(process.env.ALICE_WRITE_PENDING_S || 24 * 3600)
if (!(pendingSeconds > 0)) throw new Error(`ALICE_WRITE_PENDING_S must be a positive number of seconds; got "${process.env.ALICE_WRITE_PENDING_S}"`)
export const WRITE_PENDING_MS = pendingSeconds * 1000

// A short, URL-safe id for a person as their person server names them to Alice (the sub is pairwise).
export const requesterId = (ps, sub) => `r_${sha256(`${ps} ${sub}`).slice(0, 16)}`

// Bearer token for Alice's /api: ALICE_CONSOLE_TOKEN, or one generated into .keys/alice-console-token.
export const consoleToken = () => bearerToken('ALICE_CONSOLE_TOKEN', 'alice-console-token')

export const slug = label => label.toLowerCase().normalize('NFKD').replace(/\p{M}/gu, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'link'

export function openState(seedUrl) {
  const seed = JSON.parse(readFileSync(seedUrl, 'utf8'))
  const file = jsonFile('alice-state.json')
  const saved = file.load()
  const s = {
    owner: seed.owner,
    items: saved.items ?? seed.items,
    requesters: saved.requesters ?? [],
    asks: saved.asks ?? [],
    disclosures: saved.disclosures ?? [],
    writes: saved.writes ?? [],
  }
  let rev = 0
  const listeners = new Set()

  function changed() {
    const { items, requesters, asks, disclosures, writes } = s
    file.save({ items, requesters, asks, disclosures, writes })
    rev++
    for (const l of listeners) l(rev)
  }

  // A write left approved by a restart may or may not have reached the store; the agent's repeat re-checks the store before saving.
  const interrupted = s.writes.filter(w => w.status === 'approved')
  for (const w of interrupted) Object.assign(w, { status: 'failed', error: 'interrupted' })
  if (interrupted.length) changed()

  const requester = id => s.requesters.find(r => r.id === id)
  const remembered = (rid, itemId) => requester(rid)?.remembered?.[itemId]
  // Only-me items, and items Alice said no to for good, do not exist for that requester.
  const hidden = (rid, item) => item.rule === 'only_me' || remembered(rid, item.id) === 'deny'
  const shared = (rid, item) => item.rule === 'everyone' || remembered(rid, item.id) === 'approve'
  const revokedBy = (rid, owner) => !!requester(rid)?.revoked_by?.includes(owner)
  // A network item's id is "<owner>/<item>" so asks and remembered answers stay per owner; the agent names it by item_id.
  const key = item => item.item_id ?? item.id

  function resolve(rid, { ids, query } = {}, all = s.items) {
    const items = new Map(), hiddenIds = new Set(), named = Array.isArray(ids) ? ids.filter(i => typeof i === 'string') : []
    const add = item => (hidden(rid, item) ? hiddenIds.add(key(item)) : items.set(item.id, item))
    for (const id of named) {
      const item = all.find(i => key(i) === id)
      if (item) add(item)
    }
    const words = (typeof query === 'string' ? query : '').toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(w => w.length > 1)
    for (const item of all) {
      const text = `${key(item)} ${item.label}`.toLowerCase()
      if (words.some(w => text.includes(w))) add(item)
    }
    if (!(Array.isArray(ids) && ids.length) && !words.length) for (const item of all) if (shared(rid, item)) items.set(item.id, item)
    const found = new Set([...items.values()].map(key))
    // absent is what the requester is told: only ids it named itself, hidden and unknown alike, in its own order. hidden is for the owner's log.
    return { items: [...items.values()], hidden: [...hiddenIds], absent: [...new Set(named)].filter(id => !found.has(id)) }
  }

  // Where one requested item stands for this requester and mission; raises an ask if Alice has not been asked yet.
  function decision(rid, mission, item, { agent, reason }) {
    if (item.rule === 'everyone') return { state: 'approved', by: 'rule' }
    if (remembered(rid, item.id) === 'approve') return { state: 'approved', by: 'remembered' }
    let ask = s.asks.find(a => a.requester === rid && a.mission_s256 === mission && a.item_id === item.id)
    if (!ask) {
      ask = {
        id: randomId('ask'),
        requester: rid, agent, mission_s256: mission, item_id: item.id, item_label: item.label, reason: reason ?? '',
        ...(item.owner ? { owner: item.owner } : {}),
        status: 'pending', created_at: now(),
      }
      s.asks.push(ask)
      changed()
    }
    if (ask.status === 'pending') return { state: 'pending', ask }
    return { state: ask.status, by: ask.decided_by ?? 'owner', ask }
  }

  function waitDecided(askIds, ms) {
    const settled = () => askIds.every(id => s.asks.find(a => a.id === id)?.status !== 'pending')
    if (settled()) return Promise.resolve()
    return new Promise(resolve => {
      const done = () => { listeners.delete(check); clearTimeout(timer); resolve() }
      const check = () => settled() && done()
      const timer = setTimeout(done, ms)
      listeners.add(check)
    })
  }

  function applyDecision(ask, decision, remember, by = 'owner') {
    ask.status = decision === 'approve' ? 'approved' : 'denied'
    ask.decided_at = now()
    ask.decided_by = by
    if (!remember) return
    const r = requester(ask.requester)
    r.remembered = { ...r.remembered, [ask.item_id]: decision }
    for (const other of s.asks) {
      if (other.status === 'pending' && other.requester === ask.requester && other.item_id === ask.item_id) {
        applyDecision(other, decision, false, 'remembered')
      }
    }
  }

  // Resolves once pred() holds or ms pass, whichever is first.
  function waitFor(pred, ms) {
    if (pred()) return Promise.resolve()
    return new Promise(resolve => {
      const done = () => { listeners.delete(check); clearTimeout(timer); resolve() }
      const check = () => pred() && done()
      const timer = setTimeout(done, ms)
      listeners.add(check)
    })
  }

  // The same change asked for again under the same mission is the same write, whatever state it reached.
  const sameWrite = (w, x) => w.owner === x.owner && w.requester === x.requester && w.mission_s256 === x.mission_s256 &&
    w.item_id === x.item_id && JSON.stringify(w.after) === JSON.stringify(x.after)

  // Writes proposed before pending_until existed expire WRITE_PENDING_MS after created_at.
  const deadline = w => (w.pending_until ? Date.parse(w.pending_until) : Date.parse(w.created_at) + WRITE_PENDING_MS)

  function expireWrites() {
    const late = s.writes.filter(w => w.status === 'pending' && deadline(w) <= Date.now())
    for (const w of late) w.status = 'expired'
    if (late.length) changed()
  }

  // Returns the entry's index in the log, which a receipt names.
  function disclose(entry) {
    link(s.disclosures, { at: now(), ...entry })
    changed()
    return s.disclosures.length - 1
  }

  return {
    owner: s.owner,
    rev: () => rev,
    onChange(cb) { listeners.add(cb); return () => listeners.delete(cb) },
    requester,
    visible: (rid, all = s.items) => all.filter(i => !hidden(rid, i)),
    shared,
    hidden,
    revokedBy,
    resolve,
    decision,
    waitDecided,
    disclose,
    checkDisclosures: () => checkChain(s.disclosures),
    disclosureLog: () => s.disclosures,

    // An agent's change to its own member's item, held until the member answers in the console.
    proposeWrite(x) {
      expireWrites()
      // A saved write answers a repeat only briefly, and only while the item still reads that way.
      const stands = !!x.before && x.before.value === x.after.value && x.before.rule === x.after.rule
      const live = w => w.status === 'pending' || w.status === 'approved' || (stands && w.status === 'saved' && Date.parse(w.saved_at) > Date.now() - 15 * 60_000)
      const found = s.writes.findLast(w => sameWrite(w, x) && live(w))
      if (found) return found
      const at = Date.now()
      const w = { id: randomId('w'), ...x, status: 'pending', created_at: new Date(at).toISOString(), pending_until: new Date(at + WRITE_PENDING_MS).toISOString() }
      s.writes.push(w)
      changed()
      return w
    },
    write: id => { expireWrites(); return s.writes.find(w => w.id === id) },
    // With an owner, only that owner's writes can be answered.
    decideWrite(id, decision, owner) {
      expireWrites()
      const w = s.writes.find(x => x.id === id && (owner === undefined || x.owner === owner))
      if (!w || w.status !== 'pending') return w ?? null
      Object.assign(w, { status: decision === 'approve' ? 'approved' : 'denied', decided_at: now() })
      changed()
      return w
    },
    settleWrite(id, result) {
      const w = s.writes.find(x => x.id === id)
      // item_id stays the write's target (null for an add), which sameWrite matches repeats on; saved_id is the item as saved.
      Object.assign(w, result.error ? { status: 'failed', error: result.error } : { status: 'saved', saved_id: result.id, saved_at: now() })
      changed()
      return w
    },
    waitWrite: (id, ms) => waitFor(() => !['pending', 'approved'].includes(s.writes.find(w => w.id === id)?.status), ms),

    seen({ id, ps, sub, label, agent, member }) {
      let r = requester(id)
      if (!r) {
        r = { id, label: label ?? 'Unknown', status: 'active', ps, sub, agent, ...(member ? { member } : {}), first_seen: now(), remembered: {} }
        s.requesters.push(r)
        changed()
      } else if ((agent && r.agent !== agent) || (label && r.label === 'Unknown') || (member && r.member !== member)) {
        if (agent) r.agent = agent
        if (label && r.label === 'Unknown') r.label = label
        if (member) r.member = member
        changed()
      }
      return r
    },

    // With an owner, only that owner's asks can be answered; any other id counts as missing.
    decideAsks(decisions, owner) {
      const asks = decisions.map(d => ({ d, ask: s.asks.find(a => a.id === d.id && (owner === undefined || a.owner === owner)) }))
      const missing = asks.filter(a => !a.ask).map(a => a.d.id)
      if (missing.length) return { missing, answered: [] }
      // An answer already given stands: a console left open elsewhere must not reverse it.
      const answered = asks.filter(({ d, ask }) => ask.status !== 'pending' && ask.status !== (d.decision === 'approve' ? 'approved' : 'denied')).map(a => a.ask)
      if (answered.length) return { missing, answered }
      for (const { d, ask } of asks) if (ask.status === 'pending' || d.remember) applyDecision(ask, d.decision, !!d.remember)
      changed()
      return { missing, answered }
    },

    // With an owner, revocation is that owner's alone: it lands in revoked_by and denies only their pending asks.
    setRequester(id, { status, label }, owner) {
      const r = requester(id)
      if (!r) return false
      if (status && owner !== undefined) {
        const others = (r.revoked_by ?? []).filter(o => o !== owner)
        r.revoked_by = status === 'revoked' ? [...others, owner] : others
      } else if (status) r.status = status
      // The label is shared by every owner, so one owner cannot set it.
      if (label && owner === undefined) r.label = label
      if (status === 'revoked') {
        for (const a of s.asks) {
          if (a.requester === id && a.status === 'pending' && (owner === undefined || a.owner === owner)) applyDecision(a, 'deny', false, 'revoked')
        }
      }
      changed()
      return true
    },

    setRule(id, rule) {
      const item = s.items.find(i => i.id === id)
      if (!item) return false
      item.rule = rule
      changed()
      return true
    },

    addLink(label, url, rule = 'ask') {
      let id = slug(label)
      for (let n = 2; s.items.some(i => i.id === id); n++) id = `${slug(label)}-${n}`
      const item = { id, label, url, rule }
      s.items.push(item)
      changed()
      return item
    },

    // With an owner: that owner's asks and disclosures, and the requesters they involve, with their status for this owner only.
    view(owner) {
      expireWrites()
      if (owner === undefined) {
        return { owner: s.owner, items: s.items, requesters: s.requesters, asks: [...s.asks].reverse(), disclosures: [...s.disclosures].reverse(), writes: [...s.writes].reverse() }
      }
      const asks = s.asks.filter(a => a.owner === owner)
      const disclosures = s.disclosures.filter(d => d.owner === owner)
      const involved = new Set([...asks.map(a => a.requester), ...disclosures.map(d => d.requester)])
      const requesters = s.requesters
        .filter(r => involved.has(r.id) || r.revoked_by?.includes(owner))
        .map(({ revoked_by, remembered, ps, sub, ...r }) => ({
          ...r,
          status: revoked_by?.includes(owner) ? 'revoked' : 'active',
          remembered: Object.fromEntries(Object.entries(remembered ?? {}).filter(([k]) => k.startsWith(`${owner}/`))),
        }))
      const writes = s.writes.filter(w => w.owner === owner)
      return { requesters, asks: [...asks].reverse(), disclosures: [...disclosures].reverse(), writes: [...writes].reverse() }
    },
  }
}
