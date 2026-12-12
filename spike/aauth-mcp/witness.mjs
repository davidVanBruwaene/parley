// Outside witnesses for a log's checkpoints (c2sp.org/tlog-witness): each cosigns a checkpoint only if it extends the last one it signed, so a quorum of them rules out showing two callers two histories.
import { readFileSync } from 'node:fs'
import { isAbsolute, resolve, sep } from 'node:path'
import { currentTree, readCheckpoint } from './checkpoint.mjs'
import { consistencyProof, rootOf, verifyConsistency } from './merkle.mjs'
import { LOG_KEY, WITNESS_KEY, parseNote, parseVkey, signCheckpoint, signatureBy, toStd } from './note.mjs'

export const WITNESSED_PATH = '/log/witnessed'
const TIMEOUT_MS = 10_000
const MAX_ANSWER = 64 * 1024
const DAY_S = 86_400
// A cosignature's time may run ahead of this clock by this much, and no more.
const SKEW_S = 3600

const plausible = time => time > 0 && time <= Date.now() / 1000 + SKEW_S
const whole = (n, min, max) => Number.isInteger(n) && n >= min && n <= max

// The quorum and witness keys of a policy. Two histories can each reach a quorum of half the witnesses or fewer, even with every witness honest.
function readPolicy(given) {
  if (!Array.isArray(given?.witnesses) || !given.witnesses.length) throw new Error('witnesses must list at least one witness')
  const witnesses = given.witnesses.map(w => ({ ...parseVkey(w?.vkey, WITNESS_KEY), url: w.url }))
  if (new Set(witnesses.map(w => w.raw.toString('hex'))).size !== witnesses.length || new Set(witnesses.map(w => w.name)).size !== witnesses.length) throw new Error('a witness is listed twice')
  if (!whole(given.quorum, 1, witnesses.length) || given.quorum * 2 <= witnesses.length) throw new Error(`quorum must be more than half of the ${witnesses.length} witnesses, and no more than all of them`)
  return { quorum: given.quorum, witnesses }
}

const readJson = path => {
  try { return JSON.parse(readFileSync(path, 'utf8')) } catch (err) { throw new Error(`cannot read ${path}: ${err.message}`) }
}

// A server's own file: {origin, data_dir, every_s, quorum, witnesses: [{vkey, url}]}.
export function readWitnessConfig(path) {
  const given = readJson(path)
  try {
    const every = given.every_s ?? 3600
    if (typeof given.origin !== 'string') throw new Error('origin must name the log')
    if (typeof given.data_dir !== 'string' || !isAbsolute(given.data_dir)) throw new Error('data_dir must be the absolute path of the directory holding this log')
    if (!whole(every, 1, DAY_S)) throw new Error(`every_s must be a whole number of seconds from 1 to ${DAY_S}`)
    const { quorum, witnesses } = readPolicy(given)
    for (const w of witnesses) {
      const url = new URL(w.url)
      if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))) throw new Error(`${w.url} must use https`)
      w.url = `${url.origin}${url.pathname.replace(/\/(add-checkpoint)?$/, '')}/add-checkpoint`
    }
    return { origin: given.origin, data_dir: `${resolve(given.data_dir)}${sep}`, every_s: every, quorum, witnesses }
  } catch (err) { throw new Error(`${path}: ${err.message}`) }
}

// A checker's own file, never taken from the server being checked: {log, quorum, witnesses: [{vkey}]}.
export function readTrustPolicy(path) {
  const given = readJson(path)
  try { return { log: parseVkey(given?.log, LOG_KEY), ...readPolicy(given) } } catch (err) { throw new Error(`${path}: ${err.message}`) }
}

async function answerText(res) {
  const chunks = []
  let size = 0
  for await (const chunk of res.body ?? []) {
    size += chunk.length
    if (size > MAX_ANSWER) throw new Error('its answer is too long')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks).toString('utf8')
}

async function addCheckpoint(url, old, proof, note, timeout) {
  const body = `old ${old}\n${proof.map(h => `${toStd(h)}\n`).join('')}\n${note}`
  const res = await fetch(url, { method: 'POST', body, redirect: 'error', signal: AbortSignal.timeout(timeout) })
  return { status: res.status, text: await answerText(res) }
}

// Collects cosignatures for the log list() returns, signed with key. file keeps what was signed across restarts.
export function openWitnessing({ config, key, list, file, log, timeout = TIMEOUT_MS }) {
  const { quorum, witnesses } = config
  const idOf = w => `${w.name}+${w.id}`
  const s = { log: key.vkey, sizes: {}, signed: null, witnessed: null, ...file.load() }
  // The witnesses hold the old key and would refuse this one, so what it signed is kept and nothing new is sent.
  const keyLost = s.log !== key.vkey
  // Witnesses that hold another version of this log; asking again cannot change that until the log is put right and the server restarted.
  const refused = new Set()

  async function cosign(w, tree, { size, note }) {
    const known = s.sizes[idOf(w)] ?? 0
    let old = known <= size ? known : 0
    for (let retried = false; ; retried = true) {
      const { status, text } = await addCheckpoint(w.url, old, consistencyProof(tree, old, size), note, timeout)
      if (status === 409 && !retried) {
        if (!/^\d{1,15}\n$/.test(text)) throw new Error('it answered 409 without its size')
        old = Number(text)
        if (old > size) {
          refused.add(idOf(w))
          throw new Error(`it has signed ${old} leaves and the log now has ${size}: the log was cut short or restored from an older copy; not asking it again until a restart`)
        }
        continue
      }
      if (status === 422) {
        refused.add(idOf(w))
        throw new Error(`it refused the proof from ${old} to ${size} leaves: the log it signed before is not this one; not asking it again until a restart`)
      }
      if (status !== 200) throw new Error(`it answered ${status}`)
      const found = signatureBy(parseNote(`${note}${text}`), w)
      if (!found) throw new Error('its answer holds no cosignature by its configured key')
      if (!plausible(found.time)) throw new Error(`its cosignature is dated ${found.time}, not now`)
      s.sizes[idOf(w)] = size
      return found.line
    }
  }

  // Only the configured witnesses count, so one dropped from the file counts toward no later quorum.
  function settle() {
    const lines = witnesses.map(w => s.signed.cosigned[idOf(w)]).filter(Boolean)
    if (lines.length >= quorum) s.witnessed = { size: s.signed.size, note: s.signed.note + lines.join('') }
  }

  // Asks every witness that has not signed the log as it stands. Never throws for a witness's sake.
  async function ask() {
    if (keyLost) return log(`✗ not asking witnesses: they know this log by ${s.log}, and that key is gone; the one here is ${key.vkey}`)
    const tree = currentTree(list())
    if (!tree) return log('✗ not asking witnesses: the log does not verify')
    const size = tree.leaves.length
    if (!size) return
    // A log must never sign a checkpoint that does not extend its last one.
    if (s.signed && (s.signed.size > size || rootOf(tree, s.signed.size) !== s.signed.root)) return log(`✗ not asking witnesses: the log no longer extends the ${s.signed.size} leaves signed for them; it was cut short, rewritten or restored from an older copy`)
    if (s.signed?.size !== size) {
      const root = rootOf(tree, size)
      const next = { size, root, note: signCheckpoint(key, size, root), cosigned: {} }
      file.save({ ...s, signed: next })
      s.signed = next
    }
    const { signed } = s
    const before = s.witnessed?.size
    await Promise.all(witnesses.filter(w => !signed.cosigned[idOf(w)] && !refused.has(idOf(w))).map(async w => {
      try { signed.cosigned[idOf(w)] = await cosign(w, tree, signed) } catch (err) { log(`✗ witness ${w.name}: ${err.cause?.message ?? err.message}`) }
    }))
    settle()
    file.save(s)
    if (s.witnessed?.size !== before) log(`witnessed: ${size} leaves, cosigned by ${Object.keys(signed.cosigned).length} of ${witnesses.length}`)
  }

  return {
    ask,
    describe: () => `the disclosure log as ${key.vkey}: ${quorum} of ${witnesses.map(w => w.name).join(', ')}, every ${config.every_s} s`,
    // The last checkpoint a quorum cosigned, as a signed note, or null.
    witnessed: () => s.witnessed?.note ?? null,
    // Runs on multiples of every_s, so the times witnesses publish do not show when an entry was written. Wakes each minute, since timers stall while a laptop sleeps.
    start() {
      const every = config.every_s * 1000
      const next = () => Math.floor(Date.now() / every + 1) * every
      let due = next()
      const arm = () => setTimeout(async () => {
        // A clock set back must not leave the next round far ahead.
        due = Math.min(due, next())
        if (Date.now() >= due) {
          await ask().catch(err => log(`✗ witnessing failed: ${err.message}`))
          due = next()
        }
        arm()
      }, Math.min(60_000, Math.max(1, due - Date.now()))).unref()
      arm()
    },
  }
}

// Checks checkpoints and receipts that passed verifyProofs against the checkpoint a quorum of the checker's own witnesses signed: each tree must be a prefix of it, and it of current, the server's current claims. Returns {problems, size, signers}.
export async function verifyWitnessed(given, note, policy, current, proof, jwks, iss) {
  let seen
  const signers = []
  try {
    seen = parseNote(note)
    if (seen.origin !== policy.log.name || !signatureBy(seen, policy.log)) throw new Error(`it is not signed by ${policy.log.name}`)
    for (const w of policy.witnesses) { const found = signatureBy(seen, w); if (found && plausible(found.time)) signers.push({ name: w.name, time: found.time }) }
  } catch (err) { return { problems: [`the witnessed checkpoint does not verify: ${err.message}`], signers } }
  const { size, root } = seen
  const problems = []
  if (signers.length < policy.quorum) problems.push(`the witnessed checkpoint is cosigned by ${signers.length} of your ${policy.witnesses.length} witnesses, fewer than the ${policy.quorum} you require`)
  const extend = async (first, firstRoot, second, secondRoot, what) => {
    let p
    try { p = await proof(first, second) } catch (err) { problems.push(`the server gave no consistency proof from ${first} to ${second} leaves: ${err.message}`); return }
    if (!verifyConsistency(first, second, firstRoot, secondRoot, p?.consistency)) problems.push(what)
  }
  if (current.tree_size < size) problems.push(`the server's tree now has ${current.tree_size} leaves, fewer than the ${size} its witnesses signed: the log was cut short`)
  else await extend(size, root, current.tree_size, current.root, 'the server\'s current tree does not extend the one its witnesses signed: the log was rewritten, or you are shown another version of it')
  for (const g of given) {
    const c = await readCheckpoint(typeof g === 'string' ? g : g.checkpoint, jwks, iss, current.log)
    const when = new Date(c.iat * 1000).toISOString()
    if (c.tree_size > size) problems.push(`the tree signed at ${when} (${c.tree_size} leaves) is newer than the last witnessed one (${size} leaves): not witnessed yet; check again later`)
    else await extend(c.tree_size, c.root, size, root, `the tree signed at ${when} (${c.tree_size} leaves) is not a prefix of the one the witnesses signed: you were shown another version of the log`)
  }
  return { problems, size, signers }
}
