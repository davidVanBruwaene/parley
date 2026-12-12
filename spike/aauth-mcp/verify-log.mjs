// Checks a log a server's operator handed over against that server's signed checkpoints and receipts, or with --proofs, the checkpoints and receipts alone against the server's Merkle proofs, and with --witnesses, against outside witnesses' cosignatures. Usage: node verify-log.mjs <server> <state.json|--proofs> [--witnesses <policy.json>] [checkpoint|receipt ...]
import { readFileSync, existsSync } from 'node:fs'
import { CHECKPOINT_PATH, CONSISTENCY_PATH, verifyLog, verifyProofs } from './checkpoint.mjs'
import { routeTestHostsToLoopback } from './loopback.mjs'
import { WITNESSED_PATH, readTrustPolicy, verifyWitnessed } from './witness.mjs'

routeTestHostsToLoopback()
const CHECKPOINT_BODY = ['checkpoint', 'log', 'length', 'first_chained', 'head', 'prefix', 'sealed', 'tree_size', 'root']
const args = process.argv.slice(2)
const flag = args.indexOf('--witnesses')
const policyFile = flag < 0 ? null : args.splice(flag, 2)[1] ?? ''
const [server, file, ...given] = args
const fail = (why, code = 1) => { console.log(`✗ ${why}`); process.exit(code) }
if (!server || !file) {
  console.log('usage: node verify-log.mjs <server> <state.json|--proofs> [--witnesses <policy.json>] [checkpoint|receipt ...]\n  server: the issuer, e.g. https://parley-alice.puddlecloud.com\n  state.json: alice-state.json (disclosures) or bob-state.json (log)\n  --proofs: no log; each checkpoint and receipt is checked against the server\'s current checkpoint through its Merkle consistency proofs\n  --witnesses: with --proofs, each must also be covered by a checkpoint your own choice of witnesses cosigned; policy.json is {log, quorum, witnesses: [{vkey}]}, from someone other than the server\n  checkpoint: a checkpoint JWS kept earlier, or a file holding one; with none, only the server\'s current one is checked\n  receipt: a file holding a tool answer\'s receipt, or the whole answer')
  process.exit(2)
}

const getText = async url => {
  const res = await fetch(url, { redirect: 'error' })
  if (!res.ok) throw new Error(`${url} answered ${res.status}`)
  return res.text()
}
const getJson = async url => {
  const text = await getText(url)
  try { return JSON.parse(text) } catch { throw new Error(`${url} did not answer JSON`) }
}

let iss
try { iss = new URL(server) } catch { fail(`${server} is not a URL`, 2) }
const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(iss.hostname)
if (iss.protocol !== 'https:' && !(iss.protocol === 'http:' && loopback)) fail(`${server} must use https`, 2)
iss = iss.origin

const proofsOnly = file === '--proofs'
if (proofsOnly && !given.length) fail('--proofs needs at least one checkpoint or receipt', 2)
let policy = null
if (policyFile !== null) {
  if (!proofsOnly) fail('--witnesses goes with --proofs', 2)
  try { policy = readTrustPolicy(policyFile) } catch (err) { fail(err.message, 2) }
}
let saved
let log
if (!proofsOnly) {
  try { saved = JSON.parse(readFileSync(file, 'utf8')) } catch (err) { fail(`cannot read ${file}: ${err.message}`, 2) }
  log = Array.isArray(saved.disclosures) ? 'disclosures' : Array.isArray(saved.log) ? 'log' : null
  if (!log) fail(`${file} holds neither disclosures nor log`, 2)
}

try {
  // Only URLs under the issuer the caller named are fetched.
  let meta
  for (const doc of ['aauth-resource.json', 'aauth-person.json']) {
    meta = await getJson(`${iss}/.well-known/${doc}`).catch(() => null)
    if (meta?.jwks_uri) break
  }
  let jwksUrl
  try { jwksUrl = new URL(meta?.jwks_uri) } catch { fail(`${iss} publishes no jwks_uri`) }
  if (jwksUrl.origin !== iss) fail(`${iss} names a jwks_uri on another origin, ${jwksUrl.origin}`)
  const jwks = await getJson(jwksUrl.href)
  const current = !given.length
  const checkpoints = current
    ? [(await getJson(`${iss}${CHECKPOINT_PATH}`)).checkpoint]
    : given.map(c => {
      const raw = existsSync(c) ? readFileSync(c, 'utf8').trim() : c
      if (!raw.startsWith('{')) return raw
      let r
      try { r = JSON.parse(raw) } catch { fail(`${c} is not JSON`, 2) }
      // A tool answer holds its receipt; a saved GET /log/checkpoint body holds a plain checkpoint.
      if ('receipt' in r) {
        if (typeof r.receipt?.checkpoint !== 'string') fail(`the receipt in ${c} is malformed`)
        return r.receipt
      }
      if ('index' in r || typeof r.checkpoint !== 'string') return r
      // An answer without its receipt must not pass as a mere checkpoint.
      const extra = Object.keys(r).find(k => !CHECKPOINT_BODY.includes(k))
      if (extra) fail(`${c} holds no receipt, and is not a checkpoint: it has "${extra}"`)
      return r.checkpoint
    })
  const receipts = checkpoints.filter(c => typeof c !== 'string').length
  const counted = `${checkpoints.length - receipts} checkpoint${checkpoints.length - receipts === 1 ? '' : 's'}${receipts ? `, ${receipts} receipt${receipts === 1 ? '' : 's'}` : ''}`

  if (proofsOnly) {
    // Before the current checkpoint: the log may grow and be witnessed in between, and must not then look cut short.
    const note = policy && await getText(`${iss}${WITNESSED_PATH}`)
    const now = await getJson(`${iss}${CHECKPOINT_PATH}`)
    const proof = (first, second) => getJson(`${iss}${CONSISTENCY_PATH}?first=${first}&second=${second}`)
    const result = await verifyProofs(checkpoints, now.checkpoint, proof, jwks, iss)
    console.log(`${iss}${result.log ? ` ${result.log}` : ''}: ${counted}, against the server's current tree${result.current ? ` of ${result.current.tree_size} leaves (${result.current.length} entries)` : ''}`)
    for (const p of result.problems) console.log(`✗ ${p}`)
    if (!result.ok) fail(`${result.problems.length} problem${result.problems.length === 1 ? '' : 's'}`)
    console.log(`✓ every checkpoint${receipts ? ' and receipt' : ''} is a prefix of the server's current tree${receipts ? ', and each receipt\'s leaf is in its checkpoint\'s tree' : ''}`)
    if (policy) {
      const seen = await verifyWitnessed(checkpoints, note, policy, result.current, proof, jwks, iss)
      if (seen.signers.length) console.log(`the witnessed checkpoint covers ${seen.size} leaves, cosigned by ${seen.signers.length} of your ${policy.witnesses.length} witnesses (${policy.quorum} required):`)
      for (const w of seen.signers) console.log(`  ${w.name} at ${new Date(w.time * 1000).toISOString()}`)
      for (const p of seen.problems) console.log(`✗ ${p}`)
      if (seen.problems.length) fail(`${seen.problems.length} problem${seen.problems.length === 1 ? '' : 's'} with the witnesses`)
      console.log('✓ each is also a prefix of that witnessed checkpoint')
    }
    process.exit(0)
  }

  const result = await verifyLog(saved[log], checkpoints, jwks, iss, log)
  const { chain } = result
  console.log(`${iss} ${log}: ${saved[log].length} entries, hashed from entry ${chain.first_chained ?? '(none)'}, ${counted}`)
  for (const p of result.problems) console.log(`✗ ${p}`)
  if (!result.ok) fail(`${result.problems.length} problem${result.problems.length === 1 ? '' : 's'}`)
  console.log(`✓ the log matches every checkpoint${receipts ? ' and receipt' : ''}`)
  // The server signs whatever it holds now, so only checkpoints kept from earlier show the log was not rewritten.
  if (current) console.log('  that was the server\'s current checkpoint: it shows this is the log the server signs now, not that it was never rewritten; keep checkpoints over time and pass them to prove that')
} catch (err) {
  fail(err.message)
}
