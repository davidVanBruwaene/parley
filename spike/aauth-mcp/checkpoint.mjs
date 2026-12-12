// Signed checkpoints of a chained log: where it stood, signed by its server, so whoever keeps one can prove a later rewrite or truncation.
import { SIGNING_ALG } from '@aauth/protocol'
import { SignJWT, createLocalJWKSet, decodeJwt, jwtVerify } from 'jose'
import { canonical, chainFrom, chainStart, checkChain } from './chain.mjs'
import { sha256 } from './store.mjs'
import { EMPTY_ROOT, consistencyProof, growTree, inclusionProof, leafAt, leafIndexOf, rootOf, treeOf, verifyConsistency, verifyInclusion } from './merkle.mjs'

export const CHECKPOINT_TYP = 'log-checkpoint+jwt'
export const CHECKPOINT_PATH = '/log/checkpoint'
export const CONSISTENCY_PATH = '/log/proof/consistency'
export const INCLUSION_PATH = '/log/proof/inclusion'

// The rows before hashing began carry no hash of their own, so a checkpoint commits to them as a whole.
const prefixOf = (list, n) => sha256(canonical(list.slice(0, n)))

const views = new WeakMap()
// A server's own log, checked and hashed once per entry as it grows. Servers only append, so a view extends while its last entry is the same object; anything else starts over.
function viewOf(list) {
  let v = views.get(list)
  if (!v || v.chain.length > list.length || (v.chain.length && list[v.chain.length - 1] !== v.last)) v = { chain: chainStart(), tree: treeOf([]) }
  views.set(list, v)
  if (v.chain.length < list.length) {
    // Only a verified chain is kept, so a log whose bad entry is later removed verifies again.
    const chain = chainFrom(v.chain, list)
    if (!chain.ok) return null
    Object.assign(v, { chain, tree: growTree(v.tree, list), last: list[chain.length - 1] })
  }
  // A prefix of a fixed length never changes, so it is computed once.
  const prefixAt = v.chain.first ?? list.length
  if (v.prefixAt !== prefixAt) Object.assign(v, { prefixAt, prefix: prefixOf(list, prefixAt) })
  return { length: list.length, first_chained: v.chain.first, head: v.chain.first === null ? null : v.chain.prev, prefix: v.prefix, tree: v.tree }
}

// The Merkle tree over a server's own log, or null when the log does not verify.
export const currentTree = list => viewOf(list)?.tree ?? null

// The JSON body a server answers GET /log/checkpoint with, or null when its own log does not verify.
export async function checkpointBody(key, iss, log, list) {
  const v = viewOf(list)
  if (!v) return null
  const claims = {
    log, length: v.length, first_chained: v.first_chained, head: v.head, prefix: v.prefix,
    sealed: v.tree.sealed, tree_size: v.tree.leaves.length, root: rootOf(v.tree),
  }
  const checkpoint = await new SignJWT(claims).setProtectedHeader({ alg: SIGNING_ALG, kid: key.kid, typ: CHECKPOINT_TYP }).setIssuer(iss).setIssuedAt().sign(key.privateKey)
  return { checkpoint, ...claims }
}

const count = n => Number.isInteger(n) && n >= 0

// The claims of a checkpoint jws, or throws if it is not a well-formed checkpoint of log by iss.
export async function readCheckpoint(jws, jwks, iss, log) {
  const { payload: c } = await jwtVerify(jws, createLocalJWKSet(jwks), { issuer: iss, typ: CHECKPOINT_TYP, algorithms: [SIGNING_ALG], requiredClaims: ['iat'] })
  if (c.log !== log) throw new Error(`checkpoint is for log "${c.log}", not "${log}"`)
  const shaped = count(c.length) && typeof c.prefix === 'string'
    && (c.first_chained === null ? c.head === null : count(c.first_chained) && c.first_chained < c.length && typeof c.head === 'string')
  if (!shaped) throw new Error('checkpoint claims are malformed')
  // Checkpoints signed before the tree existed carry none of its claims.
  const tree = ['sealed', 'tree_size', 'root'].filter(k => k in c)
  if (tree.length && !(tree.length === 3 && count(c.sealed) && c.sealed <= c.length && c.tree_size === (c.sealed ? 1 : 0) + c.length - c.sealed && typeof c.root === 'string' && (c.tree_size > 0 || c.root === EMPTY_ROOT))) {
    throw new Error('checkpoint tree claims are malformed')
  }
  return c
}

// Checks list against every checkpoint: each must describe a prefix of it, its unhashed rows and its last hash alike. A receipt ({log, index, checkpoint}) counts as its checkpoint and must also cover its entry.
export async function verifyLog(list, checkpoints, jwks, iss, log) {
  const chain = checkChain(list)
  const problems = chain.ok ? [] : [`the chain breaks at entry ${chain.broken_at}`]
  for (const given of checkpoints) {
    const receipt = typeof given === 'string' ? null : given
    let c
    try { c = await readCheckpoint(receipt ? receipt.checkpoint : given, jwks, iss, log) } catch (err) { problems.push(`a ${receipt ? 'receipt' : 'checkpoint'} does not verify: ${err.message}`); continue }
    const when = new Date(c.iat * 1000).toISOString()
    if (receipt && !(receipt.log === log && count(receipt.index) && receipt.index < c.length)) problems.push(`a receipt names entry ${receipt.index} of "${receipt.log}", which the checkpoint signed at ${when} does not cover`)
    if (c.length > list.length) { problems.push(`the log has ${list.length} entries, fewer than the ${c.length} signed at ${when}`); continue }
    if (prefixOf(list, c.first_chained ?? c.length) !== c.prefix) problems.push(`the entries before ${c.first_chained === null ? `entry ${c.length}` : `hashing began at entry ${c.first_chained}`} are not the ones signed at ${when}`)
    if (c.head !== null && list[c.length - 1].hash !== c.head) problems.push(`entry ${c.length - 1} is not the one signed at ${when}`)
    if (!('root' in c)) continue
    const tree = treeOf(list.slice(0, c.length))
    if (tree.sealed !== c.sealed || tree.leaves.length !== c.tree_size || rootOf(tree) !== c.root) problems.push(`the log's Merkle tree over its first ${c.length} entries is not the one signed at ${when}`)
    if (receipt && 'leaf_index' in receipt) {
      const problem = receiptProblem(receipt, c)
      if (problem) problems.push(problem)
      else if (leafAt(tree, receipt.leaf_index) !== receipt.leaf) problems.push(`entry ${receipt.index} is not the one the receipt signed at ${when} names`)
    }
  }
  return { ok: !problems.length, chain, problems }
}

// Whether a receipt's inclusion proof puts its leaf in the tree its checkpoint signed; null when it does.
export function receiptProblem(receipt, c) {
  const when = new Date(c.iat * 1000).toISOString()
  if (receipt.leaf_index !== leafIndexOf(c.sealed, receipt.index)) return `a receipt names leaf ${receipt.leaf_index} for entry ${receipt.index}, which the checkpoint signed at ${when} puts elsewhere`
  if (!verifyInclusion(receipt.leaf, receipt.leaf_index, c.tree_size, receipt.inclusion, c.root)) return `a receipt's inclusion proof does not reach the root signed at ${when}`
  return null
}

const integer = v => (/^\d{1,9}$/.test(v ?? '') ? Number(v) : null)

// GET /log/proof/consistency?first=&second= and GET /log/proof/inclusion?leaf_index=&tree_size=, over the server's current log; {status, body}.
export function proofAnswer(url, list) {
  const v = viewOf(list)
  if (!v) return { status: 500, body: { error: 'log_broken' } }
  const { tree } = v
  const leaves = tree.leaves
  const q = url.searchParams
  const bad = detail => ({ status: 400, body: { error: 'invalid_request', error_description: detail } })
  if (url.pathname === CONSISTENCY_PATH) {
    const first = integer(q.get('first'))
    const second = integer(q.get('second'))
    if (first === null || second === null || first > second) return bad('first and second must be tree sizes with first <= second')
    if (second > leaves.length) return bad(`the tree has ${leaves.length} leaves`)
    return { status: 200, body: { first, second, first_root: rootOf(tree, first), second_root: rootOf(tree, second), consistency: consistencyProof(tree, first, second) } }
  }
  const index = integer(q.get('leaf_index'))
  const size = integer(q.get('tree_size'))
  if (index === null || size === null || index >= size) return bad('leaf_index and tree_size must be integers with leaf_index < tree_size')
  if (size > leaves.length) return bad(`the tree has ${leaves.length} leaves`)
  return { status: 200, body: { leaf_index: index, tree_size: size, leaf: leafAt(tree, index), root: rootOf(tree, size), inclusion: inclusionProof(tree, index, size) } }
}

// A receipt's tree fields for entry index under the checkpoint claims c, or {} when the entry was folded into the sealed leaf.
export function receiptTree(list, index, c) {
  const leafIndex = leafIndexOf(c.sealed, index)
  if (leafIndex === null) return {}
  const v = viewOf(list)
  if (!v || v.tree.sealed !== c.sealed || v.tree.leaves.length < c.tree_size) return {}
  return { leaf_index: leafIndex, leaf: leafAt(v.tree, leafIndex), inclusion: inclusionProof(v.tree, leafIndex, c.tree_size) }
}

// Checks kept checkpoints and receipts without the log: each receipt's leaf is in its tree, and each tree is a prefix of the server's current one.
// current is the server's current checkpoint jws; proof(first, second) fetches its consistency proof. Returns {ok, log, current, problems}.
export async function verifyProofs(given, current, proof, jwks, iss) {
  const problems = []
  let log
  try { log = decodeJwt(current).log } catch { return { ok: false, problems: ['the server\'s current checkpoint is not a JWT'] } }
  let cur
  try { cur = await readCheckpoint(current, jwks, iss, log) } catch (err) { return { ok: false, problems: [`the server's current checkpoint does not verify: ${err.message}`] } }
  if (!('root' in cur)) return { ok: false, problems: ['the server\'s current checkpoint has no Merkle root, so nothing can be checked without the log'] }
  const roots = new Map()
  for (const g of given) {
    const receipt = typeof g === 'string' ? null : g
    const what = receipt ? 'receipt' : 'checkpoint'
    let c
    try { c = await readCheckpoint(receipt ? receipt.checkpoint : g, jwks, iss, log) } catch (err) { problems.push(`a ${what} does not verify: ${err.message}`); continue }
    const when = new Date(c.iat * 1000).toISOString()
    if (!('root' in c)) { problems.push(`the ${what} signed at ${when} predates the Merkle tree; check it against the log instead`); continue }
    if (receipt) {
      if (!('leaf_index' in receipt)) { problems.push(`the receipt signed at ${when} carries no inclusion proof; check it against the log instead`); continue }
      const problem = receipt.log === log ? receiptProblem(receipt, c) : `a receipt names log "${receipt.log}", not "${log}"`
      if (problem) problems.push(problem)
    }
    // Two signed roots for one tree size are, on their own, signed proof that the log forked.
    const seen = roots.get(c.tree_size)
    if (seen && seen.root !== c.root) problems.push(`two checkpoints, signed at ${seen.when} and ${when}, give tree size ${c.tree_size} different roots: the log was rewritten`)
    roots.set(c.tree_size, { root: c.root, when })
    if (c.tree_size > cur.tree_size) { problems.push(`the server's tree now has ${cur.tree_size} leaves, fewer than the ${c.tree_size} signed at ${when}: the log was cut short`); continue }
    let p
    try { p = await proof(c.tree_size, cur.tree_size) } catch (err) { problems.push(`the server gave no consistency proof from ${c.tree_size} to ${cur.tree_size} leaves: ${err.message}`); continue }
    if (!verifyConsistency(c.tree_size, cur.tree_size, c.root, cur.root, p?.consistency)) problems.push(`the tree signed at ${when} (${c.tree_size} leaves) is not a prefix of the server's current one: the log was rewritten, or the server's proof is wrong`)
  }
  return { ok: !problems.length, log, current: cur, problems }
}
