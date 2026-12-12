// C2SP signed notes as transparency log checkpoints: c2sp.org/signed-note, tlog-checkpoint and tlog-cosignature, Ed25519 only.
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto'

// Signature types: a log's own signature, and a witness's timestamped cosignature.
export const LOG_KEY = 1
export const WITNESS_KEY = 4

const SPKI = Buffer.from('302a300506032b6570032100', 'hex')
// A key or origin name: no spaces, plus signs or control characters.
const NAME = /^[^\s+\p{Cc}]+$/u
const DECIMAL = /^(0|[1-9]\d{0,14})$/

export const toStd = b64url => Buffer.from(b64url, 'base64url').toString('base64')

function fromStd(text) {
  const bytes = Buffer.from(text, 'base64')
  if (bytes.toString('base64') !== text) throw new Error('not canonical base64')
  return bytes
}

const keyId = (name, type, raw) => createHash('sha256').update(`${name}\n`).update(Buffer.from([type])).update(raw).digest().subarray(0, 4).toString('hex')

function keyOf(name, type, raw) {
  if (typeof name !== 'string' || !NAME.test(name) || Buffer.byteLength(name) > 255) throw new Error(`${JSON.stringify(name)} is not a key name`)
  const id = keyId(name, type, raw)
  return { name, id, type, raw, publicKey: createPublicKey({ key: Buffer.concat([SPKI, raw]), format: 'der', type: 'spki' }), vkey: `${name}+${id}+${Buffer.concat([Buffer.from([type]), raw]).toString('base64')}` }
}

// A "name+id+key" verifier key of the wanted type, or throws.
export function parseVkey(vkey, type) {
  const [, name, id, key] = /^([^+]+)\+([0-9a-f]{8})\+(.+)$/.exec(vkey ?? '') ?? []
  if (!name) throw new Error(`${JSON.stringify(vkey)} is not a verifier key (name+id+key)`)
  const bytes = fromStd(key)
  if (bytes[0] !== type || bytes.length !== 33) throw new Error(`${name} is not ${type === LOG_KEY ? 'a log\'s Ed25519 key (type 1)' : 'a witness\'s Ed25519 cosignature key (type 4)'}`)
  const parsed = keyOf(name, type, bytes.subarray(1))
  if (parsed.id !== id) throw new Error(`the key id of ${name} does not match its key`)
  return parsed
}

// A log's signing key as a note key named for the log's origin.
export const noteKey = (origin, stored) => ({
  ...keyOf(origin, LOG_KEY, Buffer.from(stored.publicJwk.x, 'base64url')),
  privateKey: createPrivateKey({ key: stored.privateJwk, format: 'jwk' }),
})

const signatureLine = (key, signature) => `— ${key.name} ${Buffer.concat([Buffer.from(key.id, 'hex'), signature]).toString('base64')}\n`

export function signCheckpoint(key, size, root) {
  const text = `${key.name}\n${size}\n${toStd(root)}\n`
  return `${text}\n${signatureLine(key, sign(null, Buffer.from(text), key.privateKey))}`
}

// A note's checkpoint and signature lines, none of them checked; root is base64url.
export function parseNote(note) {
  const at = note.lastIndexOf('\n\n')
  if (at < 0 || !note.endsWith('\n')) throw new Error('not a signed note')
  const text = note.slice(0, at + 1)
  const [origin, size, root, ...rest] = text.split('\n')
  if (rest.length !== 1 || !NAME.test(origin) || !DECIMAL.test(size)) throw new Error('the note is not a checkpoint')
  const hash = fromStd(root)
  if (hash.length !== 32) throw new Error('the note is not a checkpoint')
  const signatures = note.slice(at + 2, -1).split('\n').map(line => {
    const [, name, signature] = /^— (\S+) (\S+)$/.exec(line) ?? []
    if (!name) throw new Error('the note has a malformed signature line')
    const bytes = fromStd(signature)
    if (bytes.length < 5) throw new Error('the note has a malformed signature line')
    return { name, id: bytes.subarray(0, 4).toString('hex'), signature: bytes.subarray(4), line: `${line}\n` }
  })
  return { text, origin, size: Number(size), root: hash.toString('base64url'), signatures }
}

// The line key signed, with its time for a cosignature; null when there is none, and an error when one is there but does not verify.
export function signatureBy(parsed, key) {
  const found = parsed.signatures.filter(s => s.name === key.name && s.id === key.id)
  if (!found.length) return null
  if (found.length > 1) throw new Error(`${key.name} signed the note twice`)
  const [{ signature, line }] = found
  if (key.type === LOG_KEY) {
    if (!verify(null, Buffer.from(parsed.text), key.publicKey, signature)) throw new Error(`the signature by ${key.name} does not verify`)
    return { line }
  }
  if (signature.length !== 72) throw new Error(`the cosignature by ${key.name} is malformed`)
  const time = signature.readBigUInt64BE(0)
  if (!verify(null, Buffer.from(`cosignature/v1\ntime ${time}\n${parsed.text}`), key.publicKey, signature.subarray(8))) throw new Error(`the cosignature by ${key.name} does not verify`)
  return { line, time: Number(time) }
}
