// A witness for the checks: c2sp.org/tlog-witness over HTTP on a loopback port, in memory, with ways to misbehave.
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { createServer } from 'node:http'
import { readBody } from './http.mjs'
import { verifyConsistency } from './merkle.mjs'
import { WITNESS_KEY, parseNote, parseVkey, signatureBy } from './note.mjs'

// A witness's verifier key for a raw Ed25519 public key, computed apart from note.mjs.
export function vkeyOf(name, raw) {
  const typed = Buffer.concat([Buffer.from([WITNESS_KEY]), raw])
  const id = createHash('sha256').update(Buffer.concat([Buffer.from(`${name}\n`), typed])).digest('hex').slice(0, 8)
  return `${name}+${id}+${typed.toString('base64')}`
}

// mode: 'ok', 'hang', 'down' (500), 'stale' (always 409), 'sizeless' (409 without a size), 'moved' (a redirect) or a function (line, parsed) => the body to answer instead. time is added to the clock it signs with.
export async function stubWitness(name, logVkey) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const raw = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url')
  const vkey = vkeyOf(name, raw)
  const id = Buffer.from(vkey.split('+')[1], 'hex')
  const w = { name, vkey, mode: 'ok', time: 0, last: { size: 0, root: null }, asked: [] }
  const log = parseVkey(logVkey, 1)

  function add(body) {
    const at = body.indexOf('\n\n')
    const [head, ...proof] = body.slice(0, at).split('\n')
    const old = Number(/^old (0|[1-9]\d*)$/.exec(head)?.[1])
    const parsed = parseNote(body.slice(at + 2))
    if (parsed.origin !== log.name) return [404, '']
    try { if (!signatureBy(parsed, log)) return [403, ''] } catch { return [403, ''] }
    if (!(old <= parsed.size)) return [400, '']
    if (old !== w.last.size) return [409, `${w.last.size}\n`]
    const hashes = proof.map(p => Buffer.from(p, 'base64').toString('base64url'))
    if (old ? !verifyConsistency(old, parsed.size, w.last.root, parsed.root, hashes) : hashes.length) return [422, '']
    w.last = { size: parsed.size, root: parsed.root }
    const time = Buffer.alloc(8)
    time.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000)) + BigInt(w.time))
    const signature = sign(null, Buffer.from(`cosignature/v1\ntime ${time.readBigUInt64BE(0)}\n${parsed.text}`), privateKey)
    const line = `— ${name} ${Buffer.concat([id, time, signature]).toString('base64')}\n`
    return [200, typeof w.mode === 'function' ? w.mode(line, parsed) : line]
  }

  const server = createServer(async (req, res) => {
    const body = (await readBody(req)).toString('utf8')
    w.asked.push(body)
    if (w.mode === 'hang') return
    if (w.mode === 'moved' && req.url === '/add-checkpoint') return res.writeHead(307, { location: '/elsewhere' }).end()
    const [status, text] = w.mode === 'down' ? [500, ''] : w.mode === 'stale' ? [409, '0\n'] : w.mode === 'sizeless' ? [409, '<html>'] : req.method === 'POST' && ['/add-checkpoint', '/elsewhere'].includes(req.url) ? add(body) : [404, '']
    res.writeHead(status, { 'content-type': status === 409 ? 'text/x.tlog.size' : 'text/plain' })
    res.end(text)
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  w.url = `http://127.0.0.1:${server.address().port}`
  w.close = () => { server.closeAllConnections(); server.close() }
  return w
}
