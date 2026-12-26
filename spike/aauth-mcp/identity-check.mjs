// Whose name a token may carry: another host's issuer must not speak for this deployment's agents or members. Runs alone, without a world. Usage: node identity-check.mjs
import { createServer } from 'node:http'
import { createSignedFetch } from '@aauth/agent'
import { DWK, SIGNING_ALG, TOKEN_TYP } from '@aauth/protocol'
import { SignJWT } from 'jose'
import { AGENT, AGENT_SUB, LOOPBACK, PS, RESOURCE } from './config.mjs'
import { json, readBody } from './http.mjs'
import { newKey } from './keys.mjs'
import { routeTestHostsToLoopback } from './loopback.mjs'
import { verifySignedRequest } from './verify.mjs'

if (![AGENT, PS, RESOURCE].every(u => new URL(u).hostname.endsWith('.aauth.test'))) throw new Error('unset AAUTH_* first: this check only stands in for *.aauth.test hosts')
const OTHER = 'https://other.aauth.test'
const keys = { [AGENT]: await newKey('agent-1'), [PS]: await newKey('ps-1'), [OTHER]: await newKey('other-1') }

const server = createServer(async (req, res) => {
  const origin = `https://${req.headers.host}`
  const url = new URL(req.url, origin)
  if (url.pathname.startsWith('/.well-known/')) return json(res, 200, { issuer: origin, name: origin, jwks_uri: `${origin}/jwks.json` })
  if (url.pathname === '/jwks.json') return json(res, 200, { keys: [keys[origin].publicJwk] })
  const v = await verifySignedRequest(req, url, await readBody(req), { resource: RESOURCE, accept: ['agent', 'person', 'auth'] })
  json(res, v.error ? 401 : 200, v.error ? { error: v.error, detail: v.detail } : { type: v.token.type, sub: v.token.sub })
})
await new Promise(r => server.listen(0, '127.0.0.1', r))
for (const u of [AGENT, PS, RESOURCE, OTHER]) LOOPBACK[new URL(u).hostname] = server.address().port
routeTestHostsToLoopback()

const session = await newKey('session-1')
async function ask(issuer, typ, dwk, claims) {
  const now = Math.floor(Date.now() / 1000)
  const jwt = await new SignJWT({ iss: issuer, dwk, cnf: { jwk: session.publicJwk }, iat: now, exp: now + 600, jti: crypto.randomUUID(), ...claims })
    .setProtectedHeader({ alg: SIGNING_ALG, typ, kid: keys[issuer].kid }).sign(keys[issuer].privateKey)
  const signed = createSignedFetch(async () => ({ signingKey: session.privateJwk, signatureKey: { type: 'jwt', jwt } }), { signBody: true })
  const r = await signed(`${RESOURCE}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
  return { status: r.status, ...(await r.json()) }
}
const agentToken = (issuer, sub) => ask(issuer, TOKEN_TYP.agent, DWK.agent, { sub, ps: PS })
const authToken = (issuer, ps) => ask(issuer, TOKEN_TYP.auth, DWK.person, { sub: 'someone', ps, aud: RESOURCE, scope: 'context', mission_s256: 'm' })

const host = new URL(AGENT).hostname
const cases = {
  'an agent its own provider vouches for': [() => agentToken(AGENT, AGENT_SUB), 200],
  'an agent of another provider, under its own name': [() => agentToken(OTHER, 'aauth:claude@other.aauth.test'), 200],
  "another provider naming this one's agent": [() => agentToken(OTHER, AGENT_SUB), 401],
  'a name with both hosts in it': [() => agentToken(OTHER, `aauth:claude@${host}@other.aauth.test`), 401],
  'a name with no host': [() => agentToken(OTHER, 'aauth:claude'), 401],
  'an auth token from the person server it names': [() => authToken(PS, PS), 200],
  "another issuer's auth token naming this person server": [() => authToken(OTHER, PS), 401],
}
let failed = 0
for (const [name, [run, want]] of Object.entries(cases)) {
  const r = await run()
  // A refusal must be the name check's, not a token that was malformed anyway.
  const ok = r.status === want && (want === 200 || /may not speak for/.test(r.detail ?? ''))
  if (!ok) failed++
  console.log(`${ok ? '✓' : '✗'} ${name}: ${r.status}${r.detail ? ` ${r.detail}` : ''}`)
}
server.close()
console.log(failed ? `${failed} of ${Object.keys(cases).length} failed` : `all ${Object.keys(cases).length} passed`)
process.exit(failed ? 1 : 0)
