# AAuth-protected MCP spike

Alice keeps a list of links, each marked Everyone, Ask me or Only me. Bob's agent (Claude Code) proposes a mission to the person server, and Bob approves it in the console, signed in with his store passkey; the first mission he approves makes the agent his. The agent then reaches Alice's MCP server through a stdio proxy, which signs every request with AAuth (draft-hardt-oauth-aauth-protocol-11) under that mission. Alice's server returns Everyone items at once. For Ask-me items it asks Alice while the call waits. Only-me items never appear. Each Ask-me item the agent asks for also needs its own scope, so the request goes back through Bob's person server first, where Bob's side can refuse it.

With `STORE_URL` set, the same server serves every member of the people network in `store/` instead of Alice's list ([The people network](#the-people-network)).

It runs on one laptop, or on two laptops behind a Cloudflare Tunnel. No real accounts are used.

## Parties

| Identifier | Role | Runs as | Port |
|---|---|---|---|
| `https://ps.aauth.test` | The person server, one for every member | `bob.mjs`: missions, the supervisor, and its own -11 person and auth tokens (`ps-tokens.mjs`) | 4401 |
| `https://alice.aauth.test` | Alice's context (the resource) | `alice.mjs`, MCP at `/mcp` | 4402 |
| `https://bob-agent.aauth.test` | Bob's agent provider, which publishes the agent's key | `bob.mjs` | 4403 |
| `aauth:claude@bob-agent.aauth.test` | Bob's agent | `proxy.mjs`, started by Claude Code | stdio |

AAuth server identifiers must be `https` with no port. The local ports can be moved with `AAUTH_PS_PORT`, `AAUTH_RESOURCE_PORT`, and `AAUTH_AGENT_PORT`, to run a second world beside the first. Locally, `loopback.mjs` sends `*.aauth.test` connections to `127.0.0.1` at the socket level. URLs, `Host` headers and signatures all keep the real identifiers. Set `AAUTH_PS`, `AAUTH_RESOURCE` and `AAUTH_AGENT` in `.env` at the repo root to use public hostnames instead.

Both servers refuse a signed request with a body unless its signature covers `content-digest`, so the body is the one the agent signed; the person server also requires `content-type`, as -11 §10.3 does there. The 401 names the missing components in a `Signature-Error` header, `error=invalid_input` with `required_input`; on a request with a body that list always includes `content-digest` (and `content-type` at the person server), whichever coverage check failed first, so a client that signs what it names is accepted. A request with no signature at all still gets `agent_token_required` from Alice's server. A refusal's description is fixed text, never the verifier's own message, since that can quote what a fetch of the issuer a `Signature-Key` names returned. Alice's server publishes `additional_signature_components: ["content-digest"]` in its metadata. `@hellocoop/httpsig` covers the digest by default whenever it can hash the body, so the agents here need no option for it.

The person server serves:
- `/.well-known/aauth-person.json` and its signing key at `/aauth/jwks.json`;
- `/mission`, the -11 `mission_endpoint`;
- `/aauth/token/person` and `/aauth/token/auth`;
- `/interact`, the interaction URL, which sends the member on to the console at `https://<RP_ID>/?code=<code>`;
- `/api`, which the console server calls for the member signed in.

It issues person tokens only under a mission a member approved, for the agent that proposed it. Each token's `sub` is pairwise: an HMAC of the member id and the resource, keyed with `PS_SUBJECT_SECRET` (or `.keys/ps-subject-secret`). It judges each auth token request with the supervisor (below) before minting the token.

A mission belongs to the member who answers it. The first mission an agent proposes can be answered by any signed-in member who holds its code, and approving it binds the agent to that member. After that only that member can answer the agent's missions and held requests. The code in an interaction link only says which request it is (§11.6.3.1). The agent receives the code too, so the code alone answers nothing: a member answers in the console, which vouches for their store sign-in, and a script answers with the console token. Codes are Crockford base32. They are read case-insensitively, without hyphens, and with I, L and O folded to 1 and 0. Each code works once, and a used one answers `410 invalid_code`. A proposal or held request waits 15 minutes; after that its poll answers `408 expired`. A poll for a request the member denied answers `403 denied`.

## Run it

You need Node 22 or later.

```bash
cd spike/aauth-mcp
npm ci --ignore-scripts
npm run world
```

`npm run world` runs both sides in one process. On two laptops, run `npm run bob` on Bob's and `npm run alice` on Alice's, each behind a tunnel (see below). Leave it running; it logs each AAuth step.

In a second terminal, propose a mission as the agent. `npm run mission` prints a QR code and a link to the proposal, then waits. Bob opens it on a phone signed in to the console, and can narrow the text before approving. Without `RP_ID` there is no console, and only `/api` answers. The approved mission is saved in `.keys/mission.json`, and the proxy runs under it.

```bash
npm run mission                 # the default mission
npm run mission -- "<text>"      # another one
```

On the people network, with `RP_ID` or `STORE_URL` set, the text is required, because the default mission is about alice.json's Alice.

The checks need no mission of their own. Each run proposes one and approves it as Bob through `/api`, as the console server would:

| Command | Case | Expected result |
|---|---|---|
| `npm run check` | All fourteen cases below, in order, under one fresh mission, then checks that each disclosure under it carries the signed request and an auth token `jti` the person server logged issuing, that each server's whole log matches the checkpoint it signs, that every answer carried a receipt for its own entry, and that each receipt checks out without the log through the server's Merkle proofs | `✓ binding`, two `✓ checkpoint` lines, `✓ receipts`, `✓ proofs` and `all 14 passed` |
| `node client-check.mjs everyone` | Two Everyone items | Both come back |
| `node client-check.mjs ask` | An Ask-me item | The call waits; the script answers as Alice (approve) through `/api`; the item comes back |
| `node client-check.mjs deny` | An Ask-me item | Same, but Alice denies; the item is `declined` |
| `node client-check.mjs only_me` | A query matching an Only-me item | Nothing found; Alice's log shows it withheld |
| `node client-check.mjs only_me_by_id` | An Only-me item's id, and one nobody has | Both `not_found`, told apart by nothing |
| `node client-check.mjs revoked` | Alice revokes Bob, then Bob's agent calls | `403 requester_revoked`; the script restores Bob afterwards |
| `node client-check.mjs no_mission` | The proxy names no mission | Bob's person server refuses the person token: `403 mission_required` |
| `node client-check.mjs unapproved` | The proxy names a mission Bob never approved | `400 invalid_request`, the same answer as for another agent's mission (§8.7) |
| `node client-check.mjs mission_denied` | Bob denies a proposed mission | The proposal ends in `403 denied` |
| `node client-check.mjs self_approval` | The agent looks its own code up at `/api` without the console token | `401`; the proposal stays pending until Bob denies it |
| `node client-check.mjs review_allow` | An Ask-me item the mission text does not mention | The supervisor holds it with the agent's reason; Bob allows, then Alice; the item comes back |
| `node client-check.mjs review_deny` | Same, and Bob denies | The item is `refused` and Alice is never asked; `refused_why` says Bob declined it |
| `node client-check.mjs remembered_deny` | Bob denies an item, then the agent asks again | The supervisor refuses the second call from the log, without asking Bob; `refused_why` cites the earlier denial |
| `node client-check.mjs ask remembered_deny partial` | One call for an item allowed earlier in the mission and one refused earlier | The first comes back and the second is `refused`, in one answer |
| `npm run check:gateway` | The hosted MCP endpoint with its own store, world and console server (see [The hosted MCP endpoint](#the-hosted-mcp-endpoint)) | `all 14 passed` |
| `npm run check:network` | The people network, with its own store and world (see [The people network](#the-people-network)), with two outside witnesses signing and a third hung, and `verify-log.mjs` run on its data files and on a receipt | `all 15 passed` |
| `npm run check:witness` | Outside witnesses (see [Witnesses](#witnesses)): cosignatures by real public witnesses verify, a log is cosigned as it grows, a witness that is down, slow or answers badly changes nothing, a restored or forked log is refused, a second world never signs as the real log, and a receipt from another version of the log fails | `all 20 passed`, or `all 19 passed, 1 skipped` without `litewitness` |
| `npm run check:missions` | -11 conformance for missions, signatures and the supervisor, against a running world | `all 28 passed, 3 skipped` (the skipped ones need Jev, or a mission that ends early) |
| `npm run check:state` | Writes the member never answers expire, writes a restart caught mid-save fail, a bad `ALICE_WRITE_PENDING_S` stops the server, an edited or dropped log entry breaks the chain, entries hash their RFC 8785 form with a random salt so a published head confirms no guess about them, a signed checkpoint catches a log stripped of its hashes, re-chained after an edit, or truncated, a receipt catches a log rewritten after it, the Merkle tree matches the RFC 6962 test vectors, every inclusion and consistency proof up to 33 leaves verifies and every tampered one fails, unsalted entries are sealed into one leaf so no proof exposes one of their hashes on its own, a server's cached tree matches one built from scratch as its log grows, and a receipt checked without the log catches a rewrite, a cut, a fork and a forged proof, on a throwaway data dir | `all 20 passed` |
| `npm run check:identity` | A token's issuer speaks only for itself: an agent provider only for agents at its own host, and a person server's auth token only in its own name; run without a world | `all 7 passed` |

To run it from Claude Code, approve a mission (`npm run mission`), then write the MCP config for this checkout (`mcp.json` is gitignored):

```bash
npm run mcp-config
```

Then ask Claude Code to use it. An Ask-me item waits until Alice answers in her console, or for 55 seconds (`ALICE_ASK_WAIT_S`).

```bash
claude -p "Use the alice server to see what Alice shares, then decide whether Bob and Alice should talk." \
  --mcp-config mcp.json --strict-mcp-config \
  --allowedTools mcp__alice__get_context_schema,mcp__alice__search_context
```

On the people network the tools are `find_people`, `search_context` and `update_context`, so allow `mcp__alice__find_people,mcp__alice__search_context,mcp__alice__update_context` instead.

`alice.json` seeds Alice's name and items. Her state is kept in `.data/alice-state.json`: rules, requesters, asks and the disclosure log. Delete `.data/` to start over.

## The person server's API

The console server calls it after checking the member's store sign-in. Every call needs `Authorization: Bearer <token>`, where the token is `BOB_CONSOLE_TOKEN` or else the one generated into `.keys/bob-console-token`. `member` is `{id, name}`: the store member id and the first name the auth token carries.

| Call | Body | Effect |
|---|---|---|
| `GET /api/subjects?aud=<resource>&sub=<sub>` | | `{member: {id, name}}`: the member behind a pairwise `sub` this server issued for that resource; `404` if none |
| `POST /api/agents` | `{agent, member}` | Binds an unbound agent to the member, as the hosted endpoint does at connect; `403` if another member owns it |
| `GET /api/state?member=<id>` | | `{missions, reviews, log, interact_url}` for that member's missions and their agents' proposals, newest first; every member's without `member` |
| `GET /api/codes/{code}` | | The open request the code names, with the agent's owner if it has one; `410 invalid_code` once used |
| `POST /api/missions/{id}` | `{decision: "approve" \| "deny", member, code?, description?, supervisor?: "rules"}` | Answers a proposal; `code` is required for an unbound agent, and `description` narrows the text |
| `POST /api/reviews/{id}` | `{decision: "approve" \| "deny", member}` | Answers a request the supervisor held, if the mission is this member's |

## Bob's supervisor

On each auth token request, the front judges every scope the agent does not already hold:
- `context`, access to Alice's server itself, is allowed when the approved blob lists the resource, and held for Bob otherwise.
- Each `item:<id>` goes to `decide({mission, act, log})`. Only Ask-me items have scopes, so Everyone items never reach it.
  - `mission` is `{s256, status, blob_b64}`.
  - `act` is `{type: "token_request", agent, resource, scope, justification?}`. The justification is the `reason` of the tool call, which the proxy sends, as -11 allows, in the token request.
  - `log` is this mission's earlier decisions and Bob's answers, oldest first.

Any DENY refuses the request with `403 denied`. Any REVIEW holds the request and answers `202`. It appears in Bob's console with the agent's reason, and the auth token is minted only once Bob allows it. Otherwise the token goes straight to the agent.

A refusal's detail names the refused scopes in brackets, says why, and quotes the mission Bob approved. When Bob denies a held request, every scope held with it is refused. The proxy then asks Alice's server again, up to three times, with the refused scopes in `x-refused-scopes`. Alice's server stops requiring them and reports their items as `refused`, so the call answers with the rest. The proxy adds the refusal's detail to the tool result as `refused_why`. That text calls Jev "Bob's supervisor model". Alice's server never sees it and learns only the scope names.

`decide()` is `supervisor/decide.mjs` (see [supervisor/README.md](../../supervisor/README.md)). Its fixed rules go first. One of them repeats an earlier answer for the same scope, so Bob is not asked twice. Whatever the rules leave open goes to Jev through OpenRouter, and anything Jev is unsure of, or cannot answer, is held for Bob. When Bob approves a mission he can tick "Rules only". Nothing under that mission then goes to Jev, and whatever the rules leave open is held for him. The checks approve their missions that way, so their results never depend on the model.

## Alice's console API

The owner console (`console/`) calls these on Alice's server. Every call except `/api/events` needs `Authorization: Bearer <token>`, where the token is `ALICE_CONSOLE_TOKEN` or else the one generated into `.keys/alice-console-token`.

| Call | Body | Effect |
|---|---|---|
| `GET /api/state` | | `{owner, items, requesters, asks, disclosures}`, newest asks and disclosures first |
| `POST /api/asks/{id}` | `{decision: "approve" \| "deny", remember}` | Answers one ask. `remember` applies the answer to every later mission from this requester |
| `POST /api/asks` | `{decisions: [{id, decision, remember}]}` | Answers several asks at once |
| `POST /api/requesters/{id}` | `{status: "active" \| "revoked", label}` | Revoking refuses that requester's next call and denies its pending asks |
| `POST /api/items/{id}` | `{rule}` | Changes an item's rule. Stands in until the item store exists |
| `POST /api/items` | `{label, url, rule?}` | Adds a link, `ask` by default. Stands in until the item store exists |
| `GET /api/events` | | Server-sent `changed` events carrying a revision number, and no state; refetch `/api/state` on each |

An answer without `remember` holds for that requester's current mission only. Requester ids are derived from the person server and the pairwise `sub` it issues for Alice. The label comes from the `name` claim in the auth token. Each disclosure entry carries `prev` and `hash`, chaining it to the one before (`chain.mjs`; `checkChain` verifies a list). Each also carries `request`, the signed request it answers: `method`, `authority`, `path`, `content_type`, `content_digest`, the raw `signature_input` and `signature`, `created`, the signing key's thumbprint `agent_jkt`, the auth token's `token_jti`, and `token_s256`, the SHA-256 of the token in `Signature-Key`. With the request body and that token, the signature can be verified again later. The entry is hashed with its `request`, so the chain covers it.

## The people network

With `STORE_URL` set, `alice.mjs` serves every member of the passkey store (`store/`) instead of `alice.json`. It reads members, items and rules through the store's `/internal` routes, with `STORE_INTERNAL_TOKEN` as the bearer. Asks, remembered answers, revocations and the disclosure log stay on the MCP server.

| Tool | Arguments | Returns |
|---|---|---|
| `find_people` | `{query?}` | `{people: [{person, name, items: [{id, label, access}]}]}`, for members whose name or Everyone items match. `access` is `shared` or `ask`. No values, and never the caller |
| `search_context` | `{person, ids?, query?, reason?}` | As with `alice.json`, for the member `person`, whose id the answer repeats |
| `update_context` | `{id?, label?, value?, rule?, reason?}` | `{status, write_id, item}`. Adds an item to the caller's own profile, or changes one's value or rule; never another member's. `status` is `saved`, `pending`, `declined`, `expired`, or an error |

- `update_context` needs the scope `context:write`, which the person server grants when the mission names this server, as for `context`. A write whose result is visible to no one (Only me, on a new or Only me item) is saved at once. Any other write waits up to 55 s for the member to confirm its exact label, link and rule in the console; the agent calls again with the same arguments for one still pending. A write the member has not answered in 24 hours (`ALICE_WRITE_PENDING_S`, whatever the mission's own lifetime) expires: its card leaves the console, answering it gets `409 expired`, and the same call again opens a new one. A write can be answered once; a second answer gets `409 not_pending`. An approved write is saved only if the item is still as the agent's request showed it: if the member changed or deleted it since, even while the write is being saved, nothing is saved and the approval gets `409 item_changed` (or `item_gone`). The store makes that last comparison itself, against the `expected` value and rule sent with the change. A write a restart caught between approval and save is marked failed (`interrupted`); the agent's repeat checks the store before saving again. Every answer to `update_context` carries `write_id`, null when nothing needed writing. Each write lands in the disclosure log as tool `update_context`. The store saves it through `POST /internal/users/:id/items` and `POST /internal/users/:id/items/:item`.

- Rules are the store's: each item's rule for everyone, or the rule its owner set for this caller. Only-me items never appear.
- Item ids are the store's. Scopes name the owner readably, `item:<name>-<hex>/<item id>`: `<name>` is the owner's name in lowercase with hyphens, and `<hex>` is the first six hex digits of the member id. The console shows whose item each scope is, and his supervisor judges each owner's items apart.
- The directory learns which member is asking from the person server it trusts, this deployment's `AAUTH_PS`. That server records the member behind each pairwise `sub` when it issues a person token, and answers `GET /api/subjects?aud=<resource>&sub=<sub>` with the console token (`BOB_CONSOLE_TOKEN`). The directory remembers each answer for ten minutes, and checks the member still has a store account. Nobody sets anything up: whoever approves an agent's mission is the member the directory sees.
- Another person server, a `sub` the person server does not know, or a member with no store account gets `not_a_member` from both tools, and a person id the store does not know gets `unknown_person`. If the store does not answer, the call fails with `502 store_unavailable`.

In this mode Alice's `/api` acts for one owner at a time:
- A member signed in to the store sends the store's `sid` cookie, and the MCP server asks the store's `/auth/me` whose session it is. The cookie is host-only, so the console must reach `/api` through the store's origin. A post with a cookie must have a JSON body, or it gets `415`.
- The console token with `x-owner: <member id>`, or `?owner=`, acts for that member. With neither, it acts for every owner.
- `GET /api/state` returns that owner's `{requesters, asks, disclosures}`, plus `me` for a cookie, and every owner's for the token alone. Asks and disclosures carry `owner`, and an ask's `item_id` is `<member id>/<item id>`. There is no `owner` or `items`: items come from the store's `/me/items`.
- Revoking a requester refuses it for this owner's items only, and leaves this owner out of its `find_people`.
- `/api/items` answers `409`: items live in the store.

To serve a running store:

```bash
STORE_URL=http://127.0.0.1:8790 STORE_INTERNAL_TOKEN=<the store's token> npm run world
```

`npm run check:network` needs no world or store running. It starts a store with a temporary database on port 4690 and a world on 4601 to 4603. It registers Alice, Bob and Carol with the store's software passkey, and runs nineteen cases as Bob's agent, with Alice and Carol answering at `/api`. Run `npm ci` in `store/` first.

## The hosted MCP endpoint

Any agent that can add a remote MCP server connects at `https://<RP_ID>/mcp`, served by the console server (`gateway.mjs`). This covers Claude, ChatGPT and other hosted agents, which cannot launch a local proxy. The agent signs in with OAuth (MCP authorization): it finds `/.well-known/oauth-protected-resource`, then the authorization server metadata, and registers with dynamic client registration or a client ID metadata document. The authorize step sends the member to the console at `/?connect=<id>`. There they sign in with their passkey and press Connect. PKCE (S256) is required. A loopback redirect URI matches a registered one on any port (RFC 8252 §7.3), as clients such as Claude Code pick a port at launch; every other redirect URI must match exactly. Access tokens last an hour, and refresh tokens last 30 days and rotate on use.

Each connection is its own AAuth agent, `aauth:<connection id>@<agent host>`, and the person server binds it to the member when they connect. Behind `/mcp`, the gateway does what `proxy.mjs` does, with the same `@aauth/agent` fetch (`aauth-fetch.mjs`) under that connection's identity. Alice's server lists its tools to an agent before any mission, so the agent sees them at once. The gateway adds one tool of its own, `start_mission`. The other tools answer `mission_required` until the member approves a mission in the console. The mission reaches that member's console without a code, because the agent is already theirs. A member lists and disconnects their agents under What you share; disconnecting drops the connection's tokens.

To connect, add `https://<RP_ID>/mcp` as a custom connector in the agent. In Claude Code:

```bash
claude mcp add --transport http parley https://<RP_ID>/mcp
```

`npm run check:gateway` needs no world or store running. It starts a store on 4790, a world on 4701 to 4703 and a console server on 4731, all on temporary data. It then plays an MCP client through registration, connect, the token endpoint, a mission and two tool calls, then refresh and disconnect. Run `npm ci` in `store/` and build the console first.

## Log checkpoints

Each entry linked into Alice's disclosure log or the person server's log carries `v: 2` and `hash = sha256(JCS(entry without hash))`, where JCS is RFC 8785 and the entry includes `prev`, the previous entry's hash. A verifier in any language with an RFC 8785 library recomputes it. Each entry also carries `salt`, 16 random bytes in base64url. A requester knows nearly every field of its own disclosure entry, so without the salt the head of a public checkpoint would let it test guesses, such as which of the ids it named are Only-me items rather than unknown ones. Once an entry is format 2, every later one must be. Entries written before format 2 keep `sha256(prev + JSON.stringify(entry without hash))` and still verify, and unhashed rows may lead a log.

`GET /log/checkpoint` on either server answers `{checkpoint, log, length, first_chained, head, prefix, sealed, tree_size, root}`; the last three are the Merkle tree's (see [Merkle proofs](#merkle-proofs)), and checkpoints signed before it carry none of them. `checkpoint` is a JWT (`typ` `log-checkpoint+jwt`) carrying the same claims plus `iss` and `iat`, signed with a key of its own (`alice-log-1`, `ps-log-1`) published in the server's JWKS next to its token key. It is public: it reveals how many entries a log holds, and nothing in them. A server whose own log does not verify answers `500 log_broken`.

To check a log its operator hands over, against checkpoints kept earlier:

```
node verify-log.mjs https://parley-alice.puddlecloud.com alice-state.json [checkpoint ...]
node verify-log.mjs https://parley-bob.puddlecloud.com bob-state.json [checkpoint ...]
```

It fetches only the named server's metadata and JWKS, and with no checkpoint given, its current checkpoint. Every checkpoint must describe a prefix of the log: its `prefix` is the SHA-256 of the RFC 8785 form of the rows before hashing began (all of them, if none was hashed yet), and its `head` the hash of the entry at `length - 1`. That catches a log stripped of its hashes, re-chained after an edit, cut short, or with an unhashed row edited, swapped or replaced, which the chain alone does not. It exits 1 on any problem. Checked only against the server's current checkpoint, a log shows it is the one the server signs now, not that it was never rewritten: the operator holds the key, so only checkpoints someone kept from earlier prove that. A checkpoint is fetched before the log is copied, since a log may grow after its checkpoint but never shrink.

### Receipts

Each `search_context` answer, and each `update_context` answer for a write the store saved or refused, carries `receipt`: `{log: "disclosures", index, checkpoint}`. `index` is the answer's entry in Alice's disclosure log, and `checkpoint` is a signed checkpoint covering it. A write's entry records its `write_id`, so repeating a change answers from the same write, with a receipt for the same entry. Answers that log nothing carry none: a pending or declined write, or an add of an item the member already has. A server that cannot sign a receipt still answers, without one, and logs why.

The receipt is in the tool result's text, so it stays in the agent's transcript, through `proxy.mjs` or the hosted endpoint alike. That copy is out of the operator's reach. To check a log against a kept receipt, pass a file holding the receipt, or the answer's JSON text, where a checkpoint goes:

```
node verify-log.mjs https://parley-alice.puddlecloud.com alice-state.json answer.json
```

A receipt must verify as a checkpoint, and its `index` must fall inside it. A log rewritten or cut short after a receipt was issued fails against it. If the server also signed a checkpoint over that rewritten log, the receipt, that checkpoint and the log are together signed proof of the rewrite. Receipts issued since the Merkle tree also carry `leaf_index`, `leaf` and `inclusion`, so the agent can check one without the log (see [Merkle proofs](#merkle-proofs)). The receipt carries no entry content, since an entry also records the ids that were hidden from the requester; `leaf` is a hash of the entry's salted hash, which confirms no guess about it.

### Merkle proofs

Each checkpoint also signs the root of an RFC 9162 Merkle tree over the log (§2.1: SHA-256, leaf hashes `SHA-256(0x00 || input)`, node hashes `SHA-256(0x01 || left || right)`). Each salted entry is one leaf, whose input is the RFC 8785 form of `{"entry": <its hash>}`. Entries without a salt (unhashed rows and entries hashed before salting) are guessable from their hashes, so they are folded into one leading leaf, the RFC 8785 form of `{"sealed": [those entries]}`, and no proof exposes one of their hashes on its own. That leaf is public (it is leaf 0, and in every path that passes it), so it is exactly as guessable as all the sealed entries together: someone who could reconstruct every one of them could confirm it. Checkpoints already published `prefix` and `head`, which commit to the same entries the same way. On the live servers the sealed sets are the entries written before salting began. `sealed` in a checkpoint counts them; `tree_size` is the number of leaves, `1 + length - sealed` when `sealed` is above zero and `length` otherwise; `root` is the tree's root, base64url.

Both servers answer two public proof requests over their current log. Each server checks and hashes an entry once, when it first serves its log after the entry is added, and keeps every subtree hash it has computed, so a proof costs a few hashes per level rather than a pass over the log:

| Request | Answer |
|---|---|
| `GET /log/proof/consistency?first=<m>&second=<n>` | `{first, second, first_root, second_root, consistency}`: the RFC 9162 consistency proof that the first `m` leaves are a prefix of the first `n` |
| `GET /log/proof/inclusion?leaf_index=<i>&tree_size=<n>` | `{leaf_index, tree_size, leaf, root, inclusion}`: the audit path of leaf `i` in the first `n` leaves |

A verifier recomputes roots from the proofs and the roots it holds signed; it never trusts `first_root`, `second_root` or `root` in an answer.

To check kept checkpoints and receipts without the log:

```
node verify-log.mjs https://parley-alice.puddlecloud.com --proofs answer.json [checkpoint ...]
```

For each one it checks the signature, that a receipt's `inclusion` takes the `leaf` the server named for its entry to the root its checkpoint signed (the agent cannot tell that leaf from another, since it never sees the entry; the leaf matters to an auditor who later holds the log), and, with the server's consistency proof, that the tree it signed is a prefix of the server's current one. Two checkpoints that sign different roots for one tree size are, on their own, signed proof that the log was rewritten. A current tree smaller than a kept one shows the log was cut short. No valid consistency proof exists from a kept tree to a current one that rewrote it, unless SHA-256 collides, so a proof that fails to verify means the log was rewritten or the server's proof code is wrong; the two checkpoints are signed, but that failure is shown only by asking the server, and a server that does not answer shows nothing. What this does not show: what an entry says, since the agent never sees it; or that every caller is shown the same current checkpoint, since one operator signs them all (see [Witnesses](#witnesses) for what closes that). Checkpoints signed before the tree existed still check against the log, but not with `--proofs`.

### Witnesses

The operator holds the checkpoint key, so it could keep two versions of the log and show each caller their own. A witness is an outside server that closes that: it cosigns a checkpoint only if it extends the last one it signed for that log ([c2sp.org/tlog-witness](https://c2sp.org/tlog-witness)). When more than half of a fixed set of honest witnesses must sign, two versions cannot both reach that number, as long as both callers check with the same set; with half or fewer they can, so both sides here refuse such a quorum. Each dishonest witness can sign both versions, so `q` of `n` stays safe against fewer than `2q - n` of them: 4 of 6 tolerates one.

Witnessing is off unless `ALICE_WITNESSES` names a file. Off, Alice's server contacts nobody, makes no key for it and serves nothing new. To turn it on for her disclosure log:

```json
{
  "origin": "example.com/parley-log",
  "data_dir": "/path/to/parley/spike/aauth-mcp/.data",
  "every_s": 3600,
  "quorum": 4,
  "witnesses": [{ "vkey": "<name>+<id>+<key>", "url": "https://witness.example/" }]
}
```

- `origin` names the log to witnesses, for good. It need not resolve.
- `data_dir` is the directory holding the log that `origin` names, as an absolute path. A server whose data is anywhere else, such as a second world or a copy, contacts no witness and says so. Two servers signing as one log would end it.
- The server signs these checkpoints with a key used for this `origin` alone, `.keys/alice-log-note-<id>.json`, made on first use. What it last signed is kept next to it, in `.keys/alice-log-note-<id>.state.json`. It prints its verifier key when it starts. A witness has to be configured with that verifier key before it will sign.
- Each `every_s` seconds, on multiples of it, the server sends its checkpoint to every witness that has not signed the log as it stands. It sends nothing if the log has not grown and all have signed. This runs apart from tool calls: no answer waits for a witness or fails because of one.
- Only Ed25519 cosignatures by the configured keys count (`vkey` type 4). Others, such as ML-DSA-44 ones, are ignored.
- `GET /log/witnessed` answers the last checkpoint a quorum cosigned, as a [signed note](https://c2sp.org/signed-note): origin, tree size, root, the log's signature, then one line per witness. Until there is one it answers `404 not_witnessed`.

To check kept receipts against witnesses you chose:

```
node verify-log.mjs https://parley-alice.puddlecloud.com --proofs --witnesses policy.json answer.json
```

`policy.json` is `{"log": "<the log's verifier key>", "quorum": 4, "witnesses": [{"vkey": "..."}]}`. Get the keys from someone other than the server you are checking, because a server that supplies them can supply its own. Callers are protected from each other's versions only if they use the same log key and the same witnesses and quorum, so agree on one `policy.json`: two callers trusting different witnesses can be shown different logs. On top of the `--proofs` checks, the quorum must have signed the witnessed checkpoint, each receipt's tree must be a prefix of it, and the server's current tree must extend it. A receipt newer than the last witnessed checkpoint fails as `not witnessed yet`; try it again after the next round. The output lists when each witness signed. An old time is normal for a log that has not grown since, but a receipt still `not witnessed yet` well after `every_s`, against an old checkpoint, means the server's witnessing is broken or it is withholding a newer one.

What this does not show: that an answer was logged at all if it carried no receipt, that an entry is true, or anything about entries newer than the witnessed checkpoint. Witnesses sign only the tree's size and root. A receipt's `index` and its checkpoint's `length`, `sealed`, `head` and `prefix` rest on the server's signature alone until someone checks them against the log itself.

Before joining a public witness, know that it cannot be undone:

- Witnesses publish the log's name, size, root and signing times, and may keep them forever. That shows how many answers the server has logged, and roughly when. It shows nothing in them.
- **A witnessed log can never go backwards.** After restoring a copy of `alice-state.json` older than the last round, the server signs nothing more for witnesses and logs why, and they would refuse it. It can tell only while `.keys/` still holds what it last signed, so never restore an old `.keys/` along with an old log: the server would then sign a second version of the log, which the checkpoint rules forbid and witnesses may publish. The way on is a new `origin`, which witnesses treat as a new log.
- Losing the key in `.keys/` stops the server asking too. Each witness would have to accept a new key for the same `origin`; otherwise that also needs a new `origin`.

`npm run check:witness` needs no world or store running, and contacts nothing outside the machine. With `litewitness` and `witnessctl` on `PATH` (`go install filippo.io/torchwood/cmd/{litewitness,witnessctl}@v0.10.0`) it also runs against that real witness; without them it skips that case.

## Behind Cloudflare

Each side's ports go out through a named Cloudflare Tunnel, and `.env` at the repo root names the public hostnames. The team's tunnels, `parley-bob` and `parley-alice`, and their DNS records already exist on puddlecloud.com; [two-laptops.md](two-laptops.md) has the hostnames, the credentials and the steps for running them. Give these tunnels their own config files: changing a tunnel that already serves other hostnames means restarting it.

For a zone of your own, on a machine logged in to the Cloudflare account (`cloudflared tunnel login`), create one tunnel per side and route its hostnames. Pass `--config` on every cloudflared command, because cloudflared falls back to `~/.cloudflared/config.yml` without it:

```bash
cloudflared tunnel --config /dev/null create parley-bob
cloudflared tunnel --config /dev/null route dns parley-bob parley-bob.<domain>
cloudflared tunnel --config /dev/null route dns parley-bob parley-agent.<domain>
cloudflared tunnel --config /dev/null create parley-alice
cloudflared tunnel --config /dev/null route dns parley-alice parley-alice.<domain>
cloudflared tunnel --config /dev/null route dns parley-alice parley-console.<domain>
```

Every laptop involved puts the same hostnames in `.env` at the repo root:

```bash
AAUTH_PS=https://parley-bob.<domain>
AAUTH_AGENT=https://parley-agent.<domain>
AAUTH_RESOURCE=https://parley-alice.<domain>
RP_ID=parley-console.<domain>
RP_ORIGINS=https://parley-console.<domain>
```

Then `tunnel.mjs` writes each side's config from `.env` and the local ports, using the credentials file that `tunnel create` wrote:

```bash
node tunnel.mjs config bob --credentials ~/.cloudflared/<bob tunnel id>.json --out ~/.cloudflared/parley-bob.yml
node tunnel.mjs config alice --credentials ~/.cloudflared/<alice tunnel id>.json --console 4531 --out ~/.cloudflared/parley-alice.yml
cloudflared tunnel --config ~/.cloudflared/parley-bob.yml run
cloudflared tunnel --config ~/.cloudflared/parley-alice.yml run
node tunnel.mjs check
```

Keep every hostname one level under the zone: Cloudflare's Universal SSL certificate covers only that level. On one laptop, run both tunnels there and `npm run world`.

To try it without a zone, `cloudflared tunnel --url http://127.0.0.1:<port>` prints a random `trycloudflare.com` hostname for one port. Run one per port, then start the servers with those hostnames in `.env`. They change on every run. If `~/.cloudflared/config.yml` exists, also pass `--config` naming an empty file.

The tunnel passes the public hostname through as the `Host` header, and the HTTP signatures cover it. Don't set `httpHostHeader` in the tunnel config.

## The flow

1. Bob's agent proposes the mission with a signed POST to `mission_endpoint`. The person server answers `202` with an interaction link and code, and Bob approves on that page. The agent polls, receives the mission blob and its `s256` (the SHA-256 of the blob's exact bytes), and checks one against the other.
2. The proxy signs a request with an agent token. Alice's server answers `401 requirement=person-token`.
3. The proxy asks Bob's person server for a person token naming `mission_s256`. The person server issues one only under a mission Bob approved for this agent, and only before it expires. Alice's server refuses a revoked requester with `403`. Otherwise it issues a resource token for scope `context` and answers `401 requirement=auth-token`.
4. The proxy exchanges the resource token at Bob's person server for an auth token that carries the same mission. Alice's server verifies it and serves MCP: `get_context_schema` lists the items Bob may request.
5. `search_context` names items. If the auth token lacks `item:<id>` for any Ask-me item among them, Alice's server issues a new resource token with the wider scope and answers `401 requirement=auth-token`. The proxy steps up at Bob's person server, presenting its current auth token, and retries. If Bob's side refuses some of those scopes, the proxy asks again without them.
6. Everyone items come back. Ask-me items raise an ask in Alice's console and the call waits for her answer. Only-me items are reported as `not_found`. The answer sorts the items it names into `shared`, `pending` (Alice has not answered yet), `declined` (Alice said no), `refused` (Bob's side refused the scope, so Alice was never asked) and `not_found`, and `note` says the same in words. Each call is appended to the disclosure log.

## Limits

- **Missions.** The person server implements mission creation and approval (§8.1, §8.2) and keeps a log, chained like the disclosure log. Its `proposed`, `person_token`, `person_token_refused` and `supervised` rows carry the same `request`; `person_token` rows carry the issued `person_token_jti`, `supervised` rows the `resource_token_jti` and `presented_token_jti`, and each issued auth token gets an `auth_token` row with its `auth_token_jti`, which is the `token_jti` in Alice's disclosure entries. Both logs have signed checkpoints (see [Log checkpoints](#log-checkpoints)); Alice's answers hand the agent a receipt (see [Receipts](#receipts)), but neither log is anchored anywhere public, so the operator, who holds the checkpoint key, can still sign a rewritten log, and only someone who kept an earlier checkpoint or receipt can prove it. It returns no `person_tokens` in the approval response, since minting them needs a request the agent signed, and it offers no clarification chat. Missions last 24 hours.
- **Members' sign-in.** A member answers in the console with their store passkey, or a script answers with the console token. An agent running on the machine that runs the person server can read `.keys/bob-console-token`, and so answer for its member. A person server on its own host closes that.
- **The local proxy's identity.** `proxy.mjs` signs as one agent, `aauth:claude@<agent host>`, so the first member to approve its mission owns it. Each hosted connection is an agent of its own, and AAuth agents from other providers bring their own identity.
- **Hosted clients.** Each hosted agent product decides whether it accepts a custom remote MCP server; `check:gateway` plays a generic MCP client, not any particular product.
- **Who is asking.** Alice's server knows a requester only as a person server plus a pairwise `sub`, labelled with the name that server puts in the auth token. Nothing proves that name.
- **Reasons.** The `reason` Alice sees is the agent's own claim. Alice's server never sees Bob's mission text.
- **Agent identity.** The auth token names the agent's key (`cnf`), not the agent itself. To fill the gap, `alice.mjs` records which agent signed with each key.
- **Protocol coverage.** `@aauth/*` supports neither four-party mode (a separate access server) nor call chaining, so neither is here.
- **Keys.** The agent's identity key and Alice's resource key are generated test keys. They are kept in `.keys/`, which is gitignored, so they survive restarts.
