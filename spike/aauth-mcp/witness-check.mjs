// Checks note.mjs and witness.mjs against stub witnesses, and against the real litewitness when it and witnessctl are on PATH. Contacts nothing outside this machine. Usage: node witness-check.mjs
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { sign } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const TMP = mkdtempSync(join(tmpdir(), 'witness-check-'))
process.env.AAUTH_DATA_DIR = TMP
const { link } = await import('./chain.mjs')
const { checkpointBody, proofAnswer, readCheckpoint, receiptTree, CONSISTENCY_PATH } = await import('./checkpoint.mjs')
const { newKey, witnessedLogName } = await import('./keys.mjs')
const { LOG_KEY, WITNESS_KEY, noteKey, parseNote, parseVkey, signCheckpoint, signatureBy } = await import('./note.mjs')
const { jsonFile } = await import('./store.mjs')
const { stubWitness, vkeyOf } = await import('./stub-witness.mjs')
const { openWitnessing, readTrustPolicy, readWitnessConfig, verifyWitnessed } = await import('./witness.mjs')

const ORIGIN = 'log.example/parley'
const ISS = 'https://alice.example'
const check = (ok, what) => { if (!ok) throw new Error(what) }
const throws = (fn, want, what) => { let err; try { fn() } catch (e) { err = e } check(err && want.test(err.message), `${what}: ${err ? err.message : 'accepted'}`) }
const freePort = () => new Promise(resolve => { const s = createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)) }) })
const sleep = ms => new Promise(r => setTimeout(r, ms))
const until = async (done, ms = 10_000) => { for (const end = Date.now() + ms; !done() && Date.now() < end;) await sleep(50) }
const key = noteKey(ORIGIN, await newKey('log-note'))
const logKey = await newKey('log')
const jwks = { keys: [logKey.publicJwk] }
const signed = list => checkpointBody(logKey, ISS, 'disclosures', list)
const claims = async list => readCheckpoint((await signed(list)).checkpoint, jwks, ISS, 'disclosures')
const proofs = list => async (first, second) => {
  const r = proofAnswer(new URL(`${ISS}${CONSISTENCY_PATH}?first=${first}&second=${second}`), list)
  if (r.status !== 200) throw new Error(r.body.error_description)
  return r.body
}
const HERE = dirname(fileURLToPath(import.meta.url))
const add = (list, n) => { for (let i = 0; i < n; i++) link(list, { at: 'now', i: list.length }) }
const json = (name, body) => { const path = join(TMP, name); writeFileSync(path, JSON.stringify(body)); return path }

let runs = 0
// A log with stub witnesses and its own state file. lists is a box, so a test can swap in another version of the log.
async function setup({ n = 3, quorum = 2, entries = 3, timeout = 1500 } = {}) {
  const stubs = []
  for (let i = 0; i < n; i++) stubs.push(await stubWitness(`w${i}.example`, key.vkey))
  const box = { list: [] }
  add(box.list, entries)
  const lines = []
  const name = `witnesses-${runs++}.json`
  const config = readWitnessConfig(json(`config-${name}`, { origin: ORIGIN, data_dir: TMP, quorum, witnesses: stubs.map(w => ({ vkey: w.vkey, url: w.url })) }))
  const open = () => openWitnessing({ config, key, list: () => box.list, file: jsonFile(name), log: (...a) => lines.push(a.join(' ')), timeout })
  const policy = readTrustPolicy(json(`policy-${name}`, { log: key.vkey, quorum, witnesses: stubs.map(w => ({ vkey: w.vkey })) }))
  return { stubs, box, lines, open, w: open(), policy, name, close: () => stubs.forEach(s => s.close()) }
}
const sizeOf = w => (w.witnessed() ? parseNote(w.witnessed()).size : null)
const signers = (w, policy) => policy.witnesses.filter(k => signatureBy(parseNote(w.witnessed()), k)).length

const real = { skipped: false }
const cases = {
  vectors: () => {
    // The example note and key of c2sp.org/signed-note.
    const vkey = 'example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k'
    const k = parseVkey(vkey, LOG_KEY)
    check(k.vkey === vkey, 'the vkey does not round-trip')
    // A checkpoint of log.frem.sh, cosigned by two public witnesses on 2026-12-12.
    const note = 'log.frem.sh\n90850\nbR39nD5vSY8k25tjcPW1mFLasMd1n8lhKmF/pVCtcB4=\n\n'
      + '— log.frem.sh Tpxd5gnkWrxGnFbxAY7YBQpi4L8T6GhuwhkCS8PlrqxrSEsEJIfD/JqHku9A71/OJJLxi0CjWPn5ZaEuv5VHRjBvYwc=\n'
      + '— witness.stagemole.eu Z/euoAAAAABrHMoWqnb/WUaAASVE10eBMTxlh+zu5EnntErASzpuXr0pbQileuONgWP1vFqgfHckza6Asi3KvrTXbAopKf/HPzh6Dg==\n'
      + '— markovianprotocol.com/witness QbiCfwAAAABrHMpGmMEo88icU71uamnxUARb5tSnCsVis1DZ6+0JHX9xR7kSfBZS5ws6Tf6jImSYmUfAioEL/jzrWy3Z7CCYuD59Cg==\n'
    for (const v of ['witness.stagemole.eu+67f7aea0+BEqSG3yu9YrmcM3BHvQYTxwFj3uSWakQepafafpUqklv', 'markovianprotocol.com/witness+41b8827f+BJKLl8rBYM0oUxSaWh9rjTldTprEpYj/SWVIGgacA9XC']) {
      const w = parseVkey(v, WITNESS_KEY)
      check(signatureBy(parseNote(note), w).time > 1.79e9, `the cosignature by ${w.name} did not verify`)
      throws(() => signatureBy(parseNote(note.replace('\n90850\n', '\n90851\n')), w), /does not verify/, 'a cosignature over another size')
    }
    throws(() => parseVkey(vkey, WITNESS_KEY), /type 4/, 'a log key taken for a witness key')
    throws(() => parseVkey(vkey.replace('530d903a', '530d903b'), LOG_KEY), /does not match/, 'a vkey with a wrong id')
  },
  notes: () => {
    const note = signCheckpoint(key, 3, 'A'.repeat(43))
    check(signatureBy(parseNote(note), parseVkey(key.vkey, LOG_KEY)), 'a signed checkpoint does not verify')
    const line = note.split('\n\n')[1]
    for (const [what, bad] of [
      ['an extension line', note.replace('\n\n', '\nextra\n\n')], ['a size with a leading zero', note.replace('\n3\n', '\n03\n')], ['no signatures', note.split('\n\n')[0] + '\n\n'],
      ['a short root', note.replace(/\nA+=\n/, '\nAAAA\n')], ['a base64url root', note.replace(/\nA+=\n/, `\n${'_'.repeat(43)}=\n`)], ['no blank line', note.replace('\n\n', '\n')], ['no final newline', note.slice(0, -1)],
    ]) throws(() => parseNote(bad), /./, what)
    throws(() => signatureBy(parseNote(note + line), key), /twice/, 'two signatures by one key')
  },
  policies: async () => {
    const six = []
    for (let i = 0; i < 6; i++) six.push(await stubWitness(`w${i}.example`, key.vkey))
    six.forEach(w => w.close())
    const policy = (quorum, witnesses = six, more = {}) => () => readWitnessConfig(json('p', { origin: ORIGIN, data_dir: TMP, quorum, witnesses: witnesses.map(w => ({ vkey: w.vkey, url: w.url })), ...more }))
    for (const q of [0, 3, 7, 2.5, '4', undefined]) throws(policy(q), /more than half/, `a quorum of ${q} of 6`)
    check(policy(4)().quorum === 4, 'a quorum of 4 of 6 is refused')
    throws(policy(1, []), /at least one/, 'no witnesses')
    throws(policy(1, [{ vkey: `w.example+${'0'.repeat(8)}+x`, url: 'https://w.example' }]), /base64/, 'a junk vkey')
    throws(() => readWitnessConfig(join(TMP, 'absent')), /cannot read/, 'a missing file')
    throws(policy(2, [six[0], six[0]]), /twice/, 'one witness listed twice')
    const renamed = { vkey: vkeyOf('again.example', parseVkey(six[0].vkey, WITNESS_KEY).raw), url: six[0].url }
    throws(policy(2, [six[0], renamed]), /twice/, 'one witness key under two names')
    for (const every_s of [0, 1.5, 90_000]) throws(policy(4, six, { every_s }), /every_s/, `every_s ${every_s}`)
    for (const data_dir of [undefined, '.data']) throws(policy(4, six, { data_dir }), /data_dir/, `data_dir ${data_dir}`)
    throws(policy(1, [{ vkey: six[0].vkey, url: 'http://witness.example/' }]), /https/, 'a witness over plain http')
    check(policy(1, [{ vkey: six[0].vkey, url: 'https://w.example/a/add-checkpoint' }])().witnesses[0].url === 'https://w.example/a/add-checkpoint', 'a full add-checkpoint URL is doubled')
    throws(() => readTrustPolicy(json('p', { quorum: 4, witnesses: six })), /verifier key/, 'a policy without the log\'s key')
  },
  grows: async () => {
    const t = await setup({ entries: 0 })
    await t.w.ask()
    check(t.w.witnessed() === null && !t.stubs[0].asked.length, 'an empty log was sent to a witness')
    for (let n = 1; n <= 20; n++) {
      add(t.box.list, 1)
      await t.w.ask()
      check(sizeOf(t.w) === n && signers(t.w, t.policy) === 3, `at ${n} leaves the witnessed checkpoint covers ${sizeOf(t.w)}`)
    }
    const asked = t.stubs.map(s => s.asked.length)
    await t.w.ask()
    check(t.stubs.every((s, i) => s.asked.length === asked[i] && asked[i] === 20), `the witnesses were asked ${asked} times for 20 sizes, or again with nothing new`)
    t.close()
  },
  sealed_log: async () => {
    const t = await setup({ entries: 0 })
    t.box.list.push({ n: 1 }, { n: 2 })
    await t.w.ask()
    add(t.box.list, 3)
    await t.w.ask()
    check(sizeOf(t.w) === 4, `a log with a sealed leaf is witnessed at ${sizeOf(t.w)} leaves`)
    t.close()
  },
  quorum: async () => {
    const t = await setup()
    t.stubs[1].mode = 'down'
    t.stubs[2].mode = 'hang'
    const started = Date.now()
    await t.w.ask()
    check(t.w.witnessed() === null, 'one cosignature of three passed for a quorum of two')
    check(Date.now() - started < 8000, 'a witness that never answers held the round')
    check(t.lines.some(l => /w1.*500/.test(l)) && t.lines.some(l => /w2/.test(l)), `the failures are not logged: ${t.lines}`)
    t.stubs[1].mode = 'ok'
    await t.w.ask()
    check(sizeOf(t.w) === 3 && signers(t.w, t.policy) === 2 && t.stubs[0].asked.length === 1, 'a witness that came back did not complete the quorum')
    // The last quorum stays while a newer size waits for its own.
    t.stubs[1].mode = 'down'
    add(t.box.list, 1)
    await t.w.ask()
    check(sizeOf(t.w) === 3, 'the witnessed checkpoint was lost while a newer one waited')
    t.close()
  },
  bad_answers: async () => {
    let earlier
    for (const [what, mode, time = 0n] of [
      ['an unknown key', line => line.replace('w0.example', 'x.example')],
      ['a flipped byte', line => { const [d, n, s] = line.trim().split(' '); const b = Buffer.from(s, 'base64'); b[40] ^= 1; return `${d} ${n} ${b.toString('base64')}\n` }],
      ['a changed time', line => { const [d, n, s] = line.trim().split(' '); const b = Buffer.from(s, 'base64'); b[11] ^= 1; return `${d} ${n} ${b.toString('base64')}\n` }],
      ['nothing', () => ''], ['junk', () => '<html>'], ['a huge body', line => line + '— x.example AAAAAAAA\n'.repeat(4000)],
      ['another checkpoint\'s cosignature', () => earlier], ['a time far ahead', null, 2n ** 63n], ['a time a day ahead', null, 86_400n],
    ]) {
      const t = await setup({ n: 1, quorum: 1 })
      if (/another checkpoint/.test(what)) { await t.w.ask(); earlier = parseNote(t.w.witnessed()).signatures[1].line; add(t.box.list, 1) }
      const before = sizeOf(t.w)
      t.stubs[0].mode = mode ?? 'ok'
      t.stubs[0].time = time
      await t.w.ask()
      check(sizeOf(t.w) === before && t.lines.some(l => /✗ witness w0/.test(l)), `${what} was kept as a cosignature`)
      // The witness has signed by now, so the next round starts from its size, not ours.
      t.stubs[0].mode = 'ok'
      t.stubs[0].time = 0n
      await t.w.ask()
      check(sizeOf(t.w) === t.box.list.length, `after ${what} the log never recovered: ${t.lines.at(-1)}`)
      t.close()
    }
  },
  bad_protocol: async () => {
    for (const [mode, asked, want] of [['stale', 2, /answered 409/], ['sizeless', 1, /without its size/], ['moved', 1, /redirect/]]) {
      const t = await setup({ n: 1, quorum: 1 })
      t.stubs[0].mode = mode
      await Promise.race([t.w.ask(), sleep(3000)])
      check(t.stubs[0].asked.length === asked && t.w.witnessed() === null && want.test(t.lines.join()), `a witness that is ${mode} was asked ${t.stubs[0].asked.length} times: ${t.lines}`)
      t.close()
    }
  },
  dropped_witness: async () => {
    const t = await setup({ n: 3, quorum: 2 })
    t.stubs[1].mode = t.stubs[2].mode = 'down'
    await t.w.ask()
    const { witnesses, ...rest } = readWitnessConfig(join(TMP, `config-${t.name}`))
    t.stubs[1].mode = 'ok'
    const w = openWitnessing({ config: { ...rest, witnesses: witnesses.slice(1) }, key, list: () => t.box.list, file: jsonFile(t.name), log: () => {}, timeout: 400 })
    await w.ask()
    check(w.witnessed() === null, 'a witness dropped from the file still counted toward the quorum')
    t.close()
  },
  unsaved: async () => {
    // Nothing is sent that a restart would forget, and a failed round does not end the schedule.
    const t = await setup({ n: 1, quorum: 1 })
    const file = jsonFile(t.name)
    let full = true
    const w = openWitnessing({ config: { ...readWitnessConfig(join(TMP, `config-${t.name}`)), every_s: 1 }, key, list: () => t.box.list, file: { load: file.load, save: v => { if (full) throw new Error('disk full'); file.save(v) } }, log: (...a) => t.lines.push(a.join(' ')) })
    w.start()
    const failures = () => t.lines.filter(l => /disk full/.test(l)).length
    await until(() => failures() >= 2)
    check(!t.stubs[0].asked.length && failures() >= 2, `with nothing saved the witness was asked ${t.stubs[0].asked.length} times: ${t.lines}`)
    full = false
    await until(() => sizeOf(w) === 3)
    check(sizeOf(w) === 3, 'the schedule did not recover')
    t.close()
  },
  other_world: async () => {
    // The real server: only the world whose data the file names may sign as its log.
    const w = await stubWitness('w0.example', key.vkey)
    const origin = `witness-check-${process.pid}.example/log`
    const start = async (data, named) => {
      mkdirSync(join(TMP, data), { recursive: true })
      const disclosures = []
      add(disclosures, 2)
      writeFileSync(join(TMP, data, 'alice-state.json'), JSON.stringify({ disclosures }))
      const config = json('world.json', { origin, data_dir: join(TMP, named), every_s: 1, quorum: 1, witnesses: [{ vkey: w.vkey, url: w.url }] })
      const child = spawn(process.execPath, ['alice.mjs'], { cwd: HERE, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, AAUTH_RESOURCE: 'https://alice.aauth.test', AAUTH_PS: 'https://ps.aauth.test', STORE_URL: '', AAUTH_RESOURCE_PORT: String(await freePort()), AAUTH_DATA_DIR: join(TMP, data), ALICE_WITNESSES: config } })
      let out = ''
      const before = w.asked.length
      for (const s of [child.stdout, child.stderr]) s.on('data', d => { out += d })
      for (let i = 0; i < 100 && !/up: resource/.test(out) && child.exitCode === null; i++) await sleep(100)
      await until(() => w.asked.length > before || /not witnessing|no longer extends/.test(out))
      await sleep(1500)
      child.kill()
      return out
    }
    const files = () => readdirSync(new URL('./.keys/', import.meta.url)).filter(f => f.startsWith(witnessedLogName('alice', origin)))
    try {
      const copy = await start('copy', 'real')
      check(/not witnessing/.test(copy) && !w.asked.length && !files().length, `a second world signed as the log in another directory: ${copy}`)
      const mine = await start('real', 'real')
      check(/witnessing the disclosure log as witness-check/.test(mine) && w.asked.length, `the log's own server asked no witness: ${mine}`)
      // Its whole data directory swapped for another version of the log, as from a backup.
      const asked = w.asked.length
      rmSync(join(TMP, 'real'), { recursive: true })
      const restored = await start('real', 'real')
      check(/no longer extends the 2 leaves/.test(restored) && w.asked.length === asked, `a restored data directory was signed as the same log: ${restored}`)
    } finally {
      for (const f of files()) rmSync(new URL(`./.keys/${f}`, import.meta.url))
      w.close()
    }
  },
  second_key: async () => {
    // A witness may also sign with a key of a type not configured here, under the same name.
    const t = await setup({ n: 1, quorum: 1 })
    t.stubs[0].mode = line => `— w0.example ${Buffer.alloc(2432, 7).toString('base64')}\n${line}`
    await t.w.ask()
    check(sizeOf(t.w) === 3 && parseNote(t.w.witnessed()).signatures.length === 2, `a second cosignature line spoiled the first, or was kept: ${t.lines}`)
    t.close()
  },
  restart: async () => {
    const t = await setup()
    await t.w.ask()
    const again = t.open()
    check(sizeOf(again) === 3, 'the witnessed checkpoint did not survive a restart')
    await again.ask()
    check(t.stubs[0].asked.length === 1, 'a restart asked again for the same size')
    // Stale state: the witnesses have moved on from what the file says.
    const file = jsonFile(t.name)
    const stale = file.load()
    add(t.box.list, 2)
    await again.ask()
    file.save(stale)
    add(t.box.list, 1)
    const late = t.open()
    await late.ask()
    check(sizeOf(late) === 6 && signers(late, t.policy) === 3, `with stale sizes the log is witnessed at ${sizeOf(late)}: ${t.lines}`)
    t.close()
  },
  restored_log: async () => {
    const t = await setup({ entries: 5 })
    const old = structuredClone(t.box.list.slice(0, 3))
    await t.w.ask()
    const asked = t.stubs[0].asked.length
    // With its witness state intact the server signs nothing for the fork.
    t.box.list = old
    await t.w.ask()
    add(old, 4)
    await t.w.ask()
    check(t.stubs[0].asked.length === asked && t.lines.filter(l => /no longer extends the 5 leaves/.test(l)).length === 2, `a restored log was sent out: ${t.lines}`)
    // With that state gone too, the witnesses refuse it.
    jsonFile(t.name).save({})
    const blank = t.open()
    await blank.ask()
    check(blank.witnessed() === null && t.lines.filter(l => /refused the proof from 5 to 7 leaves/.test(l)).length === 3, `the witnesses did not refuse a restored log: ${t.lines}`)
    const refusedAt = t.stubs[0].asked.length
    add(old, 1)
    await blank.ask()
    check(t.stubs[0].asked.length === refusedAt, 'a witness that refused the log was asked again')
    t.box.list = structuredClone(old.slice(0, 4))
    jsonFile(t.name).save({})
    const short = t.open()
    await short.ask()
    check(t.lines.some(l => /has signed 5 leaves and the log now has 4/.test(l)), `a shorter log is not explained: ${t.lines.at(-1)}`)
    const told = t.stubs[0].asked.length
    add(t.box.list, 1)
    await short.ask()
    check(t.stubs[0].asked.length === told, 'a fork went on growing toward the witnesses')
    t.close()
  },
  broken_log: async () => {
    const t = await setup()
    t.box.list[1].i = 'edited'
    await t.w.ask()
    check(!t.stubs[0].asked.length && t.lines.some(l => /does not verify/.test(l)), 'a broken log was sent to the witnesses')
    t.close()
  },
  verify: async () => {
    const t = await setup({ entries: 4 })
    const list = t.box.list
    const body = await signed(list)
    const receipt = { log: 'disclosures', index: 3, ...receiptTree(list, 3, body), checkpoint: body.checkpoint }
    add(list, 2)
    await t.w.ask()
    const run = async (given, note, policy, on) => (await verifyWitnessed(given, note, policy, await claims(on), proofs(on), jwks, ISS)).problems
    check(!(await run([receipt, body.checkpoint], t.w.witnessed(), t.policy, list)).length, 'a witnessed receipt does not verify')
    const bad = async (want, what, ...args) => { const p = await run(...args); check(p.some(x => want.test(x)), `${what}: ${p.join('; ') || 'accepted'}`) }
    const lines = t.w.witnessed().split('\n')
    await bad(/1 of your 3 witnesses, fewer than the 2/, 'one signature short of the quorum', [receipt], `${lines.slice(0, 6).join('\n')}\n`, t.policy, list)
    await bad(/does not verify/, 'another log\'s key', [receipt], t.w.witnessed(), { ...t.policy, log: noteKey(ORIGIN, await newKey('x')) }, list)
    const ours = parseNote(t.w.witnessed()).signatures[0].line
    const forgedLine = signCheckpoint(key, 5, 'A'.repeat(43)).split('\n\n')[1]
    await bad(/signature by log.example\/parley does not verify/, 'the log\'s signature over another checkpoint', [receipt], t.w.witnessed().replace(ours, forgedLine), t.policy, list)
    await bad(/does not verify/, 'a changed size', [receipt], t.w.witnessed().replace('\n6\n', '\n5\n'), t.policy, list)
    // A note cosigned for another log, with a line by the pinned log key added.
    const elsewhere = noteKey('other.example/log', await newKey('o'))
    const others = await stubWitness('w0.example', elsewhere.vkey)
    const st = { save: () => {}, load: () => ({}) }
    const ow = openWitnessing({ config: { quorum: 1, witnesses: [{ ...parseVkey(others.vkey, WITNESS_KEY), url: `${others.url}/add-checkpoint` }] }, key: elsewhere, list: () => list, file: st, log: () => {} })
    await ow.ask()
    others.close()
    const text = parseNote(ow.witnessed()).text
    const pinned = signCheckpoint(key, 6, 'A'.repeat(43)).split('\n\n')[1].split(' ')
    const sig = Buffer.concat([Buffer.from(key.id, 'hex'), sign(null, Buffer.from(text), key.privateKey)]).toString('base64')
    await bad(/not signed by/, 'a note about another log', [receipt], `${ow.witnessed()}${pinned[0]} ${pinned[1]} ${sig}\n`, { ...t.policy, quorum: 1, witnesses: [parseVkey(others.vkey, WITNESS_KEY)] }, list)
    // A cosignature dated ahead counts for nothing, rather than spoiling the others.
    const late = await setup({ entries: 0 })
    late.box.list = list
    late.stubs[2].time = 10n
    await late.w.ask()
    const now = Date.now
    Date.now = () => now() - 3_595_000
    try {
      const r = await verifyWitnessed([receipt], late.w.witnessed(), late.policy, await claims(list), proofs(list), jwks, ISS)
      check(!r.problems.length && r.signers.length === 2, `a cosignature dated ahead: ${r.signers.length} signers, ${r.problems}`)
    } finally { Date.now = now }
    late.close()
    await bad(/does not verify/, 'not a note', [receipt], '{"error":"x"}', t.policy, list)
    add(list, 1)
    await bad(/not witnessed yet/, 'a receipt newer than the witnessed checkpoint', [(await signed(list)).checkpoint], t.w.witnessed(), t.policy, list)
    // Split view: the caller's version forks from the one the witnesses signed.
    const shown = structuredClone(list.slice(0, 2))
    add(shown, 2)
    const forked = await signed(shown)
    const theirs = { log: 'disclosures', index: 3, ...receiptTree(shown, 3, forked), checkpoint: forked.checkpoint }
    add(shown, 3)
    await bad(/does not extend the one its witnesses signed/, 'a current tree forked after the receipt', [(await signed(structuredClone(list.slice(0, 2)))).checkpoint], t.w.witnessed(), t.policy, shown)
    await bad(/another version/, 'a receipt from another version of the log', [theirs], t.w.witnessed(), t.policy, shown)
    await bad(/another version/, 'a receipt from another version, checked on the witnessed one', [theirs], t.w.witnessed(), t.policy, list)
    await bad(/cut short/, 'a log now shorter than the witnessed one', [theirs], t.w.witnessed(), t.policy, shown.slice(0, 4))
    t.close()
  },
  lost_key: async () => {
    const t = await setup()
    await t.w.ask()
    const w = openWitnessing({ config: readWitnessConfig(join(TMP, `config-${t.name}`)), key: noteKey(ORIGIN, await newKey('n')), list: () => t.box.list, file: jsonFile(t.name), log: (...a) => t.lines.push(a.join(' ')) })
    add(t.box.list, 1)
    await w.ask()
    check(sizeOf(w) === 3 && t.stubs[0].asked.length === 1 && t.lines.some(l => /that key is gone/.test(l)), `a lost key dropped what it had signed, or was replaced unseen: ${t.lines}`)
    t.close()
  },
  clock_set_back: async () => {
    const t = await setup({ n: 1, quorum: 1 })
    const w = openWitnessing({ config: { ...readWitnessConfig(join(TMP, `config-${t.name}`)), every_s: 2 }, key, list: () => t.box.list, file: jsonFile(t.name), log: () => {} })
    const now = Date.now
    Date.now = () => now() + 3_600_000
    w.start()
    Date.now = now
    await until(() => sizeOf(w) === 3)
    check(sizeOf(w) === 3, 'a clock set back stopped the rounds')
    t.close()
  },
  schedule: async () => {
    const t = await setup({ n: 1, quorum: 1 })
    const config = { ...readWitnessConfig(join(TMP, `config-${t.name}`)), every_s: 2 }
    const w = openWitnessing({ config, key, list: () => t.box.list, file: jsonFile(t.name), log: () => {} })
    const asked = []
    t.stubs[0].mode = line => { asked.push(Date.now() % 2000); return line }
    await sleep(3000 - Date.now() % 2000)
    w.start()
    check(!t.stubs[0].asked.length, 'starting asked at once')
    await until(() => sizeOf(w) === 3)
    check(sizeOf(w) === 3, 'the first round never ran')
    const ms = signatureBy(parseNote(w.witnessed()), t.policy.witnesses[0]).time
    add(t.box.list, 1)
    await until(() => sizeOf(w) === 4)
    check(asked.every(ms => ms < 900), `rounds ran ${asked} ms past a multiple of every_s, not on it`)
    check(sizeOf(w) === 4 && signatureBy(parseNote(w.witnessed()), t.policy.witnesses[0]).time > ms, 'the second round never ran')
    t.close()
  },
  // The real thing, when installed: go install filippo.io/torchwood/cmd/{litewitness,witnessctl}@v0.10.0
  litewitness: async () => {
    const found = ['litewitness', 'witnessctl'].every(b => spawnSync('which', [b]).status === 0)
    if (!found) { real.skipped = true; return }
    const dir = mkdtempSync('/tmp/lw-')
    const children = []
    try {
      const port = await freePort()
      const sock = join(dir, 'agent.sock')
      children.push(spawn('ssh-agent', ['-D', '-a', sock], { stdio: 'ignore' }))
      for (let i = 0; i < 50 && !existsSync(sock); i++) await sleep(100)
      execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', join(dir, 'key')])
      execFileSync('ssh-add', ['-q', join(dir, 'key')], { env: { ...process.env, SSH_AUTH_SOCK: sock }, stdio: 'ignore' })
      const raw = Buffer.from(readFileSync(join(dir, 'key.pub'), 'utf8').split(' ')[1], 'base64').subarray(-32)
      const fingerprint = execFileSync('ssh-keygen', ['-lf', join(dir, 'key.pub')], { encoding: 'utf8' }).split(' ')[1]
      const db = join(dir, 'w.db')
      execFileSync('witnessctl', ['add-log', '-db', db, '-origin', ORIGIN])
      execFileSync('witnessctl', ['add-key', '-db', db, '-origin', ORIGIN, '-key', key.vkey])
      const out = []
      const child = spawn('litewitness', ['-db', db, '-name', 'lite.example', '-key', fingerprint, '-ssh-agent', sock, '-listen', `127.0.0.1:${port}`], { stdio: ['ignore', 'pipe', 'pipe'] })
      child.stdout.on('data', d => out.push(d))
      child.stderr.on('data', d => out.push(d))
      children.push(child)
      const url = `http://127.0.0.1:${port}`
      for (let i = 0; i < 50 && !await fetch(url).then(() => true, () => false); i++) await sleep(100)
      const config = readWitnessConfig(json('lite', { origin: ORIGIN, data_dir: TMP, quorum: 1, witnesses: [{ vkey: vkeyOf('lite.example', raw), url }] }))
      const list = []
      const lines = []
      const file = jsonFile('lite-state.json')
      const open = () => openWitnessing({ config, key, list: () => box.list, file, log: (...a) => lines.push(a.join(' ')) })
      const box = { list }
      let w = open()
      for (let n = 1; n <= 20; n++) {
        add(list, n % 3 + 1)
        await w.ask()
        check(sizeOf(w) === list.length, `litewitness did not cosign ${list.length} leaves: ${lines.at(-1)} ${Buffer.concat(out).toString().slice(-500)}`)
      }
      file.save({})
      w = open()
      await w.ask()
      check(sizeOf(w) === list.length, `litewitness did not cosign after the state was lost: ${lines.at(-1)}`)
      box.list = structuredClone(list.slice(0, 10))
      file.save({})
      w = open()
      await w.ask()
      check(w.witnessed() === null && /has signed \d+ leaves and the log now has 10/.test(lines.at(-1)), `litewitness took a log cut short: ${lines.at(-1)}`)
      add(box.list, 60)
      file.save({})
      w = open()
      await w.ask()
      check(w.witnessed() === null && /refused the proof/.test(lines.at(-1)), `litewitness took a fork: ${lines.at(-1)}`)
    } finally {
      for (const c of children) c.kill()
      rmSync(dir, { recursive: true, force: true })
    }
  },
}

let failed = 0
try {
  for (const [name, run] of Object.entries(cases)) {
    try { await run(); console.log(`${name === 'litewitness' && real.skipped ? '- skipped, not installed:' : '✓'} ${name}`) } catch (err) { failed++; console.log(`✗ ${name}: ${err.message}`) }
  }
} finally {
  rmSync(TMP, { recursive: true, force: true })
}
const total = Object.keys(cases).length - (real.skipped ? 1 : 0)
console.log(failed ? `${failed} of ${total} failed` : `all ${total} passed${real.skipped ? ', 1 skipped' : ''}`)
process.exit(failed ? 1 : 0)
