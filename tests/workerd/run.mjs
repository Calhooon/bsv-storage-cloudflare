// The paid routes' store on workerd's D1 and KV, fully local (Miniflare;
// Miniflare is disposed on every exit path, nothing is deployed).
//
//   node run.mjs store    the store (kit/, src/claims.rs mounted as it is):
//     1. the middleware's conformance kit against the store as the Worker
//        wires it, at the kit's defaults and at raised bounds (sizes 2 to 64,
//        a hold of 128 passes);
//     2. the release path's four mixes;
//     3. the middleware's answers to a refused claim (the gate's 409 and 400);
//     4. both directions against the key-value store's own claim
//        (`KvPrefixStore`, the store a build keeping its prefixes in the
//        key-value namespace runs): a prefix it used is refused here, and a
//        prefix used here is refused by it; a release on either side serves
//        the released transaction once, on either side, and no other;
//     5. a carried release frees only its own claim: a released record met at
//        once by its transaction and by others, 240 rounds.
//   node run.mjs worker   the storage Worker itself (../../build/worker,
//     built from this tree) beside a build of v0.3.0 (OLD_BUILD, a
//     build/worker directory), sharing one key-value namespace, with
//     wallet/ standing in for the wallet storage server and the exchange
//     rate; ../parity's `race` client drives them (RACE_BIN):
//     6. one payment in N simultaneous requests to /upload (N = 2, 4, 16):
//        one service, every other the signed 409, or the signed 503 naming
//        the payment while it is not yet credited; two transactions under one
//        prefix at once: one service, the other the signed 400;
//     7. both directions between the two builds; a wallet error, on this
//        build (the claim kept), on the old build then this one, and on this
//        build then the old one then this one; a wallet rejection; every answer
//        with its signature's verdict;
//     8. /renew, paid, with the stand-in holding an advert: one renewal and
//        its grant row (route, uhrpUrl, minutes, the new expiry, satoshis,
//        payer, state granted); the same payment again: the signed 409 and
//        the expiry unchanged; another transaction under the prefix: the
//        signed 400; one payment in N simultaneous requests (N = 2, 4, 16):
//        one renewal; each /upload grant's expiry is the custom-time the
//        client was served (the expiry the advert carries);
//     9. the Worker without its CLAIMS binding, and with the binding and no
//        tables: /upload and /renew answer the signed 503
//        ERR_PAYMENT_UNAVAILABLE before any price, with a payment and
//        without one, nothing served, the wallet not asked;
//     10. a carried release frees only its own claim: a prefix the old
//        build released, paid here at once by its transaction and by others,
//        72 rounds: that transaction served at most once, no other.
//     8b. /renew's outcomes (the stand-in told to answer otherwise, its
//        knobs): an advert whose stored object is missing or of another
//        size is a free 404 ERR_FILE_NOT_FOUND, nothing claimed; served
//        with the overlay admitting (overlayAdmitted true, the stored
//        object's etag and upload time unchanged), refusing (false, never
//        submitted again) and faulting (false, the queue's re-submit
//        delivered four times); not made at createAction after the one more
//        try, at the signature (the action released) and at processAction
//        (refused by name with no record, failed): the signed 500
//        ERR_RENEWAL_NOT_MADE, the grant paid; served when processAction
//        refuses a transaction it already processed and its record reads a
//        take; no word (the answer lost, the transaction untaken): the
//        signed 502 ERR_RENEWAL_UNCONFIRMED, the grant paid; two payers of
//        one file at once, in the order the stand-in enforces: both served,
//        two extensions; each grant and renewals row read against what the
//        client was served;
//     11. the hourly pass (the scheduled handler, fired by hand): the race's
//        waiting rows, each ending of each kind, the cap of 20 fewest runs
//        first and then oldest, a run with the overlay down and the next
//        one, a served row's grant left paid set granted, rows of other
//        kinds left alone, no stored object touched;
//     12. a paid upload's advert (its object put in the bucket, its
//        object-create event on the queue): advertised, the advert's row
//        and the upload's naming the payment; the wallet failing on all
//        four deliveries: the upload's row owed, naming the payment, its
//        object and the reason; the pass's next event with the wallet still
//        failing, and advertised once it answers; an object no longer
//        stored, a term that ended and the 72nd run: stopped, listed.
//     13. paid requests through the routes (the `race` client, `paid`): a
//        paid /upload has its row, awaiting its file and naming the payment,
//        when it is answered; for one day, its object put and its event never
//        delivered: the pass an hour after the payment finds the object and
//        it is advertised inside its term; its object put hours after the
//        payment: found by the next run; its object not put: awaiting_file
//        until its deadline, then no_file, and advertised when it is put and
//        its event comes after all; a Worker whose CLAIMS has no
//        renewals table, and one with no PUBLIC_URL_BASE: the 503 before any
//        price; a file over the largest: a free 400; a payment the wallet
//        does not credit, each of its answers: the 503 naming it with the
//        wallet's sentence, its record unconfirmed, served once when
//        presented again; a /renew of an advert long past its term: the 402 and the
//        200 name an expiry that is the minutes paid for from now, and of an
//        advert in its term, those minutes from its expiry; an unconfirmed
//        payment presented again on every path that cannot serve it: the
//        same 503, and its record not readable: the 503 to send it again; a
//        paid /renew before its transaction is made: its row beside its
//        grant, on DEPLOYMENT.md's list; the grant written and its answer an
//        error: renewed once; a request ended while the wallet
//        holds its answer: its payment recorded, and served once when
//        presented again; one ended before its payment was recorded: recorded
//        when presented again, and served once; a payment whose record, or whose grant, cannot be
//        written; a Worker with a wallet URL, an overlay URL or a price it
//        cannot serve with.
//     14. an advert no broadcaster took, from the queue and from
//        /advertise: nothing reads advertised, and the hourly pass asks the
//        wallet before it submits the advert; one event delivered twice at
//        once: one advert; another file under an upload's object: no renewal
//        priced, no advert made, its row listed.
//   node run.mjs uploads  12 to 14 alone (the Worker, the stand-in, RACE_BIN).
//
// Build first (worker-build 0.8.4, --release): kit/, wallet/ and the
// repository root. Then `npm ci && node run.mjs store` (or `worker`).
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { readFileSync, readdirSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { spawn } from 'node:child_process'
import assert from 'node:assert/strict'

const { Miniflare, Log, LogLevel } = await import(process.env.MINIFLARE_MODULE ?? 'miniflare')

const here = dirname(fileURLToPath(import.meta.url))
const stage = process.argv[2] ?? 'store'
const ns = `run-${Date.now()}-${randomBytes(4).toString('hex')}`
const hex64 = () => randomBytes(32).toString('hex')
const modulesRules = [
  { type: 'ESModule', include: ['**/*.js', '**/*.mjs'] },
  { type: 'CompiledWasm', include: ['**/*.wasm'] },
]

/// The migrations' statements, in order, for a fresh local D1.
const migrationsDir = resolve(here, '../../migrations')
const migration = readdirSync(migrationsDir)
  .filter(f => f.endsWith('.sql'))
  .sort()
  .flatMap(f => readFileSync(resolve(migrationsDir, f), 'utf8')
    .split('\n')
    .filter(l => !l.startsWith('--'))
    .join('\n')
    .split(';')
    .map(s => s.trim())
    .filter(Boolean))

async function migrate(db, statements = migration) {
  for (const statement of statements) await db.prepare(statement).run()
}

const lines = []
const t0 = Date.now()
const log = line => {
  const at = `${((Date.now() - t0) / 1000).toFixed(1)}s`
  lines.push(line)
  console.log(`[${at}] ${line}`)
}

async function storeStage() {
  const mf = new Miniflare({
    modules: true,
    scriptPath: resolve(here, 'kit/build/worker/shim.mjs'),
    modulesRules,
    compatibilityDate: '2024-01-01',
    d1Databases: ['CLAIMS', 'BROKEN'],
    kvNamespaces: ['AUTH_SESSIONS'],
  })
  try {
    await migrate(await mf.getD1Database('CLAIMS'))
    const call = async (method, path) => {
      const response = await mf.dispatchFetch(`http://kit.local${path}`, { method })
      const text = await response.text()
      assert.equal(response.status, 200, `${path}: ${text}`)
      return JSON.parse(text)
    }
    const q = o => new URLSearchParams(o).toString()

    // 1. The kit, at the defaults and raised.
    for (const [raised, sizes] of [['0', 32], ['1', 63]]) {
      const kit = await call('GET', `/kit?${q({ ns: `${ns}-kit${raised}`, raised })}`)
      assert.equal(kit.prefix.pass, true, JSON.stringify(kit.prefix))
      assert.deepEqual(kit.prefix.skipped, [])
      assert.equal(kit.prefix.checked.length, 6 * sizes + 2)
      const max = Math.max(...kit.prefix.checked.map(([, n]) => n))
      log(`kit (${raised === '1' ? 'raised: sizes 2..64, hold 128' : 'defaults: sizes 2..33, hold 64'}) on workerd's D1 and KV: ${kit.prefix.checked.length} laws pass, largest N ${max}`)
    }

    // 2. The release path.
    const path = await call('GET', `/release-path?${q({ ns: `${ns}-rp` })}`)
    assert.equal(path.pass, true, JSON.stringify(path.failures))
    log(`release path on workerd: (a) ${path.runs[0]} runs, (b) ${path.runs[1]}, (c) ${path.runs[2]}, (d) ${path.runs[3]}: every one as the contract states`)

    // 3. The middleware's answers to a refused claim.
    const claim = (prefix, txid) => call('POST', `/claim?${q({ prefix, txid })}`)
    const kvClaim = (prefix, txid) => call('POST', `/kv-claim?${q({ prefix, txid })}`)
    const state = prefix => call('GET', `/state?${q({ prefix })}`)
    {
      const p = `${ns}/answers`
      const [a, b] = [hex64(), hex64()]
      assert.deepEqual(await claim(p, a), { word: 'Won', refusal: null })
      const same = await claim(p, a)
      assert.equal(same.word, 'SameTransaction')
      assert.equal(same.refusal.status, 409)
      assert.equal(same.refusal.body.code, 'ERR_PAYMENT_REPLAYED')
      const other = await claim(p, b)
      assert.equal(other.word, 'OtherTransaction')
      assert.equal(other.refusal.status, 400)
      assert.equal(other.refusal.body.code, 'ERR_PAYMENT_INVALID')
      for (const r of [same.refusal, other.refusal]) assert.ok(!JSON.stringify(r.body).includes(a) && !JSON.stringify(r.body).includes(b))
      log(`the gate's answers: won; the same transaction 409 ${same.refusal.body.code}; another 400 ${other.refusal.body.code}; no txid in either body`)
    }

    // 4. Both directions against the key-value store's own claim.
    {
      // A prefix the key-value store bound (served there) stays refused here.
      const p = `${ns}/kv-first`
      const [a, b] = [hex64(), hex64()]
      assert.equal((await kvClaim(p, a)).word, 'Won')
      assert.equal((await claim(p, a)).refusal.status, 409)
      assert.equal((await claim(p, b)).refusal.status, 400)
      // Released there after a wallet error: the same transaction re-takes
      // here, and no other.
      const r = `${ns}/kv-released`
      assert.equal((await kvClaim(r, a)).word, 'Won')
      await call('POST', `/kv-release?${q({ prefix: r, txid: a })}`)
      assert.equal((await state(r)).kv, `released:${a}`)
      assert.equal((await claim(r, b)).refusal.status, 400)
      assert.deepEqual((await state(r)).d1, { txid: a, released: true })
      assert.equal((await claim(r, a)).word, 'Won')
      assert.equal((await claim(r, a)).refusal.status, 409)
      assert.equal((await claim(r, b)).refusal.status, 400)
      const r2 = `${ns}/kv-released-2`
      assert.equal((await kvClaim(r2, a)).word, 'Won')
      await call('POST', `/kv-release?${q({ prefix: r2, txid: a })}`)
      assert.equal((await claim(r2, a)).word, 'Won')
      assert.equal((await claim(r2, b)).refusal.status, 400)
      // A prefix consumed before records were bound (`1`).
      const u = `${ns}/kv-unbound`
      await call('POST', `/kv-put?${q({ prefix: u, value: '1' })}`)
      assert.equal((await claim(u, a)).word, 'Unknown')
      log('a prefix the key-value store used: its transaction 409, another 400; released there: another 400, then its transaction re-takes once (then 409); a "1" record: 409')

      // A prefix bound here is refused by the key-value store's claim.
      const n = `${ns}/d1-first`
      assert.equal((await claim(n, a)).word, 'Won')
      const st = await state(n)
      assert.equal(st.kv, a)
      assert.equal(st.marked, true)
      assert.deepEqual(st.d1, { txid: a, released: false })
      assert.equal((await kvClaim(n, a)).word, 'SameTransaction')
      assert.equal((await kvClaim(n, b)).word, 'OtherTransaction')
      // Released here: the record is the key-value store's
      // own release; that store serves the transaction once and no other,
      // and this store then refuses the prefix.
      assert.equal((await call('POST', `/release?${q({ prefix: n, txid: a })}`)).ok, true)
      const rel = await state(n)
      assert.deepEqual([rel.kv, rel.marked, rel.d1], [`released:${a}`, false, { txid: a, released: true }])
      assert.equal((await kvClaim(n, b)).word, 'OtherTransaction')
      assert.equal((await kvClaim(n, a)).word, 'Won')
      assert.equal((await kvClaim(n, a)).word, 'SameTransaction')
      assert.equal((await claim(n, a)).refusal.status, 409)
      assert.equal((await claim(n, b)).refusal.status, 400)
      assert.deepEqual((await state(n)).d1, { txid: a, released: false })
      // Released here and retried here: served once.
      const h = `${ns}/d1-retry`
      assert.equal((await claim(h, a)).word, 'Won')
      assert.equal((await call('POST', `/release?${q({ prefix: h, txid: a })}`)).ok, true)
      assert.equal((await claim(h, b)).refusal.status, 400)
      assert.equal((await claim(h, a)).word, 'Won')
      assert.equal((await claim(h, a)).refusal.status, 409)
      log(`a prefix used here: the key-value record is the txid, marked (${st.kv === a && st.marked}); the key-value store answers its transaction SameTransaction and another OtherTransaction; released here: the record reads released:<txid>, the key-value store serves that transaction once and no other, and this store then refuses it (409, another 400); released and retried here: served once`)

      // N simultaneous claims of one prefix: one winner each way.
      for (const k of [2, 8, 32]) {
        const one = `${ns}/n/${k}`
        const t = hex64()
        const words = (await Promise.all(Array.from({ length: k }, () => claim(one, t)))).map(x => x.word)
        assert.equal(words.filter(w => w === 'Won').length, 1, words.join())
        assert.equal(words.filter(w => w === 'SameTransaction').length, k - 1, words.join())
        const many = `${ns}/m/${k}`
        const ts = Array.from({ length: k }, hex64)
        const ws = (await Promise.all(ts.map(t => claim(many, t)))).map(x => x.word)
        assert.equal(ws.filter(w => w === 'Won').length, 1, ws.join())
        assert.equal(ws.filter(w => w === 'OtherTransaction').length, k - 1, ws.join())
        log(`N=${k} simultaneous requests to the store: one txid 1 Won + ${k - 1} SameTransaction; ${k} txids 1 Won + ${k - 1} OtherTransaction`)
      }
    }

    // 5. A carried release frees only its own claim: a released:<t> record
    // the key-value store left, met at once by t's claims and by other
    // transactions' claims (both orders of starting), then t claimed twice
    // more. t is won at most once in each round, and no other transaction.
    {
      const rounds = 40
      let total = 0, moreThanOnce = 0, othersWon = 0
      for (const [na, nb, othersFirst] of [[1, 1, true], [1, 1, false], [1, 7, true], [1, 7, false], [4, 4, true], [4, 4, false]]) {
        let twice = 0, never = 0
        for (let r = 0; r < rounds; r++) {
          const p = `${ns}/carried/${na}/${nb}/${othersFirst}/${r}`
          const t = hex64()
          const others = Array.from({ length: nb }, hex64)
          await call('POST', `/kv-put?${q({ prefix: p, value: `released:${t}` })}`)
          const mine = Array.from({ length: na }, () => [true, t])
          const theirs = others.map(b => [false, b])
          const order = othersFirst ? [...theirs, ...mine] : [...mine, ...theirs]
          const out = await Promise.all(order.map(([isT, x]) => claim(p, x).then(o => [isT, o.word])))
          let tWon = out.filter(([isT, w]) => isT && w === 'Won').length
          othersWon += out.filter(([isT, w]) => !isT && w === 'Won').length
          for (let i = 0; i < 2; i++) if ((await claim(p, t)).word === 'Won') tWon++
          if (tWon > 1) twice++
          if (tWon === 0) never++
        }
        total += rounds
        moreThanOnce += twice
        log(`a carried release, t x${na} and others x${nb} at once (${othersFirst ? 'others' : 't'} first): ${rounds} rounds; t won more than once in ${twice}; never in ${never}`)
      }
      log(`a carried release: ${total} rounds; t won more than once in ${moreThanOnce}; another transaction won ${othersWon}`)
      assert.equal(moreThanOnce, 0)
      assert.equal(othersWon, 0)
    }
  } finally {
    await mf.dispose()
  }
}

/// The storage Worker and the stand-in, and the Workers `beside` adds.
function storageWorkers(beside) {
  const root = resolve(here, '../..')
  const vars = {
    BSV_NETWORK: 'mainnet',
    WALLET_STORAGE_URL: 'https://wallet.stand-in.test',
    OVERLAY_SUBMIT_URL: 'https://overlay.stand-in.test',
    PUBLIC_URL_BASE: 'https://files.stand-in.test',
    R2_S3_ENDPOINT_HOST: S3_HOST,
    R2_BUCKET: 'uhrp-test',
    PRICE_PER_GB_MO: '0.05',
    MIN_HOSTING_MINUTES: '15',
    // Public test values, not secrets.
    SERVER_PRIVATE_KEY: '0000000000000000000000000000000000000000000000000000000000000001',
    ADMIN_WALLET_PRIVATE_KEY: '0000000000000000000000000000000000000000000000000000000000000003',
    // The `race` client's administrator (its key is 4).
    ADMIN_IDENTITY_KEYS: '02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13',
    R2_ACCESS_KEY_ID: '5'.repeat(32),
    R2_SECRET_ACCESS_KEY: '7'.repeat(64),
  }
  const storage = (name, dir, extra) => ({
    name,
    modules: true,
    scriptPath: resolve(dir, 'shim.mjs'),
    modulesRoot: resolve(dir, '..'),
    modulesRules,
    compatibilityDate: '2024-01-01',
    bindings: vars,
    kvNamespaces: { AUTH_SESSIONS: 'sessions' },
    r2Buckets: { UHRP_FILES: 'files' },
    queueProducers: { POST_UPLOAD_QUEUE: 'uhrp-post-upload' },
    serviceBindings: { OVERLAY: 'wallet' },
    outboundService: 'wallet',
    unsafeDirectSockets: [{ host: '127.0.0.1', port: 0 }],
    ...extra,
  })
  return new Miniflare({
    // The scheduled handler is fired by hand (stage 11).
    unsafeTriggerHandlers: true,
    // The queue's deliveries (each batch's acks) in the log.
    log: new Log(LogLevel.INFO),
    workers: [
      storage('storage', resolve(root, 'build/worker'), {
        d1Databases: { CLAIMS: 'claims' },
        // The consumer of the post-upload queue (wrangler.toml's figures).
        queueConsumers: { 'uhrp-post-upload': { maxBatchSize: 1, maxBatchTimeout: 1, maxRetries: 3 } },
      }),
      ...beside(storage, resolve(root, 'build/worker')),
      {
        name: 'wallet',
        modules: true,
        scriptPath: resolve(here, 'wallet/build/worker/shim.mjs'),
        modulesRoot: resolve(here, 'wallet/build'),
        modulesRules,
        compatibilityDate: '2024-01-01',
        bindings: { WALLET_DELAY_MS: '150' },
        kvNamespaces: { AUTH_SESSIONS: 'wallet-sessions', STAND_IN: 'stand-in' },
        // The bucket the storage Worker reads: the stand-in seeds each
        // advert's object in it.
        r2Buckets: { UHRP_FILES: 'files' },
        unsafeDirectSockets: [{ host: '127.0.0.1', port: 0 }],
      },
    ],
  })
}

/// `CLAIMS` over the same database, failing as `FAIL` says: `commit`, the
/// first transaction that writes a payment's grant is written and its call is
/// an error; `grant`, every such transaction is an error and none is written;
/// `record`, the write of an unconfirmed payment's record is an error; `late`,
/// it begins 3 s after it is asked for; `read`, its read is an error.
const FAULTY_D1 = `export default function (env) {
  let failed = false
  const grants = new WeakSet()
  const refuse = async () => { throw new Error('D1_ERROR: the call failed') }
  return new (class D1Database {
    prepare(sql) {
      if (env.FAIL === 'read' && sql.startsWith('SELECT') && sql.includes("state = 'unconfirmed'")) {
        const unread = { bind: () => unread, first: refuse, all: refuse, run: refuse, raw: refuse }
        return unread
      }
      if (env.FAIL === 'record' && /^INSERT INTO payment_grants .*unixepoch\\(\\), 'unconfirmed'/.test(sql)) {
        const unwritten = { bind: () => unwritten, first: refuse, all: refuse, run: refuse, raw: refuse }
        return unwritten
      }
      const statement = env.INNER.prepare(sql)
      if (env.FAIL === 'late' && /^INSERT INTO payment_grants .*unixepoch\\(\\), 'unconfirmed'/.test(sql)) {
        const late = (bound, how) => async (...args) => { await new Promise(next => setTimeout(next, 3000)); return bound[how](...args) }
        return { bind(...values) { const bound = statement.bind(...values); return { first: late(bound, 'first'), run: late(bound, 'run') } } }
      }
      if (!/^INSERT INTO payment_grants .*'paid'/.test(sql)) return statement
      return { bind(...values) { const grant = statement.bind(...values); grants.add(grant); return grant } }
    }
    async batch(all) {
      if (env.FAIL === 'grant' && all.some(s => grants.has(s))) throw new Error('D1_ERROR: the write failed')
      const results = await env.INNER.batch(all)
      if (env.FAIL === 'commit' && !failed && all.some(s => grants.has(s))) { failed = true; throw new Error('D1_ERROR: the answer was lost') }
      return results
    }
  })()
}`

/// A Worker in front of the storage Worker that ends a paid request while the
/// wallet holds its answer (`/mode?hold=1`, 3 s), or, in front of the one whose
/// record's write is `late`, before its payment is recorded: it answers 1.5 s
/// after it passed the request on, and the runtime then cancels the call it
/// left open, and with it the storage Worker's request.
const CUT = `export default {
  async fetch(request, env) {
    const paid = request.headers.has('x-bsv-payment')
    const answer = env.STORAGE.fetch(request)
    if (!paid) return answer
    answer.catch(() => {})
    await new Promise(next => setTimeout(next, 1500))
    return new Response(null, { status: 504 })
  }
}`
const cut = (name, before) => ({ name, modules: true, script: CUT, compatibilityDate: '2024-01-01', serviceBindings: { STORAGE: before }, unsafeDirectSockets: [{ host: '127.0.0.1', port: 0 }] })

/// The host of an account's S3 endpoint, the account no one's.
const S3_HOST = `${'0a'.repeat(16)}.r2.cloudflarestorage.com`

/// The storage Worker with a CLAIMS database that has no renewals table, one
/// with every table and no PUBLIC_URL_BASE, one with no CLAIMS binding, one for
/// each setting of [UNUSABLE], and five whose CLAIMS fails or is late
/// ([FAULTY_D1]); and [CUT] in front of the storage Worker and of the late one.
const UNUSABLE = {
  'no-wallet': ['WALLET_STORAGE_URL', 'https://<your-wallet>.workers.dev'],
  'no-overlay': ['OVERLAY_SUBMIT_URL', ''],
  'no-price': ['PRICE_PER_GB_MO', '0'],
  'wallet-spaced': ['WALLET_STORAGE_URL', 'https://wallet.stand-in.test '],
  'overlay-spaced': ['OVERLAY_SUBMIT_URL', 'https://overlay.stand-in.test '],
  'overlay-bound-empty': ['OVERLAY_SUBMIT_URL', ''],
  'overlay-bound-placeholder': ['OVERLAY_SUBMIT_URL', 'https://<your-overlay>.workers.dev'],
  'overlay-bound-word': ['OVERLAY_SUBMIT_URL', 'overlay.stand-in.test'],
  'overlay-bound-submit': ['OVERLAY_SUBMIT_URL', 'https://overlay.stand-in.test/submit'],
  'base-word': ['PUBLIC_URL_BASE', 'files.stand-in.test'],
  'base-doubled': ['PUBLIC_URL_BASE', 'https://https://files.stand-in.test'],
  'base-cdn': ['PUBLIC_URL_BASE', 'https://files.stand-in.test/cdn'],
  'base-s3': ['PUBLIC_URL_BASE', `https://${S3_HOST}`],
  'wallet-doubled': ['WALLET_STORAGE_URL', 'https://https://wallet.stand-in.test'],
  'wallet-label': ['WALLET_STORAGE_URL', 'https://wallet-infra'],
  'overlay-bound-backslash': ['OVERLAY_SUBMIT_URL', 'https://overlay.stand-in.test\\'],
  'overlay-bound-upper': ['OVERLAY_SUBMIT_URL', 'https://overlay.stand-in.test/SUBMIT'],
  'overlay-tracked': ['OVERLAY_SUBMIT_URL', 'https://your-worker.your-account.workers.dev:443'],
  'host-scheme': ['R2_S3_ENDPOINT_HOST', `https://${S3_HOST}`],
  'host-slash': ['R2_S3_ENDPOINT_HOST', `${S3_HOST}/`],
  'host-space': ['R2_S3_ENDPOINT_HOST', `${S3_HOST} `],
  'host-custom': ['R2_S3_ENDPOINT_HOST', 'files.stand-in.test'],
  'host-bucket': ['R2_S3_ENDPOINT_HOST', `uhrp-test.${S3_HOST}`],
  'bucket-slash': ['R2_BUCKET', 'uhrp/test'],
  'access-key': ['R2_ACCESS_KEY_ID', 'a-word'],
  'secret-key': ['R2_SECRET_ACCESS_KEY', 'a-word'],
  'minimum-kind': ['MIN_HOSTING_MINUTES', 15],
}
const UNBOUND = ['no-overlay', 'overlay-spaced', 'overlay-tracked']
/// The rows of [UNUSABLE] that /renew does not need.
const UPLOADS_ALONE = ['R2_S3_ENDPOINT_HOST', 'R2_BUCKET', 'R2_ACCESS_KEY_ID', 'R2_SECRET_ACCESS_KEY', 'MIN_HOSTING_MINUTES']
/// Without what the request's authentication reads.
const NO_AUTH = ['no-server-key', 'server-key-word', 'no-sessions']
const FAILS = ['commit', 'grant', 'record', 'late', 'read']
const LACKING = ['no-rows', 'no-base', 'no-binding', ...NO_AUTH, ...Object.keys(UNUSABLE), ...FAILS.map(f => `d1-${f}`), 'cut', 'cut-early'].map(n => `storage-${n}`)
const lacking = (storage, build) => {
  const whole = storage('storage-no-base', build, { d1Databases: { CLAIMS: 'claims' } })
  const { PUBLIC_URL_BASE: _, ...bindings } = whole.bindings
  const { SERVER_PRIVATE_KEY: __, ...keyless } = whole.bindings
  const unread = [
    { ...whole, name: 'storage-no-server-key', bindings: keyless },
    { ...whole, name: 'storage-server-key-word', bindings: { ...whole.bindings, SERVER_PRIVATE_KEY: 'a-word' } },
    { ...whole, name: 'storage-no-sessions', kvNamespaces: {} },
  ]
  const faulty = fail => [
    storage(`storage-d1-${fail}`, build, { wrappedBindings: { CLAIMS: { scriptName: `d1-${fail}`, bindings: { FAIL: fail } } } }),
    { name: `d1-${fail}`, modules: true, script: FAULTY_D1, d1Databases: { INNER: 'claims' } },
  ]
  const unusable = Object.entries(UNUSABLE).map(([name, [setting, value]]) => {
    const worker = storage(`storage-${name}`, build, { d1Databases: { CLAIMS: 'claims' } })
    // Two of the overlay's are of a Worker with no OVERLAY binding.
    if (UNBOUND.includes(name)) worker.serviceBindings = {}
    return { ...worker, bindings: { ...worker.bindings, [setting]: value } }
  })
  return [storage('storage-no-rows', build, { d1Databases: { CLAIMS: 'claims-no-rows' } }), { ...whole, bindings }, storage('storage-no-binding', build, {}), ...unread, ...unusable, ...FAILS.flatMap(faulty), cut('storage-cut', 'storage'), cut('storage-cut-early', 'storage-d1-late')]
}

async function uploadsAlone() {
  assert.ok(process.env.RACE_BIN, 'RACE_BIN')
  const mf = storageWorkers(lacking)
  try {
    await mf.ready
    const db = await mf.getD1Database('CLAIMS', 'storage')
    await migrate(db)
    const urls = {}
    for (const name of ['storage', ...LACKING, 'wallet']) urls[name] = (await mf.unsafeGetDirectURL(name)).toString().replace(/\/$/, '')
    await uploadStage(mf, urls.wallet, db)
    await paidStage(mf, urls, db)
  } finally {
    await mf.dispose()
  }
}

/// The race client, run to its end. Spawned, not run synchronously:
/// Miniflare's loopback (its log, which the queue broker awaits after each
/// batch) is served from this process's event loop while the race runs.
function race(args) {
  return new Promise(done => {
    const child = spawn(process.env.RACE_BIN, args, { stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', d => { stdout += d })
    child.stderr.on('data', d => { stderr += d })
    const limit = setTimeout(() => child.kill('SIGKILL'), 15 * 60 * 1000)
    child.on('close', (status, signal) => { clearTimeout(limit); done({ status, signal, stdout, stderr }) })
  })
}

async function workerStage() {
  const oldBuild = process.env.OLD_BUILD
  assert.ok(oldBuild && process.env.RACE_BIN, 'OLD_BUILD and RACE_BIN')
  const mf = storageWorkers((storage, build) => [
    storage('storage-old', oldBuild, {}),
    storage('storage-no-table', build, { d1Databases: { CLAIMS: 'claims-empty' } }),
    ...lacking(storage, build),
  ])
  try {
    await mf.ready
    await migrate(await mf.getD1Database('CLAIMS', 'storage'))
    const urls = {}
    for (const name of ['storage', 'storage-old', 'storage-no-table', ...LACKING, 'wallet']) urls[name] = (await mf.unsafeGetDirectURL(name)).toString().replace(/\/$/, '')
    const health = await (await fetch(`${urls.storage}/health`)).json()
    log(`the storage Worker under test: ${JSON.stringify(health.build.crates)}`)
    const old = await (await fetch(`${urls['storage-old']}/health`)).json()
    log(`the old build beside it: ${JSON.stringify(old.build.crates)}`)
    const run = await race([urls.storage, urls['storage-old'], urls.wallet, urls['storage-no-binding'], urls['storage-no-table']])
    let renewals = null
    let uploads = null
    let unserved = null
    for (const line of (run.stdout ?? '').split('\n').filter(Boolean)) {
      if (line.startsWith('renew-grants ')) renewals = JSON.parse(line.slice('renew-grants '.length))
      else if (line.startsWith('renew-paid ')) unserved = JSON.parse(line.slice('renew-paid '.length))
      else if (line.startsWith('upload-grants ')) uploads = JSON.parse(line.slice('upload-grants '.length))
      else log(line)
    }
    if (run.status !== 0) throw new Error(`race: exit ${run.status} ${run.signal ?? ''}\n${run.stderr}`)
    const db = await mf.getD1Database('CLAIMS', 'storage')
    const grants = await db.prepare('SELECT route, state, status, satoshis, file_size, minutes, expiry_time IS NOT NULL AS expiry, object_identifier IS NOT NULL AS object, answered_at IS NOT NULL AS answered FROM payment_grants').all()
    const claims = await db.prepare('SELECT COUNT(*) AS n, SUM(released) AS released FROM payment_claims').first()
    log(`CLAIMS after the run: ${claims.n} claims (${claims.released} released); ${grants.results.length} grants: ${JSON.stringify(grants.results.reduce((a, g) => { const k = `${g.route} ${g.state} ${g.status}`; a[k] = (a[k] ?? 0) + 1; return a }, {}))}`)
    for (const g of grants.results) {
      if (g.state === 'granted') {
        assert.ok(g.object && g.expiry && g.answered && g.file_size > 0 && g.minutes > 0 && g.satoshis > 0, JSON.stringify(g))
      } else {
        // A taken payment with no renewal served: `paid`, its answer recorded.
        assert.equal(g.state, 'paid', JSON.stringify(g))
        assert.equal(g.route, '/renew', JSON.stringify(g))
        assert.ok(g.answered && [500, 502].includes(g.status), JSON.stringify(g))
      }
    }
    assert.equal((await db.prepare("SELECT COUNT(*) AS n FROM payment_grants WHERE route = '/renew' AND state = 'refused'").first()).n, 0)
    // Each renewal served: its grant and its renewals row, as the race
    // client saw it served (two payers of one file: two rows, two expiries).
    assert.ok(renewals && renewals.length === 10, 'renew-grants')
    const byUrl = new Map()
    for (const r of renewals) byUrl.set(r.uhrpUrl, [...(byUrl.get(r.uhrpUrl) ?? []), r])
    for (const [url, expected] of byUrl) {
      const rows = (await db.prepare("SELECT g.route, g.uhrp_url, g.minutes, g.expiry_time, g.satoshis, g.identity_key, g.state, g.status, g.file_size, r.outcome, r.advert, r.queue_tries, r.queued_until FROM payment_grants g JOIN renewals r ON r.prefix = g.prefix WHERE g.route = '/renew' AND g.uhrp_url = ? AND g.state = 'granted' ORDER BY g.expiry_time").bind(url).all()).results
      expected.sort((a, b) => a.expiry - b.expiry)
      assert.equal(rows.length, expected.length, JSON.stringify(rows))
      rows.forEach((g, i) => {
        const r = expected[i]
        assert.deepEqual(
          [g.route, g.uhrp_url, g.minutes, g.expiry_time, g.satoshis, g.identity_key, g.state, g.status, g.file_size, g.outcome, g.advert],
          ['/renew', r.uhrpUrl, r.minutes, r.expiry, r.satoshis, r.payer, 'granted', 200, r.fileSize, 'served', r.advert],
        )
        // The overlay's fault: the queue's four deliveries, then the pass's.
        if (r.advert === 'pending') assert.deepEqual([g.queue_tries, g.queued_until], [4, null])
      })
    }
    // Each payment taken with no renewal served: `paid`, and its renewals row.
    assert.ok(unserved && unserved.length === 6, 'renew-paid')
    for (const u of unserved) {
      const row = await db.prepare('SELECT g.state, g.status, g.answered_at IS NOT NULL AS answered, g.expiry_time, r.outcome, r.renewing_txid, r.payment_txid, r.advert, r.new_expiry_time FROM payment_grants g JOIN renewals r ON r.prefix = g.prefix WHERE g.txid = ?').bind(u.paymentTxid).first()
      assert.ok(row, JSON.stringify(u))
      assert.deepEqual(
        [row.state, row.status, row.answered, row.expiry_time, row.outcome, row.payment_txid, row.advert, row.renewing_txid !== null],
        ['paid', u.status, 1, null, u.outcome, u.paymentTxid, null, u.renewing],
        JSON.stringify(u),
      )
      if (u.renewingTxid) assert.deepEqual([row.renewing_txid, row.new_expiry_time], [u.renewingTxid, u.expiry])
    }
    log(`the /renew grants: ${renewals.length} served (granted, status 200, each with its renewals row: served, the overlay's answer ${[...new Set(renewals.map(r => r.advert))].join('/')}); ${unserved.length} taken and not served (paid, status 500/502, the renewals row not_made/no_word with the payment's txid); no /renew grant refused`)
    // Each upload's grant: its expiry is the custom-time signed into the PUT.
    assert.ok(uploads && uploads.length > 0, 'upload-grants')
    for (const u of uploads) {
      const rows = (await db.prepare("SELECT expiry_time FROM payment_grants WHERE route = '/upload' AND object_identifier = ?").bind(u.object).all()).results
      assert.equal(rows.length, 1, JSON.stringify(u))
      assert.equal(rows[0].expiry_time, Date.parse(u.customTime) / 1000, JSON.stringify(u))
    }
    log(`the /upload grants: ${uploads.length} rows, each expiry_time the custom-time the client was served`)
    await passStage(mf, urls, db, unserved)
    await uploadStage(mf, urls.wallet, db)
    await paidStage(mf, urls, db)
    const empty = await mf.getD1Database('CLAIMS', 'storage-no-table')
    const tables = (await empty.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '_cf%' AND name NOT LIKE 'sqlite%'").all()).results
    assert.deepEqual(tables, [])
    log('the build with CLAIMS bound and no tables: its database still holds no table after the run')
  } finally {
    await mf.dispose()
  }
}

/// The storage Worker's scheduled handler, once: its run of `at` (seconds).
async function scheduled(mf, at = Math.floor(Date.now() / 1000)) {
  const storageWorker = await mf.getWorker('storage')
  if (typeof storageWorker.scheduled === 'function') {
    const result = await storageWorker.scheduled({ cron: '0 * * * *', scheduledTime: new Date(at * 1000) })
    assert.equal(result.outcome, 'ok', JSON.stringify(result))
  } else {
    const response = await mf.dispatchFetch(`http://localhost/cdn-cgi/handler/scheduled?cron=0+*+*+*+*&time=${at * 1000}`)
    assert.ok(response.ok, `${response.status} ${await response.text()}`)
  }
}

// 11. The hourly pass (the storage Worker's scheduled handler), fired here
// by hand: the rows the race left (an advert the queue could not get
// admitted, two renewals with no word), then rows written for it: each
// ending of each kind, the cap of 20 fewest runs first and then oldest, a
// run with the overlay down and the next, a served row whose grant reads
// paid, rows of other kinds and rows still on the queue left alone, and no
// stored object touched.
async function passStage(mf, urls, db, unserved) {
  const wallet = urls.wallet
  const runPass = () => scheduled(mf)
  const knob = q => fetch(`${wallet}/knob?${q}`).then(r => r.json())
  const setReq = (txid, status) => fetch(`${wallet}/req?txid=${txid}&status=${status}`, { method: 'POST' }).then(r => r.json())
  const submits = async () => (await (await fetch(`${wallet}/submits`)).json()).submits
  const finds = async txid => (await (await fetch(`${wallet}/finds?txid=${txid}`)).json()).finds
  const renewal = prefix => db.prepare('SELECT * FROM renewals WHERE prefix = ?').bind(prefix).first()
  const grantOf = prefix => db.prepare('SELECT state, status, expiry_time FROM payment_grants WHERE prefix = ?').bind(prefix).first()
  const waiting = async () => (await db.prepare("SELECT r.prefix FROM renewals r LEFT JOIN payment_grants g ON g.prefix = r.prefix WHERE (r.advert IN ('pending', 'not_admitted') AND (r.queued_until IS NULL OR r.queued_until <= unixepoch())) OR (r.outcome = 'no_word' AND r.advert IS NULL AND g.state = 'paid') OR (r.outcome = 'served' AND g.state = 'paid')").all()).results.map(r => r.prefix)
  const bucket = await mf.getR2Bucket('UHRP_FILES', 'storage')
  const objects = async () => {
    const listed = await bucket.list({ limit: 1000 })
    return listed.objects.map(o => `${o.key} ${o.etag} ${o.uploaded.getTime()}`).sort()
  }
  const objectsBefore = await objects()

  // The race's rows: the advert the queue's four deliveries left, the
  // renewal whose answer was lost (now taken) and the one not taken (now a
  // double spend).
  const queued = (await db.prepare("SELECT prefix FROM renewals WHERE advert = 'pending'").all()).results
  assert.equal(queued.length, 1, JSON.stringify(queued))
  const lost = unserved.find(u => u.word === 'lost')
  const untaken = unserved.find(u => u.word === 'untaken')
  const prefixOf = async txid => (await db.prepare('SELECT prefix FROM payment_grants WHERE txid = ?').bind(txid).first()).prefix
  const [lostPrefix, untakenPrefix] = [await prefixOf(lost.paymentTxid), await prefixOf(untaken.paymentTxid)]
  assert.deepEqual(new Set(await waiting()), new Set([queued[0].prefix, lostPrefix, untakenPrefix]))
  await setReq(lost.renewingTxid, 'unmined')
  await setReq(untaken.renewingTxid, 'doubleSpend')
  const [s0, fl0, fu0] = [await submits(), await finds(lost.renewingTxid), await finds(untaken.renewingTxid)]
  await runPass()
  assert.equal((await renewal(queued[0].prefix)).advert, 'admitted')
  const lostRow = await renewal(lostPrefix)
  assert.deepEqual([lostRow.outcome, lostRow.advert], ['served', 'admitted'])
  assert.deepEqual(await grantOf(lostPrefix), { state: 'granted', status: 200, expiry_time: lost.expiry })
  assert.equal((await renewal(untakenPrefix)).outcome, 'not_made')
  assert.equal((await grantOf(untakenPrefix)).state, 'paid')
  assert.equal(await submits(), s0 + 2)
  assert.deepEqual([await finds(lost.renewingTxid), await finds(untaken.renewingTxid)], [fl0 + 1, fu0 + 1])
  assert.deepEqual(await waiting(), [])
  await runPass()
  assert.equal(await submits(), s0 + 2)
  assert.deepEqual([await finds(lost.renewingTxid), await finds(untaken.renewingTxid)], [fl0 + 1, fu0 + 1])
  log("the pass on the race's rows: the advert the queue's four deliveries left admitted; the lost answer's renewal, now taken: granted (status 200, its expiry), its advert admitted, in the same run; the untaken one, now a double spend: not_made, the grant paid; 2 submits and 1 wallet question each; a second run: nothing")

  // Rows written for the pass.
  let n = 0
  const row = async (o) => {
    const prefix = `pass-${++n}`
    await db.prepare("INSERT INTO renewals (prefix, payment_txid, renewing_txid, outcome, advert, runs, reason, new_expiry_time, advert_beef, queued_until, queue_tries, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, 'YmVlZg==', ?8, 0, ?9, 1)")
      .bind(prefix, `pay-${n}`, o.txid ?? `renewing-${n}`, o.outcome ?? 'served', o.advert ?? null, o.runs ?? 0, 1_950_000_000, o.queuedUntil ?? null, o.createdAt ?? n).run()
    await db.prepare("INSERT INTO payment_grants (prefix, txid, route, identity_key, satoshis, paid_at, state) VALUES (?1, ?2, '/renew', 'k', 1000, 0, ?3)")
      .bind(prefix, `pay-${n}`, o.grant ?? (o.outcome === 'no_word' ? 'paid' : 'granted')).run()
    return prefix
  }
  const end = async prefixes => { for (const p of prefixes) await db.prepare("UPDATE renewals SET advert = 'admitted', outcome = 'served' WHERE prefix = ?").bind(p).run() }

  // The cap: 25 adverts waiting, none with runs, oldest first, 20 a run.
  {
    const rows = []
    for (let i = 0; i < 25; i++) rows.push(await row({ advert: 'not_admitted', createdAt: 1000 + i }))
    const s = await submits()
    await runPass()
    assert.equal(await submits(), s + 20)
    const states = []
    for (const p of rows) states.push((await renewal(p)).advert)
    assert.deepEqual(states, [...Array(20).fill('admitted'), ...Array(5).fill('not_admitted')])
    await runPass()
    assert.equal(await submits(), s + 25)
    log('the pass, 25 adverts waiting: a run submits the 20 oldest (admitted), the next run the other 5')
  }

  // The overlay down: 20 submits, each counted; then no more than 20 a run.
  {
    await knob('overlay=fault')
    const rows = []
    for (let i = 0; i < 25; i++) rows.push(await row({ advert: 'not_admitted', createdAt: 2000 + i }))
    const s = await submits()
    await runPass()
    assert.equal(await submits(), s + 20)
    const runs = []
    for (const p of rows) runs.push((await renewal(p)).runs)
    assert.deepEqual(runs, [...Array(20).fill(1), ...Array(5).fill(0)])
    assert.equal((await renewal(rows[0])).reason, 'HTTP 503')
    // The next run takes the 5 with fewer runs first, then 15 of the rest.
    await runPass()
    assert.equal(await submits(), s + 40)
    const again = []
    for (const p of rows) again.push((await renewal(p)).runs)
    assert.deepEqual(again, [...Array(15).fill(2), ...Array(5).fill(1), ...Array(5).fill(1)])
    await knob('overlay=')
    await end(rows)
    log('the pass with the overlay down: 25 adverts waiting, 20 submits in the run, each a fault counted (runs 1, reason HTTP 503), 5 left; the next run takes those 5 first (fewest runs), then the 15 oldest of the rest')
  }

  // The endings of an advert waiting: a refusal (never submitted again), and
  // the 72nd run (stopped).
  {
    const refusedRow = await row({ advert: 'not_admitted', createdAt: 3000 })
    await knob('overlay=refuse')
    let s = await submits()
    await runPass()
    await knob('overlay=')
    const r = await renewal(refusedRow)
    assert.equal(r.advert, 'refused')
    assert.equal(r.reason, 'HTTP 400: script verification failed (subject t): input 0: the stand-in overlay refuses this spend')
    assert.equal(await submits(), s + 1)
    await runPass()
    assert.equal(await submits(), s + 1)
    const tired = await row({ advert: 'not_admitted', runs: 71, createdAt: 3001 })
    await knob('overlay=fault')
    s = await submits()
    await runPass()
    assert.deepEqual([(await renewal(tired)).advert, (await renewal(tired)).runs], ['stopped', 72])
    await runPass()
    await knob('overlay=')
    assert.equal(await submits(), s + 1)
    log("the pass's endings for an advert: the overlay's refusal (refused, its reason kept, never submitted again); a fault at the 72nd run (stopped, runs 72, tried no more)")
  }

  // The endings of a renewal with no word: no word (counted), then a take
  // (granted, its advert admitted); a failure (not_made); the 72nd run.
  {
    const word = await row({ outcome: 'no_word', txid: 'word-1', createdAt: 4000 })
    const failed = await row({ outcome: 'no_word', txid: 'word-2', createdAt: 4001 })
    const tired = await row({ outcome: 'no_word', txid: 'word-3', runs: 71, createdAt: 4002 })
    await setReq('word-1', 'unsent')
    await setReq('word-2', 'invalid')
    await runPass()
    assert.deepEqual([(await renewal(word)).outcome, (await renewal(word)).runs], ['no_word', 1])
    assert.equal((await renewal(failed)).outcome, 'not_made')
    assert.equal((await grantOf(failed)).state, 'paid')
    assert.deepEqual([(await renewal(tired)).advert, (await renewal(tired)).runs], ['stopped', 72])
    await setReq('word-1', 'completed')
    const s = await submits()
    await runPass()
    assert.deepEqual([(await renewal(word)).outcome, (await renewal(word)).advert], ['served', 'admitted'])
    assert.deepEqual(await grantOf(word), { state: 'granted', status: 200, expiry_time: 1_950_000_000 })
    assert.equal(await submits(), s + 1)
    const f3 = await finds('word-3')
    await runPass()
    assert.equal(await finds('word-3'), f3)
    log("the pass's endings for no word: unsent (counted, runs 1), then completed (granted, status 200, its expiry; its advert admitted in the same run); invalid (not_made, the grant paid); the 72nd run (stopped, asked no more)")
  }

  // A served row whose grant's second write did not land: the pass sets the
  // grant granted, and submits nothing for it.
  {
    const seam = await row({ advert: 'admitted', grant: 'paid', createdAt: 4500 })
    await db.prepare("UPDATE payment_grants SET object_identifier = 'request:seam' WHERE prefix = ?").bind(seam).run()
    const s = await submits()
    await runPass()
    assert.deepEqual(await grantOf(seam), { state: 'granted', status: 200, expiry_time: 1_950_000_000 })
    assert.equal(await submits(), s)
    assert.equal((await db.prepare('SELECT object_identifier FROM payment_grants WHERE prefix = ?').bind(seam).first()).object_identifier, null)
    assert.deepEqual(await waiting(), [])
    log("the pass on a served row whose grant reads paid: the grant granted (status 200, the row's expiry, the request's own value off it), no submit")
  }

  // Rows of other kinds, and a row still on the queue: left alone.
  {
    const alone = [
      await row({ advert: 'admitted' }),
      await row({ advert: 'refused' }),
      await row({ advert: 'stopped' }),
      await row({ outcome: 'not_made' }),
      await row({ outcome: 'no_word', grant: 'granted' }),
      await row({ advert: 'not_admitted', queuedUntil: 4_000_000_000 }),
    ]
    const s = await submits()
    await runPass()
    assert.equal(await submits(), s)
    for (const p of alone) assert.equal((await renewal(p)).updated_at, 1, p)
    log('the pass leaves alone: admitted, refused, stopped, not_made, a no-word row whose grant is not paid, and an advert still on the queue')
  }

  assert.deepEqual(await objects(), objectsBefore)
  log(`the pass touched no stored object (${objectsBefore.length} objects: the same keys, etags and upload times)`)
}

/// Wait, a quarter of a second at a time and 30 s at most, until `done`.
async function until(what, done) {
  for (let i = 0; i < 120; i++) {
    if (await done()) return
    await new Promise(next => setTimeout(next, 250))
  }
  assert.fail(`not in 30 s: ${what}`)
}

// 12. A paid upload ends advertised, or owed on its own row: the object is
// put in the bucket as the presigned PUT puts it, its grant and row written as
// `/upload` writes them, and its object-create event put on the queue.
async function uploadStage(mf, wallet, db) {
  const knob = q => fetch(`${wallet}/knob?${q}`).then(r => r.json())
  const bucket = await mf.getR2Bucket('UHRP_FILES', 'storage')
  const queue = await mf.getQueueProducer('POST_UPLOAD_QUEUE', 'storage')
  const hour = 3600
  const now = () => Math.floor(Date.now() / 1000)
  const tagOf = object => `object_identifier_${Buffer.from(object).toString('hex')}`
  const guards = async object => (await (await fetch(`${wallet}/advert?tag=${tagOf(object)}`)).json()).calls.listOutputs
  const rowOf = object => db.prepare('SELECT * FROM renewals WHERE prefix = ?').bind(`upload:${object}`).first()
  const advertOf = txid => db.prepare('SELECT * FROM renewals WHERE prefix = ?').bind(`advert:${txid}`).first()
  const offTheQueue = object => db.prepare('UPDATE renewals SET queued_until = NULL WHERE prefix = ?').bind(`upload:${object}`).run()
  let n = 0
  const upload = async (expiry = now() + 24 * hour) => {
    const object = `upload${++n}`
    const payment = hex64()
    await db.prepare("INSERT INTO payment_grants (prefix, txid, route, identity_key, satoshis, paid_at, state, status, object_identifier, answered_at) VALUES (?1, ?2, '/upload', 'k', 1000, unixepoch(), 'granted', 200, ?3, unixepoch())")
      .bind(`paid-${object}`, payment, object).run()
    await db.prepare("INSERT INTO renewals (prefix, payment_txid, outcome, queued_until, created_at, updated_at) VALUES (?1, ?2, 'awaiting_file', unixepoch() + 900, unixepoch(), unixepoch())")
      .bind(`upload:${object}`, payment).run()
    await bucket.put(`cdn/${object}`, `the bytes of ${object}`, {
      customMetadata: { uploaderidentitykey: `02${'ab'.repeat(32)}`, 'custom-time': new Date(expiry * 1000).toISOString() },
    })
    return { object, payment }
  }
  const event = object => queue.send({ action: 'PutObject', bucket: 'uhrp-test', object: { key: `cdn/${object}` } })
  const advertised = async ({ object, payment }) => {
    await until(`${object} advertised`, async () => (await rowOf(object))?.outcome === 'advertised')
    const row = await rowOf(object)
    assert.deepEqual([row.payment_txid, row.advert, row.queued_until], [payment, null, null])
    const advert = await advertOf(row.renewing_txid)
    assert.deepEqual([advert.outcome, advert.payment_txid, advert.advert], ['advertised', payment, 'admitted'])
  }

  // The wallet failing on every delivery: owed, by its payment and object.
  const owed = await upload()
  await knob('create=down')
  await event(owed.object)
  await until('the four deliveries', async () => (await guards(owed.object)) === 4)
  await until('the upload owed', async () => (await rowOf(owed.object))?.reason === 'createAction failed.')
  let row = await rowOf(owed.object)
  assert.deepEqual([row.outcome, row.payment_txid, row.advert, row.runs], ['owed', owed.payment, null, 0])
  assert.ok(row.queued_until > now())
  // Left to the queue's deliveries for its window, then an event an hour.
  await scheduled(mf)
  assert.equal((await rowOf(owed.object)).runs, 0)
  await offTheQueue(owed.object)
  await scheduled(mf)
  await until("the pass's event, four deliveries", async () => (await guards(owed.object)) === 8)
  row = await rowOf(owed.object)
  assert.deepEqual([row.outcome, row.payment_txid, row.advert, row.runs], ['owed', owed.payment, null, 1])
  // The wallet answering: the next pass advertises it.
  await knob('create=')
  await offTheQueue(owed.object)
  await scheduled(mf)
  await advertised(owed)
  const was = await rowOf(owed.object)
  await scheduled(mf)
  // The same event again: the advert stands, one advert.
  await db.prepare('UPDATE renewals SET updated_at = 1 WHERE prefix = ?').bind(`upload:${owed.object}`).run()
  await event(owed.object)
  await until('the redelivery', async () => (await rowOf(owed.object)).updated_at > 1)
  await until('its row', async () => (await rowOf(owed.object)).queued_until === null)
  assert.deepEqual([(await rowOf(owed.object)).outcome, (await rowOf(owed.object)).renewing_txid], ['advertised', was.renewing_txid])
  log("a paid upload with the wallet failing on all four deliveries: owed, its row naming the payment, the object and the reason; the pass's event with the wallet still failing: owed, runs 1; with the wallet answering: advertised, both rows naming the payment; the event again: the same advert")

  // Nothing failing.
  const plain = await upload()
  await event(plain.object)
  await advertised(plain)
  log("a paid upload: advertised, the upload's row and the advert's naming the payment")

  // The endings of an owed upload: stopped, listed for an operator.
  const [gone, late, tired] = [await upload(), await upload(now() - hour), await upload()]
  await bucket.delete(`cdn/${gone.object}`)
  for (const u of [gone, late]) await event(u.object)
  await knob('create=down')
  await event(tired.object)
  const stopped = async (u, reason) => {
    await until(`${u.object} stopped`, async () => (await rowOf(u.object))?.advert === 'stopped')
    const row = await rowOf(u.object)
    assert.deepEqual([row.outcome, row.payment_txid, row.reason], ['owed', u.payment, reason])
  }
  await stopped(gone, 'the object is not stored')
  await stopped(late, "the upload's term has ended")
  await until('the four deliveries', async () => (await guards(tired.object)) === 4)
  await db.prepare('UPDATE renewals SET runs = 71, queued_until = NULL WHERE prefix = ?').bind(`upload:${tired.object}`).run()
  await scheduled(mf)
  await stopped(tired, 'createAction failed.')
  assert.equal((await rowOf(tired.object)).runs, 72)
  await knob('create=')
  await scheduled(mf)
  assert.equal((await rowOf(tired.object)).advert, 'stopped')
  assert.equal(await guards(tired.object), 4)
  log('an owed upload whose object is not stored, whose term has ended, or at its 72nd run: stopped, its payment and reason kept, no more events')
}

// 13. Paid requests through the routes, and the rows behind their answers.
// Every part runs; the stage fails when one did.
async function paidStage(mf, urls, db) {
  await migrate(await mf.getD1Database('CLAIMS', 'storage-no-rows'), migration.filter(s => !s.includes('renewals')))
  // The uploads the stages before paid for and did not put.
  await db.prepare("DELETE FROM renewals WHERE outcome = 'awaiting_file'").run()
  const run = await race(['paid', urls.storage, urls['storage-no-rows'], urls['storage-no-base'], urls.wallet])
  if (run.status !== 0) throw new Error(`race paid: exit ${run.status} ${run.signal ?? ''}\n${run.stderr}`)
  const told = Object.fromEntries(run.stdout.split('\n').filter(Boolean).map(l => [l.slice(0, l.indexOf(' ')), JSON.parse(l.slice(l.indexOf(' ') + 1))]))
  const bucket = await mf.getR2Bucket('UHRP_FILES', 'storage')
  const rowOf = object => db.prepare('SELECT * FROM renewals WHERE prefix = ?').bind(`upload:${object}`).first()
  const failed = []
  const part = async (name, f) => {
    try { await f(); log(name) } catch (e) { failed.push(name); console.error('FAIL', name, e?.message ?? e) }
  }
  /// The object of a served /upload, put as its presigned PUT puts it.
  const objectOf = body => body.uploadURL.split('/cdn/')[1].split('?')[0]
  const put = body => bucket.put(`cdn/${objectOf(body)}`, 'the bytes', {
    customMetadata: { uploaderidentitykey: body.requiredHeaders['x-amz-meta-uploaderidentitykey'], 'custom-time': body.requiredHeaders['x-amz-meta-custom-time'] },
  })

  const meta = { uploaderidentitykey: `02${'ab'.repeat(32)}`, 'custom-time': new Date(Date.now() + 86_400_000).toISOString() }
  /// An upload paid for `ago` seconds ago, its row as `/upload` writes it.
  const paidFor = (object, ago) => db.prepare("INSERT INTO renewals (prefix, payment_txid, outcome, queued_until, created_at, updated_at) VALUES (?1, ?2, 'awaiting_file', unixepoch() - ?3 + 900, unixepoch() - ?3, unixepoch() - ?3)").bind(`upload:${object}`, `pay-${object}`, ago).run()

  await part('a paid /upload for one day whose event never comes: its row from the answer on; the pass an hour after the payment finds the object; advertised inside its term, both rows naming the payment', async () => {
    const { status, body, paymentTxid } = told['paid-upload']
    assert.equal(status, 200)
    const object = objectOf(body)
    await put(body)
    const { paid_at } = await db.prepare('SELECT paid_at FROM payment_grants WHERE object_identifier = ?').bind(object).first()
    // Inside its grace the pass leaves it to its event.
    await scheduled(mf, paid_at + 600)
    let row = await rowOf(object)
    assert.ok(row, 'the paid upload has a row')
    assert.deepEqual([row.outcome, row.payment_txid, row.advert, row.runs], ['awaiting_file', paymentTxid, null, 0])
    // The object was stored some seconds after the payment.
    const at = Math.max(paid_at + 3600, Math.floor(Date.now() / 1000) + 901)
    await scheduled(mf, at)
    assert.notEqual((await rowOf(object)).outcome, 'awaiting_file', 'found on the run an hour after the payment')
    await until('advertised', async () => (await rowOf(object)).outcome === 'advertised')
    row = await rowOf(object)
    assert.equal(row.payment_txid, paymentTxid)
    const advert = await db.prepare('SELECT * FROM renewals WHERE prefix = ?').bind(`advert:${row.renewing_txid}`).first()
    assert.deepEqual([advert.payment_txid, advert.advert], [paymentTxid, 'admitted'])
    const ends = Date.parse(body.requiredHeaders['x-amz-meta-custom-time']) / 1000 - 300
    assert.ok(Math.abs(ends - (paid_at + 86_400)) < 60 && at < ends - 82_000, `the term ends at ${ends}, the run was at ${at}`)
  })

  await part('a paid upload put hours after its payment, its event never delivered: left waiting while its file is not there, left to its event just after the PUT, found by the next run', async () => {
    const object = 'put-later'
    await paidFor(object, 7200)
    const now = Math.floor(Date.now() / 1000)
    await scheduled(mf)
    let row = await rowOf(object)
    assert.deepEqual([row.outcome, row.advert, row.runs, row.reason], ['awaiting_file', null, 0, null])
    assert.ok(row.queued_until >= now, 'asked for on this run')
    await bucket.put(`cdn/${object}`, 'the later bytes', { customMetadata: meta })
    await scheduled(mf)
    assert.equal((await rowOf(object)).outcome, 'awaiting_file')
    await scheduled(mf, now + 3600)
    await until('advertised', async () => (await rowOf(object)).outcome === 'advertised')
    assert.equal((await rowOf(object)).payment_txid, `pay-${object}`)
  })

  await part('a paid upload whose file is not put: awaiting_file until its deadline, then no_file, asked for no more; put and its event delivered after all: advertised', async () => {
    const object = 'never-put'
    await paidFor(object, 690_000)
    await scheduled(mf)
    assert.equal((await rowOf(object)).outcome, 'awaiting_file')
    await scheduled(mf, Math.floor(Date.now() / 1000) + 3600)
    let row = await rowOf(object)
    assert.deepEqual([row.outcome, row.payment_txid, row.advert, row.queued_until], ['no_file', `pay-${object}`, null, null])
    await bucket.put(`cdn/${object}`, 'late bytes', { customMetadata: meta })
    await scheduled(mf, Math.floor(Date.now() / 1000) + 7200)
    assert.equal((await rowOf(object)).outcome, 'no_file')
    await (await mf.getQueueProducer('POST_UPLOAD_QUEUE', 'storage')).send({ action: 'PutObject', bucket: 'uhrp-test', object: { key: `cdn/${object}` } })
    await until('advertised', async () => (await rowOf(object)).outcome === 'advertised')
    assert.equal((await rowOf(object)).payment_txid, `pay-${object}`)
  })

  for (const [name, lacks] of [['no-rows', 'whose CLAIMS has no renewals table'], ['no-base', 'with no PUBLIC_URL_BASE']]) {
    for (const route of ['upload', 'renew']) {
      await part(`/${route} on a Worker ${lacks}: the signed 503 before any price, with a payment and without; the wallet not asked; what is missing not told`, async () => {
        const answer = told[`${name}-${route}`]
        for (const { status, signed, body } of [answer.unpaid, answer.paid]) {
          assert.deepEqual([status, signed, body.code], [503, true, 'ERR_PAYMENT_UNAVAILABLE'], JSON.stringify(body))
          assert.ok(!/renewals|PUBLIC_URL_BASE|CLAIMS/.test(JSON.stringify(body)), JSON.stringify(body))
        }
        assert.equal(answer.walletAsked, 0)
        assert.ok(!answer.renewed)
      })
    }
  }

  await part('the largest file: priced at the bound; over it, /upload answers the free 400 and /quote the same bound', async () => {
    const [at, ...over] = told.sizes
    assert.deepEqual([at.upload[0], at.quote[0]], [402, 200], JSON.stringify(at))
    for (const { size, upload, quote } of over) {
      assert.deepEqual(upload, [400, 'ERR_INVALID_SIZE'], `${size}`)
      assert.deepEqual(quote, [400, 'ERR_INVALID_SIZE', 'Max supported file size is 5363466240 bytes.'], `${size}`)
    }
  })

  await part('the upload URL signs a create-only PUT, told in requiredHeaders', async () => {
    const { body } = told['paid-upload']
    assert.equal(body.requiredHeaders['if-none-match'], '*')
    assert.ok(new URL(body.uploadURL).searchParams.get('X-Amz-SignedHeaders').split(';').includes('if-none-match'))
  })

  const grantOf = txid => db.prepare('SELECT * FROM payment_grants WHERE txid = ?').bind(txid).first()
  const unconfirmed = (answer, paymentTxid) => {
    assert.deepEqual([answer.status, answer.signed, answer.code], [503, true, 'ERR_PAYMENT_UNCONFIRMED'], JSON.stringify(answer))
    assert.equal(answer.body.paymentTxid, paymentTxid)
    assert.match(answer.body.description, /Present the same payment again/)
  }
  for (const [word, says] of [['drop', 'taken and its answer lost'], ['fault', 'an internal error'], ['mute', 'taken and answered without accepted'], ['reject', 'accepted false']]) {
    await part(`a payment the wallet gives no word on (${says}): the signed 503 naming it, again while it lasts; another transaction refused; presented again by four at once: served once`, async () => {
      const t = told[`no-word-${word}`]
      unconfirmed(t.first, t.paymentTxid)
      unconfirmed(t.still, t.paymentTxid)
      assert.deepEqual([t.another.status, t.another.code, t.otherAsked], [400, 'ERR_PAYMENT_INVALID', 0])
      assert.deepEqual(t.again.map(a => a.status).sort(), [200, 409, 409, 409], JSON.stringify(t.again.map(a => [a.status, a.code])))
      assert.deepEqual([t.last.status, t.last.code, t.taken], [409, 'ERR_PAYMENT_REPLAYED', true])
      const grant = await grantOf(t.paymentTxid)
      const served = t.again.find(a => a.status === 200).body
      assert.deepEqual([grant.state, grant.status, grant.object_identifier], ['granted', 200, objectOf(served)])
      assert.equal((await rowOf(grant.object_identifier)).payment_txid, t.paymentTxid)
      const rows = await db.prepare("SELECT COUNT(*) AS n FROM renewals WHERE prefix LIKE 'upload:%' AND payment_txid = ?").bind(t.paymentTxid).first()
      assert.equal(rows.n, 1)
    })
  }

  await part('a payment left with no word: its claim held, its record unconfirmed, naming the payment, the payer, the price and what it was for', async () => {
    const t = told['no-word-left']
    unconfirmed(t.first, t.paymentTxid)
    const g = await grantOf(t.paymentTxid)
    assert.ok(g, 'recorded')
    assert.deepEqual([g.state, g.route, g.satoshis, g.file_size, g.minutes, g.object_identifier, g.answered_at], ['unconfirmed', '/upload', t.satoshis, 1_000_000, 60, null, null])
    assert.equal(g.identity_key.length, 66)
    assert.equal((await db.prepare('SELECT released FROM payment_claims WHERE txid = ?').bind(t.paymentTxid).first()).released, 0)
  })

  await part('a /renew payment the wallet took with no answer: the signed 503 and no renewal; presented again: renewed once', async () => {
    const t = told['no-word-renew']
    unconfirmed(t.first, t.paymentTxid)
    assert.equal(t.between, t.expiry)
    assert.deepEqual([t.again.status, t.last.status, t.after, t.taken], [200, 409, [t.expiry + 1800, 1, 1], true])
    assert.equal((await grantOf(t.paymentTxid)).state, 'granted')
  })

  await part('a payment with a grant, its claim released, presented again: the 409 naming it, nothing renewed', async () => {
    const t = told['no-word-renew']
    const kv = await mf.getKVNamespace('AUTH_SESSIONS', 'storage')
    let key, page = {}
    do {
      page = await kv.list({ cursor: page.cursor })
      key = page.keys.map(k => k.name).find(k => k.includes(t.prefix))
    } while (!key && !page.list_complete)
    assert.ok(key, "the prefix's record")
    await kv.put(key, `released:${t.paymentTxid}`)
    await db.prepare('UPDATE payment_claims SET released = 1 WHERE txid = ?').bind(t.paymentTxid).run()
    const listed = async () => (await db.prepare('SELECT renewing_txid, updated_at FROM renewals WHERE prefix = ?').bind(t.prefix).first())
    const before = await listed()
    const again = await race(['ask', urls.storage, '/renew', t.body, t.header, t.payer])
    assert.equal(again.status, 0, again.stderr)
    const { body: { paymentTxid }, ...told409 } = JSON.parse(again.stdout)
    assert.deepEqual([told409, paymentTxid], [{ status: 409, code: 'ERR_PAYMENT_REPLAYED', signed: true }, t.paymentTxid])
    assert.deepEqual(await listed(), before)
    const advert = await (await fetch(`${urls.wallet}/advert?tag=${encodeURIComponent(t.tag)}`)).json()
    assert.equal(advert.calls.processAction, 1)
  })

  const knob = q => fetch(`${urls.wallet}/knob?${q}`).then(r => r.json())
  const mode = m => fetch(`${urls.wallet}/mode?${m}=1`).then(r => r.json())
  const ask = async (t, route, { at = 'storage', body = t.body } = {}) => {
    const run = await race(['ask', urls[at], route, body, t.header, t.payer])
    assert.equal(run.status, 0, run.stderr)
    return JSON.parse(run.stdout)
  }
  const advertOf = async t => (await fetch(`${urls.wallet}/advert?tag=${encodeURIComponent(t.tag)}`)).json()
  /// DEPLOYMENT.md's list of the rows waiting on an operator.
  const deployment = readFileSync(resolve(here, '../../DEPLOYMENT.md'), 'utf8')
  const waitingList = deployment.match(/--command "(SELECT r\.prefix, COALESCE.*?)"\n/)[1]
  const listed = async prefix => (await db.prepare(waitingList).all()).results.find(r => r.prefix === prefix)

  // Every answer of the wallet that is not a credit, to a payment presented
  // the first time and to an unconfirmed one presented again.
  const unsent = told['unsent-uploads']
  const kept = async p => {
    const claim = await db.prepare('SELECT released FROM payment_claims WHERE txid = ?').bind(p.paymentTxid).first()
    const g = await grantOf(p.paymentTxid)
    return { claim: claim.released === 0 ? 'kept' : 'released', record: g && [g.state, g.satoshis, g.file_size, g.minutes, g.identity_key.length] }
  }
  const whole = p => ({ claim: 'kept', record: ['unconfirmed', p.satoshis, 1_000_000, 60, 66] })
  const during = async (word, f) => {
    await mode(word)
    try { return await f() } finally { await mode('none') }
  }
  const coded = ['ERR_SPEND_REFUSED', 'ERR_NOT_FINAL', 'ERR_IMMATURE_COINBASE', 'ERR_NOT_JUDGED', 'ERR_PAYMENT_SIZE', 'ERR_TX_REFUSED']
  const answers = [
    ...coded.map(code => [code, `a refused argument, ${code}`, `internalizeAction: the stand-in wallet answers ${code}`]),
    ['fail', 'a refused argument, no code', 'internalizeAction: the stand-in wallet refuses this payment'],
    ['absent', 'a refusal of the call', 'internalizeAction: the stand-in wallet does not find it'],
    ['fault', 'an internal error', 'An internal error has occurred.'],
  ]
  for (const [word, says, sentence] of answers) {
    for (const again of [false, true]) {
      const p = unsent.pop()
      await part(`the wallet's answer to ${again ? 'an unconfirmed payment presented again' : 'a payment'}: ${says}: the claim and the record kept, the signed 503 naming it with the wallet's sentence; credited when presented again: served once`, async () => {
        if (again) unconfirmed(await during('drop', () => ask(p, '/upload')), p.paymentTxid)
        const answer = await during(word, () => ask(p, '/upload'))
        assert.deepEqual({ status: answer.status, signed: answer.signed, code: answer.code, ...await kept(p) }, { status: 503, signed: true, code: 'ERR_PAYMENT_UNCONFIRMED', ...whole(p) })
        unconfirmed(answer, p.paymentTxid)
        assert.equal(answer.body.walletDescription, sentence)
        assert.equal((await ask(p, '/upload')).status, 200)
        assert.equal((await grantOf(p.paymentTxid)).state, 'granted')
        assert.equal((await ask(p, '/upload')).status, 409)
      })
    }
  }
  await part("the same on /renew, a refused argument: the signed 503 with the wallet's sentence, nothing renewed; then renewed once", async () => {
    const r = told['unsent-answered']
    const answer = await during('ERR_TX_REFUSED', () => ask(r, '/renew'))
    unconfirmed(answer, r.paymentTxid)
    assert.equal(answer.body.walletDescription, 'internalizeAction: the stand-in wallet answers ERR_TX_REFUSED')
    const g = await grantOf(r.paymentTxid)
    assert.deepEqual([g.state, g.route, g.uhrp_url, g.minutes], ['unconfirmed', '/renew', JSON.parse(r.body).uhrpUrl, 30])
    assert.equal((await advertOf(r)).calls.processAction ?? 0, 0)
    assert.equal((await ask(r, '/renew')).status, 200)
    assert.equal((await ask(r, '/renew')).status, 409)
    assert.equal((await advertOf(r)).calls.processAction, 1)
  })

  // A payment is recorded before the wallet is asked about it.
  const walletAsked = async p => (await (await fetch(`${urls.wallet}/calls?tx=01010101${Buffer.from(p.paymentTxid, 'hex').reverse().toString('hex')}`)).json())
  const claimOf = async p => (await db.prepare('SELECT released FROM payment_claims WHERE txid = ?').bind(p.paymentTxid).first())?.released
  const cutShort = async (p, route) => {
    await mode('hold')
    try {
      await race(['ask', urls['storage-cut'], route, p.body, p.header, p.payer])
      assert.deepEqual(await walletAsked(p), { calls: 1, taken: true })
    } finally { await mode('none') }
    // Past the held answer: the request was ended, nothing was served.
    await new Promise(next => setTimeout(next, 4000))
    return kept(p)
  }
  await part('an /upload ended while the wallet holds its answer: the claim kept, the payment recorded unconfirmed; the same payment again: served once, one grant and one row', async () => {
    const p = unsent.pop()
    const was = await cutShort(p, '/upload')
    const [again, last] = [await ask(p, '/upload'), await ask(p, '/upload')]
    assert.deepEqual([was, again.status, last.status], [whole(p), 200, 409], JSON.stringify([was, again.status, again.code, last.status]))
    const n = await db.prepare("SELECT (SELECT COUNT(*) FROM payment_grants WHERE txid = ?1) AS grants, (SELECT COUNT(*) FROM renewals WHERE payment_txid = ?1 AND prefix LIKE 'upload:%') AS rows").bind(p.paymentTxid).first()
    assert.deepEqual([n.grants, n.rows], [1, 1])
    assert.equal((await grantOf(p.paymentTxid)).state, 'granted')
  })
  await part('a /renew ended while the wallet holds its answer: the same; the same payment again: renewed once', async () => {
    const p = told['unsent-cut']
    const was = await cutShort(p, '/renew')
    const [again, last] = [await ask(p, '/renew'), await ask(p, '/renew')]
    assert.deepEqual([was.claim, was.record?.[0], again.status, last.status], ['kept', 'unconfirmed', 200, 409], JSON.stringify([was, again.status, again.code, last.status]))
    assert.equal((await advertOf(p)).calls.processAction, 1)
    const n = await db.prepare('SELECT (SELECT COUNT(*) FROM payment_grants WHERE txid = ?1) AS grants, (SELECT COUNT(*) FROM renewals WHERE payment_txid = ?1) AS rows').bind(p.paymentTxid).first()
    assert.deepEqual([n.grants, n.rows], [1, 1])
  })
  // A claim with no record: its request ended before the payment was recorded.
  const unrecorded = async (p, route) => {
    await race(['ask', urls['storage-cut-early'], route, p.body, p.header, p.payer])
    // Past the late write: the request was ended, nothing was recorded.
    await new Promise(next => setTimeout(next, 4000))
    return { ...await kept(p), asked: (await walletAsked(p)).calls }
  }
  const counted = async p => {
    const n = await db.prepare('SELECT (SELECT COUNT(*) FROM payment_grants WHERE txid = ?1) AS grants, (SELECT COUNT(*) FROM renewals WHERE payment_txid = ?1) AS rows').bind(p.paymentTxid).first()
    return [n.grants, n.rows, (await grantOf(p.paymentTxid))?.state]
  }
  const noGrant = deployment.match(/--command "(SELECT c\.nonce, c\.txid.*?)"\n/)[1].replace('- 600', '+ 1')
  const noGrantListed = async p => (await db.prepare(noGrant).all()).results.some(r => r.txid === p.paymentTxid)
  await part('an /upload ended between its claim and its record: the claim kept with no record, listed, the wallet not asked; the same payment from another payer: refused, nothing written; from its own: recorded, asked of the wallet and served once, one grant and one row; then the 409, the wallet not asked', async () => {
    const p = unsent.pop()
    const was = await unrecorded(p, '/upload')
    assert.deepEqual([was, await noGrantListed(p)], [{ claim: 'kept', record: null, asked: 0 }, true])
    const other = await ask({ ...p, payer: randomBytes(32).toString('hex') }, '/upload')
    assert.deepEqual([other.status, other.code, await kept(p), (await walletAsked(p)).calls], [400, 'ERR_INVALID_PAYMENT', { claim: 'kept', record: null }, 0], JSON.stringify(other))
    const again = await ask(p, '/upload')
    assert.deepEqual([again.status, (await walletAsked(p)).calls, await noGrantListed(p)], [200, 1, false], JSON.stringify(again))
    const last = await ask(p, '/upload')
    assert.deepEqual([last.status, last.code, (await walletAsked(p)).calls, await counted(p)], [409, 'ERR_PAYMENT_REPLAYED', 1, [1, 1, 'granted']], JSON.stringify(last))
  })
  await part('a /renew ended between its claim and its key-value record: the same payment again: both written, renewed once', async () => {
    const p = told['unsent-early']
    const was = await unrecorded(p, '/renew')
    assert.deepEqual(was, { claim: 'kept', record: null, asked: 0 })
    const [kv, key] = [await mf.getKVNamespace('AUTH_SESSIONS', 'storage'), `auth:nonce:payment-derivation-prefix:${p.prefix}`]
    assert.equal(await kv.get(key), p.paymentTxid)
    await kv.delete(key)
    const [again, last] = [await ask(p, '/renew'), await ask(p, '/renew')]
    assert.deepEqual([again.status, last.status, await kv.get(key), await counted(p)], [200, 409, p.paymentTxid, [1, 1, 'granted']], JSON.stringify([again, last]))
    assert.equal((await advertOf(p)).calls.processAction, 1)
  })
  await part('one payment presented twice at once, the second while the first is between its claim and its record: one served, the other the 409, one grant and one row', async () => {
    const p = unsent.pop()
    const first = ask(p, '/upload', { at: 'storage-d1-late' })
    await until('the claim', async () => (await claimOf(p)) === 0)
    const between = await kept(p)
    const second = await ask(p, '/upload')
    assert.deepEqual([between.record, second.status, (await first).status, await counted(p)], [null, 200, 409, [1, 1, 'granted']], JSON.stringify([second, await first]))
  })
  await part("a payment whose record cannot be written: the 503 to send it again, the claim released, the wallet not asked; the same payment again: served once", async () => {
    const p = unsent.pop()
    const answer = await ask(p, '/upload', { at: 'storage-d1-record' })
    assert.deepEqual([answer.status, answer.code, (await walletAsked(p)).calls, await claimOf(p)], [503, 'ERR_PAYMENT_UNAVAILABLE', 0, 1], JSON.stringify(answer))
    assert.deepEqual([(await ask(p, '/upload')).status, (await ask(p, '/upload')).status], [200, 409])
  })
  await part("a /renew payment the wallet credits, its grant's write failing both times: the signed 503 naming it, nothing renewed, its record standing; the same payment again: renewed once", async () => {
    const p = told['unsent-no-grant']
    const answer = await ask(p, '/renew', { at: 'storage-d1-grant' })
    assert.deepEqual([answer.status, (await advertOf(p)).calls.processAction ?? 0], [503, 0], JSON.stringify(answer))
    unconfirmed(answer, p.paymentTxid)
    assert.equal((await grantOf(p.paymentTxid)).state, 'unconfirmed')
    assert.deepEqual([(await ask(p, '/renew')).status, (await ask(p, '/renew')).status], [200, 409])
    assert.equal((await advertOf(p)).calls.processAction, 1)
  })
  for (const [name, [setting, value]] of Object.entries(UNUSABLE)) {
    await part(`/upload on a Worker whose ${setting} is ${typeof value} '${value}'${UNBOUND.includes(name) ? ', with no OVERLAY binding' : ''}: the signed 503 before any price, the wallet not asked`, async () => {
      const p = unsent.pop()
      const answer = await ask(p, '/upload', { at: `storage-${name}` })
      assert.deepEqual([answer.status, answer.signed, answer.code], [503, true, 'ERR_PAYMENT_UNAVAILABLE'], JSON.stringify(answer))
      assert.deepEqual([(await walletAsked(p)).calls, await claimOf(p)], [0, undefined])
    })
    if (UPLOADS_ALONE.includes(setting)) continue
    await part(`/renew on the same Worker (${name}): the same`, async () => {
      const p = told['unsent-again']
      const answer = await ask(p, '/renew', { at: `storage-${name}` })
      assert.deepEqual([answer.status, answer.signed, answer.code], [503, true, 'ERR_PAYMENT_UNAVAILABLE'], JSON.stringify(answer))
      assert.deepEqual([(await walletAsked(p)).calls, await claimOf(p)], [0, undefined])
    })
  }
  for (const [name, code] of [['no-server-key', null], ['server-key-word', 'ERR_CONFIG'], ['no-sessions', 'ERR_CONFIG']]) {
    await part(`/upload and /renew on a Worker with ${name}: an unsigned 500${code ? ` ${code}` : ''}; /health answers`, async () => {
      for (const route of ['/upload', '/renew']) {
        const answer = await fetch(`${urls[`storage-${name}`]}${route}`, { method: 'POST', body: '{}' })
        const text = await answer.text()
        const told = text.startsWith('{') ? JSON.parse(text).code : null
        assert.deepEqual([answer.status, told, answer.headers.get('x-bsv-auth-signature')], [500, code, null], text)
      }
      assert.equal((await fetch(`${urls[`storage-${name}`]}/health`)).status, 200)
    })
  }
  await part('a body /upload does not take, with a payment, on a Worker with no CLAIMS binding: the free 400, nothing claimed, the wallet not asked', async () => {
    const p = unsent.pop()
    const answer = await ask(p, '/upload', { at: 'storage-no-binding', body: JSON.stringify({ fileSize: 0, retentionPeriod: 60 }) })
    assert.deepEqual([answer.status, answer.code, (await walletAsked(p)).calls, await claimOf(p)], [400, 'ERR_INVALID_SIZE', 0, undefined], JSON.stringify(answer))
  })

  // A payment left unconfirmed, presented again to a route that cannot serve
  // it now: one answer on every path.
  const t = told['unsent-again']
  let first
  await mode('drop')
  try { first = await ask(t, '/renew') } finally { await mode('none') }
  const object = `cdn/${await (async () => { const { advert } = await advertOf(t); return Buffer.from(advert.tags.find(x => x.startsWith('object_identifier_')).slice(18), 'hex').toString() })()}`
  const same = answer => { unconfirmed(answer, t.paymentTxid); assert.deepEqual(answer.body, first.body) }
  await part('an unconfirmed /renew payment presented again while the advert cannot be looked up: the same signed 503', async () => {
    unconfirmed(first, t.paymentTxid)
    await knob('list=down')
    try { same(await ask(t, '/renew')) } finally { await knob('list=') }
  })
  await part('the same, its body not one the route reads: the same signed 503', async () => same(await ask(t, '/renew', { body: '{}' })))
  await part('the same, its advert not found: the same signed 503', async () => {
    const { advert } = await advertOf(t)
    await fetch(`${urls.wallet}/advert`, { method: 'POST', body: JSON.stringify({ ...advert, tag: t.tag, tags: [] }) })
    try { same(await ask(t, '/renew')) } finally { await fetch(`${urls.wallet}/advert`, { method: 'POST', body: JSON.stringify({ ...advert, tag: t.tag }) }) }
  })
  await part('the same, more minutes asked than were paid for: the same signed 503', async () => same(await ask(t, '/renew', { body: JSON.stringify({ ...JSON.parse(t.body), additionalMinutes: 60_000_000 }) })))
  await part('the same on a Worker with no PUBLIC_URL_BASE, on /renew and on /upload: the same signed 503', async () => {
    same(await ask(t, '/renew', { at: 'storage-no-base' }))
    same(await ask(t, '/upload', { at: 'storage-no-base', body: unsent[0].body }))
  })
  await part("the same, the payment's record not readable: a signed 503 to send the same payment again, never a 409", async () => {
    const answer = await ask(t, '/renew', { at: 'storage-d1-read' })
    assert.deepEqual([answer.status, answer.signed, answer.code], [503, true, 'ERR_PAYMENT_UNAVAILABLE'], JSON.stringify(answer))
    assert.match(answer.body.description, /send the same one again/)
    assert.doesNotMatch(answer.body.description, /No payment was taken/)
  })
  await part('the same, its file not stored: the same signed 503; the file back: renewed once', async () => {
    const stored = await bucket.get(object)
    const bytes = await stored.arrayBuffer()
    await bucket.delete(object)
    let gone
    try { gone = await ask(t, '/renew') } finally { await bucket.put(object, bytes) }
    same(gone)
    assert.equal((await grantOf(t.paymentTxid)).state, 'unconfirmed')
    assert.equal((await ask(t, '/renew')).status, 200)
    assert.equal((await advertOf(t)).calls.processAction, 1)
    assert.equal((await grantOf(t.paymentTxid)).state, 'granted')
  })
  await part('an unconfirmed /upload payment presented again with a size the route does not take: the same signed 503; then served', async () => {
    const u = unsent[0]
    await mode('drop')
    let was
    try { was = await ask(u, '/upload') } finally { await mode('none') }
    unconfirmed(was, u.paymentTxid)
    const again = await ask(u, '/upload', { body: JSON.stringify({ fileSize: 0, retentionPeriod: 60 }) })
    unconfirmed(again, u.paymentTxid)
    assert.deepEqual(again.body, was.body)
    assert.equal((await ask(u, '/upload')).status, 200)
  })

  await part('a paid /renew before its renewing transaction is made: its row stands beside its grant, not_made, on the operator\'s list; made: served, off the list', async () => {
    const h = told['unsent-held']
    await knob('create=hold')
    try {
      const answer = ask(h, '/renew')
      await until('the grant', async () => (await grantOf(h.paymentTxid)) !== null)
      const row = await db.prepare('SELECT * FROM renewals WHERE prefix = ?').bind(h.prefix).first()
      const list = await listed(h.prefix)
      assert.equal((await answer).status, 200)
      assert.ok(row, 'the renewal has a row')
      assert.deepEqual([row.outcome, row.payment_txid, row.renewing_txid], ['not_made', h.paymentTxid, null])
      assert.deepEqual([list.payment_txid, list.state], [h.paymentTxid, 'paid'])
    } finally { await knob('create=') }
    assert.equal((await db.prepare('SELECT outcome FROM renewals WHERE prefix = ?').bind(h.prefix).first()).outcome, 'served')
    assert.equal(await listed(h.prefix), undefined)
  })

  await part("an unconfirmed /renew payment presented again, the grant written and the write's answer an error: renewed once", async () => {
    const l = told['unsent-lost-write']
    await mode('drop')
    try { unconfirmed(await ask(l, '/renew'), l.paymentTxid) } finally { await mode('none') }
    const answer = await ask(l, '/renew', { at: 'storage-d1-commit' })
    assert.equal(answer.status, 200, JSON.stringify(answer))
    assert.equal((await advertOf(l)).calls.processAction, 1)
    assert.equal((await grantOf(l.paymentTxid)).state, 'granted')
    assert.equal((await ask(l, '/renew')).status, 409)
  })

  await part('a paid /renew of an advert long past its term: the 402 and the 200 name an expiry the minutes paid for from now', async () => {
    const { status, quoted, body, minutes, expiry, advertExpiry } = told['paid-renew-expired']
    const now = Math.floor(Date.now() / 1000)
    assert.equal(status, 200)
    assert.equal(body.prevExpiryTime, expiry)
    assert.ok(Math.abs(body.newExpiryTime - (now + minutes * 60)) < 120, `the new expiry ${body.newExpiryTime} at ${now}`)
    assert.equal(advertExpiry, body.newExpiryTime)
    assert.equal(quoted.prevExpiryTime, expiry)
    assert.ok(quoted.newExpiryTime <= body.newExpiryTime && body.newExpiryTime - quoted.newExpiryTime < 60, JSON.stringify(quoted))
  })

  await part('a paid /renew of an advert in its term: the 402 names the expiry the 200 serves, the minutes paid for after the old one', async () => {
    const { status, quoted, body, minutes, expiry } = told['paid-renew-live']
    assert.deepEqual([status, body.newExpiryTime], [200, expiry + minutes * 60])
    assert.deepEqual([quoted.prevExpiryTime, quoted.newExpiryTime], [expiry, expiry + minutes * 60], JSON.stringify(quoted))
  })
  await advertStage(mf, urls, db, part)
  assert.deepEqual(failed, [])
}

// 14. When an upload is advertised, and which file its payment is for. Every
// part runs.
async function advertStage(mf, urls, db, part) {
  const { wallet } = urls
  const knob = q => fetch(`${wallet}/knob?${q}`).then(r => r.json())
  const bucket = await mf.getR2Bucket('UHRP_FILES', 'storage')
  const queue = await mf.getQueueProducer('POST_UPLOAD_QUEUE', 'storage')
  const send = object => queue.send({ action: 'PutObject', bucket: 'uhrp-test', object: { key: `cdn/${object}` } })
  const rowOf = object => db.prepare('SELECT * FROM renewals WHERE prefix = ?').bind(`upload:${object}`).first()
  const adverts = async payment => (await db.prepare("SELECT * FROM renewals WHERE prefix LIKE 'advert:%' AND payment_txid = ? ORDER BY created_at").bind(payment).all()).results
  const advertsAll = async () => (await db.prepare("SELECT * FROM renewals WHERE prefix LIKE 'advert:%'").all()).results
  const setReq = (txid, status) => fetch(`${wallet}/req?txid=${txid}&status=${status}`, { method: 'POST' }).then(r => r.json())
  const listed = async object => (await (await fetch(`${wallet}/advert?tag=object_identifier_${Buffer.from(object).toString('hex')}`)).json()).advert
  const custom = { uploaderidentitykey: `02${'ab'.repeat(32)}`, 'custom-time': new Date(Date.now() + 86_400_000).toISOString() }
  const put = (object, bytes) => bucket.put(`cdn/${object}`, bytes, { customMetadata: custom })
  const paid = async (object, bytes) => {
    await db.prepare("INSERT INTO renewals (prefix, payment_txid, outcome, queued_until, created_at, updated_at) VALUES (?1, ?2, 'awaiting_file', unixepoch() + 900, unixepoch(), unixepoch())").bind(`upload:${object}`, `pay-${object}`).run()
    await put(object, bytes)
  }
  const offTheQueue = object => db.prepare('UPDATE renewals SET queued_until = NULL WHERE prefix = ?').bind(`upload:${object}`).run()
  const reads = (object, outcome) => until(`${object} ${outcome}`, async () => (await rowOf(object)).outcome === outcome)
  /// The object's row once a delivery of its event has ended.
  const ended = async object => {
    await db.prepare('UPDATE renewals SET updated_at = 1 WHERE prefix = ?').bind(`upload:${object}`).run()
    await send(object)
    await until(`${object} delivered`, async () => { const r = await rowOf(object); return r.updated_at > 1 && r.outcome !== 'advertising' })
    // Its delivery's last write is its end; the queue delivers one at a time.
    await new Promise(next => setTimeout(next, 1500))
    return rowOf(object)
  }
  const renew = async object => {
    const url = (await listed(object)).tags.find(t => t.startsWith('uhrp_url_')).slice('uhrp_url_'.length)
    const body = JSON.stringify({ uhrpUrl: Buffer.from(url, 'hex').toString(), additionalMinutes: 30 })
    const run = await race(['ask', urls.storage, '/renew', body])
    assert.equal(run.status, 0, run.stderr)
    const { status, code } = JSON.parse(run.stdout)
    return [status, code]
  }

  await part("the queue's advert the wallet holds and no broadcaster took: the upload owed, nothing reads advertised, no second advert; advertised once it is taken", async () => {
    const object = 'untaken'
    await paid(object, 'untaken bytes')
    await knob('process=untaken')
    await send(object)
    await until('an advert', async () => (await adverts(`pay-${object}`)).length > 0)
    const ruled = async () => { const r = await rowOf(object); return r.outcome === 'advertised' || r.reason !== null }
    await until('its end', ruled)
    await until('its four deliveries', async () => (await (await fetch(`${wallet}/advert?tag=object_identifier_${Buffer.from(object).toString('hex')}`)).json()).calls.listOutputs >= 4)
    await knob('process=')
    await until('its last end', async () => (await rowOf(object)).outcome !== 'advertising')
    const [row, made] = [await rowOf(object), await adverts(`pay-${object}`)]
    assert.deepEqual([row.outcome, row.advert, made.length, made[0].outcome], ['owed', null, 1, 'advertising'])
    await setReq(made[0].renewing_txid, 'unmined')
    await offTheQueue(object)
    await scheduled(mf)
    await reads(object, 'advertised')
    assert.equal((await rowOf(object)).renewing_txid, made[0].renewing_txid)
    await until('its advert', async () => (await adverts(`pay-${object}`))[0].outcome === 'advertised')
    assert.equal((await adverts(`pay-${object}`)).length, 1)
  })

  await part("the queue's advert the wallet refused: the upload owed, the advert's row stopped; the next one advertises it", async () => {
    const object = 'failed'
    await paid(object, 'failed bytes')
    await knob('process=failed')
    await send(object)
    await until('its end', async () => { const r = await rowOf(object); return r.outcome === 'advertised' || r.reason !== null })
    const [row, made] = [await rowOf(object), await adverts(`pay-${object}`)]
    await knob('process=')
    assert.notEqual(row.outcome, 'advertised')
    assert.deepEqual([made[0].outcome, made[0].advert], ['owed', 'stopped'])
    await until('advertised', async () => {
      if ((await rowOf(object)).outcome === 'advertised') return true
      if ((await rowOf(object)).outcome === 'owed') { await offTheQueue(object); await scheduled(mf) }
      return false
    })
    const taken = (await adverts(`pay-${object}`)).filter(a => a.outcome === 'advertised')
    assert.deepEqual(taken.map(a => a.renewing_txid), [(await rowOf(object)).renewing_txid])
  })

  for (const [word, status, outcome, advert] of [['taken', 200, 'advertised', 'admitted'], ['untaken', 502, 'advertising', 'pending'], ['lost', 502, 'advertising', 'pending'], ['failed', 500, 'owed', 'stopped'], ['refuse', 500, 'owed', 'stopped']]) {
    await part(`/advertise, the wallet's processAction ${word}: ${status}, the advert's row ${outcome}, its admission ${advert}`, async () => {
      const before = new Set((await advertsAll()).map(a => a.prefix))
      const run = await race(['advertise', urls.storage, wallet, word])
      assert.equal(run.status, 0, run.stderr)
      const answer = JSON.parse(run.stdout)
      const made = (await advertsAll()).filter(a => !before.has(a.prefix))
      assert.equal(made.length, 1)
      assert.deepEqual([answer.status, made[0].outcome, made[0].advert], [status, outcome, advert], JSON.stringify(answer))
      if (status !== 200) assert.equal(answer.body.code, 'ERR_INTERNAL')
      if (advert !== 'pending') return
      // The hourly pass asks the wallet before it submits the advert.
      const { prefix, renewing_txid: txid } = made[0]
      const now = async () => { const r = await db.prepare('SELECT * FROM renewals WHERE prefix = ?').bind(prefix).first(); return [r.outcome, r.advert, r.runs] }
      const submits = async () => (await (await fetch(`${wallet}/submits`)).json()).submits
      await db.prepare('UPDATE renewals SET queued_until = 0 WHERE prefix = ?').bind(prefix).run()
      const sent = await submits()
      await scheduled(mf)
      assert.deepEqual([await now(), await submits()], [['owed', 'pending', 1], sent])
      await setReq(txid, 'unmined')
      await scheduled(mf)
      assert.deepEqual([(await now()).slice(0, 2), await submits()], [['advertised', 'admitted'], sent + 1])
    })
  }

  await part('one upload event delivered twice at once: one advert', async () => {
    const object = 'twice'
    await paid(object, 'the bytes delivered twice')
    await knob('create=hold')
    const worker = await mf.getWorker('storage')
    const message = id => [{ id, timestamp: new Date(), attempts: 1, body: { action: 'PutObject', bucket: 'uhrp-test', object: { key: `cdn/${object}` } } }]
    const results = await Promise.all(['one', 'two'].map(id => worker.queue('uhrp-post-upload', message(id))))
    await knob('create=')
    assert.equal((await adverts(`pay-${object}`)).length, 1)
    assert.equal((await rowOf(object)).outcome, 'advertised')
    // The other is delivered again later, and has written nothing.
    assert.deepEqual(results.map(r => r.retryMessages.length).sort(), [0, 1], JSON.stringify(results))
  })

  await part('another file of the same length under an advertised upload: /renew free before its event and after; its event makes no advert and lists the row', async () => {
    const object = 'replaced'
    await paid(object, 'the first bytes')
    await send(object)
    await reads(object, 'advertised')
    const was = await rowOf(object)
    assert.deepEqual(await renew(object), [402, 'ERR_PAYMENT_REQUIRED'])
    await put(object, 'the other bytes')
    assert.deepEqual(await renew(object), [404, 'ERR_FILE_NOT_FOUND'])
    const row = await ended(object)
    assert.deepEqual([row.outcome, row.advert, row.reason, row.renewing_txid], ['advertised', 'stopped', 'the stored file is not the one this payment was seen with', was.renewing_txid])
    assert.equal((await adverts(`pay-${object}`)).length, 1)
    assert.deepEqual(await renew(object), [404, 'ERR_FILE_NOT_FOUND'])
    // The advertised bytes again: theirs once their event is delivered.
    await put(object, 'the first bytes')
    const back = await ended(object)
    assert.deepEqual([back.outcome, back.advert, back.reason], ['advertised', null, null])
    assert.deepEqual(await renew(object), [402, 'ERR_PAYMENT_REQUIRED'])
    assert.equal((await adverts(`pay-${object}`)).length, 1)
  })

  await part('another file under an upload still owed its advert: not advertised under the first payment; stopped, listed', async () => {
    const object = 'owed-other'
    await paid(object, 'the first bytes')
    await knob('create=down')
    await send(object)
    await until('owed', async () => (await rowOf(object)).reason === 'createAction failed.')
    await until('its four deliveries', async () => (await (await fetch(`${wallet}/advert?tag=object_identifier_${Buffer.from(object).toString('hex')}`)).json()).calls.listOutputs >= 4)
    await until('its last end', async () => (await rowOf(object)).outcome === 'owed')
    await knob('create=')
    await put(object, 'the other bytes')
    const row = await ended(object)
    assert.deepEqual([row.outcome, row.advert, row.reason, row.payment_txid], ['owed', 'stopped', 'the stored file is not the one this payment was seen with', `pay-${object}`])
    assert.equal((await adverts(`pay-${object}`)).length, 0)
  })
}

try {
  if (stage === 'store') await storeStage()
  else if (stage === 'uploads') await uploadsAlone()
  else if (stage === 'worker') await workerStage()
  else throw new Error(`no stage ${stage}`)
} catch (e) {
  console.error('FAIL', e?.stack ?? e)
  process.exitCode = 1
}
if (!process.exitCode) console.log(`workerd ${stage}: ok`)
