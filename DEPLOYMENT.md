# Deployment Runbook — bsv-storage-cloudflare

Operator guide for a first deploy, DNS cutover from `nanostore.babbage.systems`, and rollback. Every step states the **success criterion first**, then the command(s).

> **Convention**: all commands assume you've run `source secrets.md`'s shell block (or otherwise exported `CLOUDFLARE_API_TOKEN`). Never commit `secrets.md` — it's gitignored.

---

## Prerequisites

- **Cloudflare account** with R2 enabled (paid tier — R2 storage is not on the Workers free plan).
- **CF API token** with these scopes: `Workers Scripts:Edit`, `Workers KV Storage:Edit`, `Workers R2 Storage:Edit`, `Queues:Edit`, `D1:Edit`. Store in `secrets.md` (gitignored). The token value lives there; this doc only references `CLOUDFLARE_API_TOKEN` by name.
- **Tools**:
  - Rust stable + the `wasm32-unknown-unknown` target: `rustup target add wasm32-unknown-unknown`
  - `worker-build` 0.1.x: `cargo install worker-build`
  - Node + `wrangler` 3.x: `npm install` (this repo's `devDependencies` pins it)
  - `jq` (for `deploy-setup.sh` output parsing)

Success: `wrangler --version` prints `⛅️ wrangler 3.x.x`, `worker-build --version` prints `worker-build 0.1.x`, and `cargo check --target wasm32-unknown-unknown` succeeds at the repo root.

---

## Step 1 — Create CF resources

**Success**: `wrangler r2 bucket list` shows `uhrp-prod`; `wrangler kv namespace list | jq '.[] | select(.title=="bsv-storage-cloudflare-AUTH_SESSIONS")'` returns a non-empty object; `wrangler queues list` shows `uhrp-post-upload`.

```bash
source secrets.md                      # or export CLOUDFLARE_API_TOKEN manually
./scripts/deploy-setup.sh
```

The script is idempotent — it prints `already exists` and skips any resource that's already present. On success it prints the KV namespace ID and queue ID. **You must paste these into `wrangler.toml`** (the script prints the exact line numbers):

- `[[kv_namespaces]]` → `id = "<KV ID>"` (currently line 37)
- The queue ID does not go into `wrangler.toml` (wrangler resolves by queue name), but save it for Step 5.

Manual fallback (if you prefer step-by-step):

```bash
wrangler r2 bucket create uhrp-prod
# Expected: "Creating bucket 'uhrp-prod' ... Created bucket 'uhrp-prod'."

wrangler kv namespace create AUTH_SESSIONS
# Expected: '{ binding = "AUTH_SESSIONS", id = "<KV ID>" }'
# Copy <KV ID> into wrangler.toml.

wrangler queues create uhrp-post-upload
# Expected: "Creating queue uhrp-post-upload. Created queue uhrp-post-upload."

wrangler d1 create uhrp-payment-claims
# Copy its database_id into wrangler.toml's [[d1_databases]] (binding CLAIMS).
```

### The payment claims ledger (`CLAIMS`, 0.3.1)

The paid routes claim each payment's derivation prefix in the `CLAIMS` D1
database and record what each won claim was granted there. Its schema is
`migrations/` (the middleware's `payment_claims` table and
`payment_grants`, and from 0.3.5 `renewals`, migration `0002`), applied
**before** the Worker that reads it is deployed:

```bash
wrangler d1 migrations apply CLAIMS --remote
```

**Success**: `wrangler d1 execute CLAIMS --remote --command "SELECT name FROM sqlite_master WHERE type='table'"`
lists `payment_claims`, `payment_grants` and `renewals`.

**The order, for every instance (`wrangler.toml`, and
`wrangler.composer.toml` with its own database and `-c
wrangler.composer.toml` on each command):**

1. `wrangler d1 create <the instance's database>`; its `database_id` goes
   into the config's `[[d1_databases]]` entry, `binding = "CLAIMS"`,
   `migrations_dir = "migrations"` (the tracked configs carry
   `<your-database-id>`).
2. `wrangler d1 migrations apply CLAIMS --remote`, from the checkout of the
   commit being deployed.
3. The success check above: the three tables listed.
4. Only then `wrangler deploy` (Step 6).

**What the Worker answers without them.** Before it prices a request, a paid
route (`/upload`, `/renew`) checks what it needs from the deployment: each row
of the table below that names it, set and of the form the row says, and every
table and column of `migrations/`. The check finds a setting, a secret or a
binding that is absent or not of a form the code can use. It does not find one
that is well formed and wrong (another account's id, a bucket's name mistyped):
what proves a deployment's settings is the paid round trip of Step 8, and for
its price the quote there, before it opens and after any change of them. The
table is everything this Worker reads from its configuration, `src/ready.rs`'s own (a test holds the two
equal). A value is used exactly as it is set, nothing trimmed: one with a space
around it, or one that still carries a placeholder of the tracked configuration
(`<…>`), is not of its form.

| name | kind | needed by | what it must be |
|---|---|---|---|
| `PUBLIC_URL_BASE` | variable | `/upload`, `/renew` | `https://` and a host's full name in lower case (this machine alone may be `http://localhost`), with a port or a path when it has one, the path's parts of letters, digits, `-`, `.`, `_` and `~` and none of them empty; no user, query or fragment; without the `/cdn` this Worker adds; an `r2.dev` one with no path, the bucket being served at its root; not the bucket's S3 endpoint, which serves no public read |
| `PRICE_PER_GB_MO` | variable | `/upload`, `/renew` | a number above 0, 1000 at most |
| `WALLET_STORAGE_URL` | variable | `/upload`, `/renew` | `https://` and a host's full name in lower case (this machine alone may be `http://localhost`), with a port or a path when it has one, the path's parts of letters, digits, `-`, `.`, `_` and `~` and none of them empty; no user, query or fragment; without the `/.well-known/auth` this Worker adds |
| `OVERLAY_SUBMIT_URL` | variable | `/upload`, `/renew`; where `OVERLAY` is bound, when it is set | `https://` and a host's full name in lower case (this machine alone may be `http://localhost`), with a port or a path when it has one, the path's parts of letters, digits, `-`, `.`, `_` and `~` and none of them empty; no user, query or fragment; without the `/submit` or `/lookup` this Worker adds; not the tracked configuration's own host, unless `OVERLAY` is bound |
| `R2_S3_ENDPOINT_HOST` | variable | `/upload` | the bucket's S3 endpoint, the host's name alone: the account's id (32 lowercase hex digits), the bucket's jurisdiction if it has one (`.eu`), and `.r2.cloudflarestorage.com`; no scheme, port, slash or bucket's name |
| `R2_BUCKET` | variable | `/upload` | a bucket's name: 3 to 63 lowercase letters, digits and hyphens, no hyphen at either end |
| `MIN_HOSTING_MINUTES` | variable | `/upload`, when it is set | a number, 0 or more |
| `SERVICE_NAME` | variable | neither | any text |
| `SERVER_PRIVATE_KEY` | secret | `/upload`, `/renew` | a private key: 64 hex digits, a secp256k1 scalar |
| `ADMIN_WALLET_PRIVATE_KEY` | secret | `/upload`, `/renew` | a private key: 64 hex digits, a secp256k1 scalar |
| `R2_ACCESS_KEY_ID` | secret | `/upload` | 32 lowercase hex digits |
| `R2_SECRET_ACCESS_KEY` | secret | `/upload` | 64 lowercase hex digits |
| `ADMIN_IDENTITY_KEYS` | secret | neither | public keys of 66 lowercase hex digits each, commas between them |
| `AUTH_SESSIONS` | key-value namespace | `/upload`, `/renew` | bound |
| `CLAIMS` | D1 database | `/upload`, `/renew` | bound |
| `UHRP_FILES` | R2 bucket | `/upload`, `/renew` | bound |
| `POST_UPLOAD_QUEUE` | queue | `/upload`, `/renew` | bound |
| `OVERLAY` | service | neither | bound |
| `COMPOSER_DRAFTS` | key-value namespace | neither | bound |

Without an `OVERLAY` binding, `OVERLAY_SUBMIT_URL` must be set, and the tracked
configuration's own value, a placeholder, does not do.

When a row or a table fails the check the answer is the signed
`503 ERR_PAYMENT_UNAVAILABLE` (`retryable: true`, `Retry-After: 5`), in place
of the 402 and for a request that carries a payment: the payment is not read
and the wallet is not called, so the same payment may be sent once the
deployment is mended. A payment recorded `unconfirmed` (below) is answered as
such here too, naming it. The answer does not say what is wrong; the Worker's
log names each row and what is wrong with it, never its value (`wrangler tail`:
`not served: …`). The tables are read once in an isolate's life. The routes
that take no payment do not make this check.

Two rows are read before it, by the authentication that every route but `/`,
`/health`, `/quote` and `/.well-known/x402-info` passes. With
`SERVER_PRIVATE_KEY` not set the answer on each of those routes is an unsigned
500 with no code; with one that is not a private key, or with `AUTH_SESSIONS`
not bound, it is an unsigned `500 ERR_CONFIG`. No price is told and no payment
is read, and the log names the row (`SERVER_PRIVATE_KEY not set`, `middleware
rejection: …`). It cannot be the signed 503: without the key there is nothing
to sign an answer with, and without the sessions no client to sign it for.

`tests/workerd` (`node run.mjs worker`) runs the Worker in Miniflare without
the `CLAIMS` binding, with the binding and no tables, without the newest
migration, without `PUBLIC_URL_BASE`, with settings of another form than their
rows', and without each of the two rows above.

**The cutover from a release before 0.3.1 is two deploys.**

1. Deploy this release with the `CLAIMS` binding absent from the config
   (the paid routes answer the retryable 503 and serve nothing; the routes
   that take no payment are unaffected).
2. Wait three minutes after that deploy has reached every request (with
   a gradual deployment, from when the new version takes 100%).
3. Deploy this release with `CLAIMS` bound and migrated (the order above).

A rollback across it takes the same two steps: first this release with
the `CLAIMS` binding absent, a wait of three minutes, then the earlier
release.

Three minutes is a margin the operator chooses, not a platform bound:
Cloudflare documents that a key-value write may take up to 60 seconds or
more to be visible at other locations, and states no fixed time for a
deploy to reach every location, so the wait is that documented minute
with room for requests still running on the version before.

### Reading the claims ledger

Each paid request's claim is a `payment_claims` row (`nonce` is the
payment's derivation prefix, `txid` its transaction, `released` 0 while
the claim is held). Each claim has a `payment_grants` row under the same
prefix, written before the wallet is asked about the payment. A claim of this
release that stands without one is a payment the wallet was not asked about:
it gets its row when the same payment is presented again, at the price of that
request. The claims held for
more than ten minutes with no grant row (the ten minutes count from the claim's
first write, `created_at`):

```bash
wrangler d1 execute CLAIMS --remote --command "SELECT c.nonce, c.txid, c.created_at FROM payment_claims c LEFT JOIN payment_grants g ON g.prefix = c.nonce WHERE g.prefix IS NULL AND c.released = 0 AND c.created_at < unixepoch() - 600"
```

A grant row's `state`:

| state | meaning |
|---|---|
| `unconfirmed` | the payment is claimed and the wallet has not credited it: the row is written before the wallet is asked, so one of the last minutes may be a request still running, and it stays when the wallet answers anything but a credit, when its answer does not come, and when the request ends first. The payer is answered `503 ERR_PAYMENT_UNCONFIRMED` with the payment's txid and, in `walletDescription`, the wallet's sentence, and the claim is held. `satoshis` is the price asked, `file_size` and `minutes` (and `uhrp_url` on `/renew`) what it was for. The same payment presented again moves it to `paid` once the wallet accepts it; nothing else ends it |
| `paid` | the wallet accepted the payment and no service is recorded. With `answered_at` null after ten minutes: a request that ended before its answer was recorded, or whose second grant write failed, served at most once; its `renewals` row says how far it came. A `/renew`'s `object_identifier` is a value of the request's own (`request:…`) until the request's answer is recorded, and the file's object identifier after; where the hourly pass finds the take of a request whose answer was not recorded, it is null from then on. On `/renew` with `answered_at` set (status 500 or 502): the payment was taken and no renewal was served; its `renewals` row says what the renewing step came to |
| `granted` | `/upload` answered 2xx; `/renew` answered 200, a broadcaster having taken the renewing transaction (or the hourly pass found the take later) |
| `refused` | `/upload` answered otherwise (its `status`): the payment was accepted and the route did not serve it. `/renew` never writes it |

A payment's grant row and its `renewals` row (`upload:<object identifier>`
for an `/upload`, the payment's prefix for a `/renew`, below) are written in
one transaction, tried twice. When neither try lands, nothing is served and
the grant row still reads `unconfirmed`: the payer is answered the 503 that
names the payment, and the same payment presented again is served at most once. When
one landed and its answer did not arrive, the payer is answered that same 503
and nothing is served: the grant row reads `paid` with `answered_at` null, the
next presentation is the 409, and the payment is the operator's to settle, its
`renewals` row on the lists below (a `/renew`'s `not_made` from then on, an
`/upload`'s `no_file` at its end).

The payments with no word, oldest first. The payer's next presentation of the
same payment settles it once the wallet credits it; a payer who does not come
back is the operator's to settle. A listed payment may be with the wallet, or
be one the wallet refused for good: the wallet's own record of the `txid` says
which, and the Worker's log has the wallet's sentence at each presentation
(`wrangler tail`: `no word from the wallet on the payment <txid>: …`). The row
does not keep the sentence:

```bash
wrangler d1 execute CLAIMS --remote --command "SELECT prefix, txid, route, identity_key, satoshis, uhrp_url, file_size, minutes, datetime(paid_at, 'unixepoch') AS asked FROM payment_grants WHERE state = 'unconfirmed' ORDER BY paid_at"
```

A held claim with no grant row is one of:

- a claim of this release whose request ended before its payment was recorded,
  and whose payment was not presented again: the wallet was not asked about it.
  The payer's next presentation of the same payment, at the price of that
  request, records it, asks the wallet and is served at most once. When that price is
  above what was paid the answer is a 400, the wallet is not asked, and the
  claim stays on this list. Its
  key-value record carries `"payment": "recorded"` in its metadata
  (`wrangler kv key list --binding AUTH_SESSIONS --remote --prefix
  "auth:nonce:payment-derivation-prefix:<prefix>"` shows it), reads
  `released:<txid>`, or is absent;
- a claim made before this release, or a prefix held from its key-value record
  (its `txid` is the record's, or none for a prefix consumed before records
  named a transaction). The same payment presented again is the 409, and the
  claim is the operator's to settle.

The Worker has no route that releases a claim. An operator repairs only a
claim that two runs of the query above, at least ten minutes apart, both
list; a claim one run lists and the other does not is left as it is. The
store's release is two writes, the key-value record and then D1; an
operator who has checked
that nothing was served for the claim (the wallet storage server holds no
accepted action for its `txid`, and the logs show no 2xx for its prefix)
makes the same two writes:

```bash
# 1. The record, when it is still the txid itself (skip it when it reads released:<txid>).
wrangler kv key get --binding AUTH_SESSIONS --remote "auth:nonce:payment-derivation-prefix:<prefix>"
wrangler kv key put --binding AUTH_SESSIONS --remote "auth:nonce:payment-derivation-prefix:<prefix>" "released:<txid>"
# 2. D1: the middleware's release statement.
wrangler d1 execute CLAIMS --remote --command "UPDATE payment_claims SET released = 1 WHERE nonce = '<prefix>' AND txid = '<txid>'"
```

The released transaction is then served once on its retry, and no other
transaction can take the prefix.

### The renewals and the hourly pass (0.3.5)

Each paid `/renew` has a `renewals` row under the payment's prefix (migration
`0002_renewals.sql`, applied before the deploy as above). It is written with
the grant, with the outcome `not_made` and no `renewing_txid`; it becomes
`no_word`, with its `renewing_txid`, before the renewing transaction is
handed to the wallet, and is settled once the route has the wallet's word. A
request that ends before the first of these leaves it `not_made`, on the
operator's list below; one that ends between the two leaves it `no_word` for
the pass. Its columns: `payment_txid`, `renewing_txid`,
`outcome` (`served`, `not_made`, `no_word`; `advertising` and then
`advertised` for an advert, under the prefix `advert:<txid>`, with no grant
of its own: `payment_txid` is the payment of the upload it advertises, and is
empty for an advert `/advertise` sent; its row is written `advertising`, its
advert `pending`, before the advert is handed to the wallet, and reads
`advertised` once a broadcaster took it, and `owed` when the wallet, asked,
names none that did; `awaiting_file`, `advertising`,
`owed`, `advertised` and `no_file` for a paid upload, below),
`advert` (`admitted`, `pending`, `refused`, `stopped`, or null when the
advert has no duty; an `advert` of `not_admitted` is read as `pending`),
`runs`, `reason` (the overlay's last answer that was not an
admission, its kind first: `no answer: …`, `no answer within the
deadline`, `HTTP <status>`, `not an admission: …`, `an empty admission:
…` when the overlay's lookup did not hold the advert's output either; for
a refusal, `HTTP <status>: <the overlay's message>`),
`new_expiry_time`, `advert_beef` (base64 of the renewed
advert's Atomic BEEF, kept up to 512 KiB; on an upload's row, JSON of the
stored object's `etag` and `version` as the bucket reports them, and its
`uhrpUrl` once it is hashed), `queued_until`, `queue_tries`,
`created_at`, `updated_at`.

A paid upload has a row under `upload:<object identifier>` from the moment
its payment is taken, written with its grant; `payment_txid` is the payment.
Its `outcome`:

| outcome | meaning | what moves it |
|---|---|---|
| `awaiting_file` | paid; the file not yet seen | a delivery of the object's event: `advertising`. From 900 seconds after the payment on, each run of the hourly pass asks the bucket for the object, one HEAD (at most 100 rows a run): there, and stored at least 900 seconds ago, `owed`, its event put on the queue; not there, asked for again on a later run, until 690,400 seconds after the payment (the upload URL's 604,000 and a day): then `no_file` |
| `advertising` | one delivery has it, until `queued_until` (30 minutes); another delivery that finds it so comes again ten minutes later | the delivery's end: `advertised` or `owed`; past `queued_until`, the next delivery or the pass |
| `owed` | the file seen, its advert not yet standing; `reason` is why the last delivery did not advertise it | the next delivery: `advertising` |
| `advertised` | a broadcaster took its advert; `renewing_txid` is the advert's txid, whose own `advert:<txid>` row carries the same `payment_txid` | nothing; `stopped` (its `advert`) when another file is stored under the object |
| `no_file` | paid; no file was put | a delivery of the object's event: `advertising` |

An `owed` row is `stopped` (its `advert`) when the object is not stored,
names no uploader or no expiry, or its term has ended, when the stored file
is not the one the row was seen with, when the route refused the upload
after its payment, and at 72 runs. An `awaiting_file` row is `stopped` when,
past its 690,400 seconds, 72 runs could not ask the bucket for its object;
before them such a run is not counted. A delivery finds the row by its key.
For an object with no row it opens one that names no payment (`payment_txid`
empty); the lists below then read the payment from the object's grant. An
event whose row cannot be written goes on the queue again as a new message,
ten minutes later.

A row whose `reason` is `the stored file is not the one this payment was seen
with` names a payment that bought one file while its object holds another. On
an `advertised` row the advert stands for the first file, and `/renew` answers
the free 404. Nothing of the second is advertised. What to do with it is the
operator's: the object put back, or deleted.

The Worker's scheduled handler runs the hourly pass. Its trigger is the
line `wrangler.toml` and `wrangler.composer.toml` both carry:

```toml
[triggers]
crons = ["0 * * * *"]
```

Each deployed config carries it. A deployment whose config has no cron line
serves renewals and runs no pass: once the queue's deliveries of a re-submit
are over, a `pending` advert is not submitted again, the wallet is not asked
about a `no_word` row, an `owed` upload is not put on the queue again, and
an `awaiting_file` upload is not asked for. Those rows then wait for an
operator; the pass takes them from its first run after a deploy with the
line.

A run reads at most 20 rows, fewest `runs` first and then oldest, so rows
that keep faulting do not hold newer ones back, and reads each once: a
served row whose grant still reads `paid` (the grant's second write did not
land) has its grant set `granted`; a `pending` row whose `queued_until` is
null or past gets one submit of its advert to the overlay (an advert's row
that reads `advertising` or `owed` first gets one `findProvenTxReqs` question
to the wallet: a take makes it `advertised` and its advert is submitted in the
same run, an advert the wallet did not make is `owed` and `stopped`, and no
word leaves it `owed` and `pending` for the next run), and after an
empty admission one lookup of the advert's outpoint at the same overlay
(`ls_uhrp`, through the same binding), which settles it `admitted` when the
overlay holds the output as the advert's transaction's; a row `no_word`
whose grant is `paid` gets one `findProvenTxReqs` question to the wallet for
its `renewing_txid` (a take grants it and submits its advert in the same
run); an `owed` upload whose `queued_until` is null or past has its object's
event put on the queue, for the consumer to advertise. Beside these, a run
takes at most 100 uploads still `awaiting_file` 900 seconds or more after
their payment, one HEAD each, the oldest first; a row asked for goes behind
those that have waited longer (`queued_until` is the time it was last asked
for), so each has its turn when more than 100 wait. A put file whose event
has not come is so found by the first run 900 seconds or more after the PUT
while at most 100 wait. A fault, no word, or an event put on the queue adds
one to `runs`; at 72 runs the row is `stopped`. While more than 20 rows wait, a row
with more runs waits its turn, so its 72 runs can take longer than three
days. The overlay's answer is a refusal only when it is a 400 in its error
shape naming its script interpreter's refusal of the transaction's spend
(the code `ERR_SCRIPT_REFUSED`, or a message starting `script verification
failed (subject `); every other answer, every other 4xx included, is a fault
and is tried again within these bounds.

What the pass sends out, at most, in an hour: 20 submits to this
deployment's overlay (the `OVERLAY_SUBMIT_URL` host, through the `OVERLAY`
binding when it is bound) and 20 lookups there after an empty admission, and
20 questions to the wallet (a wallet call is a BRC-103 handshake and one
request), or 20 messages on the queue: each row is one of the kinds, and one
whose take the wallet names has its question and its submit; and 100
HEADs of the bucket (2,400 a day), each followed by one write of its row and,
when the object is there, a message on the queue. With no upload
`awaiting_file` the bucket is asked nothing. A row the overlay admits is then
announced once to the other hosts
(the SHIP fan-out: the trackers' lookups and the hosts they name). An advert
the overlay admits inside a request (`/renew`, `/advertise`) has that
fan-out put on the queue, one message delivered once. The pass makes and
signs no transaction and reads and writes no byte of a stored object.

The rows waiting on an operator, the not-made renewals (payments taken with
no renewal served; one created in the last few minutes may still be in its
request), and the uploads and adverts still owed:

```bash
wrangler d1 execute CLAIMS --remote --command "SELECT r.prefix, COALESCE(NULLIF(r.payment_txid, ''), u.txid) AS payment_txid, r.renewing_txid, r.outcome, r.advert, r.runs, r.reason, COALESCE(g.satoshis, u.satoshis) AS satoshis, COALESCE(g.state, u.state) AS state, datetime(r.created_at, 'unixepoch') AS created FROM renewals r LEFT JOIN payment_grants g ON g.prefix = r.prefix LEFT JOIN payment_grants u ON r.prefix LIKE 'upload:%' AND u.route = '/upload' AND u.object_identifier = substr(r.prefix, 8) WHERE r.advert IN ('refused', 'stopped') OR r.outcome IN ('not_made', 'no_word', 'owed', 'advertising') ORDER BY r.created_at"
```

An upload `awaiting_file` waits on its payer and is not in that list. The
uploads paid for whose file was not put, each with its object identifier (in
`prefix`), the payment, its satoshis, the size and the minutes it was for,
the payer's identity key and the time of the payment (nothing of them is
stored, and the Worker moves them only if the file's event comes after all).
The Worker makes no refund; whether to make one is the operator's decision:

```bash
wrangler d1 execute CLAIMS --remote --command "SELECT r.prefix, r.payment_txid, g.satoshis, g.file_size, g.minutes, g.identity_key, datetime(r.created_at, 'unixepoch') AS paid FROM renewals r LEFT JOIN payment_grants g ON g.route = '/upload' AND g.object_identifier = substr(r.prefix, 8) WHERE r.outcome = 'no_file' ORDER BY r.created_at"
```

A `refused` advert is the overlay's answer, with its `reason`; the Worker
does not submit it again. A `stopped` row is tried no more. An operator
resets either, which puts it back to the pass with no runs:

```bash
wrangler d1 execute CLAIMS --remote --command "UPDATE renewals SET advert = CASE WHEN outcome = 'no_word' OR prefix LIKE 'upload:%' THEN NULL ELSE 'pending' END, runs = 0, queued_until = NULL, updated_at = unixepoch() WHERE prefix = '<prefix>' AND advert IN ('refused', 'stopped') AND NOT (prefix LIKE 'upload:%' AND outcome = 'advertised')"
```

When to reset, by the row's `reason`: a `stopped` row once the overlay (or
the wallet, for a row whose `outcome` is `no_word`) answers again; a
`refused` row when the overlay's reason points at the overlay rather than at
the transaction (its script interpreter, or a source of the transaction it
did not hold), once that is mended; an `owed` `advert:<txid>` row once the
wallet's record shows that advert sent (the pass asks the wallet again, and
submits it only after a take); an upload's `owed` row once what its `reason` names is mended (an upload whose
object is not stored or is another file, or whose term has ended, is stopped
again); an `awaiting_file` row once the bucket answers. A reset row is taken
by the pass at its next run. The statement leaves an upload that is
`advertised` and `stopped` (another file under its object, above) as it is, on
the list: its advert stands, and the first file's event, once that file is put
back, takes the `stopped` off.

**A rollback to 0.3.4 or 0.3.3** keeps migration `0002` in place: each
reads and writes `payment_claims` and `payment_grants` only, and `0002`
alters neither. Remove the `[triggers]` line from the config deployed with
either, which has no scheduled handler.

**A rollback to 0.3.5** first sets the rows this release wrote `pending` to
`not_admitted`:

```bash
wrangler d1 execute CLAIMS --remote --command "UPDATE renewals SET advert = 'not_admitted' WHERE advert = 'pending' AND outcome NOT IN ('advertised', 'advertising', 'owed')"
```

The `advert:<txid>` and `upload:<object identifier>` rows (outcomes
`advertising`, `advertised`, `awaiting_file`, `owed` and `no_file`), the grant
state `unconfirmed` and the queue's `{"advertFanOut": "<prefix>"}` message are
this release's. List the uploads still `owed` and the payments `unconfirmed`
with the queries above before the rollback: they wait until this release is
deployed again. Its pass then takes up the uploads `owed` and `awaiting_file`,
and an `unconfirmed` payment is served at most once when its payer presents it
again; so is one whose claim of this release has no grant row, at the price of that
request.

---

## Step 2 — Generate R2 API keys (dashboard only)

R2's S3-compatible API keys are not creatable via `wrangler` CLI. Generate in the dashboard:

1. Cloudflare dashboard → **R2** → **Manage R2 API Tokens** → **Create API Token**.
2. **Permissions**: Object Read & Write.
3. **Specify bucket**: `uhrp-prod` (not account-wide — scope down).
4. **TTL**: none (rotate manually).
5. Click **Create API Token**.

Where browsers upload, the bucket needs a CORS rule (R2 → bucket →
**Settings** → **CORS Policy**) that allows `PUT` from the site's origin and,
in `AllowedHeaders`, each header of `/upload`'s `requiredHeaders` a browser
sends itself: `x-amz-meta-uploaderidentitykey`, `x-amz-meta-custom-time`,
`if-none-match`, and `content-type` when the client sets one. Set it before
the deploy.

**Success**: you see a page with `Access Key ID` and `Secret Access Key`. **Copy both immediately — the secret is shown once.** Paste into your password manager; they'll be consumed as Worker secrets in Step 3.

---

## Step 3 — Set Worker secrets

**Success**: `wrangler secret list` shows all five names below. Values never leave your shell — they're encrypted by CF.

```bash
echo "<hex-32-bytes>"                | npx wrangler secret put SERVER_PRIVATE_KEY
echo "<hex-32-bytes>"                | npx wrangler secret put ADMIN_WALLET_PRIVATE_KEY
echo "<comma-separated-hex-pubkeys>" | npx wrangler secret put ADMIN_IDENTITY_KEYS
echo "<r2-access-key-id>"            | npx wrangler secret put R2_ACCESS_KEY_ID
echo "<r2-secret-access-key>"        | npx wrangler secret put R2_SECRET_ACCESS_KEY
```

Reference values (key derivations, BRC-31 identity pubkey):
- `SERVER_PRIVATE_KEY` — BRC-31 server identity. 64 hex digits, one-shot generation: `openssl rand -hex 32`.
- `ADMIN_WALLET_PRIVATE_KEY` — wallet-infra admin wallet, signs UHRP PushDrop adverts. 64 hex digits. Must match an identity wallet-infra has funded.
- `ADMIN_IDENTITY_KEYS` — lowercase hex pubkeys (33-byte compressed, 66 digits) of admins allowed to call `/advertise`. Commas between them, no whitespace required.
- `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` — from Step 2: the `Access Key ID`, 32 lowercase hex digits, and the `Secret Access Key`, 64 (the token's own value, shown on the same page, is neither).

---

## Step 4 — Populate `wrangler.toml` placeholders

**Success**: `grep -n '""' wrangler.toml` in the `[vars]` block returns no quoted-empty lines; `PUBLIC_URL_BASE` has a real `https` URL, and `R2_S3_ENDPOINT_HOST` the bucket's S3 endpoint as a host's name alone, with no `https://` and no slash (each setting's form: the table in Step 1, "The payment claims ledger").

Edit `wrangler.toml`:

| Line (approx) | Var | Value |
|---|---|---|
| 20 | `PUBLIC_URL_BASE` | Your R2 custom-domain origin — e.g. `"https://storage.example.com"`. Until you cut DNS in Step 10, you can leave this as the R2-default `https://pub-<hash>.r2.dev`, with no path, which R2 gives you when you enable the public bucket — **but only for non-prod testing**. Production must be a custom domain you control. This Worker adds `/cdn/<id>` itself, and an R2 custom domain serves the bucket at its root, so it takes no path. |
| 23 | `R2_S3_ENDPOINT_HOST` | `"<account_id>.r2.cloudflarestorage.com"`, your Cloudflare account ID (a bucket with a jurisdiction: `<account_id>.eu.r2.cloudflarestorage.com`, <https://developers.cloudflare.com/r2/reference/data-location/>). The host's name alone: no scheme, port, slash or bucket's name, and not the custom domain. The account ID is also in `secrets.md`. |
| 37 | `kv_namespaces[].id` | From Step 1's output. |

---

## Step 5 — Wire R2 event notifications to the queue

R2 → Queue event notifications are a newer CF feature. As of April 2026, **the CLI command `wrangler r2 bucket notification create` works**; the dashboard equivalent is under R2 → bucket → **Settings** → **Event notifications** → **Add notification**. If the CLI flags have changed by the time you read this, fall back to the dashboard.

**Success**: `wrangler r2 bucket notification list uhrp-prod` shows one rule with `event-types: [object-create]` and `queue: uhrp-post-upload`.

```bash
wrangler r2 bucket notification create uhrp-prod \
  --event-types object-create \
  --queue uhrp-post-upload
# Expected: "Added notification rule to bucket 'uhrp-prod'."
```

Why `object-create` specifically: our queue consumer (`src/queue/mod.rs`) only advertises newly-created objects (`PutObject`, `CopyObject`, `CompleteMultipartUpload`). Delete events are skipped at the consumer, but wiring them to the queue just burns CPU. Keep the subscription narrow.

---

## Step 6 — First deploy

**Before it**: the `CLAIMS` database exists, is bound in the config being
deployed, and has `migrations/` applied (Step 1, "The payment claims
ledger"). Without it the paid routes answer 503 and serve nothing. Moving
an instance from a release before 0.3.1 is the two deploys of "The cutover
from a release before 0.3.1" (Step 1).

**Success**: `npm run deploy` prints `Uploaded bsv-storage-cloudflare` and a URL of the form `https://bsv-storage-cloudflare.<account>.workers.dev`. Save that URL.

```bash
./scripts/deploy.sh
# or equivalently:
export CLOUDFLARE_API_TOKEN="<from secrets.md>"
worker-build --release
npm run deploy
```

---

## Step 7 — Smoke test

**Success**: `curl` returns HTTP 200 and the expected JSON body.

```bash
WORKER_URL="https://bsv-storage-cloudflare.<account>.workers.dev"

# Health check — unauthenticated.
curl -sS "$WORKER_URL/"
# Expected: {"status":"success","message":"bsv-storage-cloudflare running"}

# Quote — unauthenticated, pricing round-trip.
curl -sS -X POST "$WORKER_URL/quote" \
  -H 'content-type: application/json' \
  -d '{"fileSize":1048576,"retentionPeriod":43200}'
# Expected: {"quote":<positive-integer>}
```

A 500 on `/quote` means `PRICE_PER_GB_MO` is missing or is not a number. The route reads no secret.

---

## Step 8 — Prove the settings: one paid upload, one fetch, one paid renewal

Do this before the deployment opens to payers, and again after any change of a
setting, a secret or a binding. The check before the price (Step 1) finds what
is absent or not of a form the code can use; a value that is well formed and
wrong passes it. This step proves the addresses, the bucket, the wallet and the
overlay. It does not prove the price or the least term: a file this small for a
short term costs the least price there is, 1,000 satoshis, at every
`PRICE_PER_GB_MO` the check admits, so the price is checked by a quote (5,
below). The step costs two payments, each the price its 402 asks. Run it with
any client that pays a 402 of this protocol (PROTOCOL.md).

**Success**: the fetched bytes are the file's own, the upload's row reads `advertised`, `/renew` answers 200 and its advert is `admitted`, and the quote is your own figure.

1. **One paid `/upload`**, a small file for the shortest term: 32 fresh random bytes (`head -c 32 /dev/urandom > proof.bin`), new at each run, since a fixed small file can be one another uploader has already stored, and `/renew` goes by the file's content. The body is `{"fileSize": 32, "retentionPeriod": <MIN_HOSTING_MINUTES, or 1 when it is 0 or not set>}`: a `retentionPeriod` of 0 is answered a free 400. The advert ends five minutes after the term, six minutes after the payment for a term of 1: a file whose event is read later than that is not advertised (its row is `stopped`), and `/list` leaves out an advert that has ended. Where that is too short to finish the step, ask for 60 minutes. PUT the file to the answer's `uploadURL` with every header of `requiredHeaders`; the PUT is answered 200. (The server key, the wallet, the S3 endpoint's host, the bucket's name and the R2 keys.)
2. **One fetch of the file by its public address**, `<PUBLIC_URL_BASE>/cdn/<id>`, `<id>` being the last part of `uploadURL`'s path: the bytes you put. (`PUBLIC_URL_BASE`, and that it serves the bucket the file was put in.)
3. **The upload's row** reads `advertised` within a few minutes (the bucket's binding, the event notification, the queue and the advert's wallet):

   ```bash
   wrangler d1 execute CLAIMS --remote --command "SELECT outcome, advert, reason FROM renewals WHERE prefix = 'upload:<id>'"
   ```

4. **One paid `/renew`** of that file, `{"uhrpUrl": "<its UHRP URL, from /list>", "additionalMinutes": 1}`: a 200 with `overlayAdmission: "admitted"`. A `pending` one is settled by the queue or the hourly pass, on the row under the payment's prefix; the deployment is proved when that row's `advert` reads `admitted`. (The overlay.)

5. **The price, by a quote.** `/quote` for 1,000,000,000 bytes and 43,200 minutes (one GB for 30 days) answers `PRICE_PER_GB_MO` in satoshis: `PRICE_PER_GB_MO` × 100,000,000 ÷ the day's BSV price in USD, rounded down (at 0.05 and 15 USD, 333333). Compare it with the figure you mean to charge. An answer of 1000 is the least price, not the setting's own. `MIN_HOSTING_MINUTES` is read, not proved: see that it is the least term you mean.

   ```bash
   curl -sS -X POST "$WORKER_URL/quote" \
     -H 'content-type: application/json' \
     -d '{"fileSize":1000000000,"retentionPeriod":43200}'
   ```

Where a part does not come, what shows the payment (the lists are Step 1's: the payments with no word under "Reading the claims ledger", the waiting rows and the files not put under "The renewals and the hourly pass"):

| what fails | what to mend | what shows the payment |
|---|---|---|
| `/upload` or `/renew` answers `503 ERR_PAYMENT_UNCONFIRMED` | `WALLET_STORAGE_URL` or the wallet; the answer's `walletDescription` | the list of payments with no word |
| the PUT is refused (1) | `R2_S3_ENDPOINT_HOST`, `R2_BUCKET` or the R2 keys | the upload's row, by the query of 3: `awaiting_file`. No list names it until it ends `no_file`, 690,400 seconds (eight days) after the payment: then the list of files not put |
| the fetch does not give the bytes (2) | `PUBLIC_URL_BASE`, or the bucket it serves | the upload's row, by the query of 3, which goes on to `advertised` all the same. No list names it |
| the row stays `awaiting_file` after the PUT (3) | the event notification (Step 5), or `UHRP_FILES` and `R2_BUCKET` naming two buckets | the upload's row, by the query of 3. No list names it while it is `awaiting_file`. An hourly run finds a file in the bucket whose event has not come, and the row goes on from there: one that moves only then says the notification is missing |
| the row reads `owed`, or stays `advertising` (3) | what its `reason` says: the wallet, the bucket or the queue | the list of waiting rows |
| `/renew` answers an error that names the payment, the renewal not made or not confirmed (4) | the wallet | the list of waiting rows (`not_made`, `no_word`) |
| `/renew` answers 200 and its advert stays `pending` (4) | `OVERLAY_SUBMIT_URL` or the `OVERLAY` binding | the renewal's row, by the query below. No list names it until it is `refused` or `stopped`: then the list of waiting rows |

A renewal's row, by its payment's txid:

```bash
wrangler d1 execute CLAIMS --remote --command "SELECT prefix, outcome, advert, reason FROM renewals WHERE payment_txid = '<txid>'"
```

---

## Step 9 — Parity against nanostore

**Success**: `parity diff` exits 0 on `/quote` (the only currently-ported route with a parity harness — see `tests/parity/src/main.rs`).

```bash
# Identity is auto-generated on first run at tests/parity/.identity.json
# (gitignored). For CI, override via PARITY_IDENTITY_KEY (see secrets.md).
cargo run -p parity --bin parity -- diff \
  --route /quote \
  --local "https://bsv-storage-cloudflare.<account>.workers.dev"
# Expected: "parity diff: /quote ✅ match" (exact text per the harness).
```

If the diff fails, the output includes the differing JSON fields. The most common drift points are `quote` rounding (exchange-rate fetch timing) and header casing.

---

## Step 10 — DNS cutover to the user-facing domain

> **User decision — do not execute until ready.** This is the step that flips production traffic off `nanostore.babbage.systems`.

**Success**: `dig +short storage.example.com` resolves to a Cloudflare edge IP; `curl https://storage.example.com/` returns the same health body as Step 7; the parity harness is green against the new domain.

1. **Create R2 custom domain** (dashboard only): R2 → `uhrp-prod` → **Settings** → **Custom Domains** → **Connect domain**. Enter `storage.example.com`. CF adds the CNAME automatically if the zone is on CF.
2. **Update `wrangler.toml`**:
   ```toml
   routes = [
     { pattern = "storage.example.com", custom_domain = true }
   ]
   ```
   and set `PUBLIC_URL_BASE = "https://storage.example.com"`.
3. **Redeploy**: `./scripts/deploy.sh`, then Step 8 again: `PUBLIC_URL_BASE` has changed.
4. **TTL guidance**: drop the existing `nanostore.babbage.systems` CNAME TTL to 300s at least 24h before cutover so rollback (Step 12) propagates in five minutes, not an hour.
5. **Watch `wrangler tail`** for the first 10 minutes post-cutover. A flood of 5xx means roll back.

---

## Step 11 — GCS → R2 data migration plan

Since UHRP URLs are content-addressed (`cdn/<id>` is stable across backends), a bulk copy preserves every URL. We do this with `rclone` in one shot.

**Success**: `rclone size gcs-prod:<bucket>/cdn` equals `rclone size r2-prod:uhrp-prod/cdn` after migration.

`scripts/migrate-gcs-to-r2.sh` is a copy-paste-ready template. **It's guarded by an `exit 1` at the top** — remove that only after reviewing the source/destination paths. Key flags:

- `--transfers 16` — parallelism. R2 handles this fine; GCS egress is the limiter.
- `--checksum` — MD5-checksum both sides. Required: a corrupted copy would silently serve wrong bytes for that UHRP URL.
- `--no-update-modtime` — preserves GCS's upload time as R2's. Custom time is what matters for expiry, not modtime, but leaving modtime undefined on R2 is ugly.
- `--metadata` — copies `x-goog-meta-*` → `x-amz-meta-*` (rclone handles the translation).

**Objects copied to another bucket** have new versions there. For an upload whose row keeps an identity, `/renew` answers the free `404 ERR_FILE_NOT_FOUND` for the copy until the copy's object-create event has been read: then the row of an advertised upload takes the new version when the copy's bytes hash to its UHRP URL, and the row of one not yet advertised when the copy's ETag is the one it was seen with (a different ETag is read as another file and the row is `stopped`). So set the new bucket's event notification to the post-upload queue (Step 5) before the copy, and point the Worker's `UHRP_FILES` and `R2_BUCKET` at the new bucket before its events are delivered.

GCS → R2 bandwidth charges: GCS egress is ~$0.12/GB to the internet. R2 ingress is free. Budget accordingly — a 1 TB backlog is ~$120.

---

## Step 12 — Rollback plan

**Success**: `dig +short storage.example.com` resolves to Google/GCS again; `curl https://storage.example.com/quote` returns the familiar nanostore response.

If the cutover goes bad:

1. **DNS**: flip `storage.example.com` CNAME back to the GCP load balancer (or whatever it pointed at before). TTL of 300s means 5 min propagation.
2. **Stop R2 writes**: disable the R2 event notification (Step 5) — `wrangler r2 bucket notification delete uhrp-prod <rule-id>`. New uploads during the rollback window would otherwise land in R2 but not be advertised.
3. **Drain the queue**: the queue consumer will still advertise anything already enqueued. Either let it drain (safe — adverts are idempotent at the PushDrop level), or `wrangler queues purge uhrp-post-upload` if you're sure you want to lose pending messages.
4. **Clients are unaffected**: UHRP URLs are content-addressed, so URLs minted while R2 was primary still resolve to the same bytes in GCS (both backends hold the same object at `cdn/<id>`).

---

## Appendix A — Environment variable reference

| Var | Type | Source | Purpose |
|---|---|---|---|
| `CLOUDFLARE_API_TOKEN` | Shell env | `secrets.md` | wrangler auth — never OAuth in CI. |
| `CLOUDFLARE_ACCOUNT_ID` | Shell env | `secrets.md` | account-scoping for `wrangler`. |
| `PARITY_IDENTITY_KEY` | Shell env | generated | overrides `tests/parity/.identity.json` for CI. |

Worker-side vars and secrets are listed in Step 3 and `wrangler.toml`'s `[vars]` block.

---

## Appendix B — Worker resource limits

| Limit | Value | Relevance |
|---|---|---|
| Worker CPU per invocation | 300 s (`[limits] cpu_ms = 300000`, the platform's most; Workers Paid) | The queue's consumer hashes a whole object in one invocation, up to the 5,363,466,240 bytes `/upload` admits: 18 MB a second fits. Keep `max_batch_size = 1`, so an invocation hashes one object. |
| Workers Free | 10 ms of CPU per invocation; `[limits]` is a setting of Workers Paid | Leave the `[limits]` table out of the config deployed there. 10 ms does not hash a large file: its upload stays `owed`, listed with its payment. |
| Queue consumer wall clock | 15 minutes per invocation (<https://developers.cloudflare.com/queues/platform/limits/>) | Beside the CPU time: the largest object is read from the bucket, hashed and advertised inside it, so its read averages at least 6 MB a second. A delivery cut short leaves its row `advertising`, the pass's after 30 minutes. |
| Largest upload | 5,363,466,240 bytes (<https://developers.cloudflare.com/r2/platform/limits/>: 5 GiB less 5 MiB for one PUT) | `/quote` and `/upload` answer a larger `fileSize` 400 before any price. |
| Worker memory | 128 MB | The queue consumer hashes an object as a stream and holds one chunk at a time (`src/queue/mod.rs` `hash_r2_object`). `/advertise` takes an admin's `uhrpUrl` as given and does not hash the object. |
| Queue message size | 128 KB | R2 event payloads are <1 KB; no issue. |

---

## Appendix C — When things go wrong

| Symptom | Cause | Fix |
|---|---|---|
| `/quote` 500 with `ERR_INTERNAL` | `PRICE_PER_GB_MO` is missing or is not a number (a failed WhatsOnChain fetch is priced at the 15 USD/BSV fallback, not a 500) | Set it in `[vars]` and deploy. |
| `/upload` and `/renew` answer `503 ERR_PAYMENT_UNAVAILABLE` | Something the paid routes need is absent or not of a form the code can use (Step 1, "What the Worker answers without them") | `wrangler tail` names it; apply the migration, or set the binding, variable or secret. |
| A client's PUT is answered 412 | The file is already stored under that upload URL | Nothing: the upload is complete. Another file is another `/upload`. |
| A browser's PUT fails before it is sent | The bucket's CORS rule does not allow a header of `requiredHeaders` | Step 2's CORS rule. |
| `/upload` returns URL, but client PUT 403s | R2 API token wrong or scoped to a different bucket | Redo Step 2 + Step 3; ensure bucket name in token matches `R2_BUCKET` var. |
| New uploads never get adverted | Step 5 skipped (no event notification; each upload stays `awaiting_file` until an hourly run finds its file), or the upload is `owed` | `wrangler r2 bucket notification list uhrp-prod` to verify; the list of waiting rows ("The renewals and the hourly pass") gives each owed upload's payment and `reason`. |
| An upload's row is `advertising` past its `queued_until` | The delivery ended before its answer | Check that the deployed config carries `[limits] cpu_ms = 300000` and `max_batch_size = 1`. The hourly pass puts the row on the queue again by itself, up to 72 runs; the reset statement ("The renewals and the hourly pass") is for the row once its `advert` reads `stopped`. |
| Every authenticated route answers an unsigned 500 | `SERVER_PRIVATE_KEY` is not set or is not a private key, or `AUTH_SESSIONS` is not bound (Step 1, "What the Worker answers without them") | `wrangler tail` names it; set the secret or the binding. |
| `/advertise` returns 401 | Caller's BRC-31 identity not in `ADMIN_IDENTITY_KEYS` | `wrangler secret put ADMIN_IDENTITY_KEYS` with the correct comma-separated list. |
A line of a trial.
