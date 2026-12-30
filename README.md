# bsv-storage-cloudflare

UHRP file-storage service **0.3.6** on Cloudflare Workers, written in Rust
and compiled to WASM. It implements the six client routes of
[`@bsv/uhrp-storage-server`](https://github.com/bsv-blockchain/storage-server)
with Cloudflare R2 for file bytes and a post-upload Queue consumer for
advertisements. See the [wire specification](./PROTOCOL.md).

## Client routes

| Method | Path | Access | Purpose |
|---|---|---|---|
| POST | `/quote` | Public | Return the satoshi cost for a file size and retention period. |
| POST | `/upload` | BRC-31 + BRC-29 payment | Return a presigned R2 PUT URL and required headers for the paid upload. |
| GET | `/find` | BRC-31 | Look up metadata for a UHRP URL. |
| GET | `/list` | BRC-31 | List the caller's uploaded files. |
| POST | `/advertise` | BRC-31 + admin allowlist | Publish a UHRP advertisement for an uploaded object. |
| POST | `/renew` | BRC-31 + BRC-29 payment | Redeem the old advertisement and publish one with an extended expiry; served once a broadcaster takes the renewing transaction. |

The authenticated routes use the BRC-31 handshake through
`bsv-middleware-cloudflare`. On the paid routes, `/upload` and `/renew`,
a priced request without payment receives a signed **402 Payment Required**
challenge; the middleware verifies the BRC-29 payment before the handler runs.
See [request dispatch](./src/lib.rs) and the [route handlers](./src/routes/).

The router also dispatches `/drafts` and `/drafts/:id` (GET, PUT, DELETE,
BRC-31) for the Composer's score-draft sync. These routes are not part of the
nanostore surface; they answer only on deployments that bind the
`COMPOSER_DRAFTS` KV namespace (`wrangler.composer.toml`), and the 404 of any
unknown path otherwise. See the [drafts module](./src/routes/drafts.rs).

`/upload`'s price is for the size and the term, and the term's clock runs
from the payment. The upload URL lives seven days and stores one file, once
(a second PUT is R2's 412): an upload not put inside them ends, its payment
stays on the operator's list by name, and the service makes no refund by
itself (the operator may).

After `/upload`, the client PUTs bytes directly to R2 using the returned URL
and required headers, including the signed content length. Downloads are
public GETs at the configured public file URL. R2 object-create events feed
`POST_UPLOAD_QUEUE`; the consumer hashes the uploaded object and reuses the
advertisement creation flow to sign a UHRP PushDrop advertisement and submit
it to `tm_uhrp` on the bound overlay. Wallet storage supplies transaction
construction and storage. See the [upload handler](./src/routes/upload.rs),
[queue consumer](./src/queue/mod.rs) and [overlay
submitter](./src/overlay/mod.rs). The consumer hashes an object as a stream,
one chunk at a time. A paid upload has a row in `renewals` naming its
payment from the moment the payment is taken: `awaiting_file` until its file
is seen, `advertising` while the queue makes its advert, `owed` when that
did not end in one, and `advertised` once a broadcaster took it. The row
names the stored file it was seen with; another file under the same object
is not advertised under that payment. The hourly pass puts an owed upload on
the queue again, and looks for a put file whose event has not come: each run
asks the bucket for at most 100 files not yet seen, from 15 minutes after
their payment on. There, the upload is owed; still not there eight days
after the payment, the row ends `no_file`. The Worker serves no file bytes
and deletes no stored object; after its term an advert is not found by
`/find`. `/renew` extends it, before its term ends or after, while the file
is stored. `/upload`'s checks are free: a size that is not a whole number or
is over 5,363,466,240 bytes (R2's limit for one PUT), or a retention under
the minimum or over 69,000,000 minutes, is answered 400 on a free pass. Both
paid routes check what they need from the deployment before the price, and
answer a free 503 when a setting, a secret or a binding is absent or not of a
form the code can use. `SERVER_PRIVATE_KEY` and `AUTH_SESSIONS` are read before
the check, by the request's authentication: without either the answer is an
unsigned 500. The check does not find a value that is well formed and
wrong: a host proves its settings, before it opens and after any change of
them, by one paid upload, one fetch of the file by its public address and one
paid renewal, and its price by a quote
([DEPLOYMENT.md](./DEPLOYMENT.md), Step 8). Once a payment is taken, every
answer of `/upload` and `/renew` that is not a success carries
`paymentTxid`; so does the 503 `ERR_PAYMENT_UNCONFIRMED` of a payment the
wallet did not credit, whatever it answered, with the wallet's own sentence in
`walletDescription`. The same payment is presented again as it is and served at
most once: until it is settled its payer meets no other answer. A paid `/renew`
HEADs the stored object before its 402, compares it with the upload's row, and
reads or writes none of its bytes. A renewal's minutes
count from the later of the advert's expiry and now, so all of them lie
ahead, and the 402 names the new expiry. It is served once a broadcaster
takes the renewing transaction; the request gives the overlay a few seconds
for the renewed advert's admission and answers it in three words,
`overlayAdmission`: `admitted`, `pending` or `refused`. Every submit to the
overlay carries `x-submit-mode: broadcast-gated`. An empty admission is
settled by one lookup of the advert's outpoint at the same overlay; a
pending one is carried on by one re-submit on the same queue, then an hourly
pass of at most 20 such rows; the fan-out to mainnet peers of an advert
admitted inside the request is the queue's. An advert `/advertise` sends is
made, and its admission recorded and carried on, the same way. `/find`,
`/renew` and `/advertise` accept a UHRP URL with or without its `uhrp://`
scheme and use its canonical form. See the [renew
route](./src/routes/renew.rs) and
[DEPLOYMENT.md](./DEPLOYMENT.md#the-renewals-and-the-hourly-pass-035).

## Health and release status

Public GET `/health` and `/` retain the success status and message and add a
`build` object since 0.2.1: `lib_rev`, `dirty`, `built_at` (UTC), and `crates`
with four locked crate versions. This describes the build, rather than
establishing wallet, overlay or storage readiness. See the
[health implementation](./src/health.rs) and [0.2.1 release notes](./CHANGELOG.md#021).

Public tags exist up to
[`v0.3.5`](https://github.com/Calhooon/bsv-storage-cloudflare/releases/tag/v0.3.5);
0.3.6 is this manifest's version. A live upload, public GET, hash check, advertisement and renewal round
trip on the current line is pending. The historical checks below do not
establish current deployment readiness.

## Discovery

Public GET `/.well-known/x402-info` returns the fleet's JSON discovery shape
without authentication, payment or a response signature. It uses the same
CORS headers as `/health`, `Content-Type: application/json`, and
`Cache-Control: public, max-age=300`.

The manifest describes BRC-103/104 authentication at `/.well-known/auth`,
the server's compressed public identity key, capabilities, and the seven
health and client routes with their access, payment and delivery fields.
`/upload` and `/renew` advertise dynamic BRC-29 payment through the
`x-bsv-payment` header and the signed 402 challenge flow. `/advertise`
also requires the configured admin allowlist. Discovery itself is unsigned.

`SERVICE_NAME` supplies the name, defaulting to `bsv-storage-cloudflare`.
`SERVER_PRIVATE_KEY` supplies only the derived public identity in the JSON.
`PRICE_PER_GB_MO` and `MIN_HOSTING_MINUTES` supply the pricing configuration.
The manifest shares the quote's 1,000-satoshi floor and rate fetch, including
the 15 USD/BSV fallback, and computes one-year examples at that request's
rate. `margin: "0%"` means no extra multiplier beyond `PRICE_PER_GB_MO`.
Use `/quote` for a current amount; discovery may be cached for five minutes.

Limits identify their enforcement routes: `/quote` and `/upload` cap file
size at 5,363,466,240 bytes; `/quote`, `/upload` and `/renew` cap retention at
69,000,000 minutes. Upload does not enforce the quote's integer-retention rule.

`publicUrlFormat.pattern` is `PUBLIC_URL_BASE` with trailing slashes removed,
plus `/cdn/{base58id}`. The x402 upload helper replaces `{base58id}` with
the last segment of the object key in the presigned `uploadURL`. The ID
encodes 16 random bytes, not the content hash. Set `PUBLIC_URL_BASE` to
the public file-serving base; changing it requires no source edit.

See [protocol discovery](./PROTOCOL.md#d1-service-discovery) and the
[fallback-rate golden](./tests/fixtures/manifest/fallback.json), which uses
synthetic configuration and a public test key. Native tests supply the rate
directly and perform no HTTP requests. The health test is also a native
body test; this repository has no HTTP harness for `/health`.

The offline mirror check scans added `src/` lines against the pinned 0.2.1
base, including unstaged and untracked additions, for hostnames and account
identifiers. Run `python3 tests/scan_source_hosts.py` from a clone containing
that base. Existing source literals are outside this check. Scanner regressions
run with `python3 -m unittest discover -s tests -p test_scan_source_hosts.py`.

## Releases

The tag (`vX.Y.Z`) is the release of record; the repository's Releases page
carries a Release per tag. From 0.2.3 on, a tag push runs
[the release workflow](./.github/workflows/release.yml), which publishes the
crate `bsv-storage-cloudflare` to crates.io at the same version through
trusted publishing. The Worker in production is deployed from the tag by the
stack's infra, not by this repository's workflows. Earlier crates.io entries
under this name: 0.1.0 (2026-04-23) and 0.2.0 (2026-07-02); the tags 0.2.1
and 0.2.2 were not published there.

## Recorded parity (2026-04-21)

The [per-route matrix](./PARITY-STATUS.md#per-route-matrix) records all six
client routes as live-fire exercised, with distinct evidence scopes:

- `/find` (three error paths), `/list` and `/upload` were byte-identical
  against nanostore in the recorded comparisons, including the cross-backend
  upload response comparison.
- `/quote` was shape-identical, with pricing divergent by design.
- `/advertise` and `/renew` were checked against this service only, using
  pinned reference-contract fixtures. These checked admin authentication,
  validation and error shapes, rather than successful advertisement or renewal.

The [advertise and renew record](./PARITY-STATUS.md#2-advertise--renew-live-fire--proven-ours-only)
explicitly leaves their happy paths pending. The
[primitive layer](./PARITY-STATUS.md#primitive-layer-what-every-route-above-depends-on)
records SDK 1.10.1 vector evidence for BRC-42, BRC-29, BRC-31, PushDrop,
UHRP URL derivation, sighash and AtomicBEEF. The
[SHIP admission record](./PARITY-STATUS.md#1-shipslap-advertisement-admission--proven)
records admission against a local canonical overlay-express testbed.
These are dated, scoped records, not a blanket compatibility guarantee.
[PARITY-CLAIMS.md](./PARITY-CLAIMS.md) supplies detailed evidence pointers;
its older gap list is superseded for the two error-path checks by the dated
PARITY-STATUS record.

## Pricing

Protocol-compatible ≠ price-identical. This deployment sets its own rates:

| | This deployment | nanostore |
|---|---|---|
| `PRICE_PER_GB_MO` | $0.05 | $0.03 |
| Minimum sat price per upload | 1000 | 10 |
| Fallback exchange rate | 15 USD/BSV | 30 USD/BSV |

The higher `PRICE_PER_GB_MO` pockets R2's zero-egress advantage as margin. The
1000-sat minimum covers the ~500-sat overlay broadcast miner fee that every
upload incurs. See [`PROTOCOL.md §D`](./PROTOCOL.md#d-pricing-formula) for the
formula.

## Build and dependencies

The [manifest](./Cargo.toml) pins registry dependencies:

| Crate | Exact version |
|---|---|
| `bsv-rs` | `0.8.17` (caret) |
| `bsv-middleware-cloudflare` | `=0.7.8` |
| `bsv-worker-build-info` | `=0.1.0` |

The lock resolves middleware core 0.4.7 and holds one bsv-rs. No sibling checkout or path dependency
is required, as recorded in the [0.2.0 de-path notes](./CHANGELOG.md#020-unreleased-registry-de-path-e0c7971).

```bash
npm install
npm run dev                  # local Worker on :8787
```

## Build and gate

[tools/gate.sh](./tools/gate.sh) is the gate: it holds every command a pull
request must pass and the version of every tool those commands use.

```sh
tools/gate.sh           # every step
tools/gate.sh --list    # the steps
tools/gate.sh clippy    # one step
```

It needs git, python3 and rustup, with the Rust version named at the top of the
script, its wasm32 target, rustfmt and Clippy; the `workerd` step also needs Node
and npm. It installs the other tools itself, under the target directory.
[scripts/check.sh](./scripts/check.sh) calls the same script (`--cargo-only`
leaves out the release build), and
[scripts/install-hooks.sh](./scripts/install-hooks.sh) installs a pre-commit hook
that runs the quick steps: `scrub`, `fmt` and `clippy`. A hook installed before this
runs every step until it is installed again.

[.github/workflows/ci.yml](./.github/workflows/ci.yml) runs the same steps, one
job each, on pull requests, on main and on a release tag. A pull request to main
that changes only documents (the pages at the root of the repository except
[DEPLOYMENT.md](./DEPLOYMENT.md), which tests read, and the pages of `docs/`)
builds nothing, and every check still reports; every other pull request builds
whole. Main's own copy of the script decides which files are documents, so a
change of that list holds once it is merged. A test or build that opens a
document takes that document off `DOCS` in `tools/gate.sh` in the same pull
request. `scrub`, which looks for identifiers, keys and tokens, runs on all of
them.

A default filter leaves no test out, and a failing test is not retried: the gate
gives nextest an empty configuration in place of `.config/nextest.toml`. A pull
request that changes one of the gate's own files carries a warning in every check
that names the files it changes, to be read line by line. Those files are all of
`tools/` and `.github/`, `.gitmodules`, and in any folder `.config/`, `.cargo/`,
`.gitattributes`, `.npmrc` and the settings of rustfmt and Clippy. The sources,
the tests, the manifests and the locks are not among them: they are always built
whole.

The checks of a pull request ran on the base it had then: after its base is
changed, push to it again before it is merged.

[tools/gate-trial.sh](./tools/gate-trial.sh) shows, without a build, what a hosted
job decides for each kind of change and that a failed command fails its step. It
needs git and python3, no package, and works only in a folder it makes.

The `workerd` step runs the Worker in Miniflare
([tests/workerd](./tests/workerd/README.md)) and is the long one, most of an hour.
`tests/parity` compares live servers and is run by hand; the gate runs its unit
tests and builds its `race` client.

For resource setup, R2 event notification wiring, deployment and rollback,
see [DEPLOYMENT.md](./DEPLOYMENT.md). Use your own service URL, for example
`https://your-worker.your-account.workers.dev`.
A line of a trial.
