# The paid routes' store and the Worker on workerd (Miniflare)

Fully local: Miniflare runs workerd with local D1, KV and R2, nothing leaves
the process, and Miniflare is disposed on every exit path. No deploy.

- `kit/` mounts `src/claims.rs` as it is and exposes the store over HTTP on
  workerd's D1 (`CLAIMS`, migrated from `../../migrations`) and KV
  (`AUTH_SESSIONS`); `BROKEN` is a D1 binding with no table, bound as
  `CLAIMS` for the kit's fault law.
- `wallet/` stands in for what the storage Worker fetches: the wallet
  storage server (BRC-103/104 through the middleware's `process_auth`;
  `makeAvailable`, `findOrInsertUser`, `internalizeAction`, which it counts
  per transaction (asked and taken) and can be told, `/mode`, to refuse, to
  answer without an acceptance, to fault, or to take the payment and drop its
  answer or hold it for 3 s; for `/renew`, `listOutputs`,
  `createAction`, `processAction`, the release of an action and `findProvenTxReqs`
  over an advert the race client seeds, with its stored object in the R2
  bucket the Worker reads, which it moves to the renewal's transaction and
  counts; its knobs, `/knob?create=&process=&overlay=&list=`, make `listOutputs`
  fail, `createAction`
  refuse as a spent advert does or answer a template the Worker cannot
  sign, `processAction` refuse, fail, lose its answer or leave the
  transaction untaken, on a renewal and on a new advert alike, and the
  overlay refuse or fault), the overlay's
  `/submit` and `/lookup`, and the exchange rate.
- `../parity`'s `race` binary is the client of the Worker stage.

`node run.mjs uploads` runs the Worker stage's last three parts alone. One: a
paid upload's object-create event with the wallet's `createAction` down
(`/knob?create=down`), the upload `owed` by its payment after the queue's
four deliveries; the hourly pass with the wallet back, the upload
advertised, its row and its advert's row naming the payment; and an owed
upload whose object is not stored, whose term has ended, or at its 72nd
run `stopped`, its payment and reason kept. Two, with paid requests through
the routes (`RACE_BIN`, `race paid`): a paid `/upload` for one day whose
event never comes, its row `awaiting_file` from the answer on, found by the
pass an hour after the payment (the run's time is the one it is scheduled
for) and advertised inside its term; one put hours after its payment, found
by the next run; one whose file is not put, `awaiting_file` until its
deadline, then `no_file`, and advertised when the file and its event come
after all; a file over 5,363,466,240 bytes, the free 400 of `/upload` and
`/quote`; an unconfirmed payment presented again while the advert cannot be
looked up or is not found, its file is not stored, its body is not one the
route reads or a setting is missing, the same signed 503 each time, and with
its record not readable the signed 503 to send it again; a paid `/renew`
before its renewing transaction is made, its row beside its grant and on
DEPLOYMENT.md's list; its grant written and the write's answer an error,
renewed once; a Worker whose `CLAIMS` has no `renewals` table and one with no
`PUBLIC_URL_BASE`, the signed 503 before the price on both paid routes, the
wallet not asked; a payment whose answer the stand-in drops, the signed 503
naming it, its grant `unconfirmed`, and the same payment again taken once and
served once; each answer of the wallet that is not a credit (a refused
argument with each of its codes and with none, a refusal of the call, an
internal error), to a payment and to an unconfirmed one presented again: the
claim and the record kept, the signed 503 with the wallet's sentence in
`walletDescription`, and the payment served once when the wallet credits it;
a request ended while the wallet holds its answer, on both routes (a Worker in
front ends 1.5 s after it passed the request on, and the runtime cancels the
call it left open): the payment recorded `unconfirmed`, and served once when
presented again; a request ended between its claim and its payment's record, on
both routes: recorded when the same payment is presented again, and served
once, another payer's presentation of it refused; one payment presented twice at
once, the second between the first's claim and its record: one service; a payment whose record, or whose grant, cannot be written;
the signed 503 before the price where a setting is not of its form (the
wallet's URL, the overlay's with its binding and without, the public base, the
bucket's host and name, its keys, the price, the least term), on `/upload` and,
where it needs the setting, on `/renew`;
the unsigned 500 of both without the server's key, with one that is not a key,
and without the sessions' namespace;
the upload URL's second PUT; and a paid `/renew` of an advert
past its term and
of one in its term, the 402 naming the expiry the 200 serves. Three, the
adverts: the wallet's refusal and its "not taken yet" on the queue's path and
on `/advertise`, the row never `advertised` before a take, the hourly pass asking
the wallet before it submits the advert; two deliveries of
one object at once, one advert; and another file of the same length stored
under an object, `/renew`'s free 404, the row listed.

`node run.mjs store` runs the middleware's conformance kit against the store
as the routes wire it (the D1 claim, the key-value record read in front and
written after a win), at the kit's defaults and at raised bounds (sizes 2 to
64, a hold of 128 passes; its fault law on the Worker's store and the
middleware's gate with `BROKEN` bound as `CLAIMS`); the release path's four mixes (a release of an
unheld prefix started with claims by several transactions; two releases with
a re-take between them; a release of a prefix never claimed; a release
racing the record's write); the middleware's answers to a refused claim; both
directions against the key-value store's own claim (`KvPrefixStore`),
releases on either side included; and
N = 2, 8, 32 simultaneous claims; and a carried release freeing only its
own claim (a `released:<txid>` record met at once by its transaction and by
others, six mixes of 40 rounds).

`node run.mjs worker` runs the storage Worker built from this tree (the
consumer of the post-upload queue), beside a build of v0.3.0, the release
that keeps its prefixes in the key-value namespace, sharing that namespace
(`OLD_BUILD`, a `build/worker` directory), with `wallet/` behind both: one payment in 2, 4
and 16 simultaneous `/upload` requests (one service, every other the signed
409, or the signed 503 naming the payment while it is not yet credited); two
transactions under one prefix at once (one service, the other the
signed 400); a prefix either build served refused by the other; a wallet
error (the same transaction served on its retry, once, no other), made on
this build (the signed 503, the claim kept), on the old build before this one
(another transaction here the signed 400, the released transaction served
here once, then the signed 409), and on this build before the old one (the
old build refuses the prefix; back here its transaction is served once); a
wallet's answer without an acceptance (the signed 503
`ERR_PAYMENT_UNCONFIRMED`, then the same payment served once); a paid `/renew` (one renewal; the same payment again the
signed 409 and the expiry unchanged; another transaction under the prefix
the signed 400; one payment in 2, 4 and 16 simultaneous requests one
renewal); `/renew`'s outcomes: an advert whose stored object is missing
or of another size (a free 404 `ERR_FILE_NOT_FOUND`, nothing claimed),
served with the overlay admitting (the stored object's etag and upload
time unchanged), refusing (never submitted again) and faulting (the
queue's re-submit, four deliveries), not made at `createAction` after the
one more try, at the signature (the action released) and at
`processAction` (the signed 500 `ERR_RENEWAL_NOT_MADE`), served when
`processAction` refuses a transaction it already processed and its record
reads a take, no word (the signed 502 `ERR_RENEWAL_UNCONFIRMED`), and two
payers of one file at once in the order the stand-in enforces (the second's
re-read after the first is processed), both served; the grants and renewals rows recorded in `CLAIMS`, each
`/renew` row read against what the client was served and each `/upload`
row's expiry against the custom-time it was served; the hourly pass (the
scheduled handler, fired by hand): the race's waiting rows, each ending of
each kind, the cap of 20 fewest runs first and then oldest, a run with the
overlay down and the next, a served row's grant left `paid` set `granted`,
rows of other kinds left alone, no stored object touched; and the Worker without its `CLAIMS` binding and
with the binding and no tables (two more Workers of the same build): a
request to `/upload` or `/renew`, with a payment or without, is the signed 503
`ERR_PAYMENT_UNAVAILABLE` in place of the 402, nothing served, the wallet not
asked; and a carried release freeing only its
own claim: a prefix the previous release's Worker released, paid here at
once by the released transaction and by others (six mixes, 12 rounds
each), the released transaction served at most once and no other.

The race client reads every answer with its signature's verdict (a BRC-104
signature that verifies against the server's identity key for the session):
the 200, the 402 challenge, the 409, the 400 `ERR_PAYMENT_INVALID` and both
503s are signed; the door's own answers (a malformed payment header's
400, the 503 for a fault the store meets outside the gate) are not.

    # worker-build 0.8.4, --release, in kit/, wallet/, the repository root
    # and a checkout of v0.3.0
    cargo build --locked -p parity --bin race
    npm ci
    node run.mjs store
    OLD_BUILD=<v0.3.0>/build/worker RACE_BIN=<target>/debug/race node run.mjs worker
    RACE_BIN=<target>/debug/race node run.mjs uploads   # those three parts alone; `worker` includes them

`tools/gate.sh workerd` runs these steps; the `workerd` job of
`.github/workflows/ci.yml` calls it on the hosted runner.
