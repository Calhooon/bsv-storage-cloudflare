//! What a paid `/renew`'s renewing step came to, and the duties that follow
//! it: the record in the `CLAIMS` database's `renewals` table
//! (`migrations/0002_renewals.sql`), the overlay's admission of the renewed
//! advert, and the hourly pass ([`crate::pass`]) over the rows that wait.
//!
//! # The three outcomes of the renewing step
//!
//! The renewing transaction is made (`createAction`) and signed, and its row
//! is written ([`OPEN_SQL`]: the payment's txid, the renewing txid, the
//! advert's bytes, the outcome no word; until then the row its payment was
//! granted with reads not made, [`crate::claims::RENEWAL_PAID_SQL`]) before
//! it is handed to the wallet storage server with `processAction` (`isNoSend: false`, `isDelayed:
//! false`: the wallet sends it now). If that row cannot be written the
//! transaction is not handed over: the action is released and the renewal is
//! not made. So a request that ends at any later point leaves a row the pass
//! asks the wallet about.
//!
//! What the wallet says of the transaction decides the outcome
//! ([`read_process_answer`], [`read_record`], [`decide`]):
//!
//! - **taken** ([`Outcome::Taken`]): `processAction`'s answer names a take
//!   for this txid, or the wallet's record of the txid reads one. The
//!   renewal is served: the signed 200, the grant `granted`.
//! - **not made** ([`Outcome::NotMade`]): the wallet's record of the txid
//!   reads a failure, or `processAction` was refused with an error by name
//!   and the wallet holds no record of the txid. The grant stays `paid`.
//! - **no word** ([`Outcome::NoWord`]): anything else. The grant stays
//!   `paid` and the pass asks the wallet again, once an hour.
//!
//! After every answer of `processAction` that is not a take (an error, and
//! no answer, included) the route reads the wallet's record of the txid once
//! (`findProvenTxReqs`), and a record decides when there is one.
//! wallet-infra's `processAction` answers a transaction it sends now with
//! `sendWithResults: [{txid, status: "sending"}]` whether or not the
//! broadcaster took it; the broadcaster's answer is in the record (`unmined`
//! when it was taken).
//!
//! # The overlay's admission, after the take
//!
//! Once the renewing transaction is taken the renewal is served, whatever
//! the overlay answers. The renewed advert is then submitted to the overlay
//! and the answer read ([`Admission`], `crate::overlay::read_admission`),
//! told in three words ([`admission_word`]) in the row and in the paid
//! answer:
//!
//! - `admitted`: the overlay's admission names this advert's output for the
//!   topic, or, after an empty admission, the overlay's lookup holds the
//!   output as the renewing transaction's (`crate::overlay::admit_uhrp_advert`);
//! - `refused`: the overlay answered that its script interpreter refused the
//!   transaction's spend: the row is marked `refused` with the overlay's
//!   reason, listed for an operator, and never submitted again by the Worker
//!   until an operator resets it;
//! - `pending` (a fault): every other answer, every other 4xx included, no
//!   answer inside the deadline, a failure of the call, and an empty
//!   admission the lookup did not settle. It puts one message on the
//!   Worker's queue: the consumer submits it again, at most
//!   [`QUEUE_DELIVERIES`] deliveries in all, and when those are spent the
//!   row stays `pending` for the pass. An `advert` of `not_admitted` is
//!   read as `pending` ([`pending`]).
//!
//! The row's `reason` keeps the last answer that was not an admission, its
//! kind first.
//!
//! An advert has the same duty: its row is opened under [`advert_prefix`]
//! with the outcome [`ADVERTISING`] (naming the payment of the upload it
//! advertises, or none, its admission pending) before the advert is handed to
//! the wallet ([`ADVERT_OPEN_SQL`]), and reads [`ADVERTISED`] once a
//! broadcaster took it, as [`outcome_of`] reads a renewal. A row still
//! `advertising` once its `queued_until` has passed is asked about by the
//! pass, by the same rule: a take makes it `advertised`, and anything else
//! [`OWED`], asked about again or `stopped`. Only then do the queue and the
//! pass take its admission as they take a renewed advert's.
//!
//! # An upload owed its advert
//!
//! A paid upload's row is written with its grant, in one transaction, when
//! the payment is taken ([`crate::claims::UPLOAD_PAID_SQL`]): under [`upload_prefix`], the
//! payment's txid, the outcome [`AWAITING_FILE`]. The file is advertised by
//! the post-upload queue's consumer (`crate::queue`). Before it reads the
//! object, a delivery takes the row by its key, the object's identifier, in
//! one statement ([`UPLOAD_TAKE_SQL`]): it reads [`ADVERTISING`], and is that
//! delivery's alone for [`OWED_WINDOW_SECONDS`]. The delivery ends it
//! [`ADVERTISED`], with the advert's txid, once a broadcaster took the
//! advert, and [`OWED`] otherwise. A row that still reads `owed` when the
//! queue's deliveries are over, or `advertising` past its time, is the
//! pass's. The row keeps the [`Identity`] of the object it was seen with; the
//! object of another upload is not advertised under its payment, and its row
//! is `stopped`. A row that
//! still reads `awaiting_file` [`crate::claims::FILE_GRACE_SECONDS`] after
//! the payment has its object asked for by the pass, on every run
//! ([`after_ask`]): present, the upload is `owed`; absent, it waits for the
//! next run, until [`crate::claims::FILE_DEADLINE_SECONDS`] after the
//! payment, when no file was put and the row ends [`NO_FILE`].
//!
//! # The pass
//!
//! Once an hour, at most [`PASS_ROWS`] rows, fewest runs first and then
//! oldest, each read once ([`WAITING_SQL`]): a row `pending` gets
//! one submit of its advert (an advert no broadcaster is known to have taken
//! gets one question to the wallet first, and the submit only after a take);
//! a `paid` grant whose outcome is no word gets
//! one question to the wallet for its renewing txid; a served row whose
//! grant still reads `paid` has its grant set `granted`; an upload still
//! owed its advert has its object's event put on the queue again. Beside
//! them, at most [`UNSEEN_ROWS`] rows still `awaiting_file` get one HEAD of
//! the object each, oldest first, a row asked for already behind those that
//! have waited longer ([`UNSEEN_SQL`]). A fault,
//! no word, or an event put on the queue adds one to the row's `runs`; at
//! [`PASS_RUNS`] runs (three days of hourly runs while at most [`PASS_ROWS`]
//! rows wait; longer when more wait, since a row with more runs waits its
//! turn) the row is `stopped`, listed, and left until an operator resets it
//! (DEPLOYMENT.md).

use serde_json::{json, Value};

use crate::wallet::client::RpcFailure;
use crate::wallet::types::{ProcessActionResult, ProvenTxReqRow};

/// The most rows the pass touches in one run.
pub const PASS_ROWS: u32 = 20;

/// The runs after which a waiting row is `stopped`: 72 hourly runs, three
/// days.
pub const PASS_RUNS: i64 = 72;

/// The deliveries of one re-submit message: the queue consumer's
/// `max_retries = 3` (wrangler.toml) and the first delivery.
pub const QUEUE_DELIVERIES: i64 = 4;

/// The wait before the queue delivers a re-submit again, in seconds: four
/// deliveries span about a minute and a half.
pub const RESUBMIT_DELAY_SECONDS: u32 = 30;

/// How long a row whose re-submit is on the queue is left to the queue
/// before the pass takes it (seconds). The queue's four deliveries end well
/// inside it.
pub const QUEUE_WINDOW_SECONDS: i64 = 3600;

/// The longest overlay reason a row keeps, in characters.
pub const REASON_MAX_CHARS: usize = 200;

/// The JSON-RPC codes this storage reads as a refusal of the call by name:
/// `-32602` (a refused argument) and `-32001` (not found) (wallet-infra
/// v0.8.5 `src/door/errors.rs`). Any other code, an internal fault (`-32603`)
/// among them, is no word. After `processAction` the wallet's record of the
/// txid decides beside it ([`decide`]).
pub const REFUSAL_CODES: [i32; 2] = [-32602, -32001];

// ── the wallet's words ───────────────────────────────────────────────────

/// What the renewing step came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A broadcaster took the renewing transaction: served.
    Taken,
    /// The renewal was not made.
    NotMade,
    /// No word yet that the renewing transaction was sent.
    NoWord,
}

impl Outcome {
    /// The `renewals.outcome` column's word.
    #[must_use]
    pub const fn column(self) -> &'static str {
        match self {
            Self::Taken => "served",
            Self::NotMade => "not_made",
            Self::NoWord => "no_word",
        }
    }
}

/// What `processAction`'s answer says of the renewing transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessWord {
    /// The answer names a take for this txid.
    Taken,
    /// The call was refused with an error by name (a code in
    /// [`REFUSAL_CODES`]).
    ErrorByName,
    /// Anything else: another word, no word for this txid, another error, no
    /// answer.
    Other,
}

/// Read `processAction`'s answer for `txid`: `sendWithResults` `unproven`
/// or `notDelayedResults` `success` for `txid` is [`ProcessWord::Taken`]; an
/// error object with a code in [`REFUSAL_CODES`] is
/// [`ProcessWord::ErrorByName`]; everything else is [`ProcessWord::Other`].
#[must_use]
pub fn read_process_answer(
    answer: &Result<ProcessActionResult, RpcFailure>,
    txid: &str,
) -> ProcessWord {
    let result = match answer {
        Ok(result) => result,
        Err(RpcFailure::Refused {
            code: Some(code), ..
        }) if REFUSAL_CODES.contains(code) => return ProcessWord::ErrorByName,
        Err(_) => return ProcessWord::Other,
    };
    let taken = word_for(result.not_delayed_results.as_ref(), txid).as_deref() == Some("success")
        || word_for(result.send_with_results.as_ref(), txid).as_deref() == Some("unproven");
    if taken {
        ProcessWord::Taken
    } else {
        ProcessWord::Other
    }
}

/// The `status` of the entry for `txid` in a list of `{txid, status}`.
fn word_for(results: Option<&Value>, txid: &str) -> Option<String> {
    results?
        .as_array()?
        .iter()
        .find(|r| r["txid"].as_str() == Some(txid))?["status"]
        .as_str()
        .map(str::to_string)
}

/// The wallet's record of `txid` (`findProvenTxReqs`): the status of its
/// row, or `None` when the wallet holds no record of `txid`.
#[must_use]
pub fn read_record(rows: &[ProvenTxReqRow], txid: &str) -> Option<String> {
    rows.iter()
        .find(|r| r.txid == txid)
        .map(|r| r.status.clone())
}

/// The record's words that read a take: `unmined` (a broadcaster took it)
/// and `completed` (proven).
pub const RECORD_TAKEN: [&str; 2] = ["unmined", "completed"];

/// The record's words that read a failure.
pub const RECORD_FAILED: [&str; 4] = ["failed", "doubleSpend", "invalid", "invalidTx"];

/// The outcome of the renewing step from `processAction`'s answer and the
/// one read of the wallet's record (`Err(())` when the read itself failed;
/// `Ok(None)` when the wallet holds no record of the txid):
///
/// | the answer | the record | outcome |
/// |---|---|---|
/// | a take | not read | taken |
/// | any other | reads `unmined` or `completed` | taken |
/// | any other | reads `failed`, `doubleSpend`, `invalid` or `invalidTx` | not made |
/// | any other | reads another word | no word |
/// | an error by name | none for the txid | not made |
/// | anything else | none for the txid | no word |
/// | any other | the read failed | no word |
///
/// The wallet's refusal of a transaction it has already processed
/// ("Cannot process transaction with status …") is an error by name, so
/// its record decides it.
#[must_use]
pub fn decide(word: ProcessWord, record: &Result<Option<String>, ()>) -> Outcome {
    if word == ProcessWord::Taken {
        return Outcome::Taken;
    }
    match record {
        Ok(Some(status)) if RECORD_TAKEN.contains(&status.as_str()) => Outcome::Taken,
        Ok(Some(status)) if RECORD_FAILED.contains(&status.as_str()) => Outcome::NotMade,
        Ok(Some(_)) | Err(()) => Outcome::NoWord,
        Ok(None) if word == ProcessWord::ErrorByName => Outcome::NotMade,
        Ok(None) => Outcome::NoWord,
    }
}

/// The outcome of a transaction handed to the wallet with `processAction`,
/// a renewal's or an advert's, from the wallet's `answer`: a take, or after
/// any other answer the one read of the wallet's record of the txid
/// ([`decide`]). With it, whether its action is to be released
/// ([`release_after`]).
pub async fn outcome_of(
    wallet: &crate::wallet::client::Wallet<'_>,
    answer: &Result<ProcessActionResult, RpcFailure>,
    txid: &str,
) -> (Outcome, bool) {
    if let Err(failure) = answer {
        worker::console_error!("processAction of {txid}: {failure:?}");
    }
    let word = read_process_answer(answer, txid);
    let record = if word == ProcessWord::Taken {
        Ok(None)
    } else {
        match wallet.find_proven_tx_reqs(txid).await {
            Ok(rows) => Ok(read_record(&rows, txid)),
            Err(failure) => {
                worker::console_error!("findProvenTxReqs of {txid}: {failure:?}");
                Err(())
            }
        }
    };
    (decide(word, &record), release_after(word, &record))
}

/// Whether an advert the wallet lists stands, by the wallet's record of its
/// transaction. No record is a transaction the wallet proved and kept no
/// request for; a failure is an advert that was not made.
#[must_use]
pub fn listed_advert(record: &Result<Option<String>, ()>) -> Outcome {
    match record {
        Ok(None) => Outcome::Taken,
        other => decide(ProcessWord::Other, other),
    }
}

/// Whether the route releases the action: only when the renewal is not made
/// because `processAction` was refused by name and the wallet holds no
/// record of the txid (nothing was processed).
#[must_use]
pub fn release_after(word: ProcessWord, record: &Result<Option<String>, ()>) -> bool {
    word == ProcessWord::ErrorByName && matches!(record, Ok(None))
}

/// The pass's reading of the wallet's record for `txid`: [`decide`] with no
/// answer of `processAction` in hand.
#[must_use]
pub fn read_req_status(rows: &[ProvenTxReqRow], txid: &str) -> Outcome {
    decide(ProcessWord::Other, &Ok(read_record(rows, txid)))
}

/// Whether a `createAction` refusal is the kind a spent advert gives: the
/// wallet's answer that the explicit input is unavailable (wallet-infra
/// v0.7.8 `src/storage/create_action.rs:309-312`: `createAction: explicit
/// input <txid>.<vout> is unavailable (...)`, code -32602). An outage has
/// no such answer.
#[must_use]
pub fn spent_advert(failure: &RpcFailure) -> bool {
    matches!(
        failure,
        RpcFailure::Refused { code: Some(-32602), message }
            if message.contains("explicit input") && message.contains("is unavailable")
    )
}

// ── the answers ──────────────────────────────────────────────────────────

/// The code of the answer when the renewal was not made.
pub const ERR_RENEWAL_NOT_MADE: &str = "ERR_RENEWAL_NOT_MADE";
/// The code of the answer when there is no word yet.
pub const ERR_RENEWAL_UNCONFIRMED: &str = "ERR_RENEWAL_UNCONFIRMED";
/// The status of the answer when the renewal was not made.
pub const NOT_MADE_STATUS: u16 = 500;
/// The status of the answer when there is no word yet.
pub const NO_WORD_STATUS: u16 = 502;

/// The answer when the renewal was not made. `payment_txid` is the taken
/// payment's transaction, under which the row is recorded; `None` when no
/// payment was taken.
#[must_use]
pub fn not_made_answer(payment_txid: Option<&str>) -> (Value, u16) {
    let description = match payment_txid {
        Some(txid) => format!(
            "The payment was taken. The renewal was not made. It is recorded under {txid}. A new payment renews the file."
        ),
        None => "The renewal was not made.".to_string(),
    };
    (
        answer_body(ERR_RENEWAL_NOT_MADE, &description, payment_txid),
        NOT_MADE_STATUS,
    )
}

/// The answer when this host has no word yet that the renewing transaction
/// was sent.
#[must_use]
pub fn no_word_answer(payment_txid: Option<&str>) -> (Value, u16) {
    let description = match payment_txid {
        Some(txid) => format!(
            "The payment was taken. This host has no word yet that the renewing transaction was sent. It is recorded under {txid}."
        ),
        None => "This host has no word yet that the renewing transaction was sent.".to_string(),
    };
    (
        answer_body(ERR_RENEWAL_UNCONFIRMED, &description, payment_txid),
        NO_WORD_STATUS,
    )
}

fn answer_body(code: &str, description: &str, payment_txid: Option<&str>) -> Value {
    let mut body = json!({
        "status": "error",
        "code": code,
        "description": description,
    });
    if let Some(txid) = payment_txid {
        body["paymentTxid"] = json!(txid);
    }
    body
}

// ── the overlay's admission ──────────────────────────────────────────────

/// The overlay's answer to one submit of an advert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// Its admission names this advert's output for the topic, or its
    /// lookup holds the output as the advert's transaction's.
    Admitted,
    /// It answered that its script interpreter refused the transaction's
    /// spend, with its reason (`crate::overlay::read_admission`).
    Refused(String),
    /// Every other answer, and none: told as `pending`. The text names its
    /// kind first.
    Fault(String),
}

/// The admission's word, in the row and in the answers: `admitted`,
/// `pending` or `refused`.
#[must_use]
pub const fn admission_word(admission: &Admission) -> &'static str {
    match admission {
        Admission::Admitted => "admitted",
        Admission::Refused(_) => "refused",
        Admission::Fault(_) => PENDING,
    }
}

/// The paid answer's `overlayAdmitted`: true when admitted, false only when
/// refused, and absent while pending.
#[must_use]
pub const fn overlay_admitted(admission: &Admission) -> Option<bool> {
    match admission {
        Admission::Admitted => Some(true),
        Admission::Refused(_) => Some(false),
        Admission::Fault(_) => None,
    }
}

/// The `advert` column's word for an advert the overlay has not yet
/// admitted or refused.
pub const PENDING: &str = "pending";

/// Whether an `advert` column reads pending: `pending` or `not_admitted`.
#[must_use]
pub fn pending(advert: Option<&str>) -> bool {
    matches!(advert, Some("pending" | "not_admitted"))
}

/// The `outcome` of an advert's row once a broadcaster took the advert, its
/// admission the queue's and the pass's duty as a renewed advert's is; and of
/// a paid upload's row once such an advert stands.
pub const ADVERTISED: &str = "advertised";

/// The `outcome` of an advert's row from before the advert is handed to the
/// wallet until a broadcaster took it; and of a paid upload's row while one
/// delivery has it, until its `queued_until`.
/// An advert's row the pass has asked the wallet about and found no take for
/// is [`OWED`].
pub const ADVERTISING: &str = "advertising";

/// The stored object a paid upload's row was seen with, as the bucket reports
/// it, and the UHRP URL of its bytes once they were hashed: kept as JSON in
/// the row's `advert_beef`, which an upload's row has no other use for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub etag: String,
    /// The bucket's name for one upload of a key: no two uploads share it.
    pub version: String,
    pub uhrp_url: Option<String>,
}

impl Identity {
    /// Whether `other` is the same upload of the object.
    #[must_use]
    pub fn same_upload(&self, other: &Self) -> bool {
        self.version == other.version && self.etag == other.etag
    }

    #[must_use]
    pub fn text(&self) -> String {
        json!({ "etag": self.etag, "version": self.version, "uhrpUrl": self.uhrp_url }).to_string()
    }

    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let value: Value = serde_json::from_str(text).ok()?;
        Some(Self {
            etag: value["etag"].as_str()?.to_string(),
            version: value["version"].as_str()?.to_string(),
            uhrp_url: value["uhrpUrl"].as_str().map(str::to_string),
        })
    }

    /// Whether a renewal of the file at `uhrp_url` may be priced: the object
    /// stored now is the upload this row was seen with, and its bytes are the
    /// ones the URL names.
    #[must_use]
    pub fn renews(&self, now: &Self, uhrp_url: &str) -> bool {
        self.same_upload(now) && self.uhrp_url.as_deref().is_none_or(|url| url == uhrp_url)
    }
}

/// The reason of a row whose object is not the upload it was seen with.
pub const OTHER_FILE: &str = "the stored file is not the one this payment was seen with";

/// The prefix an advert's row is written under: `advert:<txid>`.
#[must_use]
pub fn advert_prefix(txid: &str) -> String {
    format!("advert:{txid}")
}

/// The `outcome` of a paid upload's row until its file is advertised, and of
/// an advert's row the wallet was asked about and named no take for; then it
/// is [`ADVERTISED`].
pub const OWED: &str = "owed";

/// The `outcome` of a paid upload's row from its payment until its file is
/// seen: paid, the file not yet seen.
#[allow(dead_code)] // the statements write it; the tests read it
pub const AWAITING_FILE: &str = "awaiting_file";

/// The `outcome` of a paid upload whose object was not there at the first
/// ask after [`crate::claims::FILE_DEADLINE_SECONDS`]: paid, no file was put.
pub const NO_FILE: &str = "no_file";

/// The most uploads still [`AWAITING_FILE`] the pass asks the bucket for in
/// one run, one HEAD each; the rest wait for the next run.
#[allow(dead_code)] // the statements write it; the tests read it
pub const UNSEEN_ROWS: u32 = 100;

/// The prefix a paid upload's row is written under: `upload:<object
/// identifier>`.
#[must_use]
pub fn upload_prefix(object_identifier: &str) -> String {
    format!("upload:{object_identifier}")
}

/// How long an upload is one delivery's after the delivery takes it, and the
/// queue's after the pass put its event on it (seconds): longer than one
/// delivery may run (fifteen minutes), and short enough that the next
/// hourly run finds it.
pub const OWED_WINDOW_SECONDS: i64 = 1800;

/// `s`, at most [`REASON_MAX_CHARS`] characters.
#[must_use]
pub fn reason(s: &str) -> String {
    s.chars().take(REASON_MAX_CHARS).collect()
}

// ── the record ───────────────────────────────────────────────────────────

/// The `renewals` table, as `migrations/0002_renewals.sql` creates it (the
/// migration's test reads it).
#[allow(dead_code)]
pub const RENEWALS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS renewals (\
    prefix TEXT PRIMARY KEY, payment_txid TEXT NOT NULL, renewing_txid TEXT, \
    outcome TEXT NOT NULL, advert TEXT, runs INTEGER NOT NULL DEFAULT 0, reason TEXT, \
    new_expiry_time INTEGER, advert_beef TEXT, queued_until INTEGER, \
    queue_tries INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, \
    updated_at INTEGER NOT NULL\
)";

/// The `renewals` table's index by age; the pass reads rows fewest runs
/// first, then oldest ([`WAITING_SQL`]).
#[allow(dead_code)]
pub const RENEWALS_INDEX: &str =
    "CREATE INDEX IF NOT EXISTS renewals_by_age ON renewals (created_at, prefix)";

/// A renewal's row, opened before the renewing transaction is handed to the
/// wallet (`?1` prefix, `?2` the payment's txid, `?3` the renewing txid,
/// `?4` the expiry it carries, `?5` its advert's bytes): the outcome no word.
/// The row its payment was granted with ([`crate::claims::RENEWAL_PAID_SQL`],
/// no renewing transaction yet) becomes it. It returns the prefix when the row
/// was written, and nothing when another row of the prefix stands.
pub const OPEN_SQL: &str = "INSERT INTO renewals \
    (prefix, payment_txid, renewing_txid, outcome, advert, reason, new_expiry_time, \
    advert_beef, queued_until, runs, queue_tries, created_at, updated_at) \
    VALUES (?1, ?2, ?3, 'no_word', NULL, NULL, ?4, ?5, NULL, 0, 0, unixepoch(), unixepoch()) \
    ON CONFLICT(prefix) DO UPDATE SET renewing_txid = excluded.renewing_txid, \
    outcome = 'no_word', new_expiry_time = excluded.new_expiry_time, \
    advert_beef = excluded.advert_beef, updated_at = unixepoch() \
    WHERE renewals.outcome = 'not_made' AND renewals.renewing_txid IS NULL \
    AND renewals.payment_txid = excluded.payment_txid RETURNING prefix";

/// An advert's row, opened before `/advertise` hands the advert to the
/// wallet (`?1` its [`advert_prefix`], `?2` its txid, `?3` its bytes, `?4`
/// the time the pass may take it, `?5` the txid of the payment it was paid
/// with, empty for none): the outcome [`ADVERTISING`], its admission pending.
/// It returns the prefix when the row was written, and nothing when a row of
/// the prefix stands.
pub const ADVERT_OPEN_SQL: &str = "INSERT INTO renewals \
    (prefix, payment_txid, renewing_txid, outcome, advert, reason, new_expiry_time, \
    advert_beef, queued_until, runs, queue_tries, created_at, updated_at) \
    VALUES (?1, ?5, ?2, 'advertising', 'pending', NULL, NULL, ?3, ?4, 0, 0, unixepoch(), unixepoch()) \
    ON CONFLICT(prefix) DO NOTHING RETURNING prefix";

/// A renewal's row once the route has its outcome: written when none was
/// opened (a renewal not made before its transaction was handed over), and
/// otherwise the opened row settled, while it still reads no word, or, for
/// an advert's row, pending (the pass may have moved it first; then it is
/// left as the pass wrote it).
pub const RECORD_SQL: &str = "INSERT INTO renewals \
    (prefix, payment_txid, renewing_txid, outcome, advert, reason, new_expiry_time, \
    advert_beef, queued_until, runs, queue_tries, created_at, updated_at) \
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, 0, unixepoch(), unixepoch()) \
    ON CONFLICT(prefix) DO UPDATE SET outcome = excluded.outcome, \
    advert = excluded.advert, reason = excluded.reason, \
    renewing_txid = COALESCE(excluded.renewing_txid, renewals.renewing_txid), \
    new_expiry_time = COALESCE(excluded.new_expiry_time, renewals.new_expiry_time), \
    advert_beef = COALESCE(excluded.advert_beef, renewals.advert_beef), \
    queued_until = excluded.queued_until, updated_at = unixepoch() \
    WHERE (renewals.outcome = 'no_word' AND renewals.advert IS NULL) \
    OR (renewals.outcome = 'advertising' AND renewals.advert = 'pending')";

/// A row whose re-submit could not be put on the queue: the pass takes it.
pub const UNQUEUED_SQL: &str = "UPDATE renewals SET queued_until = NULL, \
    updated_at = unixepoch() WHERE prefix = ?1 AND advert IN ('pending', 'not_admitted')";

/// One delivery of a row's re-submit: its count, its advert's bytes, and
/// its renewing txid.
pub const QUEUE_TRY_SQL: &str = "UPDATE renewals SET queue_tries = queue_tries + 1, \
    updated_at = unixepoch() WHERE prefix = ?1 AND advert IN ('pending', 'not_admitted') \
    AND queued_until IS NOT NULL RETURNING queue_tries, advert_beef, renewing_txid";

/// The last answer of the overlay that was not an admission, on a
/// pending row (`?2`, its kind first).
pub const FAULT_SQL: &str = "UPDATE renewals SET reason = ?2, updated_at = unixepoch() \
    WHERE prefix = ?1 AND advert IN ('pending', 'not_admitted')";

/// The overlay admitted or refused a pending row's advert, which a
/// broadcaster took.
pub const ADMISSION_SQL: &str = "UPDATE renewals SET advert = ?2, reason = ?3, \
    queued_until = NULL, updated_at = unixepoch() WHERE prefix = ?1 \
    AND outcome IN ('served', 'advertised') AND advert IN ('pending', 'not_admitted')";

/// An advert's row the wallet names no take for: [`OWED`], its runs, and
/// `advert` `pending` (asked about again) or `stopped`, with its reason.
pub const ADVERT_OWED_SQL: &str = "UPDATE renewals SET outcome = 'owed', runs = ?2, \
    advert = ?3, reason = ?4, queued_until = NULL, updated_at = unixepoch() \
    WHERE prefix = ?1 AND outcome IN ('advertising', 'owed') AND advert = 'pending'";

/// A paid upload's row, taken by a delivery of its object's event before the
/// object is read (`?1` its object identifier, `?2` the time the pass may
/// take it, `?4` now), by its key alone: [`ADVERTISING`] from any outcome but
/// [`ADVERTISED`], which is left as it is (a stopped one from no runs). A row
/// another delivery has is not taken before its `queued_until`. With no such
/// row one is written only when `?3` is 1, its payment empty. It returns the
/// row's payment, its outcome and its [`Identity`], and nothing when the row
/// is another delivery's or there is none ([`UPLOAD_ROW_SQL`]).
pub const UPLOAD_TAKE_SQL: &str = "INSERT INTO renewals \
    (prefix, payment_txid, outcome, queued_until, created_at, updated_at) \
    SELECT 'upload:' || ?1, '', 'advertising', ?2, unixepoch(), unixepoch() \
    WHERE ?3 = 1 OR EXISTS (SELECT 1 FROM renewals WHERE prefix = 'upload:' || ?1) \
    ON CONFLICT(prefix) DO UPDATE SET \
    outcome = CASE renewals.outcome WHEN 'advertised' THEN 'advertised' ELSE 'advertising' END, \
    queued_until = CASE renewals.outcome WHEN 'advertised' THEN renewals.queued_until ELSE excluded.queued_until END, \
    runs = CASE WHEN renewals.advert IS NULL AND renewals.outcome IN ('owed', 'advertising') THEN renewals.runs ELSE 0 END, \
    advert = CASE renewals.outcome WHEN 'advertised' THEN renewals.advert ELSE NULL END, \
    updated_at = unixepoch() \
    WHERE NOT (renewals.outcome = 'advertising' AND renewals.advert IS NULL AND renewals.queued_until > ?4) \
    RETURNING payment_txid, outcome, advert_beef";

/// An upload's row by its key: its [`Identity`].
pub const UPLOAD_ROW_SQL: &str = "SELECT advert_beef FROM renewals WHERE prefix = 'upload:' || ?1";

/// The [`Identity`] of the object an upload's row is seen with (`?2`): the
/// delivery's that has the row, or of an advertised upload's object put again
/// with the same bytes (its stop then ends).
pub const UPLOAD_SEEN_SQL: &str = "UPDATE renewals SET advert_beef = ?2, advert = NULL, \
    reason = CASE outcome WHEN 'advertised' THEN NULL ELSE reason END, updated_at = unixepoch() \
    WHERE prefix = ?1 AND outcome IN ('advertising', 'advertised')";

/// An advertised upload whose object is another one now: listed, `?2` its
/// reason, and advertised no more under its payment.
pub const UPLOAD_OTHER_SQL: &str = "UPDATE renewals SET advert = 'stopped', reason = ?2, \
    updated_at = unixepoch() WHERE prefix = ?1 AND outcome = 'advertised'";

/// The paid uploads whose file was not seen and whose grace has passed
/// (`?1` is now, in seconds), at most [`UNSEEN_ROWS`]. `queued_until` is the
/// end of the grace, then the time of the last ask ([`UNSEEN_AGAIN_SQL`]):
/// the longest waiting comes first, so every row has its turn however many
/// wait.
pub const UNSEEN_SQL: &str = "SELECT prefix, runs, created_at FROM renewals \
    WHERE outcome = 'awaiting_file' AND advert IS NULL \
    AND (queued_until IS NULL OR queued_until <= ?1) \
    ORDER BY queued_until, created_at, prefix LIMIT 100";

/// What the pass's HEAD of an unseen upload's object came to: `?2` is
/// [`OWED`] (it is there; the queue's until `?3`) or [`NO_FILE`]. It returns
/// the prefix when the row was moved, and nothing when a delivery moved it
/// first.
pub const SEEN_SQL: &str = "UPDATE renewals SET outcome = ?2, queued_until = ?3, \
    runs = 0, reason = NULL, updated_at = unixepoch() WHERE prefix = ?1 \
    AND outcome = 'awaiting_file' AND advert IS NULL RETURNING prefix";

/// An unseen upload the pass asks for again: asked for at `?5`, its runs,
/// its stop in `?3`, and the failure of its HEAD in `?4`.
pub const UNSEEN_AGAIN_SQL: &str = "UPDATE renewals SET runs = ?2, advert = ?3, \
    reason = ?4, queued_until = ?5, updated_at = unixepoch() WHERE prefix = ?1 \
    AND outcome = 'awaiting_file' AND advert IS NULL";

/// An upload whose advert stands: `?2` the advert's txid, `?3` the
/// [`Identity`] of the object it advertises.
pub const UPLOAD_ADVERTISED_SQL: &str = "UPDATE renewals SET outcome = 'advertised', \
    renewing_txid = ?2, advert_beef = ?3, advert = NULL, reason = NULL, \
    queued_until = NULL, updated_at = unixepoch() WHERE prefix = ?1 \
    AND outcome IN ('owed', 'advertising')";

/// The row of an advert a later delivery or the pass learnt a broadcaster
/// took.
pub const ADVERT_TAKEN_SQL: &str = "UPDATE renewals SET outcome = 'advertised', \
    updated_at = unixepoch() WHERE prefix = ?1 AND outcome IN ('advertising', 'owed')";

/// Why an upload is not advertised (`?3`): owed, and `stopped` in `?2` when no
/// later delivery can advertise it.
pub const UPLOAD_REASON_SQL: &str = "UPDATE renewals SET outcome = 'owed', advert = ?2, \
    reason = ?3, updated_at = unixepoch() WHERE prefix = ?1 \
    AND outcome IN ('owed', 'advertising') AND advert IS NULL";

/// The pass's count of an owed upload at `?5`, and its stop; the queue's until
/// `?4`. It returns the prefix, and nothing when a delivery took the row
/// first.
pub const COUNTED_OWED_SQL: &str = "UPDATE renewals SET outcome = 'owed', runs = ?2, \
    advert = ?3, queued_until = ?4, updated_at = unixepoch() WHERE prefix = ?1 \
    AND outcome IN ('owed', 'advertising') AND advert IS NULL \
    AND (queued_until IS NULL OR queued_until <= ?5) RETURNING prefix";

/// The rows the pass touches in a run (`?1` is now, in seconds): fewest
/// runs first, then oldest, at most [`PASS_ROWS`]. Four kinds: an advert
/// the overlay has not admitted (off the queue; the wallet is asked first
/// about one no broadcaster is known to have taken); a `paid` grant whose
/// renewing transaction has no word; a served row whose grant still reads
/// `paid`; an upload still owed its advert (off the queue, and no
/// delivery's).
pub const WAITING_SQL: &str = "SELECT r.prefix, r.renewing_txid, r.outcome, r.advert, \
    r.runs, r.new_expiry_time, r.queued_until, g.state AS grant_state FROM renewals r \
    LEFT JOIN payment_grants g ON g.prefix = r.prefix \
    WHERE (r.advert IN ('pending', 'not_admitted') AND (r.queued_until IS NULL OR r.queued_until <= ?1)) \
    OR (r.outcome = 'no_word' AND r.advert IS NULL AND g.state = 'paid') \
    OR (r.outcome = 'served' AND g.state = 'paid') \
    OR (r.outcome IN ('owed', 'advertising') AND r.advert IS NULL AND (r.queued_until IS NULL OR r.queued_until <= ?1)) \
    ORDER BY r.runs, r.created_at, r.prefix LIMIT 20";

/// A row's advert bytes (base64 of the Atomic BEEF).
pub const BEEF_SQL: &str = "SELECT advert_beef FROM renewals WHERE prefix = ?1";

/// A run's count of a row the pass could not move, and its stop.
pub const COUNTED_ADMIT_SQL: &str = "UPDATE renewals SET runs = ?2, advert = ?3, \
    reason = ?4, updated_at = unixepoch() WHERE prefix = ?1 \
    AND advert IN ('pending', 'not_admitted')";
/// The same, for a row waiting on the wallet's word.
pub const COUNTED_WORD_SQL: &str = "UPDATE renewals SET runs = ?2, advert = ?3, \
    updated_at = unixepoch() WHERE prefix = ?1 AND outcome = 'no_word' AND advert IS NULL";

/// The wallet's word for a waiting row: a take (the advert's admission
/// with it) or not made.
pub const WORD_SQL: &str = "UPDATE renewals SET outcome = ?2, advert = ?3, reason = ?4, \
    queued_until = ?5, runs = 0, updated_at = unixepoch() WHERE prefix = ?1 \
    AND outcome = 'no_word' AND advert IS NULL";

/// A taken renewal's grant, once the pass has the word, or when its row
/// reads served and the grant's second write did not land. The value drawn
/// for the request ([`crate::claims::request_mark`]) is taken off it; an
/// object identifier an answer recorded stays.
pub const GRANT_SERVED_SQL: &str = "UPDATE payment_grants SET state = 'granted', \
    status = 200, expiry_time = ?2, answered_at = unixepoch(), object_identifier = \
    CASE WHEN object_identifier LIKE 'request:%' THEN NULL ELSE object_identifier END \
    WHERE prefix = ?1 AND state = 'paid'";

/// The `advert` column for an admission, its reason, and whether the
/// re-submit goes on the queue.
#[must_use]
pub fn advert_column(admission: &Admission) -> (&'static str, Option<String>, bool) {
    match admission {
        Admission::Admitted => ("admitted", None, false),
        Admission::Refused(why) => ("refused", Some(reason(why)), false),
        Admission::Fault(why) => (PENDING, Some(reason(why)), true),
    }
}

// ── the pass ─────────────────────────────────────────────────────────────

/// What one touch of a row by the pass, or one delivery by the queue,
/// writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The overlay admitted the advert.
    Admitted,
    /// The overlay refused the advert: never submitted again.
    Refused(String),
    /// One more run with nothing moved.
    Counted(i64),
    /// The runs are spent: listed and left until an operator resets it.
    Stopped(i64),
    /// The wallet's word for a waiting row is a take.
    Served,
    /// The wallet's word for a waiting row is a failure.
    NotMade,
}

/// The pass's step for a pending row whose advert the overlay
/// answered with `admission`, after `runs` runs.
#[must_use]
pub fn after_submit(runs: i64, admission: &Admission) -> Step {
    match admission {
        Admission::Admitted => Step::Admitted,
        Admission::Refused(why) => Step::Refused(reason(why)),
        Admission::Fault(_) => counted(runs),
    }
}

/// The pass's step for an upload still owed its advert, after `runs` runs:
/// one more, or its stop.
#[must_use]
pub fn after_owed(runs: i64) -> Step {
    counted(runs)
}

/// What the pass's ask for an unseen upload's object came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unseen {
    /// The file is stored: the upload is owed its advert.
    Owed,
    /// No file was put.
    NoFile,
    /// Asked for again on a later run.
    Again,
    /// The object could not be asked for, past the deadline: one more run,
    /// or the row's stop.
    Failed(Step),
}

/// The pass's step at `now` for an upload paid for at `paid_at`, after
/// `runs` runs. `stored` is what the HEAD of its object answered: when it
/// was stored, that it is not, or a failure. An object stored inside the
/// last [`crate::claims::FILE_GRACE_SECONDS`] is left to its own event.
/// Until [`crate::claims::FILE_DEADLINE_SECONDS`] after the payment an
/// absent object and a failed HEAD leave the row waiting, uncounted.
#[must_use]
pub fn after_ask(now: i64, paid_at: i64, runs: i64, stored: Result<Option<i64>, ()>) -> Unseen {
    let past_deadline = now - paid_at >= crate::claims::FILE_DEADLINE_SECONDS as i64;
    match stored {
        Ok(Some(at)) if now - at >= crate::claims::FILE_GRACE_SECONDS as i64 => Unseen::Owed,
        Ok(None) if past_deadline => Unseen::NoFile,
        Err(()) if past_deadline => Unseen::Failed(counted(runs)),
        _ => Unseen::Again,
    }
}

/// The pass's step for a row waiting on the wallet's word, after `runs`
/// runs.
#[must_use]
pub fn after_word(runs: i64, word: Outcome) -> Step {
    match word {
        Outcome::Taken => Step::Served,
        Outcome::NotMade => Step::NotMade,
        Outcome::NoWord => counted(runs),
    }
}

fn counted(runs: i64) -> Step {
    let runs = runs.saturating_add(1);
    if runs >= PASS_RUNS {
        Step::Stopped(runs)
    } else {
        Step::Counted(runs)
    }
}

/// What the queue does with a re-submit's delivery number `tries` (1 for
/// the first) whose submit the overlay answered with `admission`: the step
/// written, and whether the message is delivered again.
#[must_use]
pub fn after_delivery(tries: i64, admission: &Admission) -> (Option<Step>, bool) {
    match admission {
        Admission::Admitted => (Some(Step::Admitted), false),
        Admission::Refused(why) => (Some(Step::Refused(reason(why))), false),
        Admission::Fault(_) if tries >= QUEUE_DELIVERIES => (None, false),
        Admission::Fault(_) => (None, true),
    }
}

/// The kinds of row the pass touches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waiting {
    /// A served renewal whose grant still reads `paid`: set `granted`.
    Grant,
    /// An advert a broadcaster took and the overlay has not admitted.
    Admit,
    /// An advert no broadcaster is known to have taken.
    Advert,
    /// A `paid` grant whose renewing transaction has no word yet.
    Word,
    /// A paid upload still owed its advert.
    Owed,
}

/// What the pass does with a row [`WAITING_SQL`] returned, in order:
/// `queued` is whether its re-submit is still the queue's (`queued_until`
/// after now).
#[must_use]
pub fn waiting(
    outcome: &str,
    advert: Option<&str>,
    grant_state: Option<&str>,
    queued: bool,
) -> Vec<Waiting> {
    let mut kinds = Vec::new();
    if outcome == "served" && grant_state == Some("paid") {
        kinds.push(Waiting::Grant);
    }
    let untaken = outcome == OWED || outcome == ADVERTISING;
    if pending(advert) && !queued {
        kinds.push(if untaken {
            Waiting::Advert
        } else {
            Waiting::Admit
        });
    }
    if outcome == "no_word" && advert.is_none() && grant_state == Some("paid") {
        kinds.push(Waiting::Word);
    }
    if untaken && advert.is_none() && !queued {
        kinds.push(Waiting::Owed);
    }
    kinds
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    fn answer(send_with: Value, not_delayed: Option<Value>) -> ProcessActionResult {
        ProcessActionResult {
            send_with_results: Some(send_with),
            not_delayed_results: not_delayed,
            log: None,
        }
    }

    #[test]
    fn process_answer_words_one_by_one() {
        let t = "aa";
        let sw = |status: &str| answer(json!([{ "txid": t, "status": status }]), None);
        assert_eq!(
            read_process_answer(&Ok(sw("unproven")), t),
            ProcessWord::Taken
        );
        for other in ["sending", "failed", "nosend", "unsent", "Unproven", ""] {
            assert_eq!(
                read_process_answer(&Ok(sw(other)), t),
                ProcessWord::Other,
                "{other}"
            );
        }
        // A result for another transaction only, or none at all.
        let elsewhere = answer(json!([{ "txid": "bb", "status": "unproven" }]), None);
        assert_eq!(read_process_answer(&Ok(elsewhere), t), ProcessWord::Other);
        let empty = ProcessActionResult {
            send_with_results: None,
            not_delayed_results: None,
            log: None,
        };
        assert_eq!(read_process_answer(&Ok(empty), t), ProcessWord::Other);
        // The reference wallet's broadcast review.
        let nd = |status: &str| {
            answer(
                json!([{ "txid": t, "status": "sending" }]),
                Some(json!([{ "txid": t, "status": status }])),
            )
        };
        assert_eq!(
            read_process_answer(&Ok(nd("success")), t),
            ProcessWord::Taken
        );
        for other in ["doubleSpend", "invalidTx", "serviceError"] {
            assert_eq!(
                read_process_answer(&Ok(nd(other)), t),
                ProcessWord::Other,
                "{other}"
            );
        }
    }

    #[test]
    fn an_error_by_name_and_no_answer() {
        let t = "aa";
        for (code, message) in [
            (-32602, "Cannot process transaction with status 'unmined'"),
            (
                -32602,
                "processAction: the transaction does not match its action",
            ),
            (-32001, "not found"),
        ] {
            let refused = Err(RpcFailure::Refused {
                code: Some(code),
                message: message.into(),
            });
            assert_eq!(read_process_answer(&refused, t), ProcessWord::ErrorByName);
        }
        for other in [
            RpcFailure::Refused {
                code: Some(-32603),
                message: "An internal error has occurred.".into(),
            },
            RpcFailure::Refused {
                code: None,
                message: "x".into(),
            },
            RpcFailure::NoAnswer("Fetch error: timed out".into()),
        ] {
            assert_eq!(read_process_answer(&Err(other), t), ProcessWord::Other);
        }
    }

    /// Every row of [`decide`]'s table, and the release that goes with it.
    #[test]
    fn the_decision_table_word_by_word() {
        let rec = |s: &str| -> Result<Option<String>, ()> { Ok(Some(s.to_string())) };
        let none: Result<Option<String>, ()> = Ok(None);
        let unread: Result<Option<String>, ()> = Err(());
        // A take in the answer serves, whatever the record.
        for record in [rec("invalid"), none.clone(), unread.clone()] {
            assert_eq!(decide(ProcessWord::Taken, &record), Outcome::Taken);
            assert!(!release_after(ProcessWord::Taken, &record));
        }
        for word in [ProcessWord::ErrorByName, ProcessWord::Other] {
            // The record decides when there is one.
            for taken in ["unmined", "completed"] {
                assert_eq!(
                    decide(word, &rec(taken)),
                    Outcome::Taken,
                    "{word:?} {taken}"
                );
                assert!(!release_after(word, &rec(taken)));
            }
            for failed in ["failed", "doubleSpend", "invalid", "invalidTx"] {
                assert_eq!(
                    decide(word, &rec(failed)),
                    Outcome::NotMade,
                    "{word:?} {failed}"
                );
                assert!(!release_after(word, &rec(failed)));
            }
            for other in [
                "unsent",
                "sending",
                "unprocessed",
                "nosend",
                "unknown",
                "unfail",
                "callback",
                "unconfirmed",
                "nonfinal",
                "Unmined",
                "",
            ] {
                assert_eq!(
                    decide(word, &rec(other)),
                    Outcome::NoWord,
                    "{word:?} {other}"
                );
                assert!(!release_after(word, &rec(other)));
            }
            // The read failed: no word, never a release.
            assert_eq!(decide(word, &unread), Outcome::NoWord);
            assert!(!release_after(word, &unread));
        }
        // No record: an error by name is not made (and released); anything
        // else is no word.
        assert_eq!(decide(ProcessWord::ErrorByName, &none), Outcome::NotMade);
        assert!(release_after(ProcessWord::ErrorByName, &none));
        assert_eq!(decide(ProcessWord::Other, &none), Outcome::NoWord);
        assert!(!release_after(ProcessWord::Other, &none));
        // The wallet's refusal of a transaction it has already processed is
        // never not made by itself: its record decides.
        let processed = Err(RpcFailure::Refused {
            code: Some(-32602),
            message: "Cannot process transaction with status 'unmined'. Must be 'unsigned' or 'unprocessed'".into(),
        });
        let word = read_process_answer(&processed, "aa");
        assert_eq!(decide(word, &rec("unmined")), Outcome::Taken);
        assert_eq!(decide(word, &rec("sending")), Outcome::NoWord);
        assert_eq!(decide(word, &unread), Outcome::NoWord);
    }

    #[test]
    fn req_status_words_one_by_one() {
        let row = |txid: &str, status: &str| ProvenTxReqRow {
            txid: txid.into(),
            status: status.into(),
        };
        for (status, outcome) in [
            ("unmined", Outcome::Taken),
            ("completed", Outcome::Taken),
            ("failed", Outcome::NotMade),
            ("doubleSpend", Outcome::NotMade),
            ("invalid", Outcome::NotMade),
            ("invalidTx", Outcome::NotMade),
            ("unsent", Outcome::NoWord),
            ("sending", Outcome::NoWord),
            ("unprocessed", Outcome::NoWord),
            ("nosend", Outcome::NoWord),
            ("unknown", Outcome::NoWord),
            ("made-up", Outcome::NoWord),
        ] {
            assert_eq!(
                read_req_status(&[row("aa", status)], "aa"),
                outcome,
                "{status}"
            );
        }
        assert_eq!(
            read_req_status(&[row("bb", "unmined")], "aa"),
            Outcome::NoWord
        );
        assert_eq!(read_req_status(&[], "aa"), Outcome::NoWord);
        assert_eq!(
            read_record(&[row("bb", "x"), row("aa", "unsent")], "aa").as_deref(),
            Some("unsent")
        );
        assert_eq!(read_record(&[row("bb", "x")], "aa"), None);
    }

    #[test]
    fn only_the_spent_advert_answer_is_the_retried_kind() {
        assert!(spent_advert(&RpcFailure::Refused {
            code: Some(-32602),
            message: "createAction: explicit input ab.0 is unavailable (already spent or locked by transaction_id 7)".into(),
        }));
        for other in [
            RpcFailure::Refused {
                code: Some(-32602),
                message: "Insufficient funds: need 1 sats".into(),
            },
            RpcFailure::Refused {
                code: Some(-32603),
                message: "An internal error has occurred.".into(),
            },
            RpcFailure::NoAnswer("Storage server returned 503: down".into()),
        ] {
            assert!(!spent_advert(&other), "{other:?}");
        }
    }

    #[test]
    fn the_answers_say_three_things() {
        let (body, status) = not_made_answer(Some("ab12"));
        assert_eq!(status, 500);
        assert_eq!(
            serde_json::to_string(&body).unwrap(),
            r#"{"status":"error","code":"ERR_RENEWAL_NOT_MADE","description":"The payment was taken. The renewal was not made. It is recorded under ab12. A new payment renews the file.","paymentTxid":"ab12"}"#
        );
        let (body, status) = no_word_answer(Some("ab12"));
        assert_eq!(status, 502);
        assert_eq!(
            serde_json::to_string(&body).unwrap(),
            r#"{"status":"error","code":"ERR_RENEWAL_UNCONFIRMED","description":"The payment was taken. This host has no word yet that the renewing transaction was sent. It is recorded under ab12.","paymentTxid":"ab12"}"#
        );
        for (body, _) in [not_made_answer(Some("ab12")), no_word_answer(Some("ab12"))] {
            let text = body["description"].as_str().unwrap().to_lowercase();
            assert!(!text.contains("retry") && !text.contains("re-quote"));
        }
        assert!(!no_word_answer(Some("ab12")).0["description"]
            .as_str()
            .unwrap()
            .contains("not made"));
        // No payment taken: neither says one was.
        for (body, _) in [not_made_answer(None), no_word_answer(None)] {
            assert!(!body["description"].as_str().unwrap().contains("payment"));
            assert!(body.get("paymentTxid").is_none());
        }
    }

    #[test]
    fn the_pass_counts_and_ends() {
        assert_eq!(after_submit(5, &Admission::Admitted), Step::Admitted);
        assert_eq!(
            after_submit(5, &Admission::Refused("no output admitted".into())),
            Step::Refused("no output admitted".into())
        );
        assert_eq!(
            after_submit(0, &Admission::Fault("503".into())),
            Step::Counted(1)
        );
        assert_eq!(
            after_submit(70, &Admission::Fault("503".into())),
            Step::Counted(71)
        );
        assert_eq!(
            after_submit(71, &Admission::Fault("503".into())),
            Step::Stopped(72)
        );
        assert_eq!(after_word(3, Outcome::Taken), Step::Served);
        assert_eq!(after_word(3, Outcome::NotMade), Step::NotMade);
        assert_eq!(after_word(0, Outcome::NoWord), Step::Counted(1));
        assert_eq!(after_word(71, Outcome::NoWord), Step::Stopped(72));
        // Every fault, from no runs, stops at the 72nd run and not before.
        let mut runs = 0;
        let mut stopped_at = None;
        for run in 1..=100 {
            match after_word(runs, Outcome::NoWord) {
                Step::Counted(n) => runs = n,
                Step::Stopped(n) => {
                    stopped_at = Some((run, n));
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(stopped_at, Some((72, 72)));
        // A long reason is cut.
        let long = "x".repeat(500);
        assert_eq!(
            after_submit(0, &Admission::Refused(long)),
            Step::Refused("x".repeat(REASON_MAX_CHARS))
        );
    }

    #[test]
    fn the_queue_delivers_four_times_at_most() {
        let fault = Admission::Fault("503".into());
        assert_eq!(after_delivery(1, &fault), (None, true));
        assert_eq!(after_delivery(3, &fault), (None, true));
        assert_eq!(after_delivery(4, &fault), (None, false));
        assert_eq!(
            after_delivery(2, &Admission::Admitted),
            (Some(Step::Admitted), false)
        );
        assert_eq!(
            after_delivery(1, &Admission::Refused("r".into())),
            (Some(Step::Refused("r".into())), false)
        );
        let wrangler = include_str!("../wrangler.toml");
        let consumers = &wrangler[wrangler.find("[[queues.consumers]]").unwrap()..];
        assert!(consumers.contains("\nmax_retries = 3\n"));
        assert_eq!(QUEUE_DELIVERIES, 3 + 1);
        // The consumer asks for the delay on every re-delivery.
        let queue = include_str!("queue/mod.rs");
        let arm = &queue[queue.find("QueueMessage::RenewalAdvert(r) =>").unwrap()..];
        let arm = &arm[..arm.find("continue;").unwrap()];
        assert!(arm.contains("with_delay_seconds(crate::renewal::RESUBMIT_DELAY_SECONDS)"));
        assert!(!arm.contains("msg.retry()"));
        // Four deliveries end well inside the window the pass leaves them.
        const {
            assert!(
                (QUEUE_DELIVERIES as u32 * RESUBMIT_DELAY_SECONDS) < QUEUE_WINDOW_SECONDS as u32
            )
        };
    }

    #[test]
    fn the_pass_reads_twenty_rows_fewest_runs_first_of_four_kinds() {
        assert_eq!(PASS_ROWS, 20);
        assert!(WAITING_SQL.ends_with("ORDER BY r.runs, r.created_at, r.prefix LIMIT 20"));
        assert!(WAITING_SQL.contains("r.advert IN ('pending', 'not_admitted')"));
        assert!(
            WAITING_SQL.contains("r.outcome = 'no_word' AND r.advert IS NULL AND g.state = 'paid'")
        );
        assert!(WAITING_SQL.contains("r.outcome = 'served' AND g.state = 'paid'"));
        let p = Some("paid");
        let g = Some("granted");
        assert_eq!(
            waiting("served", Some("not_admitted"), g, false),
            vec![Waiting::Admit]
        );
        assert_eq!(
            waiting("served", Some("not_admitted"), g, true),
            Vec::<Waiting>::new()
        );
        assert_eq!(waiting("no_word", None, p, false), vec![Waiting::Word]);
        // A served row whose grant reads paid: its grant first, then its
        // advert once it is off the queue.
        assert_eq!(
            waiting("served", Some("not_admitted"), p, false),
            vec![Waiting::Grant, Waiting::Admit]
        );
        assert_eq!(
            waiting("served", Some("not_admitted"), p, true),
            vec![Waiting::Grant]
        );
        for advert in [Some("admitted"), Some("refused"), Some("stopped")] {
            assert_eq!(waiting("served", advert, p, false), vec![Waiting::Grant]);
        }
        for (outcome, advert, grant) in [
            ("served", Some("admitted"), g),
            ("served", Some("refused"), g),
            ("served", Some("stopped"), g),
            ("served", Some("admitted"), None),
            ("no_word", Some("stopped"), p),
            ("no_word", None, g),
            ("no_word", None, None),
            ("not_made", None, p),
        ] {
            assert_eq!(
                waiting(outcome, advert, grant, false),
                Vec::<Waiting>::new(),
                "{outcome} {advert:?} {grant:?}"
            );
        }
        // An upload owed its advert, once it is off the queue.
        assert_eq!(waiting(OWED, None, None, false), vec![Waiting::Owed]);
        assert!(waiting(OWED, None, None, true).is_empty());
        assert!(waiting(OWED, Some("stopped"), None, false).is_empty());
        assert!(waiting(ADVERTISED, None, None, false).is_empty());
        // One a delivery has had past its time.
        assert_eq!(waiting(ADVERTISING, None, None, false), vec![Waiting::Owed]);
        assert!(waiting(ADVERTISING, None, None, true).is_empty());
        // An advert no broadcaster is known to have taken.
        for outcome in [ADVERTISING, OWED] {
            assert_eq!(
                waiting(outcome, Some(PENDING), None, false),
                vec![Waiting::Advert]
            );
            assert!(waiting(outcome, Some(PENDING), None, true).is_empty());
        }
        // Every statement that moves a row names the kind it moves.
        for sql in [
            COUNTED_ADMIT_SQL,
            ADMISSION_SQL,
            UNQUEUED_SQL,
            QUEUE_TRY_SQL,
            FAULT_SQL,
        ] {
            assert!(
                sql.contains("advert IN ('pending', 'not_admitted')"),
                "{sql}"
            );
        }
        for sql in [COUNTED_WORD_SQL, WORD_SQL] {
            assert!(
                sql.contains("outcome = 'no_word' AND advert IS NULL"),
                "{sql}"
            );
        }
        assert!(RECORD_SQL.ends_with(
            "WHERE (renewals.outcome = 'no_word' AND renewals.advert IS NULL) \
             OR (renewals.outcome = 'advertising' AND renewals.advert = 'pending')"
        ));
        assert!(OPEN_SQL.contains("'no_word', NULL"));
        assert!(GRANT_SERVED_SQL.contains("AND state = 'paid'"));
    }

    #[test]
    fn the_migration_adds_the_renewals_table_and_its_index_only() {
        let migration = include_str!("../migrations/0002_renewals.sql");
        let statements: Vec<String> = migration
            .lines()
            .filter(|l| !l.starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .split(';')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        assert_eq!(
            statements,
            vec![RENEWALS_SCHEMA.to_string(), RENEWALS_INDEX.to_string()]
        );
    }

    #[test]
    fn the_columns_words() {
        assert_eq!(Outcome::Taken.column(), "served");
        assert_eq!(Outcome::NotMade.column(), "not_made");
        assert_eq!(Outcome::NoWord.column(), "no_word");
        assert_eq!(
            advert_column(&Admission::Admitted),
            ("admitted", None, false)
        );
        assert_eq!(
            advert_column(&Admission::Refused("r".into())),
            ("refused", Some("r".into()), false)
        );
        assert_eq!(
            advert_column(&Admission::Fault("f".into())),
            ("pending", Some("f".into()), true)
        );
    }

    #[test]
    fn the_admission_is_told_in_three_words() {
        assert_eq!(admission_word(&Admission::Admitted), "admitted");
        assert_eq!(admission_word(&Admission::Fault("f".into())), "pending");
        assert_eq!(admission_word(&Admission::Refused("r".into())), "refused");
        // `overlayAdmitted`: true when admitted, false only when refused,
        // absent when pending.
        assert_eq!(overlay_admitted(&Admission::Admitted), Some(true));
        assert_eq!(
            overlay_admitted(&Admission::Refused("r".into())),
            Some(false)
        );
        assert_eq!(overlay_admitted(&Admission::Fault("f".into())), None);
    }

    #[test]
    fn an_adverts_row_waits_only_for_its_admission() {
        let txid = "ab".repeat(32);
        assert_eq!(advert_prefix(&txid), format!("advert:{txid}"));
        assert_eq!(ADVERTISED, "advertised");
        assert_eq!(
            waiting(ADVERTISED, Some("pending"), None, false),
            vec![Waiting::Admit]
        );
        for (advert, queued) in [
            (Some("pending"), true),
            (Some("admitted"), false),
            (Some("refused"), false),
            (Some("stopped"), false),
        ] {
            assert_eq!(
                waiting(ADVERTISED, advert, None, queued),
                Vec::<Waiting>::new(),
                "{advert:?} {queued}"
            );
        }
    }

    #[test]
    fn a_row_writes_pending_and_reads_not_admitted_as_pending() {
        assert!(pending(Some("pending")));
        assert!(pending(Some("not_admitted")));
        for advert in [None, Some("admitted"), Some("refused"), Some("stopped")] {
            assert!(!pending(advert), "{advert:?}");
        }
        let g = Some("granted");
        for word in ["pending", "not_admitted"] {
            assert_eq!(
                waiting("served", Some(word), g, false),
                vec![Waiting::Admit]
            );
            assert_eq!(
                waiting("served", Some(word), g, true),
                Vec::<Waiting>::new()
            );
        }
        assert!(WAITING_SQL.contains("r.advert IN ('pending', 'not_admitted')"));
        for sql in [
            COUNTED_ADMIT_SQL,
            ADMISSION_SQL,
            UNQUEUED_SQL,
            QUEUE_TRY_SQL,
            FAULT_SQL,
        ] {
            assert!(
                sql.contains("advert IN ('pending', 'not_admitted')"),
                "{sql}"
            );
            assert!(!sql.contains("advert = 'not_admitted'"), "{sql}");
        }
    }
}

/// The statements on SQLite (the engine D1 runs), with small figures.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod on_sqlite {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;
    use rusqlite::{params, Connection};

    fn migrated() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("../migrations/0001_payment_claims.sql"))
            .unwrap();
        db.execute_batch(include_str!("../migrations/0002_renewals.sql"))
            .unwrap();
        db
    }

    fn grant(db: &Connection, prefix: &str, state: &str) {
        db.execute(
            "INSERT INTO payment_grants (prefix, txid, route, identity_key, satoshis, paid_at, state) \
             VALUES (?1, 'pay', '/renew', 'k', 1000, 0, ?2)",
            params![prefix, state],
        )
        .unwrap();
    }

    fn row(
        db: &Connection,
        prefix: &str,
        outcome: &str,
        advert: Option<&str>,
        created_at: i64,
        queued_until: Option<i64>,
    ) {
        assert_eq!(
            db.execute(
                RECORD_SQL,
                params![
                    prefix,
                    "pay",
                    "renewing",
                    outcome,
                    advert,
                    None::<String>,
                    1_900_000_000i64,
                    "YmVlZg==",
                    queued_until
                ],
            )
            .unwrap(),
            1
        );
        db.execute(
            "UPDATE renewals SET created_at = ?2 WHERE prefix = ?1",
            params![prefix, created_at],
        )
        .unwrap();
    }

    fn waiting_now(db: &Connection, now: i64) -> Vec<String> {
        let mut statement = db.prepare(WAITING_SQL).unwrap();
        let rows = statement
            .query_map([now], |r| r.get::<_, String>(0))
            .unwrap();
        rows.map(Result::unwrap).collect()
    }

    fn column(db: &Connection, prefix: &str, name: &str) -> rusqlite::types::Value {
        db.query_row(
            &format!("SELECT {name} FROM renewals WHERE prefix = ?1"),
            [prefix],
            |r| r.get(0),
        )
        .unwrap()
    }

    fn text_value(s: &str) -> rusqlite::types::Value {
        rusqlite::types::Value::Text(s.to_string())
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_pass_reads_twenty_rows_of_its_two_kinds_oldest_first() {
        let db = migrated();
        // 25 adverts the overlay has not admitted, created at 1..=25.
        for i in 1..=25 {
            row(
                &db,
                &format!("a{i:02}"),
                "served",
                Some("not_admitted"),
                i,
                None,
            );
        }
        let got = waiting_now(&db, 1000);
        let expected: Vec<String> = (1..=20).map(|i| format!("a{i:02}")).collect();
        assert_eq!(got, expected);

        // Rows of no kind the pass touches.
        let db = migrated();
        row(&db, "admitted", "served", Some("admitted"), 1, None);
        row(&db, "refused", "served", Some("refused"), 2, None);
        row(&db, "stopped", "served", Some("stopped"), 3, None);
        row(&db, "not-made", "not_made", None, 4, None);
        row(&db, "word-stopped", "no_word", Some("stopped"), 5, None);
        grant(&db, "word-stopped", "paid");
        row(&db, "word-granted", "no_word", None, 6, None);
        grant(&db, "word-granted", "granted");
        row(&db, "word-no-grant", "no_word", None, 7, None);
        // On the queue for another hour.
        row(&db, "queued", "served", Some("not_admitted"), 8, Some(4600));
        assert_eq!(waiting_now(&db, 1000), Vec::<String>::new());
        // The two kinds, in age order; the queued row once its hour passed.
        row(&db, "word", "no_word", None, 10, None);
        grant(&db, "word", "paid");
        row(&db, "admit", "served", Some("not_admitted"), 9, None);
        assert_eq!(waiting_now(&db, 1000), strings(&["admit", "word"]));
        assert_eq!(
            waiting_now(&db, 4600),
            strings(&["queued", "admit", "word"])
        );
    }

    #[test]
    fn each_statement_moves_only_its_kind_and_each_ending_ends() {
        let db = migrated();
        row(&db, "admit", "served", Some("not_admitted"), 1, None);
        row(&db, "refused", "served", Some("refused"), 2, None);
        row(&db, "word", "no_word", None, 3, None);
        grant(&db, "word", "paid");
        let n = |sql: &str, p: &[&dyn rusqlite::ToSql]| db.execute(sql, p).unwrap();

        // A fault counts; the 72nd run stops it.
        assert_eq!(
            n(
                COUNTED_ADMIT_SQL,
                params!["admit", 71, "not_admitted", "HTTP 503"]
            ),
            1
        );
        assert_eq!(
            n(
                COUNTED_ADMIT_SQL,
                params!["admit", 72, "stopped", "HTTP 503"]
            ),
            1
        );
        assert_eq!(column(&db, "admit", "advert"), text_value("stopped"));
        assert_eq!(
            column(&db, "admit", "runs"),
            rusqlite::types::Value::Integer(72)
        );
        assert_eq!(waiting_now(&db, 10), strings(&["word"]));
        // A refused or stopped advert is never moved again.
        for prefix in ["refused", "admit"] {
            assert_eq!(
                n(COUNTED_ADMIT_SQL, params![prefix, 1, "not_admitted", "x"]),
                0
            );
            assert_eq!(
                n(ADMISSION_SQL, params![prefix, "admitted", None::<String>]),
                0
            );
            assert_eq!(n(UNQUEUED_SQL, params![prefix]), 0);
        }

        // The wallet's word: no word counts and stops at 72; a take serves.
        assert_eq!(n(COUNTED_WORD_SQL, params!["word", 5, None::<String>]), 1);
        assert_eq!(
            n(COUNTED_WORD_SQL, params!["refused", 5, None::<String>]),
            0
        );
        assert_eq!(
            n(
                WORD_SQL,
                params!["word", "served", "admitted", None::<String>, None::<i64>]
            ),
            1
        );
        assert_eq!(n(GRANT_SERVED_SQL, params!["word", 1_900_000_000i64]), 1);
        let (state, status, expiry): (String, i64, i64) = db
            .query_row(
                "SELECT state, status, expiry_time FROM payment_grants WHERE prefix = 'word'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            (state.as_str(), status, expiry),
            ("granted", 200, 1_900_000_000)
        );
        // Once served, neither the word nor the grant moves again.
        assert_eq!(
            n(
                WORD_SQL,
                params![
                    "word",
                    "not_made",
                    None::<String>,
                    None::<String>,
                    None::<i64>
                ]
            ),
            0
        );
        assert_eq!(n(GRANT_SERVED_SQL, params!["word", 1i64]), 0);
        assert_eq!(waiting_now(&db, 10), Vec::<String>::new());

        // A failure ends a waiting row as not made; its grant stays paid.
        row(&db, "failed", "no_word", None, 4, None);
        grant(&db, "failed", "paid");
        assert_eq!(
            n(
                WORD_SQL,
                params![
                    "failed",
                    "not_made",
                    None::<String>,
                    None::<String>,
                    None::<i64>
                ]
            ),
            1
        );
        let state: String = db
            .query_row(
                "SELECT state FROM payment_grants WHERE prefix = 'failed'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state, "paid");
        assert_eq!(waiting_now(&db, 10), Vec::<String>::new());
    }

    #[test]
    fn the_queue_counts_its_deliveries_and_hands_the_row_to_the_pass() {
        let db = migrated();
        row(&db, "q", "served", Some("not_admitted"), 1, Some(3601));
        let tries = |db: &Connection| -> Option<i64> {
            db.query_row(QUEUE_TRY_SQL, ["q"], |r| r.get(0)).ok()
        };
        for expected in 1..=4 {
            assert_eq!(tries(&db), Some(expected));
        }
        let beef: String = db.query_row(QUEUE_TRY_SQL, ["q"], |r| r.get(1)).unwrap();
        assert_eq!(beef, "YmVlZg==");
        // The tries spent: the pass takes it at once, the queue no more.
        assert_eq!(db.execute(UNQUEUED_SQL, ["q"]).unwrap(), 1);
        assert_eq!(tries(&db), None);
        assert_eq!(waiting_now(&db, 10), strings(&["q"]));
        // Admitted: neither the queue nor the pass touches it again.
        assert_eq!(
            db.execute(ADMISSION_SQL, params!["q", "admitted", None::<String>])
                .unwrap(),
            1
        );
        assert_eq!(waiting_now(&db, 10), Vec::<String>::new());
    }

    #[test]
    fn a_second_record_of_one_prefix_changes_nothing() {
        let db = migrated();
        row(&db, "p", "served", Some("admitted"), 1, None);
        assert_eq!(
            db.execute(
                RECORD_SQL,
                params![
                    "p",
                    "x",
                    "y",
                    "no_word",
                    None::<String>,
                    None::<String>,
                    1i64,
                    None::<String>,
                    None::<i64>
                ],
            )
            .unwrap(),
            0
        );
        assert_eq!(column(&db, "p", "outcome"), text_value("served"));
    }

    /// The row opened before `processAction` (`None` when a row of the
    /// prefix stands).
    fn open(db: &Connection, prefix: &str, renewing: &str) -> Option<String> {
        db.query_row(
            OPEN_SQL,
            params![prefix, "pay", renewing, 1_900_000_000i64, "YmVlZg=="],
            |r| r.get(0),
        )
        .ok()
    }

    /// The pass's kinds for each row [`WAITING_SQL`] returns at `now`.
    fn kinds_now(db: &Connection, now: i64) -> Vec<(String, Vec<Waiting>)> {
        let mut statement = db.prepare(WAITING_SQL).unwrap();
        let rows = statement
            .query_map([now], |r| {
                let outcome: String = r.get("outcome")?;
                let advert: Option<String> = r.get("advert")?;
                let grant: Option<String> = r.get("grant_state")?;
                let queued: Option<i64> = r.get("queued_until")?;
                Ok((
                    r.get::<_, String>("prefix")?,
                    waiting(
                        &outcome,
                        advert.as_deref(),
                        grant.as_deref(),
                        queued.is_some_and(|q| q > now),
                    ),
                ))
            })
            .unwrap();
        rows.map(Result::unwrap).collect()
    }

    /// A request that ends after `processAction` (the wallet's call, the
    /// overlay, the fan-out) has written only the row opened before it: the
    /// pass finds it, asks the wallet, and the wallet's record settles it.
    #[test]
    fn a_request_cut_after_process_action_leaves_a_no_word_row_the_pass_resolves() {
        let db = migrated();
        grant(&db, "cut", "paid");
        grant(&db, "cut-failed", "paid");
        assert_eq!(open(&db, "cut", "renewing-1").as_deref(), Some("cut"));
        assert_eq!(
            open(&db, "cut-failed", "renewing-2").as_deref(),
            Some("cut-failed")
        );
        // The request ends here: no second write.
        assert_eq!(column(&db, "cut", "outcome"), text_value("no_word"));
        assert_eq!(
            column(&db, "cut", "renewing_txid"),
            text_value("renewing-1")
        );
        assert_eq!(column(&db, "cut", "advert_beef"), text_value("YmVlZg=="));
        assert_eq!(column(&db, "cut", "advert"), rusqlite::types::Value::Null);
        assert_eq!(
            kinds_now(&db, 10),
            vec![
                ("cut".to_string(), vec![Waiting::Word]),
                ("cut-failed".to_string(), vec![Waiting::Word])
            ]
        );
        // The pass asks the wallet: one record reads a take, the other a
        // failure.
        let reqs = |txid: &str, status: &str| {
            vec![ProvenTxReqRow {
                txid: txid.into(),
                status: status.into(),
            }]
        };
        assert_eq!(
            after_word(
                0,
                read_req_status(&reqs("renewing-1", "unmined"), "renewing-1")
            ),
            Step::Served
        );
        assert_eq!(
            after_word(
                0,
                read_req_status(&reqs("renewing-2", "invalid"), "renewing-2")
            ),
            Step::NotMade
        );
        let n = |sql: &str, p: &[&dyn rusqlite::ToSql]| db.execute(sql, p).unwrap();
        assert_eq!(
            n(
                WORD_SQL,
                params!["cut", "served", "admitted", None::<String>, None::<i64>]
            ),
            1
        );
        assert_eq!(n(GRANT_SERVED_SQL, params!["cut", 1_900_000_000i64]), 1);
        assert_eq!(
            n(
                WORD_SQL,
                params![
                    "cut-failed",
                    "not_made",
                    None::<String>,
                    None::<String>,
                    None::<i64>
                ]
            ),
            1
        );
        assert!(kinds_now(&db, 10).is_empty());
        // A second open of a prefix writes nothing.
        assert_eq!(open(&db, "cut", "renewing-3"), None);
        assert_eq!(
            column(&db, "cut", "renewing_txid"),
            text_value("renewing-1")
        );
    }

    /// The route's last two writes, the row settled and then the grant: a
    /// request that ends at either seam (the first write lands and the
    /// second does not, or neither lands) leaves a state the pass takes, or
    /// one that is settled; the route never sets a grant `granted` beside a
    /// row that reads no word, the one state the pass would not take.
    #[test]
    fn every_seam_of_the_routes_two_last_writes_leaves_a_state_the_pass_resolves() {
        let db = migrated();
        let n = |sql: &str, p: &[&dyn rusqlite::ToSql]| db.execute(sql, p).unwrap();
        let settle = |prefix: &str, outcome: &str, advert: Option<&str>, queued: Option<i64>| {
            n(
                RECORD_SQL,
                params![
                    prefix,
                    "pay",
                    None::<String>,
                    outcome,
                    advert,
                    None::<String>,
                    None::<i64>,
                    None::<String>,
                    queued
                ],
            )
        };
        let answer = |prefix: &str, state: &str, status: i64| {
            n(
                crate::claims::GRANT_ANSWERED_SQL,
                params![
                    prefix,
                    state,
                    status,
                    "o",
                    "uhrp://u",
                    1i64,
                    60i64,
                    1_900_000_000i64
                ],
            )
        };
        let grant_state = |prefix: &str| -> String {
            db.query_row(
                "SELECT state FROM payment_grants WHERE prefix = ?1",
                [prefix],
                |r| r.get(0),
            )
            .unwrap()
        };
        // Each request: the grant's first write, and the row opened before
        // `processAction`.
        for prefix in [
            "served-both",
            "served-row-only",
            "served-row-only-queued",
            "served-neither",
            "not-made-both",
            "not-made-row-only",
            "not-made-neither",
            "no-word-both",
            "no-word-row-only",
        ] {
            grant(&db, prefix, "paid");
            open(&db, prefix, &format!("renewing-{prefix}")).unwrap();
        }
        // Served.
        assert_eq!(settle("served-both", "served", Some("admitted"), None), 1);
        assert_eq!(answer("served-both", "granted", 200), 1);
        assert_eq!(
            settle("served-row-only", "served", Some("admitted"), None),
            1
        );
        assert_eq!(
            settle(
                "served-row-only-queued",
                "served",
                Some("not_admitted"),
                Some(5)
            ),
            1
        );
        // Not made.
        assert_eq!(settle("not-made-both", "not_made", None, None), 1);
        assert_eq!(answer("not-made-both", "paid", 500), 1);
        assert_eq!(settle("not-made-row-only", "not_made", None, None), 1);
        // No word.
        assert_eq!(settle("no-word-both", "no_word", None, None), 1);
        assert_eq!(answer("no-word-both", "paid", 502), 1);
        assert_eq!(settle("no-word-row-only", "no_word", None, None), 1);

        let mut kinds = kinds_now(&db, 10);
        kinds.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            kinds,
            vec![
                ("no-word-both".to_string(), vec![Waiting::Word]),
                ("no-word-row-only".to_string(), vec![Waiting::Word]),
                ("not-made-neither".to_string(), vec![Waiting::Word]),
                ("served-neither".to_string(), vec![Waiting::Word]),
                ("served-row-only".to_string(), vec![Waiting::Grant]),
                (
                    "served-row-only-queued".to_string(),
                    vec![Waiting::Grant, Waiting::Admit]
                ),
            ]
        );
        // Settled, nothing owed: a served renewal with its grant `granted`,
        // and a renewal not made beside a `paid` grant.
        assert_eq!(grant_state("served-both"), "granted");
        for prefix in ["not-made-both", "not-made-row-only"] {
            assert_eq!(column(&db, prefix, "outcome"), text_value("not_made"));
            assert_eq!(grant_state(prefix), "paid");
        }
        // The pass's grant repair sets the served rows' grants `granted`.
        for prefix in ["served-row-only", "served-row-only-queued"] {
            assert_eq!(n(GRANT_SERVED_SQL, params![prefix, 1_900_000_000i64]), 1);
            assert_eq!(grant_state(prefix), "granted");
        }
        let mut kinds = kinds_now(&db, 10);
        kinds.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            kinds.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
            vec![
                "no-word-both",
                "no-word-row-only",
                "not-made-neither",
                "served-neither",
                "served-row-only-queued"
            ]
        );
        // The wallet's word settles the rows with none.
        for prefix in ["no-word-both", "served-neither"] {
            assert_eq!(
                n(
                    WORD_SQL,
                    params![prefix, "served", "admitted", None::<String>, None::<i64>]
                ),
                1
            );
            assert_eq!(n(GRANT_SERVED_SQL, params![prefix, 1_900_000_000i64]), 1);
        }
        for prefix in ["no-word-row-only", "not-made-neither"] {
            assert_eq!(
                n(
                    WORD_SQL,
                    params![
                        prefix,
                        "not_made",
                        None::<String>,
                        None::<String>,
                        None::<i64>
                    ]
                ),
                1
            );
        }
        assert_eq!(
            kinds_now(&db, 10),
            vec![("served-row-only-queued".to_string(), vec![Waiting::Admit])]
        );

        // The one state the route never leaves: a grant `granted` beside a
        // row that reads no word. The pass would not take it.
        grant(&db, "granted-beside-no-word", "paid");
        open(&db, "granted-beside-no-word", "renewing-x").unwrap();
        assert_eq!(answer("granted-beside-no-word", "granted", 200), 1);
        assert!(!kinds_now(&db, 10)
            .iter()
            .any(|(p, _)| p == "granted-beside-no-word"));
    }

    /// The route's second write settles the row it opened; a row the pass
    /// moved first is left as the pass wrote it; a renewal not made before
    /// its transaction was handed over is written whole.
    #[test]
    fn the_route_settles_the_row_it_opened() {
        let db = migrated();
        let settle = |prefix: &str, outcome: &str, advert: Option<&str>, beef: Option<&str>| {
            db.execute(
                RECORD_SQL,
                params![
                    prefix,
                    "pay",
                    None::<String>,
                    outcome,
                    advert,
                    None::<String>,
                    None::<i64>,
                    beef,
                    None::<i64>
                ],
            )
            .unwrap()
        };
        open(&db, "taken", "renewing-1").unwrap();
        assert_eq!(settle("taken", "served", Some("admitted"), None), 1);
        assert_eq!(column(&db, "taken", "outcome"), text_value("served"));
        assert_eq!(column(&db, "taken", "advert"), text_value("admitted"));
        // What the open wrote is kept where the second write has none.
        assert_eq!(
            column(&db, "taken", "renewing_txid"),
            text_value("renewing-1")
        );
        assert_eq!(column(&db, "taken", "advert_beef"), text_value("YmVlZg=="));
        assert_eq!(
            column(&db, "taken", "new_expiry_time"),
            rusqlite::types::Value::Integer(1_900_000_000)
        );
        // Once settled, a second settle moves nothing.
        assert_eq!(settle("taken", "no_word", None, None), 0);
        assert_eq!(column(&db, "taken", "outcome"), text_value("served"));
        // No word stays no word, for the pass.
        open(&db, "no-word", "renewing-2").unwrap();
        assert_eq!(settle("no-word", "no_word", None, None), 1);
        assert_eq!(column(&db, "no-word", "outcome"), text_value("no_word"));
        // Not made before any transaction was handed over: written whole.
        assert_eq!(settle("refused", "not_made", None, None), 1);
        assert_eq!(column(&db, "refused", "outcome"), text_value("not_made"));
        assert_eq!(
            column(&db, "refused", "renewing_txid"),
            rusqlite::types::Value::Null
        );
    }

    /// Twenty rows that keep faulting do not hold newer rows back: fewest
    /// runs first, then oldest.
    #[test]
    fn the_pass_takes_fewest_runs_first() {
        let db = migrated();
        for i in 1..=20 {
            let prefix = format!("old{i:02}");
            row(&db, &prefix, "served", Some("not_admitted"), i, None);
            db.execute("UPDATE renewals SET runs = 5 WHERE prefix = ?1", [&prefix])
                .unwrap();
        }
        row(&db, "new-admit", "served", Some("not_admitted"), 100, None);
        row(&db, "new-word", "no_word", None, 101, None);
        grant(&db, "new-word", "paid");
        let got = waiting_now(&db, 1000);
        assert_eq!(got.len(), 20);
        assert_eq!(&got[..2], &strings(&["new-admit", "new-word"])[..]);
        let expected: Vec<String> = (1..=18).map(|i| format!("old{i:02}")).collect();
        assert_eq!(&got[2..], &expected[..]);
        // A count of one more run moves a row behind those with fewer.
        assert_eq!(
            db.execute(
                COUNTED_ADMIT_SQL,
                params!["new-admit", 6, "not_admitted", "HTTP 503"]
            )
            .unwrap(),
            1
        );
        let got = waiting_now(&db, 1000);
        assert_eq!(got[0], "new-word");
        assert!(!got.contains(&"new-admit".to_string()));
    }

    /// A served row whose grant's second write did not land: the pass sets
    /// the grant `granted`, inside the same twenty, and then leaves it.
    #[test]
    fn a_served_row_whose_grant_reads_paid_is_repaired_by_the_pass() {
        let db = migrated();
        row(&db, "seam", "served", Some("admitted"), 1, None);
        grant(&db, "seam", "paid");
        row(
            &db,
            "seam-queued",
            "served",
            Some("not_admitted"),
            2,
            Some(5000),
        );
        grant(&db, "seam-queued", "paid");
        row(&db, "whole", "served", Some("admitted"), 3, None);
        grant(&db, "whole", "granted");
        assert_eq!(
            kinds_now(&db, 10),
            vec![
                ("seam".to_string(), vec![Waiting::Grant]),
                ("seam-queued".to_string(), vec![Waiting::Grant])
            ]
        );
        for prefix in ["seam", "seam-queued"] {
            assert_eq!(
                db.execute(GRANT_SERVED_SQL, params![prefix, 1_900_000_000i64])
                    .unwrap(),
                1
            );
        }
        let state: String = db
            .query_row(
                "SELECT state FROM payment_grants WHERE prefix = 'seam'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state, "granted");
        assert!(kinds_now(&db, 10).is_empty());
        // Its advert, once off the queue, is the pass's as any other.
        assert_eq!(
            kinds_now(&db, 5000),
            vec![("seam-queued".to_string(), vec![Waiting::Admit])]
        );
    }

    /// The last answer that was not an admission is kept on the row.
    #[test]
    fn a_fault_keeps_its_kind_on_the_row() {
        let db = migrated();
        row(&db, "q", "served", Some("not_admitted"), 1, Some(3601));
        assert_eq!(
            db.execute(FAULT_SQL, params!["q", "an empty admission: {}"])
                .unwrap(),
            1
        );
        assert_eq!(
            column(&db, "q", "reason"),
            text_value("an empty admission: {}")
        );
        row(&db, "done", "served", Some("admitted"), 2, None);
        assert_eq!(
            db.execute(FAULT_SQL, params!["done", "HTTP 503"]).unwrap(),
            0
        );
    }

    /// A row that reads `pending` and one that reads `not_admitted` wait
    /// alike, and each statement moves both.
    #[test]
    fn pending_and_not_admitted_rows_wait_alike() {
        let db = migrated();
        row(&db, "new", "served", Some("pending"), 1, None);
        row(&db, "old", "served", Some("not_admitted"), 2, None);
        assert_eq!(waiting_now(&db, 10), strings(&["new", "old"]));
        for prefix in ["new", "old"] {
            assert_eq!(
                db.execute(FAULT_SQL, params![prefix, "HTTP 503"]).unwrap(),
                1
            );
            assert_eq!(
                db.execute(COUNTED_ADMIT_SQL, params![prefix, 1, "pending", "x"])
                    .unwrap(),
                1
            );
            assert_eq!(db.execute(UNQUEUED_SQL, params![prefix]).unwrap(), 1);
            assert_eq!(
                db.execute(ADMISSION_SQL, params![prefix, "admitted", None::<String>])
                    .unwrap(),
                1
            );
            assert_eq!(column(&db, prefix, "advert"), text_value("admitted"));
        }
        assert!(waiting_now(&db, 10).is_empty());
    }

    /// An advert's row: no payment, no grant; the pass submits its advert
    /// until the overlay admits or refuses it, and nothing else.
    #[test]
    fn an_adverts_row_is_the_pass_s_until_admitted() {
        let db = migrated();
        let txid = "cd".repeat(32);
        let prefix = advert_prefix(&txid);
        assert_eq!(
            db.execute(
                RECORD_SQL,
                params![
                    prefix,
                    "",
                    txid,
                    ADVERTISED,
                    "pending",
                    "no answer within the deadline",
                    None::<i64>,
                    "YmVlZg==",
                    None::<i64>
                ],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            kinds_now(&db, 10),
            vec![(prefix.clone(), vec![Waiting::Admit])]
        );
        assert_eq!(
            db.execute(ADMISSION_SQL, params![prefix, "admitted", None::<String>])
                .unwrap(),
            1
        );
        assert!(kinds_now(&db, 10).is_empty());
    }

    /// An advert's row is opened before the advert is handed to the wallet:
    /// its admission pending, its bundle kept, the pass's once the queue's
    /// window has passed; the route settles it after the overlay's answer,
    /// unless the pass has settled it first.
    #[test]
    fn an_adverts_row_is_opened_before_the_send_and_settled_after() {
        let db = migrated();
        let txid = "ef".repeat(32);
        let prefix = advert_prefix(&txid);
        let open = |queued_until: i64| -> Option<String> {
            db.query_row(
                ADVERT_OPEN_SQL,
                params![prefix, txid, "YmVlZg==", queued_until, "pay"],
                |r| r.get(0),
            )
            .ok()
        };
        assert_eq!(open(100), Some(prefix.clone()));
        assert_eq!(open(100), None, "a row of the prefix stands");
        // Not advertised before a broadcaster took it.
        assert_eq!(column(&db, &prefix, "outcome"), text_value(ADVERTISING));
        assert_eq!(column(&db, &prefix, "advert"), text_value(PENDING));
        assert_eq!(column(&db, &prefix, "payment_txid"), text_value("pay"));
        assert_eq!(column(&db, &prefix, "renewing_txid"), text_value(&txid));
        assert_eq!(column(&db, &prefix, "advert_beef"), text_value("YmVlZg=="));
        // A request that ends after the send leaves the row to the pass,
        // which asks the wallet.
        assert!(kinds_now(&db, 99).is_empty());
        assert_eq!(
            kinds_now(&db, 100),
            vec![(prefix.clone(), vec![Waiting::Advert])]
        );
        // The route's word settles it.
        let record = |advert: &str| {
            db.execute(
                RECORD_SQL,
                params![
                    prefix,
                    "",
                    txid,
                    ADVERTISED,
                    advert,
                    None::<String>,
                    None::<i64>,
                    "YmVlZg==",
                    None::<i64>
                ],
            )
            .unwrap()
        };
        assert_eq!(record("admitted"), 1);
        assert_eq!(column(&db, &prefix, "outcome"), text_value(ADVERTISED));
        assert_eq!(column(&db, &prefix, "advert"), text_value("admitted"));
        assert!(kinds_now(&db, 100).is_empty());
        // A row the pass has settled is left as the pass wrote it.
        assert_eq!(record(PENDING), 0);
        assert_eq!(column(&db, &prefix, "advert"), text_value("admitted"));
        // An advert the wallet did not make: its row is stopped.
        let other = advert_prefix(&"0a".repeat(32));
        db.query_row::<String, _, _>(
            ADVERT_OPEN_SQL,
            params![other, "0a".repeat(32), "YmVlZg==", 0, ""],
            |r| r.get(0),
        )
        .unwrap();
        assert_eq!(
            db.execute(
                ADVERT_OWED_SQL,
                params![other, 0, "stopped", "processAction: not made"]
            )
            .unwrap(),
            1
        );
        assert!(kinds_now(&db, 100).is_empty());
        assert_eq!(column(&db, &other, "outcome"), text_value(OWED));
        // One a later delivery learns was taken.
        assert_eq!(db.execute(ADVERT_TAKEN_SQL, [&other]).unwrap(), 1);
        assert_eq!(column(&db, &other, "outcome"), text_value(ADVERTISED));
    }

    /// An advert's row with no take, past its window: asked about, owed, asked
    /// about again; admitted only once it reads advertised.
    #[test]
    fn an_adverts_row_is_advertised_before_it_is_admitted() {
        let db = migrated();
        let prefix = advert_prefix(&"0b".repeat(32));
        db.query_row::<String, _, _>(
            ADVERT_OPEN_SQL,
            params![prefix, "0b".repeat(32), "YmVlZg==", 100, ""],
            |r| r.get(0),
        )
        .unwrap();
        let admit = || {
            db.execute(ADMISSION_SQL, params![prefix, "admitted", None::<String>])
                .unwrap()
        };
        assert_eq!(admit(), 0);
        for runs in 1..=2 {
            let kinds = kinds_now(&db, 100);
            assert_eq!(kinds, vec![(prefix.clone(), vec![Waiting::Advert])]);
            let counted = db.execute(ADVERT_OWED_SQL, params![prefix, runs, PENDING, "no take"]);
            assert_eq!(counted.unwrap(), 1);
            assert_eq!(column(&db, &prefix, "outcome"), text_value(OWED));
            assert_eq!(admit(), 0);
        }
        assert_eq!(db.execute(ADVERT_TAKEN_SQL, [&prefix]).unwrap(), 1);
        assert_eq!(
            kinds_now(&db, 100),
            vec![(prefix.clone(), vec![Waiting::Admit])]
        );
        assert_eq!(admit(), 1);
        assert_eq!(column(&db, &prefix, "outcome"), text_value(ADVERTISED));
        let late = db.execute(ADVERT_OWED_SQL, params![prefix, 3, PENDING, "x"]);
        assert_eq!(late.unwrap(), 0);
    }

    /// The statement DEPLOYMENT.md gives that starts `start`.
    fn documented(start: &str) -> &'static str {
        let from = include_str!("../DEPLOYMENT.md");
        let from = &from[from.find(&format!("--command \"{start}")).unwrap()..];
        from.split('"').nth(1).unwrap()
    }

    /// The prefixes of DEPLOYMENT.md's list of rows waiting on an operator.
    fn listed(db: &Connection) -> Vec<String> {
        let mut list = db.prepare(documented("SELECT r.prefix, COALESCE")).unwrap();
        let rows = list.query_map([], |r| r.get::<_, String>(0)).unwrap();
        rows.map(Result::unwrap).collect()
    }

    /// The first write of a paid `/renew`, as `grants::paid` sends it: whether
    /// its grant stands.
    fn paid_renewal(db: &Connection, prefix: &str, own: &str) -> bool {
        let grant = db.query_row(
            crate::claims::GRANT_PAID_SQL,
            params![prefix, "pay", "/renew", "k", 1000, own],
            |r| r.get::<_, String>(0),
        );
        db.execute(crate::claims::RENEWAL_PAID_SQL, params![prefix, "pay", own])
            .unwrap();
        grant.is_ok()
    }

    /// A paid renewal has its row from its grant on: listed until it is made,
    /// opened once, and its first write sent twice is its own and no other
    /// request's.
    #[test]
    fn a_paid_renewal_is_recorded_with_its_grant() {
        let db = migrated();
        db.execute_batch("INSERT INTO payment_claims (nonce, txid) VALUES ('p', 'pay')")
            .unwrap();
        db.query_row(
            crate::claims::UNCONFIRMED_SQL,
            params!["p", "pay", "/renew", "k", 900, "u", 10, 30.0],
            |r| r.get::<_, String>(0),
        )
        .unwrap();
        let (a, b) = (
            crate::claims::request_mark("a"),
            crate::claims::request_mark("b"),
        );
        assert!(paid_renewal(&db, "p", &a));
        assert!(paid_renewal(&db, "p", &a), "its own write, sent again");
        assert!(!paid_renewal(&db, "p", &b), "another request's");
        assert_eq!(column(&db, "p", "outcome"), text_value("not_made"));
        assert_eq!(column(&db, "p", "payment_txid"), text_value("pay"));
        assert_eq!(listed(&db), strings(&["p"]));
        assert!(kinds_now(&db, i64::MAX).is_empty());
        // Its transaction made: one row, opened once.
        assert_eq!(open(&db, "p", "renewing-1").as_deref(), Some("p"));
        assert_eq!(open(&db, "p", "renewing-2"), None);
        assert_eq!(column(&db, "p", "outcome"), text_value("no_word"));
        assert_eq!(column(&db, "p", "renewing_txid"), text_value("renewing-1"));
        assert_eq!(
            kinds_now(&db, 10),
            vec![("p".to_string(), vec![Waiting::Word])]
        );
        // One that ended not made is not opened again.
        row(&db, "p", "not_made", None, 1, None);
        assert_eq!(open(&db, "p", "renewing-3"), None);
        // A grant another request made, with no row, gets none.
        grant(&db, "q", "paid");
        assert!(!paid_renewal(&db, "q", &a));
        assert_eq!(listed(&db), strings(&["p"]));
    }

    /// The value drawn for a paid `/renew` is off its grant once the grant is
    /// settled, by the pass as by the route; the object identifier an answer
    /// recorded stays.
    #[test]
    fn a_settled_renewal_keeps_no_drawn_value() {
        let db = migrated();
        let mark = crate::claims::request_mark("drawn");
        let object = |prefix: &str| {
            db.query_row(
                "SELECT object_identifier FROM payment_grants WHERE prefix = ?1 AND state = 'granted'",
                [prefix],
                |r| r.get::<_, Option<String>>(0),
            )
            .unwrap()
        };
        for prefix in ["cut", "answered"] {
            assert!(paid_renewal(&db, prefix, &mark));
        }
        let answered = params!["answered", "paid", 502, "obj", "u", 10, 30.0, None::<i64>];
        db.execute(crate::claims::GRANT_ANSWERED_SQL, answered)
            .unwrap();
        for prefix in ["cut", "answered"] {
            db.execute(GRANT_SERVED_SQL, params![prefix, 1_900_000_000i64])
                .unwrap();
        }
        assert_eq!(object("answered").as_deref(), Some("obj"));
        assert_eq!(object("cut"), None);
    }

    /// An advertised upload stopped for another file under its object stays on
    /// the operator's list: the reset is not for it.
    #[test]
    fn the_documented_reset_leaves_an_upload_of_another_file_listed() {
        let db = migrated();
        let (upload, advert) = (upload_prefix("obj"), "advert:tx");
        row(&db, &upload, "advertised", Some("stopped"), 1, None);
        row(&db, advert, "advertised", Some("stopped"), 1, None);
        for prefix in [upload.as_str(), advert] {
            let reset = documented("UPDATE renewals SET advert = CASE").replace("<prefix>", prefix);
            db.execute(&reset, []).unwrap();
        }
        assert_eq!(listed(&db), strings(&[&upload]));
        assert_eq!(
            kinds_now(&db, 1),
            vec![(advert.to_string(), vec![Waiting::Admit])]
        );
    }

    /// DEPLOYMENT.md's reset changes the stopped row of an upload a delivery
    /// was cut short on; before its stop the pass takes the row by itself.
    #[test]
    fn the_documented_reset_changes_the_row_it_names() {
        let db = migrated();
        paid_upload(&db, "obj", "pay-1");
        take(&db, "obj", 0, 0).unwrap();
        let prefix = upload_prefix("obj");
        assert_eq!(
            kinds_now(&db, OWED_WINDOW_SECONDS),
            vec![(prefix.clone(), vec![Waiting::Owed])]
        );
        let stop = params![prefix, 72, "stopped", None::<i64>, OWED_WINDOW_SECONDS];
        db.query_row::<String, _, _>(COUNTED_OWED_SQL, stop, |r| r.get(0))
            .unwrap();
        assert!(kinds_now(&db, i64::MAX).is_empty());
        let reset = documented("UPDATE renewals SET advert = CASE").replace("<prefix>", &prefix);
        assert_eq!(db.execute(&reset, []).unwrap(), 1);
        assert_eq!(
            kinds_now(&db, 1),
            vec![(prefix.clone(), vec![Waiting::Owed])]
        );
    }

    /// The grant of a paid upload and its row, as the route writes them.
    fn paid_upload(db: &Connection, object: &str, payment: &str) {
        let grant = format!("p-{object}");
        db.query_row(
            crate::claims::GRANT_PAID_SQL,
            params![grant, payment, "/upload", "k", 1000, object],
            |r| r.get::<_, String>(0),
        )
        .unwrap();
        let grace = crate::claims::FILE_GRACE_SECONDS as i64;
        db.execute(
            crate::claims::UPLOAD_PAID_SQL,
            params![object, payment, grace, grant],
        )
        .unwrap();
    }

    /// What a delivery at `now` finds: the payment and the outcome.
    fn take(db: &Connection, object: &str, now: i64, unnamed: i64) -> Option<(String, String)> {
        let until = now + OWED_WINDOW_SECONDS;
        db.query_row(UPLOAD_TAKE_SQL, params![object, until, unnamed, now], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .ok()
    }

    fn seen(etag: &str, version: &str, url: Option<&str>) -> Identity {
        Identity {
            etag: etag.into(),
            version: version.into(),
            uhrp_url: url.map(str::to_string),
        }
    }

    fn unseen_at(db: &Connection, now: i64) -> Vec<String> {
        let mut statement = db.prepare(UNSEEN_SQL).unwrap();
        let rows = statement
            .query_map([now], |r| r.get::<_, String>(0))
            .unwrap();
        rows.map(Result::unwrap).collect()
    }

    fn integer(db: &Connection, prefix: &str, name: &str) -> i64 {
        match column(db, prefix, name) {
            rusqlite::types::Value::Integer(n) => n,
            other => panic!("{name}: {other:?}"),
        }
    }

    /// A paid upload's row: written with its grant and naming the payment,
    /// awaiting its file; one delivery's from its first on, the pass's once
    /// that time has passed; advertised once its advert stands.
    #[test]
    fn a_paid_upload_is_owed_by_name_until_it_is_advertised() {
        let db = migrated();
        let window = OWED_WINDOW_SECONDS;
        paid_upload(&db, "obj", "pay-1");
        let prefix = upload_prefix("obj");
        let with = |outcome: &str| Some(("pay-1".to_string(), outcome.to_string()));
        assert_eq!(column(&db, &prefix, "outcome"), text_value(AWAITING_FILE));
        assert_eq!(column(&db, &prefix, "payment_txid"), text_value("pay-1"));
        assert_eq!(take(&db, "obj", 100, 0), with(ADVERTISING));
        assert!(kinds_now(&db, 99 + window).is_empty(), "the delivery's");
        assert_eq!(
            kinds_now(&db, 100 + window),
            vec![(prefix.clone(), vec![Waiting::Owed])]
        );
        // A failed delivery keeps its reason; the row waits on.
        let reason = |advert: Option<&str>, why: &str| {
            db.execute(UPLOAD_REASON_SQL, params![prefix, advert, why])
                .unwrap()
        };
        assert_eq!(reason(None, "createAction failed."), 1);
        assert_eq!(column(&db, &prefix, "outcome"), text_value(OWED));
        // The pass counts it and leaves it to the queue again.
        let count = |now: i64, runs: i64, advert: Option<&str>, until: Option<i64>| {
            db.query_row(
                COUNTED_OWED_SQL,
                params![prefix, runs, advert, until, now],
                |r| r.get::<_, String>(0),
            )
            .is_ok()
        };
        let now = 100 + window;
        assert!(count(now, 5, None, Some(now + window)));
        assert!(kinds_now(&db, now + window - 1).is_empty());
        // The next delivery keeps the count; a stopped row starts again.
        assert_eq!(take(&db, "obj", now + 1, 0), with(ADVERTISING));
        assert_eq!(column(&db, &prefix, "runs"), 5.into());
        // A run that read the row before a delivery took it counts nothing.
        assert!(!count(now + 2, 6, None, Some(now + window)));
        let now = now + 1 + window;
        assert!(count(now, 72, Some("stopped"), None));
        assert!(kinds_now(&db, i64::MAX).is_empty(), "stopped");
        assert_eq!(reason(None, "late"), 0);
        assert_eq!(take(&db, "obj", now, 0), with(ADVERTISING));
        assert_eq!(column(&db, &prefix, "runs"), 0.into());
        // Advertised: the advert's txid and its object, and nothing moves it
        // after.
        let object = seen("e", "v", Some("uhrp://a")).text();
        let advertised = |txid: &str| {
            db.execute(UPLOAD_ADVERTISED_SQL, params![prefix, txid, object])
                .unwrap()
        };
        assert_eq!(advertised("advert-1"), 1);
        assert_eq!(take(&db, "obj", now + 1, 0), with(ADVERTISED));
        assert_eq!(advertised("advert-2"), 0);
        assert_eq!(reason(Some("stopped"), "x"), 0);
        assert!(!count(i64::MAX, 1, None, None));
        assert_eq!(column(&db, &prefix, "outcome"), text_value(ADVERTISED));
        assert_eq!(
            column(&db, &prefix, "renewing_txid"),
            text_value("advert-1")
        );
        assert_eq!(column(&db, &prefix, "advert_beef"), text_value(&object));
        assert!(kinds_now(&db, i64::MAX).is_empty());
        assert!(unseen_at(&db, i64::MAX).is_empty());
        // An object with no row has one only when asked for.
        assert_eq!(take(&db, "other", 100, 0), None);
        let unnamed = Some((String::new(), ADVERTISING.to_string()));
        assert_eq!(take(&db, "other", 100, 1), unnamed);
        assert_eq!(take(&db, "other", 100 + window, 0), unnamed);
    }

    /// Two deliveries of one event at once: one has the row, the other finds
    /// it taken; after an end the next delivery has it at once.
    #[test]
    fn one_delivery_at_a_time_has_an_uploads_row() {
        let db = migrated();
        paid_upload(&db, "obj", "pay-1");
        let prefix = upload_prefix("obj");
        assert!(take(&db, "obj", 100, 0).is_some());
        for unnamed in [0, 1] {
            assert_eq!(take(&db, "obj", 100, unnamed), None);
        }
        // The one that was refused reads that the row is there.
        let held = |object: &str| {
            db.query_row(UPLOAD_ROW_SQL, [object], |r| r.get::<_, Option<String>>(0))
                .ok()
        };
        assert_eq!(held("obj"), Some(None));
        assert_eq!(held("none"), None);
        let last = 100 + OWED_WINDOW_SECONDS;
        assert_eq!(take(&db, "obj", last - 1, 0), None);
        assert!(take(&db, "obj", last, 0).is_some());
        let none = None::<String>;
        db.execute(UPLOAD_REASON_SQL, params![prefix, none, "later"])
            .unwrap();
        assert!(take(&db, "obj", last + 1, 0).is_some());
    }

    /// The object an upload's row is seen with: kept from its first delivery,
    /// compared before a renewal is priced, and another one under an
    /// advertised row is listed and leaves the advert's txid.
    #[test]
    fn an_uploads_row_names_the_object_it_was_seen_with() {
        let first = seen("e1", "v1", Some("uhrp://a"));
        assert_eq!(Identity::read(&first.text()), Some(first.clone()));
        assert_eq!(Identity::read("YmVlZg=="), None);
        assert!(first.renews(&seen("e1", "v1", None), "uhrp://a"));
        assert!(!first.renews(&seen("e1", "v1", None), "uhrp://b"));
        for other in [seen("e2", "v2", None), seen("e1", "v2", None)] {
            assert!(!first.renews(&other, "uhrp://a"));
        }
        assert!(seen("e1", "v1", None).renews(&seen("e1", "v1", None), "uhrp://a"));

        let db = migrated();
        paid_upload(&db, "obj", "pay-1");
        let prefix = upload_prefix("obj");
        let see = |identity: &Identity| {
            db.execute(UPLOAD_SEEN_SQL, params![prefix, identity.text()])
                .unwrap()
        };
        assert_eq!(see(&first), 0, "no delivery has the row");
        take(&db, "obj", 100, 0).unwrap();
        assert_eq!(see(&seen("e1", "v1", None)), 1);
        // A failed delivery and the next one keep it.
        let none = None::<String>;
        db.execute(UPLOAD_REASON_SQL, params![prefix, none, "later"])
            .unwrap();
        take(&db, "obj", 101, 0).unwrap();
        assert_eq!(
            column(&db, &prefix, "advert_beef"),
            text_value(&seen("e1", "v1", None).text())
        );
        db.execute(
            UPLOAD_ADVERTISED_SQL,
            params![prefix, "advert-1", first.text()],
        )
        .unwrap();
        // Another file: listed, by the payment, its advert and object kept.
        let other = || {
            db.execute(UPLOAD_OTHER_SQL, params![prefix, OTHER_FILE])
                .unwrap()
        };
        assert_eq!(other(), 1);
        take(&db, "obj", 102, 0).unwrap();
        for (name, value) in [
            ("outcome", ADVERTISED),
            ("advert", "stopped"),
            ("reason", OTHER_FILE),
            ("payment_txid", "pay-1"),
            ("renewing_txid", "advert-1"),
            ("advert_beef", &first.text()),
        ] {
            assert_eq!(column(&db, &prefix, name), text_value(value), "{name}");
        }
        assert!(kinds_now(&db, i64::MAX).is_empty());
        // The same bytes put again: the row names that upload.
        assert_eq!(see(&seen("e1", "v3", Some("uhrp://a"))), 1);
        assert_eq!(column(&db, &prefix, "advert"), rusqlite::types::Value::Null);
    }

    /// One reading of the wallet's answer decides a renewal and an advert.
    #[test]
    fn a_renewal_and_an_advert_are_made_by_one_rule() {
        for (route, code) in [
            ("renew", include_str!("routes/renew.rs")),
            ("advertise", include_str!("routes/advertise.rs")),
        ] {
            let code = &code[..code.find("#[cfg(test)]\nmod tests").unwrap()];
            assert_eq!(code.matches("renewal::outcome_of(").count(), 1, "{route}");
            for own in ["read_process_answer", "read_record", "decide("] {
                assert!(!code.contains(own), "{route}: {own}");
            }
        }
        // An advert the wallet lists.
        let rec = |s: &str| listed_advert(&Ok(Some(s.to_string())));
        assert_eq!(rec("unmined"), Outcome::Taken);
        assert_eq!(rec("completed"), Outcome::Taken);
        assert_eq!(rec("sending"), Outcome::NoWord);
        assert_eq!(rec("invalid"), Outcome::NotMade);
        assert_eq!(listed_advert(&Ok(None)), Outcome::Taken);
        assert_eq!(listed_advert(&Err(())), Outcome::NoWord);
    }

    /// The pass's ask of a row at `now`, written as the pass writes it: its
    /// step, or `None` when the row is not taken in that run.
    fn ask(
        db: &Connection,
        now: i64,
        prefix: &str,
        stored: Result<Option<i64>, ()>,
    ) -> Option<Unseen> {
        if !unseen_at(db, now).contains(&prefix.to_string()) {
            return None;
        }
        let (paid_at, runs) = (
            integer(db, prefix, "created_at"),
            integer(db, prefix, "runs"),
        );
        let step = after_ask(now, paid_at, runs, stored);
        let seen = |outcome: &str, until: Option<i64>| {
            db.query_row(SEEN_SQL, params![prefix, outcome, until], |r| {
                r.get::<_, String>(0)
            })
            .unwrap();
        };
        let again = |runs: i64, advert: Option<&str>| {
            let why = stored.err().map(|()| "ERR_R2_HEAD");
            db.execute(UNSEEN_AGAIN_SQL, params![prefix, runs, advert, why, now])
                .unwrap();
        };
        match &step {
            Unseen::Owed => seen(OWED, Some(now + OWED_WINDOW_SECONDS)),
            Unseen::NoFile => seen(NO_FILE, None),
            Unseen::Again => again(runs, None),
            Unseen::Failed(Step::Stopped(runs)) => again(*runs, Some("stopped")),
            Unseen::Failed(_) => again(runs + 1, None),
        }
        Some(step)
    }

    /// A put file whose event has not come is found by the first run after
    /// its grace: an upload for one day, paid for an hour ago, is owed on
    /// that run, 23 hours of its term ahead. An object stored inside the
    /// grace is left to its own event, and is the next run's.
    #[test]
    fn a_put_file_whose_event_has_not_come_is_found_by_the_next_run() {
        let grace = crate::claims::FILE_GRACE_SECONDS as i64;
        let db = migrated();
        for object in ["first", "second"] {
            paid_upload(&db, object, &format!("pay-{object}"));
        }
        let [first, second] = ["first", "second"].map(upload_prefix);
        let paid_at = integer(&db, &first, "created_at");
        let hour = paid_at + 3600;
        assert_eq!(ask(&db, paid_at + grace - 1, &first, Ok(Some(0))), None);
        assert_eq!(
            ask(&db, hour, &first, Ok(Some(paid_at + 60))),
            Some(Unseen::Owed)
        );
        // The queue's, then the pass's, as any owed upload.
        assert!(kinds_now(&db, hour + OWED_WINDOW_SECONDS - 1).is_empty());
        assert_eq!(
            kinds_now(&db, hour + OWED_WINDOW_SECONDS),
            vec![(first.clone(), vec![Waiting::Owed])]
        );
        assert_eq!(ask(&db, hour + 3600, &first, Ok(Some(0))), None);
        // Put just before the run.
        let put = hour - grace + 1;
        assert_eq!(ask(&db, hour, &second, Ok(Some(put))), Some(Unseen::Again));
        assert_eq!(column(&db, &second, "outcome"), text_value(AWAITING_FILE));
        assert_eq!(
            ask(&db, hour + 3600, &second, Ok(Some(put))),
            Some(Unseen::Owed)
        );
    }

    /// An upload whose file is not there waits, asked for on every run and
    /// counted by none, until the first run after its deadline, which
    /// outlasts its upload URL: then no file was put, which only a delivery
    /// of the object's event moves. A HEAD that fails is counted from the
    /// deadline on.
    #[test]
    fn an_upload_never_put_waits_until_its_deadline_and_ends_no_file() {
        let db = migrated();
        for object in ["never", "late", "down"] {
            paid_upload(&db, object, &format!("pay-{object}"));
        }
        let [never, late, down] = ["never", "late", "down"].map(upload_prefix);
        let life = crate::routes::upload::UPLOAD_URL_EXPIRES_SECONDS as i64;
        let deadline = crate::claims::FILE_DEADLINE_SECONDS as i64;
        assert_eq!(deadline, life + 86_400);
        let paid_at = integer(&db, &never, "created_at");
        db.execute("UPDATE renewals SET created_at = ?1", [paid_at])
            .unwrap();
        for hour in 1..=191 {
            let now = paid_at + hour * 3600;
            assert_eq!(ask(&db, now, &never, Ok(None)), Some(Unseen::Again));
            assert_eq!(ask(&db, now, &down, Err(())), Some(Unseen::Again));
            assert_eq!(ask(&db, now, &never, Ok(None)), Some(Unseen::Again));
        }
        assert_eq!(column(&db, &never, "outcome"), text_value(AWAITING_FILE));
        assert_eq!(integer(&db, &down, "runs"), 0);
        assert_eq!(column(&db, &down, "reason"), text_value("ERR_R2_HEAD"));
        // It is no kind of the pass's twenty.
        assert!(kinds_now(&db, i64::MAX).is_empty());
        let end = paid_at + deadline;
        assert_eq!(after_ask(end - 1, paid_at, 0, Ok(None)), Unseen::Again);
        assert_eq!(ask(&db, end, &never, Ok(None)), Some(Unseen::NoFile));
        assert_eq!(ask(&db, end + 3600, &never, Ok(None)), None);
        assert_eq!(column(&db, &never, "outcome"), text_value(NO_FILE));
        // A delivery that came first keeps the row.
        let taken = take(&db, "late", 100, 0).unwrap();
        assert_eq!(taken, ("pay-late".to_string(), ADVERTISING.to_string()));
        assert!(db
            .query_row(SEEN_SQL, params![late, NO_FILE, None::<i64>], |r| r
                .get::<_, String>(0))
            .is_err());
        assert_eq!(column(&db, &late, "outcome"), text_value(ADVERTISING));
        // A HEAD that fails past the deadline.
        for run in 1..PASS_RUNS {
            let step = ask(&db, end + run * 3600, &down, Err(()));
            assert_eq!(step, Some(Unseen::Failed(Step::Counted(run))));
        }
        let last = end + PASS_RUNS * 3600;
        assert_eq!(
            ask(&db, last, &down, Err(())),
            Some(Unseen::Failed(Step::Stopped(PASS_RUNS)))
        );
        assert_eq!(ask(&db, last + 3600, &down, Err(())), None);
        // The event delivered after all, to a row in any state.
        for object in ["never", "down"] {
            assert_eq!(
                take(&db, object, 100, 0).map(|(payment, _)| payment),
                Some(format!("pay-{object}")),
                "{object}"
            );
            let prefix = upload_prefix(object);
            assert_eq!(column(&db, &prefix, "outcome"), text_value(ADVERTISING));
            assert_eq!(integer(&db, &prefix, "runs"), 0);
        }
    }

    /// However many uploads wait for their file, a run asks for at most
    /// [`UNSEEN_ROWS`], the oldest first, and each has its turn: 250 rows
    /// are all asked for in three runs, then the first again. With none
    /// waiting, none is asked for.
    #[test]
    fn a_run_asks_for_a_bounded_number_and_every_row_has_its_turn() {
        assert!(UNSEEN_SQL.ends_with(&format!("LIMIT {UNSEEN_ROWS}")));
        let db = migrated();
        assert!(unseen_at(&db, i64::MAX).is_empty());
        for n in 0..250 {
            let object = format!("o{n:03}");
            paid_upload(&db, &object, "pay");
            db.execute(
                "UPDATE renewals SET created_at = ?2, queued_until = ?2 + 900 WHERE prefix = ?1",
                params![upload_prefix(&object), n],
            )
            .unwrap();
        }
        let mut asked = Vec::new();
        for hour in 1..=3 {
            let now = hour * 3600;
            let rows = unseen_at(&db, now);
            assert!(rows.len() <= UNSEEN_ROWS as usize);
            for prefix in &rows {
                assert_eq!(ask_row(&db, now, prefix), 1);
            }
            asked.extend(rows);
        }
        let all: Vec<String> = (0..250)
            .map(|n| upload_prefix(&format!("o{n:03}")))
            .collect();
        assert_eq!(asked[..250], all[..]);
        assert_eq!(asked[250..], all[..50]);
    }

    fn ask_row(db: &Connection, now: i64, prefix: &str) -> usize {
        db.execute(
            UNSEEN_AGAIN_SQL,
            params![prefix, 0, None::<String>, None::<String>, now],
        )
        .unwrap()
    }

    /// An upload refused after its payment is stopped and listed; its grant
    /// keeps its object.
    #[test]
    fn a_paid_upload_the_route_refused_is_stopped() {
        let db = migrated();
        paid_upload(&db, "obj", "pay-1");
        let refuse = || {
            db.execute(crate::claims::UPLOAD_REFUSED_SQL, ["obj"])
                .unwrap()
        };
        assert_eq!(refuse(), 1);
        let prefix = upload_prefix("obj");
        assert_eq!(column(&db, &prefix, "outcome"), text_value(OWED));
        assert_eq!(column(&db, &prefix, "advert"), text_value("stopped"));
        assert_eq!(column(&db, &prefix, "payment_txid"), text_value("pay-1"));
        assert_eq!(refuse(), 0);
        assert!(kinds_now(&db, i64::MAX).is_empty() && unseen_at(&db, i64::MAX).is_empty());
    }

    /// A delivery finds an upload's row by its key: SQLite's plan for the
    /// statement searches `renewals` by its primary key, scans no table, and
    /// names no other.
    #[test]
    fn a_delivery_finds_its_row_by_its_key() {
        let db = migrated();
        for sql in [
            UPLOAD_TAKE_SQL,
            UPLOAD_ROW_SQL,
            UPLOAD_SEEN_SQL,
            UPLOAD_OTHER_SQL,
            UPLOAD_ADVERTISED_SQL,
            UPLOAD_REASON_SQL,
        ] {
            assert!(!sql.contains("payment_grants"), "{sql}");
            let mut plan = db.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let bound = vec![rusqlite::types::Value::Null; plan.parameter_count()];
            let steps: Vec<String> = plan
                .query_map(rusqlite::params_from_iter(bound), |r| r.get(3))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(
                steps.iter().any(|s| s.contains("SEARCH renewals")
                    && s.contains("sqlite_autoindex_renewals_1 (prefix=?)")),
                "{steps:?}"
            );
            assert!(
                !steps
                    .iter()
                    .any(|s| s.starts_with("SCAN") && !s.contains("CONSTANT ROW")),
                "{steps:?}"
            );
        }
    }

    /// The grants' two writes and the middleware's `payment_claims` schema on
    /// a database migrated to 0002, beside a row left `paid` with its
    /// `renewals` row; 0002 alters neither table.
    #[test]
    fn the_grants_are_written_on_the_migrated_database() {
        use crate::claims::{GRANTS_SCHEMA, GRANT_ANSWERED_SQL, GRANT_PAID_SQL, HOLDS_SQL};
        let db = migrated();
        grant(&db, "left-paid", "paid");
        row(&db, "left-paid", "no_word", None, 1, None);
        db.execute(
            bsv_middleware_cloudflare::payment_claims::PAYMENT_CLAIMS_SCHEMA,
            [],
        )
        .unwrap();
        db.execute(GRANTS_SCHEMA, []).unwrap();
        let paid = params!["p2", "t2", "/renew", "k", 1000i64, "request:own"];
        let written: String = db.query_row(GRANT_PAID_SQL, paid, |r| r.get(0)).unwrap();
        assert_eq!(written, "p2");
        assert_eq!(
            db.execute(
                GRANT_ANSWERED_SQL,
                params![
                    "p2",
                    "granted",
                    200i64,
                    "o",
                    "u",
                    10i64,
                    30.0f64,
                    1_900_000_000i64
                ],
            )
            .unwrap(),
            1
        );
        // The second write names its own prefix: the row left `paid` is
        // untouched.
        let state: String = db
            .query_row(
                "SELECT state FROM payment_grants WHERE prefix = 'left-paid'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state, "paid");
        let held: Option<i64> = db.query_row(HOLDS_SQL, ["none"], |r| r.get(0)).ok();
        assert_eq!(held, None);
        // 0002 alters neither table.
        let migration: String = include_str!("../migrations/0002_renewals.sql")
            .lines()
            .filter(|l| !l.starts_with("--"))
            .collect();
        assert!(!migration.contains("payment_claims") && !migration.contains("payment_grants"));
        assert!(
            !migration.to_uppercase().contains("ALTER")
                && !migration.to_uppercase().contains("DROP")
        );
    }
}
