//! The paid routes' payment-prefix store (`/upload`, `/renew`): the claim in
//! the `CLAIMS` D1 database, the key-value record beside it, and the record
//! of what each won claim was granted.
//!
//! # Who decides
//!
//! The D1 claim decides, in one statement: [`PaidPrefixStore::claim_prefix`]
//! claims through the middleware's `payment_prefix_gate` (the upsert of
//! `D1PrefixStore` and its classifying read, in one D1 batch), and its
//! answer is the middleware's: a win is served; the same transaction again
//! is the signed `409 ERR_PAYMENT_REPLAYED` (but while its payment has no
//! word, below); another transaction under a
//! bound prefix is the signed `400 ERR_PAYMENT_INVALID`; a claim the gate
//! cannot make (no `CLAIMS` binding, no table, a D1 fault) is the gate's
//! signed `503 ERR_PAYMENT_UNAVAILABLE` (retryable, the quote kept). A
//! fault this store meets before or after the gate (the key-value store, the
//! read of D1 in front of the gate, a carry) is the door's own `503
//! ERR_PAYMENT_UNAVAILABLE`, which it sends unsigned. No fault is ever a
//! service.
//!
//! # The key-value record
//!
//! Each prefix has a record in the `AUTH_SESSIONS` key-value namespace (key
//! `auth:nonce:payment-derivation-prefix:<prefix>`, no expiry; value the
//! bound txid, `released:<txid>`, or `1` for a prefix consumed before
//! records were bound to a transaction), in the shape the middleware's
//! `KvPrefixStore` reads and writes. The record this store writes for a won
//! claim carries [`RECORD_MARK`] and [`RECORDED_MARK`] in its metadata; a
//! bound record without the first is held in D1 for its transaction whenever
//! it is read. Every claim
//! reads the record first ([`PrefixRecords::read`]) and carries what it
//! says into D1 with the middleware's own statements before the claim
//! ([`ClaimLedger::carry_bound`], [`ClaimLedger::carry_unbound`],
//! [`ClaimLedger::release`]), so the claim that follows answers it as D1
//! answers any used prefix:
//!
//! | record | carried into D1 | the claim answers |
//! |---|---|---|
//! | none | nothing | `Won` (a new prefix) |
//! | `1` | a row with no transaction, when D1 has none | `Unknown` (409) |
//! | `<txid>`, marked | bound to that txid, when D1 has no row | D1's answer |
//! | `<txid>`, not marked | bound and held for that txid, always | the same txid: `SameTransaction` (409); another: `OtherTransaction` (400) |
//! | `released:<txid>`, that txid | nothing | `Won` (its re-take), or D1's answer |
//! | `released:<txid>`, another txid | bound to the released txid, when D1 has no row, and released when that binding was this carry's own | `OtherTransaction` (400); the released txid later re-takes |
//!
//! After a claim is won, the store writes the record
//! ([`PrefixRecords::record`]): the txid, no expiry, marked, whatever its
//! read of the record found of this claim's own record. The write follows
//! the D1 win, so it never decides who wins. If it cannot be
//! written (a fault, or a record naming another claim), the won attempt is
//! released and the claim answers a fault (503) before the wallet is
//! called: the payer retries the same payment.
//!
//! # Releases
//!
//! A release ([`PaidPrefixStore::release_prefix`]) writes the key-value
//! record as the key-value store's own release writes it
//! (`released:<txid>`, same key, no expiry, [`PrefixRecords::release`],
//! when the record is this store's record of that txid), then releases in
//! D1 ([`ClaimLedger::release`]: the middleware's `D1PrefixStore` release,
//! which frees the bound transaction's attempt and keeps the binding). A
//! claim is released only before the wallet is called with its payment. A
//! released payer pays again with the same transaction, once, and with no
//! other, whichever store the build that answers claims in.
//!
//! # A payment with no word
//!
//! A payment is recorded before the wallet is asked about it, and only a
//! credit ends its record. The door's claim and its release pass through
//! [`Door`]: a won claim's payment is recorded `unconfirmed`
//! ([`UNCONFIRMED_SQL`]) before the door calls the wallet, so the record
//! stands however the call or the request ends; a claim whose payment cannot
//! be recorded is released, and is a fault (503), the wallet not called. Any
//! end of the call but its acceptance is no word: the claim and the record
//! are kept, and the payer is told what the wallet said
//! ([`wallet_sentence`]). The same transaction presented again is then asked
//! of the wallet again, which merges a payment it holds, and is served by
//! the one request whose write moves the record to `paid`
//! ([`GRANT_PAID_SQL`]); every other is the 409.
//!
//! A claim that stands with no grant row is read as an `unconfirmed` payment:
//! its request ended before the payment was recorded, or has not come to it
//! yet. The same transaction presented again writes the record then
//! ([`UNCONFIRMED_SQL`]), and the wallet is asked. Two things say that a claim is not such a one, and it is
//! the 409: a grant row, of any state, and a key-value record that does not
//! carry [`RECORDED_MARK`] ([`Standing`]). A payer is not served another's:
//! the middleware checks that the payment's output pays this server from the
//! identity that presents it before it claims the prefix.

use std::cell::{Cell, RefCell};
use std::future::Future;

use bsv_middleware_cloudflare::core::{PaymentPrefixStore, PrefixClaim, StoreError};
use serde_json::Value;

/// The `CLAIMS` binding: the D1 database the payment prefixes are claimed in.
pub const CLAIMS_BINDING: &str = "CLAIMS";

/// Whether D1 holds a row for a prefix (read only; the claim is the
/// middleware's statement).
pub const HOLDS_SQL: &str = "SELECT 1 AS held FROM payment_claims WHERE nonce = ?1";

/// The grants: what each won claim was granted, one row per claimed prefix.
/// `satoshis` is the amount paid (the payment's output to this server, at
/// least the price). `minutes` is the minutes the route granted, as the
/// route computed them (a fractional retention is kept as it was asked, a
/// REAL in the column). `expiry_time` is the expiry the advert carries
/// (`/upload`: the presigned PUT's expiry with the object's custom-time
/// buffer, the expiry the queue advertises; `/renew`: the new expiry).
/// `state` is `paid` when the wallet accepted the payment and the route's
/// answer is not yet recorded. `/upload` then writes `granted` (it answered
/// 2xx) or `refused` (it answered otherwise). `/renew` writes `granted` once
/// a broadcaster took the renewing transaction, and otherwise keeps `paid`
/// with its answer's `status` and `answered_at`: the payment was taken and
/// no renewal was served, and its `renewals` row says what the renewing
/// step came to. A row left `paid` with `answered_at` null is a win whose
/// request ended, or whose second grant write failed. `unconfirmed` is a
/// payment the wallet is about to be asked about, or was asked about and has
/// not credited: `satoshis` is then the price asked, and `uhrp_url`,
/// `file_size` and `minutes` what it was for.
pub const GRANTS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS payment_grants (\
    prefix TEXT PRIMARY KEY, txid TEXT NOT NULL, route TEXT NOT NULL, \
    identity_key TEXT NOT NULL, satoshis INTEGER NOT NULL, paid_at INTEGER NOT NULL, \
    state TEXT NOT NULL DEFAULT 'paid', status INTEGER, object_identifier TEXT, \
    uhrp_url TEXT, file_size INTEGER, minutes INTEGER, expiry_time INTEGER, \
    answered_at INTEGER\
)";

/// The first grant write, once the wallet accepted the payment. `?6` is the
/// request's own: the object identifier `/upload` drew before the price (the
/// grant names the object from its first write on), and on `/renew` a value
/// drawn for the request ([`request_mark`]), until the answer names the
/// object. It moves an `unconfirmed` record of the same payment to `paid`,
/// once. It returns the prefix when this request's grant stands (a write
/// sent twice is its own, by `?6`), and nothing when another request's does.
pub const GRANT_PAID_SQL: &str = "INSERT INTO payment_grants \
    (prefix, txid, route, identity_key, satoshis, paid_at, state, object_identifier) \
    VALUES (?1, ?2, ?3, ?4, ?5, unixepoch(), 'paid', ?6) ON CONFLICT(prefix) DO UPDATE SET \
    route = excluded.route, identity_key = excluded.identity_key, satoshis = excluded.satoshis, \
    paid_at = excluded.paid_at, state = 'paid', object_identifier = excluded.object_identifier, \
    uhrp_url = NULL, file_size = NULL, minutes = NULL \
    WHERE payment_grants.txid = excluded.txid AND (payment_grants.state = 'unconfirmed' \
    OR (payment_grants.state = 'paid' AND payment_grants.object_identifier = excluded.object_identifier)) \
    RETURNING prefix";

/// A claimed payment, written before the wallet is asked about it (`?5` the
/// price asked, `?6` the advert's URL on `/renew`, `?7` the size, `?8` the
/// minutes): for the transaction the prefix is claimed by, and where the
/// prefix has no grant row of any state. It returns the prefix when this call
/// wrote it.
pub const UNCONFIRMED_SQL: &str = "INSERT INTO payment_grants \
    (prefix, txid, route, identity_key, satoshis, paid_at, state, uhrp_url, file_size, minutes) \
    SELECT ?1, ?2, ?3, ?4, ?5, unixepoch(), 'unconfirmed', ?6, ?7, ?8 \
    WHERE EXISTS (SELECT 1 FROM payment_claims WHERE nonce = ?1 AND txid = ?2) \
    ON CONFLICT(prefix) DO NOTHING RETURNING prefix";

/// The `unconfirmed` record of a prefix.
pub const UNCONFIRMED_OF_SQL: &str = "SELECT txid, route, identity_key, satoshis, uhrp_url, \
    file_size, minutes FROM payment_grants WHERE prefix = ?1 AND state = 'unconfirmed'";

/// The second grant write, once the route answered.
pub const GRANT_ANSWERED_SQL: &str = "UPDATE payment_grants SET state = ?2, status = ?3, \
    object_identifier = ?4, uhrp_url = ?5, file_size = ?6, minutes = ?7, expiry_time = ?8, \
    answered_at = unixepoch() WHERE prefix = ?1 AND state = 'paid'";

/// How long after the payment a paid upload's file may still be on its way
/// (seconds): the life of its upload URL (604,000,
/// `routes::upload::UPLOAD_URL_EXPIRES_SECONDS`), and a day for a PUT that
/// began inside it and for its event. The pass's first ask after it is its
/// last.
pub const FILE_DEADLINE_SECONDS: u64 = 604_000 + 86_400;

/// How long the pass leaves a paid upload to its object's event (seconds):
/// after the payment, before it first asks for the object, and after the
/// object was stored, before it puts an event on the queue itself.
pub const FILE_GRACE_SECONDS: u64 = 900;

/// A paid upload's row, written with its grant when the payment is taken
/// (`?1` its object identifier, `?2` the payment's txid): the outcome
/// `awaiting_file`, the pass's `?3` seconds later ([`FILE_GRACE_SECONDS`]);
/// written only beside the grant of the prefix `?4` that names the object.
pub const UPLOAD_PAID_SQL: &str = "INSERT INTO renewals \
    (prefix, payment_txid, outcome, queued_until, created_at, updated_at) \
    SELECT 'upload:' || ?1, ?2, 'awaiting_file', unixepoch() + ?3, unixepoch(), unixepoch() \
    WHERE EXISTS (SELECT 1 FROM payment_grants WHERE prefix = ?4 AND object_identifier = ?1) \
    ON CONFLICT(prefix) DO NOTHING";

/// A paid renewal's row, written with its grant when the payment is taken
/// (`?1` the prefix, `?2` the payment's txid, `?3` the grant's `?6`): not
/// made, with no renewing transaction, until one is about to be handed to the
/// wallet (`crate::renewal::OPEN_SQL`). A request that ends before then
/// leaves it so, listed for an operator.
pub const RENEWAL_PAID_SQL: &str = "INSERT INTO renewals \
    (prefix, payment_txid, outcome, created_at, updated_at) \
    SELECT ?1, ?2, 'not_made', unixepoch(), unixepoch() \
    WHERE EXISTS (SELECT 1 FROM payment_grants WHERE prefix = ?1 AND object_identifier = ?3) \
    ON CONFLICT(prefix) DO NOTHING";

/// What a `/renew`'s first grant write is known by, from the value `drawn`
/// for the request.
#[must_use]
pub fn request_mark(drawn: &str) -> String {
    format!("request:{drawn}")
}

/// A paid upload the route refused after its payment (`?1` its object
/// identifier): `stopped`, listed for an operator.
pub const UPLOAD_REFUSED_SQL: &str = "UPDATE renewals SET outcome = 'owed', \
    advert = 'stopped', reason = 'the upload was refused after its payment', \
    queued_until = NULL, updated_at = unixepoch() WHERE prefix = 'upload:' || ?1 \
    AND outcome = 'awaiting_file'";

/// The middleware's refusal of a claim, to be signed for the payer.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    pub status: u16,
    pub body: Value,
    pub headers: Vec<(String, String)>,
}

/// What the D1 claim answered.
#[derive(Debug, Clone, PartialEq)]
pub struct Claimed {
    pub claim: PrefixClaim,
    /// The middleware's answer for a claim that was not won.
    pub refusal: Option<Refusal>,
}

/// A claim the D1 side could not make: the fault, and the middleware's
/// answer to it when the middleware gave one (the gate's 503).
#[derive(Debug, Clone, PartialEq)]
pub struct Unanswered {
    pub error: StoreError,
    pub refusal: Option<Box<Refusal>>,
}

impl From<StoreError> for Unanswered {
    fn from(error: StoreError) -> Self {
        Self {
            error,
            refusal: None,
        }
    }
}

/// The D1 side of the store.
pub trait ClaimLedger {
    /// The claim: one statement, the middleware's.
    fn claim(
        &self,
        prefix: &str,
        txid: &str,
        agent: &str,
    ) -> impl Future<Output = Result<Claimed, Unanswered>>;
    /// Frees `txid`'s attempt on `prefix`; the binding stays.
    fn release(&self, prefix: &str, txid: &str) -> impl Future<Output = Result<(), StoreError>>;
    /// Whether a row exists for `prefix`.
    fn holds(&self, prefix: &str) -> impl Future<Output = Result<bool, StoreError>>;
    /// A key-value record bound to `txid`, carried into D1 as a held binding
    /// (the middleware's claim statement: a released row of the same txid is
    /// held again). The answer is the statement's: `Won` when this call
    /// created the row or held a released one again.
    fn carry_bound(
        &self,
        prefix: &str,
        txid: &str,
        agent: &str,
    ) -> impl Future<Output = Result<PrefixClaim, StoreError>>;
    /// A key-value record bound to no transaction (`1`), carried into D1 as
    /// a row with no transaction.
    fn carry_unbound(
        &self,
        prefix: &str,
        agent: &str,
    ) -> impl Future<Output = Result<(), StoreError>>;
    /// Whether the ledger is there to be asked. When it is not, the claim
    /// goes straight to [`ClaimLedger::claim`], whose answer is the fault.
    fn bound(&self) -> bool {
        true
    }
}

/// A key-value record as read: its value and whether it carries
/// [`RECORD_MARK`] and [`RECORDED_MARK`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub value: String,
    pub marked: bool,
    pub recorded: bool,
}

/// The key-value side of the store.
pub trait PrefixRecords {
    /// The record under the prefix's key, if any.
    fn read(&self, prefix: &str) -> impl Future<Output = Result<Option<Stored>, StoreError>>;
    /// The record of a won claim: `txid`, no expiry, marked. Written when
    /// the key holds no record, `released:<txid>`, or this store's record
    /// of `txid` (written again); any other record is an error, as is a
    /// failed write.
    fn record(
        &self,
        prefix: &str,
        txid: &str,
        agent: &str,
    ) -> impl Future<Output = Result<(), StoreError>>;
    /// The release: `released:<txid>`, no expiry, written when the key
    /// holds this store's record of `txid`, and nothing written otherwise.
    fn release(&self, prefix: &str, txid: &str) -> impl Future<Output = Result<(), StoreError>>;
}

/// The metadata of the record this store writes for a won claim.
pub const RECORD_MARK: (&str, &str) = ("ledger", "d1");

/// Beside [`RECORD_MARK`]: the claim's payment is recorded before the wallet
/// is asked about it, so while the claim has no grant row the wallet was not
/// asked.
pub const RECORDED_MARK: (&str, &str) = ("payment", "recorded");

/// What [`PrefixRecords::record`] does with the record it finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recording {
    Write,
    Refused,
}

impl Recording {
    pub fn judge(found: Option<&Stored>, txid: &str) -> Recording {
        let Some(found) = found else {
            return Recording::Write;
        };
        match Record::parse(&found.value) {
            Record::Released(t) if t == txid => Recording::Write,
            Record::Bound(t) if t == txid && found.marked => Recording::Write,
            _ => Recording::Refused,
        }
    }
}

/// What the key-value record says of a claim that stands, met by its own
/// transaction again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The claim's record is not written: its request ended before that, or
    /// has not come to it yet.
    Unwritten,
    /// The claim's record, with [`RECORDED_MARK`].
    Written,
    /// Any other record: the claim alone answers (the 409).
    Closed,
}

impl Standing {
    pub fn judge(found: Option<&Stored>, txid: &str) -> Standing {
        let Some(found) = found else {
            return Standing::Unwritten;
        };
        match Record::parse(&found.value) {
            Record::Released(t) if t == txid => Standing::Unwritten,
            Record::Bound(t) if t == txid && found.recorded => Standing::Written,
            _ => Standing::Closed,
        }
    }
}

/// Whether [`PrefixRecords::release`] writes `released:<txid>` over the
/// record it finds.
pub fn releases(found: Option<&Stored>, txid: &str) -> bool {
    found.is_some_and(|f| f.marked && f.value == txid)
}

/// A key-value record, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// `1`: consumed, bound to no transaction.
    Unbound,
    /// The txid: held or served.
    Bound(String),
    /// `released:<txid>`: that txid's attempt was released.
    Released(String),
}

impl Record {
    pub fn parse(value: &str) -> Record {
        if value == "1" {
            return Record::Unbound;
        }
        match value.strip_prefix("released:") {
            Some(txid) => Record::Released(txid.to_string()),
            None => Record::Bound(value.to_string()),
        }
    }
}

/// The won claim of a request: the prefix and the transaction bound to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Won {
    pub prefix: String,
    pub txid: String,
}

/// The paid routes' [`PaymentPrefixStore`]: the D1 claim, the key-value
/// record read in front of it and written after a win (see the module docs).
/// One per request: it keeps the request's won claim, or the middleware's
/// refusal of it, for the answer.
pub struct PaidPrefixStore<L, R> {
    ledger: L,
    records: R,
    refusal: RefCell<Option<Refusal>>,
    replayed: RefCell<Option<String>>,
    standing: Cell<Standing>,
    won: RefCell<Option<Won>>,
}

impl<L: ClaimLedger, R: PrefixRecords> PaidPrefixStore<L, R> {
    pub fn new(ledger: L, records: R) -> Self {
        Self {
            ledger,
            records,
            refusal: RefCell::new(None),
            replayed: RefCell::new(None),
            standing: Cell::new(Standing::Closed),
            won: RefCell::new(None),
        }
    }

    /// The middleware's answer to this request's claim when it was refused,
    /// or when the gate could not make it (its 503).
    pub fn take_refusal(&self) -> Option<Refusal> {
        self.refusal.borrow_mut().take()
    }

    /// The payment's transaction when the claim was refused because that
    /// transaction already holds the prefix (the 409).
    pub fn replayed(&self) -> Option<String> {
        self.replayed.borrow().clone()
    }

    /// This request's won claim, if it was won and not released.
    pub fn won(&self) -> Option<Won> {
        self.won.borrow().clone()
    }

    pub fn ledger(&self) -> &L {
        &self.ledger
    }

    pub fn records(&self) -> &R {
        &self.records
    }

    /// The key-value record carried into D1 (see the module docs' table).
    async fn carry(
        &self,
        prefix: &str,
        txid: &str,
        agent: &str,
    ) -> Result<Option<Stored>, StoreError> {
        let Some(stored) = self.records.read(prefix).await? else {
            return Ok(None);
        };
        let record = Record::parse(&stored.value);
        match &record {
            Record::Bound(bound) if !stored.marked => {
                self.ledger.carry_bound(prefix, bound, agent).await?;
            }
            Record::Released(bound) if bound == txid => {}
            _ if self.ledger.holds(prefix).await? => {}
            Record::Unbound => self.ledger.carry_unbound(prefix, agent).await?,
            Record::Bound(bound) => {
                self.ledger.carry_bound(prefix, bound, agent).await?;
            }
            // The carry releases only the binding it made itself: `Won` is
            // its own insert, or its own hold of a released row.
            Record::Released(bound) => {
                if self.ledger.carry_bound(prefix, bound, agent).await? == PrefixClaim::Won {
                    self.ledger.release(prefix, bound).await?
                }
            }
        }
        Ok(Some(stored))
    }

    /// Whether the claim that refused this request as `txid`'s own may be one
    /// whose payment was not recorded ([`Standing`]), its key-value record
    /// written first when it has none. The grant row's write decides
    /// ([`UNCONFIRMED_SQL`]).
    async fn unrecorded(&self, prefix: &str, txid: &str, agent: &str) -> Result<bool, StoreError> {
        match self.standing.get() {
            Standing::Closed => Ok(false),
            Standing::Written => Ok(true),
            Standing::Unwritten => self
                .records
                .record(prefix, txid, agent)
                .await
                .map(|()| true),
        }
    }

    /// Drops the refusal of this request's claim: it is not the answer.
    fn drop_refusal(&self) {
        *self.refusal.borrow_mut() = None;
        *self.replayed.borrow_mut() = None;
    }

    /// The claim of a transaction that holds its prefix, taken up again by
    /// this request (an `unconfirmed` payment presented again): it is this
    /// request's won claim. False when this request's claim was not refused
    /// as `txid`'s own.
    pub fn retake(&self, prefix: &str, txid: &str) -> bool {
        if self.replayed.borrow().as_deref() != Some(txid) {
            return false;
        }
        self.drop_refusal();
        *self.won.borrow_mut() = Some(Won {
            prefix: prefix.to_string(),
            txid: txid.to_string(),
        });
        true
    }

    /// Both stores' release: the key-value record first, then D1. A failed
    /// key-value write is logged; D1's answer is the release's.
    async fn release_both(&self, prefix: &str, txid: &str) -> Result<(), StoreError> {
        if let Err(e) = self.records.release(prefix, txid).await {
            log(&format!(
                "payment prefix: the key-value release failed: {e}"
            ));
        }
        self.ledger.release(prefix, txid).await
    }
}

impl<L: ClaimLedger, R: PrefixRecords> PaymentPrefixStore for PaidPrefixStore<L, R> {
    async fn claim_prefix(
        &self,
        prefix: &str,
        txid: &str,
        agent: &str,
    ) -> Result<PrefixClaim, StoreError> {
        let record = if self.ledger.bound() {
            self.carry(prefix, txid, agent).await?
        } else {
            None
        };
        let Claimed { claim, refusal } = match self.ledger.claim(prefix, txid, agent).await {
            Ok(claimed) => claimed,
            Err(Unanswered { error, refusal }) => {
                *self.refusal.borrow_mut() = refusal.map(|r| *r);
                return Err(error);
            }
        };
        // The middleware answers a row bound to no transaction as it answers
        // the same transaction (409); a `1` record is that row.
        let unbound = record
            .as_ref()
            .is_some_and(|r| Record::parse(&r.value) == Record::Unbound);
        let claim = match claim {
            PrefixClaim::SameTransaction if unbound => PrefixClaim::Unknown,
            claim => claim,
        };
        if claim != PrefixClaim::Won {
            *self.refusal.borrow_mut() = refusal;
            if claim == PrefixClaim::SameTransaction {
                *self.replayed.borrow_mut() = Some(txid.to_string());
                self.standing.set(Standing::judge(record.as_ref(), txid));
            }
            return Ok(claim);
        }
        if let Err(e) = self.records.record(prefix, txid, agent).await {
            if let Err(released) = self.release_both(prefix, txid).await {
                log(&format!(
                    "payment prefix: the record's write and the release both failed: {released}"
                ));
            }
            return Err(e);
        }
        *self.won.borrow_mut() = Some(Won {
            prefix: prefix.to_string(),
            txid: txid.to_string(),
        });
        Ok(PrefixClaim::Won)
    }

    async fn release_prefix(&self, prefix: &str, txid: &str) -> Result<(), StoreError> {
        self.release_both(prefix, txid).await?;
        let mut won = self.won.borrow_mut();
        if won
            .as_ref()
            .is_some_and(|w| w.prefix == prefix && w.txid == txid)
        {
            *won = None;
        }
        Ok(())
    }
}

/// The store as the payment door is given it. A claim is the store's, its
/// payment recorded before the claim is answered, and the transaction of an
/// `unconfirmed` payment wins its own claim again, as does one whose claim
/// stands with no record, which is written then. The door asks for a release
/// once the wallet was called; the claim is kept.
pub struct Door<'s, S, W> {
    store: &'s S,
    unconfirmed: Option<String>,
    record: W,
    asked: Cell<bool>,
}

impl<'s, S, W> Door<'s, S, W> {
    /// `unconfirmed` is the transaction of the prefix's `unconfirmed`
    /// record, when it has one; `record` writes that record for a claim, and
    /// answers whether it did (false: the prefix has a grant row).
    pub fn new(store: &'s S, unconfirmed: Option<String>, record: W) -> Self {
        Self {
            store,
            unconfirmed,
            record,
            asked: Cell::new(false),
        }
    }

    /// Whether the claim was won and its payment recorded, so that the wallet
    /// was asked.
    pub fn asked(&self) -> bool {
        self.asked.get()
    }
}

impl<L, R, W> Door<'_, PaidPrefixStore<L, R>, W>
where
    L: ClaimLedger,
    R: PrefixRecords,
    W: AsyncFn(&Won) -> Result<bool, StoreError>,
{
    /// The record of a payment whose claim stands with none: whether this
    /// request wrote it. A fault leaves the claim held, another request's, and
    /// is the answer in place of the claim's refusal: the same payment is sent
    /// again.
    async fn record_standing(&self, claim: &Won, agent: &str) -> Result<bool, StoreError> {
        let written = match self
            .store
            .unrecorded(&claim.prefix, &claim.txid, agent)
            .await
        {
            Ok(true) => (self.record)(claim).await,
            closed => closed,
        };
        if written.is_err() {
            self.store.drop_refusal();
        }
        written
    }
}

impl<L, R, W> PaymentPrefixStore for Door<'_, PaidPrefixStore<L, R>, W>
where
    L: ClaimLedger,
    R: PrefixRecords,
    W: AsyncFn(&Won) -> Result<bool, StoreError>,
{
    async fn claim_prefix(
        &self,
        prefix: &str,
        txid: &str,
        agent: &str,
    ) -> Result<PrefixClaim, StoreError> {
        let won = Won {
            prefix: prefix.to_string(),
            txid: txid.to_string(),
        };
        let claim = match self.store.claim_prefix(prefix, txid, agent).await? {
            PrefixClaim::Won => {
                if let Err(e) = (self.record)(&won).await {
                    if let Err(released) = self.store.release_prefix(prefix, txid).await {
                        log(&format!(
                            "payment prefix: the payment's record and the release both failed: {released}"
                        ));
                    }
                    return Err(e);
                }
                PrefixClaim::Won
            }
            PrefixClaim::SameTransaction => {
                let recorded = self.unconfirmed.as_deref() == Some(txid)
                    || self.record_standing(&won, agent).await?;
                if recorded && self.store.retake(prefix, txid) {
                    PrefixClaim::Won
                } else {
                    PrefixClaim::SameTransaction
                }
            }
            claim => claim,
        };
        self.asked.set(claim == PrefixClaim::Won);
        Ok(claim)
    }

    async fn release_prefix(&self, _prefix: &str, _txid: &str) -> Result<(), StoreError> {
        Ok(())
    }
}

/// How the payment door's text begins when the wallet storage server
/// answered with an error object: its code or name next, then its sentence.
const WALLET_ERROR: &str = "Transport error: RPC error: JSON-RPC error";

/// The wallet's own sentence in the payment door's `description`, when the
/// wallet answered with one. It is told to the payer and decides nothing.
#[must_use]
pub fn wallet_sentence(description: Option<&str>) -> Option<&str> {
    let (_, sentence) = description?.strip_prefix(WALLET_ERROR)?.split_once(": ")?;
    Some(sentence).filter(|s| !s.is_empty())
}

fn log(message: &str) {
    #[cfg(target_arch = "wasm32")]
    worker::console_warn!("{}", message);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = message;
}

// ── the Worker's two sides ───────────────────────────────────────────────

pub use worker_sides::{D1Ledger, KvRecords};

mod worker_sides {
    use super::*;
    use bsv_middleware_cloudflare::payment_claims::{
        claim_payment_nonce, claim_payment_prefix, payment_prefix_gate, D1PrefixStore,
        FaultPosture, PrefixGate,
    };
    use worker::kv::KvStore;
    use worker::{D1Database, Env};

    fn d1(e: impl std::fmt::Display) -> StoreError {
        StoreError::new(e.to_string())
    }

    /// The claim in the `CLAIMS` database, through the middleware's
    /// `payment_prefix_gate`.
    pub struct D1Ledger<'a> {
        env: &'a Env,
        db: Option<D1Database>,
    }

    impl<'a> D1Ledger<'a> {
        /// `CLAIMS` from `env`. Without the binding every claim is the
        /// gate's 503 and nothing is served.
        pub fn from_env(env: &'a Env) -> Self {
            Self {
                env,
                db: env.d1(CLAIMS_BINDING).ok(),
            }
        }

        /// The `CLAIMS` database, when bound.
        pub fn db(&self) -> Option<&D1Database> {
            self.db.as_ref()
        }

        fn bound_db(&self) -> Result<&D1Database, StoreError> {
            self.db
                .as_ref()
                .ok_or_else(|| StoreError::new("the CLAIMS binding is missing"))
        }
    }

    /// The middleware's gate, read as a claim. The gate answers 409 for the
    /// same transaction (and for a row with none), 400 for another
    /// transaction, and 503 for a claim it cannot make; the 503 is this
    /// store's fault, carrying the gate's answer for the payer.
    pub fn read_gate(gate: PrefixGate) -> Result<Claimed, Unanswered> {
        match gate {
            PrefixGate::Proceed => Ok(Claimed {
                claim: PrefixClaim::Won,
                refusal: None,
            }),
            PrefixGate::Refuse {
                status,
                body,
                headers,
            } => {
                let refusal = Refusal {
                    status,
                    body,
                    headers,
                };
                let claim = match status {
                    409 => PrefixClaim::SameTransaction,
                    400 => PrefixClaim::OtherTransaction,
                    _ => {
                        return Err(Unanswered {
                            error: StoreError::new(format!(
                                "the claims ledger did not answer ({status})"
                            )),
                            refusal: Some(Box::new(refusal)),
                        })
                    }
                };
                Ok(Claimed {
                    claim,
                    refusal: Some(refusal),
                })
            }
            PrefixGate::Fault { detail } => Err(StoreError::new(detail).into()),
        }
    }

    impl ClaimLedger for D1Ledger<'_> {
        async fn claim(
            &self,
            prefix: &str,
            txid: &str,
            agent: &str,
        ) -> Result<Claimed, Unanswered> {
            read_gate(
                payment_prefix_gate(self.env, prefix, txid, agent, FaultPosture::Closed).await,
            )
        }

        async fn release(&self, prefix: &str, txid: &str) -> Result<(), StoreError> {
            D1PrefixStore(self.bound_db()?)
                .release_prefix(prefix, txid)
                .await
        }

        async fn holds(&self, prefix: &str) -> Result<bool, StoreError> {
            let row = self
                .bound_db()?
                .prepare(HOLDS_SQL)
                .bind(&[prefix.into()])
                .map_err(d1)?
                .first::<Value>(None)
                .await
                .map_err(d1)?;
            Ok(row.is_some())
        }

        async fn carry_bound(
            &self,
            prefix: &str,
            txid: &str,
            agent: &str,
        ) -> Result<PrefixClaim, StoreError> {
            claim_payment_prefix(self.bound_db()?, prefix, txid, agent)
                .await
                .map_err(StoreError::new)
        }

        async fn carry_unbound(&self, prefix: &str, agent: &str) -> Result<(), StoreError> {
            claim_payment_nonce(self.bound_db()?, prefix, agent)
                .await
                .map(|_| ())
                .map_err(StoreError::new)
        }

        fn bound(&self) -> bool {
            self.db.is_some()
        }
    }

    /// The key-value record in `AUTH_SESSIONS`, under the key and in the
    /// value shape the middleware's `KvPrefixStore` reads and writes.
    pub struct KvRecords {
        kv: KvStore,
    }

    impl KvRecords {
        pub fn new(kv: KvStore) -> Self {
            Self { kv }
        }

        /// The middleware's key for a prefix's record (`KvSessionStorage`'s
        /// nonce key under the auth middleware's `"auth"` prefix).
        pub fn key(prefix: &str) -> String {
            #[allow(deprecated)]
            let scope = bsv_middleware_cloudflare::core::store::PAYMENT_NONCE_SCOPE;
            format!("auth:nonce:{scope}:{prefix}")
        }

        async fn put(&self, prefix: &str, value: &str, marked: bool) -> Result<(), StoreError> {
            let put = self.kv.put(&Self::key(prefix), value).map_err(d1)?;
            let put = if marked {
                let ((name, mark), (payment, recorded)) = (RECORD_MARK, RECORDED_MARK);
                put.metadata(serde_json::json!({ name: mark, payment: recorded }))
                    .map_err(d1)?
            } else {
                put
            };
            put.execute().await.map_err(d1)
        }
    }

    impl PrefixRecords for KvRecords {
        async fn read(&self, prefix: &str) -> Result<Option<Stored>, StoreError> {
            let (value, metadata) = self
                .kv
                .get(&Self::key(prefix))
                .text_with_metadata::<Value>()
                .await
                .map_err(d1)?;
            let has =
                |(name, mark): (&str, &str)| metadata.as_ref().is_some_and(|m| m[name] == mark);
            Ok(value.map(|value| Stored {
                value,
                marked: has(RECORD_MARK),
                recorded: has(RECORDED_MARK),
            }))
        }

        async fn record(&self, prefix: &str, txid: &str, _agent: &str) -> Result<(), StoreError> {
            match Recording::judge(self.read(prefix).await?.as_ref(), txid) {
                Recording::Write => self.put(prefix, txid, true).await,
                Recording::Refused => {
                    Err(StoreError::new("the key-value record names another claim"))
                }
            }
        }

        async fn release(&self, prefix: &str, txid: &str) -> Result<(), StoreError> {
            if releases(self.read(prefix).await?.as_ref(), txid) {
                self.put(prefix, &format!("released:{txid}"), false).await?;
            }
            Ok(())
        }
    }

    /// The paid routes' store on the Worker's bindings: `CLAIMS` and
    /// `AUTH_SESSIONS`.
    pub fn paid_store(env: &Env) -> Result<PaidStore<'_>, StoreError> {
        Ok(PaidPrefixStore::new(
            D1Ledger::from_env(env),
            KvRecords::new(env.kv("AUTH_SESSIONS").map_err(d1)?),
        ))
    }
}

pub use worker_sides::{paid_store, read_gate};

/// The paid routes' store on the Worker's bindings.
pub type PaidStore<'a> = PaidPrefixStore<D1Ledger<'a>, KvRecords>;

// ── the grant ────────────────────────────────────────────────────────────

/// What a paid route granted.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Granted {
    pub object_identifier: Option<String>,
    pub uhrp_url: Option<String>,
    pub file_size: Option<u64>,
    pub minutes: Option<f64>,
    pub expiry_time: Option<u64>,
}

/// What a paid request asks for: with the route and the payer, what an
/// `unconfirmed` payment is recorded for.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Asked {
    pub uhrp_url: Option<String>,
    pub file_size: f64,
    pub minutes: f64,
}

/// An `unconfirmed` payment's record.
#[derive(Debug, Clone, PartialEq)]
pub struct Unconfirmed {
    pub txid: String,
    route: String,
    identity_key: String,
    satoshis: f64,
    uhrp_url: Option<String>,
    file_size: f64,
    minutes: f64,
}

impl Unconfirmed {
    /// Whether `identity_key` is its payer.
    #[must_use]
    pub fn is_of(&self, identity_key: &str) -> bool {
        self.identity_key == identity_key
    }

    /// A row of [`UNCONFIRMED_OF_SQL`].
    #[must_use]
    pub fn read(row: &Value) -> Option<Self> {
        let text = |name: &str| row[name].as_str().map(str::to_string);
        Some(Self {
            txid: text("txid")?,
            route: text("route")?,
            identity_key: text("identity_key")?,
            satoshis: row["satoshis"].as_f64()?,
            uhrp_url: text("uhrp_url"),
            file_size: row["file_size"].as_f64()?,
            minutes: row["minutes"].as_f64()?,
        })
    }

    /// The price of a request that presents this payment again, `price` now:
    /// for what it was paid for, not more than the price it was paid at.
    #[must_use]
    pub fn price(&self, route: &str, identity_key: &str, asked: &Asked, price: u64) -> u64 {
        let same = self.route == route
            && self.identity_key == identity_key
            && self.uhrp_url == asked.uhrp_url
            && self.file_size == asked.file_size
            && self.minutes == asked.minutes;
        if same && self.satoshis >= 1.0 {
            price.min(self.satoshis as u64)
        } else {
            price
        }
    }
}

/// What the first grant write came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opened {
    /// This request's grant stands.
    Written,
    /// Another request's grant of the same payment stands.
    Another,
    /// The write failed.
    Failed,
}

/// The grant's two writes, in the `CLAIMS` database. The first and the
/// payment's row in `renewals` are written together, in one transaction, so
/// neither stands without the other.
pub mod grants {
    use super::*;
    use worker::{D1Database, D1PreparedStatement, D1Result};

    /// The statements in one transaction: all written, or none.
    async fn together(
        db: &D1Database,
        all: Vec<D1PreparedStatement>,
    ) -> Result<Vec<D1Result>, String> {
        let results = db.batch(all).await.map_err(|e| e.to_string())?;
        match results.iter().find(|r| !r.success()) {
            Some(failed) => Err(failed.error().unwrap_or_default()),
            None => Ok(results),
        }
    }

    fn num(n: Option<u64>) -> wasm_bindgen::JsValue {
        match n {
            Some(n) => wasm_bindgen::JsValue::from_f64(n as f64),
            None => wasm_bindgen::JsValue::NULL,
        }
    }

    fn text(s: Option<&str>) -> wasm_bindgen::JsValue {
        match s {
            Some(s) => wasm_bindgen::JsValue::from_str(s),
            None => wasm_bindgen::JsValue::NULL,
        }
    }

    /// The wallet accepted the payment for `won` on `route`: the grant, known
    /// by the request's `own` value, and its row naming the payment: an
    /// `/upload`'s awaiting its file, a `/renew`'s not made yet. False when
    /// another request's grant of the payment stands.
    pub async fn paid(
        db: &D1Database,
        won: &Won,
        route: &str,
        identity_key: &str,
        satoshis: u64,
        own: Option<&str>,
    ) -> Result<bool, String> {
        let mut writes = vec![db
            .prepare(GRANT_PAID_SQL)
            .bind(&[
                won.prefix.as_str().into(),
                won.txid.as_str().into(),
                route.into(),
                identity_key.into(),
                num(Some(satoshis)),
                text(own),
            ])
            .map_err(|e| e.to_string())?];
        let (prefix, txid) = (won.prefix.as_str().into(), won.txid.as_str().into());
        let row = match own {
            Some(own) if route == "/renew" => {
                db.prepare(RENEWAL_PAID_SQL)
                    .bind(&[prefix, txid, own.into()])
            }
            Some(object_identifier) => db.prepare(UPLOAD_PAID_SQL).bind(&[
                object_identifier.into(),
                txid,
                num(Some(FILE_GRACE_SECONDS)),
                prefix,
            ]),
            None => return together(db, writes).await.map(|r| stands(&r)),
        };
        writes.push(row.map_err(|e| e.to_string())?);
        together(db, writes).await.map(|r| stands(&r))
    }

    /// Whether the grant's write returned its prefix.
    fn stands(results: &[D1Result]) -> bool {
        results
            .first()
            .and_then(|r| r.results::<Value>().ok())
            .is_some_and(|rows| !rows.is_empty())
    }

    /// The prefix's `unconfirmed` record, if it has one.
    pub async fn unconfirmed_of(
        db: &D1Database,
        prefix: &str,
    ) -> Result<Option<Unconfirmed>, String> {
        db.prepare(UNCONFIRMED_OF_SQL)
            .bind(&[prefix.into()])
            .map_err(|e| e.to_string())?
            .first::<Value>(None)
            .await
            .map(|row| row.as_ref().and_then(Unconfirmed::read))
            .map_err(|e| e.to_string())
    }

    /// The record of `won`'s payment, before the wallet is asked about it:
    /// tried twice. Whether this call wrote it: false when the prefix has a
    /// grant row, a first try's whose answer was lost among them.
    pub async fn unconfirmed(
        db: &D1Database,
        won: &Won,
        route: &str,
        identity_key: &str,
        price: u64,
        asked: &Asked,
    ) -> Result<bool, String> {
        let write = || async {
            db.prepare(UNCONFIRMED_SQL)
                .bind(&[
                    won.prefix.as_str().into(),
                    won.txid.as_str().into(),
                    route.into(),
                    identity_key.into(),
                    num(Some(price)),
                    text(asked.uhrp_url.as_deref()),
                    wasm_bindgen::JsValue::from_f64(asked.file_size),
                    wasm_bindgen::JsValue::from_f64(asked.minutes),
                ])
                .map_err(|e| e.to_string())?
                .first::<Value>(None)
                .await
                .map(|row| row.is_some())
                .map_err(|e| e.to_string())
        };
        match write().await {
            Ok(written) => Ok(written),
            Err(_) => write().await,
        }
    }

    /// The route answered `status`, granting `granted`: `granted` for a 2xx,
    /// `refused` otherwise, the upload's row then `stopped` (`/upload`).
    pub async fn answered(
        db: &D1Database,
        won: &Won,
        status: u16,
        granted: &Granted,
    ) -> Result<(), String> {
        let state = if (200..300).contains(&status) {
            "granted"
        } else {
            "refused"
        };
        answered_as(db, won, state, status, granted).await
    }

    /// The route answered `status` and the grant's state is `state`.
    pub async fn answered_as(
        db: &D1Database,
        won: &Won,
        state: &str,
        status: u16,
        granted: &Granted,
    ) -> Result<(), String> {
        let mut writes = vec![db
            .prepare(GRANT_ANSWERED_SQL)
            .bind(&[
                won.prefix.as_str().into(),
                state.into(),
                num(Some(u64::from(status))),
                text(granted.object_identifier.as_deref()),
                text(granted.uhrp_url.as_deref()),
                num(granted.file_size),
                granted
                    .minutes
                    .map(wasm_bindgen::JsValue::from_f64)
                    .unwrap_or(wasm_bindgen::JsValue::NULL),
                num(granted.expiry_time),
            ])
            .map_err(|e| e.to_string())?];
        if let ("refused", Some(object_identifier)) = (state, &granted.object_identifier) {
            writes.push(
                db.prepare(UPLOAD_REFUSED_SQL)
                    .bind(&[object_identifier.as_str().into()])
                    .map_err(|e| e.to_string())?,
            );
        }
        together(db, writes).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_wallets_sentence_is_read_unchanged() {
        for (told, sentence) in [
            (" -32602: refused: not final", "refused: not final"),
            (" -32603: An internal error.", "An internal error."),
            (" (TypeError): x", "x"),
            (": x", "x"),
        ] {
            let text = format!("Transport error: RPC error: JSON-RPC error{told}");
            assert_eq!(wallet_sentence(Some(&text)), Some(sentence), "{text}");
        }
        for none in [
            "Transport error: RPC error: JSON-RPC error -32602: ",
            "Transport error: Storage server returned 500: JSON-RPC error -32602: x",
            "Transport error: Fetch error: timed out",
            "",
        ] {
            assert_eq!(wallet_sentence(Some(none)), None, "{none}");
        }
        assert_eq!(wallet_sentence(None), None);
    }

    #[test]
    fn a_payment_presented_again_is_priced_as_it_was_paid() {
        let paid = Unconfirmed {
            txid: "t".into(),
            route: "/upload".into(),
            identity_key: "k".into(),
            satoshis: 5000.0,
            uhrp_url: None,
            file_size: 10.0,
            minutes: 60.0,
        };
        let asked = Asked {
            uhrp_url: None,
            file_size: 10.0,
            minutes: 60.0,
        };
        assert_eq!(paid.price("/upload", "k", &asked, 5600), 5000);
        assert_eq!(paid.price("/upload", "k", &asked, 4000), 4000);
        // For anything else it is the price now.
        assert_eq!(paid.price("/renew", "k", &asked, 5600), 5600);
        assert_eq!(paid.price("/upload", "other", &asked, 5600), 5600);
        let more = Asked {
            minutes: 61.0,
            ..asked
        };
        assert_eq!(paid.price("/upload", "k", &more, 5600), 5600);
    }

    #[test]
    fn a_record_reads_in_the_three_shapes() {
        assert_eq!(Record::parse("1"), Record::Unbound);
        assert_eq!(Record::parse("ab"), Record::Bound("ab".into()));
        assert_eq!(Record::parse("released:ab"), Record::Released("ab".into()));
    }

    #[test]
    fn the_record_lives_under_the_key_value_store_s_key() {
        assert_eq!(
            KvRecords::key("p"),
            "auth:nonce:payment-derivation-prefix:p"
        );
    }

    #[test]
    fn the_migration_creates_the_middleware_s_table_and_the_grants() {
        let migration = include_str!("../migrations/0001_payment_claims.sql");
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
            vec![
                bsv_middleware_cloudflare::payment_claims::PAYMENT_CLAIMS_SCHEMA.to_string(),
                GRANTS_SCHEMA.to_string(),
            ]
        );
    }

    /// An upload's grant and its row are one transaction, as are its refusal
    /// and its row's stop.
    #[test]
    fn an_uploads_grant_and_its_row_are_written_together() {
        let src = include_str!("claims.rs");
        let of = |name: &str| {
            let f = &src[src.find(name).unwrap()..];
            &f[..f.find("\n    }\n").unwrap()]
        };
        for (name, grant, row) in [
            ("pub async fn paid(", "GRANT_PAID_SQL", "RENEWAL_PAID_SQL"),
            (
                "pub async fn answered_as(",
                "GRANT_ANSWERED_SQL",
                "UPLOAD_REFUSED_SQL",
            ),
        ] {
            let f = of(name);
            assert!(f.contains(grant) && f.contains(row), "{name}");
            assert!(f.contains("UPLOAD_"), "{name}");
            assert!(f.contains("together(db, writes).await"), "{name}");
            assert!(!f.contains(".run()"), "{name}");
        }
        assert!(of("async fn together(").contains("db.batch(all).await"));
    }

    #[test]
    fn the_gate_is_read_as_the_claim_it_answers() {
        use bsv_middleware_cloudflare::payment_claims::PrefixGate;
        assert_eq!(
            read_gate(PrefixGate::Proceed).unwrap().claim,
            PrefixClaim::Won
        );
        for (status, claim) in [
            (409, PrefixClaim::SameTransaction),
            (400, PrefixClaim::OtherTransaction),
        ] {
            let got = read_gate(PrefixGate::Refuse {
                status,
                body: serde_json::json!({}),
                headers: vec![],
            })
            .unwrap();
            assert_eq!(got.claim, claim);
            assert_eq!(got.refusal.unwrap().status, status);
        }
        let unavailable = read_gate(PrefixGate::Refuse {
            status: 503,
            body: serde_json::json!({ "code": "ERR_PAYMENT_UNAVAILABLE" }),
            headers: vec![("Retry-After".into(), "5".into())],
        })
        .unwrap_err();
        let refusal = unavailable.refusal.unwrap();
        assert_eq!(refusal.status, 503);
        assert_eq!(refusal.headers, vec![("Retry-After".into(), "5".into())]);
        let fault = read_gate(PrefixGate::Fault { detail: "d".into() }).unwrap_err();
        assert_eq!(fault.refusal, None);
    }

    #[test]
    fn the_record_is_written_over_nothing_its_own_release_or_itself_only() {
        let at = |value: &str, marked: bool| Stored {
            value: value.into(),
            marked,
            recorded: marked,
        };
        assert_eq!(Recording::judge(None, "a"), Recording::Write);
        assert_eq!(
            Recording::judge(Some(&at("released:a", false)), "a"),
            Recording::Write
        );
        assert_eq!(
            Recording::judge(Some(&at("a", true)), "a"),
            Recording::Write
        );
        for found in [
            at("a", false),
            at("b", true),
            at("released:b", false),
            at("1", false),
        ] {
            assert_eq!(Recording::judge(Some(&found), "a"), Recording::Refused);
        }
        assert!(releases(Some(&at("a", true)), "a"));
        for found in [at("a", false), at("b", true), at("released:a", false)] {
            assert!(!releases(Some(&found), "a"));
        }
        assert!(!releases(None, "a"));
    }
}
