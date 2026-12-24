//! R2 event → queue consumer → auto-advertise; the re-submit of an advert
//! whose admission is pending ([`QueueMessage::RenewalAdvert`], handled by
//! [`crate::pass::deliver`]); and the fan-out of an advert the overlay
//! admitted inside a request ([`QueueMessage::AdvertFanOut`], handled by
//! [`crate::pass::fan_out`]).
//!
//! # What this replaces
//!
//! The original TS deployment wires a GCP Cloud Function (`notifier.js`) to
//! GCS object-create events. That function:
//!
//! 1. Filters to `cdn/*` keys (the UHRP upload prefix).
//! 2. Streams the newly-uploaded file bytes through a SHA-256 digest.
//! 3. Reads the file's GCS custom metadata (`uploaderidentitykey`,
//!    `customTime` — the expiry).
//! 4. POSTs `/advertise` with `{uhrpUrl, objectIdentifier,
//!    uploaderIdentityKey, fileSize, expiryTime}` plus an `adminToken`.
//!
//! The Cloudflare port replaces that out-of-band function with an R2 event
//! notification. When a client completes a direct-to-R2 PUT (via the
//! presigned URL from `/upload`), R2 emits a JSON event onto the
//! `uhrp-post-upload` queue. This module is the consumer that drains the
//! queue. See `wrangler.toml` `[[queues.consumers]]`.
//!
//! # Why reuse `/advertise`'s internal flow?
//!
//! Byte-for-byte parity. The TS notifier's only job is to invoke
//! `/advertise` with the right shape; the on-chain advert is produced by
//! the same `createUHRPAdvertisement` utility regardless of whether a
//! human or the notifier fired the request. We mirror that exactly — the
//! queue consumer calls [`crate::routes::advertise::create_advertisement`]
//! directly, which is the same function the HTTP `/advertise` handler
//! calls after its admin gate. Sharing the path means there is exactly one
//! advertisement-creation implementation in the codebase.
//!
//! The admin gate intentionally does NOT run here — the queue consumer
//! itself is the trust boundary. Only an R2 event notification (wired to
//! our queue by account-level config) can enqueue a message, and only the
//! admin running `wrangler r2 bucket notification create` chose which
//! bucket feeds the queue. We need not re-authorize what the
//! infrastructure already enforces.

use serde::{Deserialize, Serialize};
use worker::{console_error, console_log, Env, MessageBatch, MessageExt};

use crate::pass::{self, Upload, UploadRow};
use crate::renewal::{self, Identity, Outcome};
use crate::routes::advertise::{create_advertisement, Advert};
use crate::routes::upload::CUSTOM_TIME_BUFFER_SECONDS;
use crate::storage::head::{head_object, UHRP_BINDING};
use crate::uhrp::hash::url_from_hash;
use crate::wallet::client::Wallet;
use crate::wallet::types::{ListOutputsRequest, OutputItem};

/// R2 custom metadata key carrying the BRC-31 identity key of the uploader.
/// Set on the PUT via `x-amz-meta-uploaderidentitykey`. R2 lowercases custom
/// metadata keys by default, matching the GCS `uploaderidentitykey` key the
/// TS notifier reads.
const METADATA_KEY_UPLOADER: &str = "uploaderidentitykey";

/// R2 custom metadata key carrying the advertisement expiry as ISO-8601.
/// Set on the PUT via `x-amz-meta-custom-time` (maps to GCS's native
/// `x-goog-custom-time`; see `src/storage/mod.rs` for the backend-mapping
/// rationale).
const METADATA_KEY_CUSTOM_TIME: &str = "custom-time";

/// Key prefix for UHRP-advertised objects. Matches TS notifier's
/// `if (!file.name.startsWith('cdn/'))` guard in `notifier/notifier.js:30`.
const UHRP_KEY_PREFIX: &str = "cdn/";

/// Basket + tag prefixes for the dup-advert guard's `listOutputs` query.
/// Mirrors the private constants in `routes::renew` / `routes::advertise`
/// (kept local per module by house convention).
const UHRP_BASKET: &str = "uhrp advertisements";
const OBJECT_ID_TAG_PREFIX: &str = "object_identifier_";
const EXPIRY_TAG_PREFIX: &str = "expiry_time_";
const UHRP_URL_TAG_PREFIX: &str = "uhrp_url_";

/// The wait before an event whose upload's row could not be written, or is
/// another delivery's, is delivered again, in seconds.
const ROW_DELAY_SECONDS: u32 = 600;

/// Why an object whose listed advert has no word yet waits.
const NO_WORD_YET: &str = "no word yet that its advertisement was sent";

/// Minimum length of an object identifier past the `cdn/` prefix. Base58 of
/// 16 random bytes produces 22 characters; anything shorter is either a
/// folder marker or a malformed key we should ignore.
const MIN_OBJECT_IDENTIFIER_LEN: usize = 1;

/// R2 event notification payload. Shape matches the JSON emitted by
/// Cloudflare's R2 → Queue event notification feature (current wire format
/// documented at <https://developers.cloudflare.com/r2/buckets/event-notifications/>
/// under "Message content").
///
/// All unknown/extra fields (`copySource`, `account`, `eventTime`, etc.)
/// are silently tolerated — we only consume what we need. Named-struct
/// discipline keeps the consumer signature free of `serde_json::Value`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct R2EventMessage {
    /// One of `"PutObject"`, `"CopyObject"`, `"CompleteMultipartUpload"`,
    /// `"DeleteObject"`, `"AbortMultipartUpload"`, `"LifecycleDeletion"`.
    /// We process only object-create actions; deletes are ignored.
    pub action: R2EventAction,
    /// The bucket that emitted the event.
    pub bucket: String,
    /// The object referenced by the event.
    pub object: R2EventObject,
}

/// Subset of R2 actions we care about. Named variants instead of an
/// untyped string so dispatch is a compile-time match.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub enum R2EventAction {
    #[serde(rename = "PutObject")]
    PutObject,
    #[serde(rename = "CopyObject")]
    CopyObject,
    #[serde(rename = "CompleteMultipartUpload")]
    CompleteMultipartUpload,
    #[serde(rename = "DeleteObject")]
    DeleteObject,
    #[serde(rename = "AbortMultipartUpload")]
    AbortMultipartUpload,
    #[serde(rename = "LifecycleDeletion")]
    LifecycleDeletion,
}

impl R2EventAction {
    /// Does this action signal a newly-available object we should
    /// advertise? Delete and multipart-abort do not; everything else
    /// makes a new object bytes-reachable at the key.
    #[must_use]
    pub const fn creates_object(self) -> bool {
        matches!(
            self,
            Self::PutObject | Self::CopyObject | Self::CompleteMultipartUpload
        )
    }
}

/// The `object` field of an R2 event. Only `key` is load-bearing; `size`
/// and `e_tag` are captured for logging/observability.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct R2EventObject {
    pub key: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default, rename = "eTag")]
    pub e_tag: Option<String>,
}

/// Per-message processing outcome. Tracked at the call site so the queue
/// handler can ack vs retry each message independently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessOutcome {
    /// Handled successfully — ack.
    Advertised,
    /// Intentionally ignored (wrong prefix, delete event, …) — ack, don't
    /// bounce forever.
    Skipped,
    /// Transient failure; retry the message.
    Retry,
    /// The upload's row could not be written: the event goes on the queue
    /// again as a new message, so it is kept until the row is.
    Unrecorded,
    /// Another delivery has the upload's row; this one wrote nothing. The
    /// message comes again after [`ROW_DELAY_SECONDS`].
    Held,
}

/// A message on the post-upload queue: an R2 event, the re-submit of an
/// advert whose admission is pending, or the fan-out of an advert the
/// overlay admitted ([`crate::renewal`]).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum QueueMessage {
    /// `{"renewalAdvert": "<the row's prefix>"}`.
    RenewalAdvert(RenewalAdvert),
    /// `{"advertFanOut": "<the row's prefix>"}`.
    AdvertFanOut(AdvertFanOut),
    /// An R2 event notification.
    R2(R2EventMessage),
}

/// The re-submit of an advert: the prefix its `renewals` row is recorded
/// under (the row holds the advert's bytes).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RenewalAdvert {
    pub renewal_advert: String,
}

/// The fan-out of an advert the overlay admitted inside a request: the
/// prefix its `renewals` row is recorded under (the row holds the advert's
/// bytes). Delivered once.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdvertFanOut {
    pub advert_fan_out: String,
}

/// Queue-consumer entry point. Called once per batch by the
/// `#[event(queue)]` handler in `lib.rs`.
///
/// Each message is processed independently. Successes and deliberate
/// skips are ack'd; transient failures are retried (CF Queue re-delivers
/// up to `max_retries` times, configured in `wrangler.toml`).
pub async fn handle_batch(batch: MessageBatch<QueueMessage>, env: &Env) {
    for msg_result in batch.iter() {
        let msg = match msg_result {
            Ok(m) => m,
            Err(err) => {
                // Deserialization failed — the payload is malformed (CF
                // may have shipped a new event shape we don't understand).
                // Retrying won't help; drop it.
                console_log!("queue: message deserialize error: {err}");
                continue;
            }
        };

        let event = match msg.body() {
            QueueMessage::RenewalAdvert(r) => {
                if pass::deliver(env, &r.renewal_advert).await {
                    msg.retry_with_options(
                        &worker::QueueRetryOptionsBuilder::new()
                            .with_delay_seconds(crate::renewal::RESUBMIT_DELAY_SECONDS)
                            .build(),
                    );
                } else {
                    msg.ack();
                }
                continue;
            }
            QueueMessage::AdvertFanOut(f) => {
                pass::fan_out(env, &f.advert_fan_out).await;
                msg.ack();
                continue;
            }
            QueueMessage::R2(event) => event,
        };
        match process_message(event, env).await {
            ProcessOutcome::Advertised => {
                console_log!(
                    "queue: advertised object key={} bucket={}",
                    event.object.key,
                    event.bucket
                );
                msg.ack();
            }
            ProcessOutcome::Skipped => {
                // Log only on non-PutObject actions — PutObject on
                // non-cdn/ keys is routine and noisy.
                if !matches!(event.action, R2EventAction::PutObject) {
                    console_log!(
                        "queue: skipped action={:?} key={}",
                        event.action,
                        event.object.key
                    );
                }
                msg.ack();
            }
            ProcessOutcome::Retry => {
                console_log!(
                    "queue: retrying key={} bucket={}",
                    event.object.key,
                    event.bucket
                );
                msg.retry();
            }
            ProcessOutcome::Held => {
                console_log!("queue: another delivery has key={}", event.object.key);
                msg.retry_with_options(
                    &worker::QueueRetryOptionsBuilder::new()
                        .with_delay_seconds(ROW_DELAY_SECONDS)
                        .build(),
                );
            }
            ProcessOutcome::Unrecorded => match send_again(event, env).await {
                Ok(()) => msg.ack(),
                Err(e) => {
                    console_error!("queue: not sent again key={}: {e}", event.object.key);
                    msg.retry();
                }
            },
        }
    }
}

/// Process a single R2 event, extracted from the `MessageBatch` iterator,
/// which requires a live Worker runtime.
///
/// A paid upload's row is taken, by the object's identifier, before anything
/// is asked of the object store or the wallet ([`crate::pass::take_upload`]),
/// by one delivery at a time, so one advert is made for it, and a delivery
/// that ends at any point leaves the upload, by its payment, for the pass.
pub async fn process_message(event: &R2EventMessage, env: &Env) -> ProcessOutcome {
    // ── Filter 1: only object-create actions ──────────────────────────────
    if !event.action.creates_object() {
        return ProcessOutcome::Skipped;
    }

    // ── Filter 2: only keys under the UHRP prefix ─────────────────────────
    let Some(object_identifier) = extract_object_identifier(&event.object.key) else {
        return ProcessOutcome::Skipped;
    };

    let row = match pass::take_upload(env, object_identifier, false).await {
        Ok(Upload::Row(row)) => Some(row),
        Ok(Upload::None) => None,
        Ok(Upload::Held) => return ProcessOutcome::Held,
        Err(e) => return unrecorded(object_identifier, &e),
    };
    match advertise_object(&event.object.key, object_identifier, row, env).await {
        Advertising::Made(txid, identity) => {
            pass::upload_advertised(env, object_identifier, &txid, &identity).await;
            ProcessOutcome::Advertised
        }
        Advertising::Stands(txid, identity) => {
            pass::upload_advertised(env, object_identifier, &txid, &identity).await;
            ProcessOutcome::Skipped
        }
        Advertising::Unchanged => ProcessOutcome::Skipped,
        Advertising::OtherFile => {
            console_log!("queue: {} key={}", renewal::OTHER_FILE, event.object.key);
            pass::other_file(env, object_identifier).await;
            ProcessOutcome::Skipped
        }
        Advertising::Never(why) => {
            console_log!("queue: {why} key={}", event.object.key);
            pass::stop_upload(env, object_identifier, why).await;
            ProcessOutcome::Skipped
        }
        Advertising::NotYet(why) => {
            console_log!("queue: {why} key={}", event.object.key);
            pass::upload_waits(env, object_identifier, why).await;
            ProcessOutcome::Retry
        }
        Advertising::Held => ProcessOutcome::Held,
        Advertising::Unrecorded(e) => unrecorded(object_identifier, &e),
    }
}

fn unrecorded(object_identifier: &str, e: &str) -> ProcessOutcome {
    console_error!("queue: the row of upload {object_identifier} was not written: {e}");
    ProcessOutcome::Unrecorded
}

/// What one delivery of an object's event came to.
enum Advertising {
    /// Advertised by this delivery: the advert's txid, and the object it
    /// advertises.
    Made(String, Identity),
    /// The object's advert stands: its txid, and the object it advertises.
    Stands(String, Identity),
    /// The row reads advertised, and the object is the one it names.
    Unchanged,
    /// The row reads advertised, and the object is another one.
    OtherFile,
    /// No later delivery can advertise it, and why.
    Never(&'static str),
    /// Not advertised, and why; a later delivery may.
    NotYet(&'static str),
    /// Another delivery has the object's row.
    Held,
    /// The upload's row could not be written; nothing was made.
    Unrecorded(String),
}

/// Advertise the stored object at `key`: its metadata, its identity on the
/// row, the dup-advert guard, its hash, its advert. `row` is the upload's,
/// `None` when the object has none.
async fn advertise_object(
    key: &str,
    object_identifier: &str,
    row: Option<UploadRow>,
    env: &Env,
) -> Advertising {
    // ── HEAD the object for metadata + size ───────────────────────────────
    // Errors classified as retryable: R2 sometimes returns 500s or has the
    // object not-yet-readable within milliseconds of the PUT completing.
    let head = match head_object(env, UHRP_BINDING, key).await {
        Ok(Some(h)) => h,
        // Object genuinely missing — the event may have arrived after a
        // delete, or we raced a PUT+DELETE. Don't retry forever.
        Ok(None) => return Advertising::Never("the object is not stored"),
        Err(code) => return Advertising::NotYet(code),
    };
    let mut identity = head.identity();

    if let Some(row) = row.as_ref().filter(|row| row.advertised) {
        return advertised_object(env, key, object_identifier, row, identity).await;
    }

    // ── Extract uploader identity + expiry from custom metadata ──────────
    let uploader_identity_key = match head.custom_metadata.get(METADATA_KEY_UPLOADER) {
        Some(k) if !k.is_empty() => k.clone(),
        // No identity → this object wasn't uploaded via our /upload flow.
        // Skip (TS notifier matches: it defaults to '' and creates an advert
        // with no uploader; we prefer to NOT advertise rather than emit a
        // broken-tag advert).
        _ => return Advertising::Never("the object names no uploader"),
    };

    let custom_time = head
        .custom_metadata
        .get(METADATA_KEY_CUSTOM_TIME)
        .and_then(|t| parse_custom_time_to_unix_seconds(t));
    let Some(expiry_time) = custom_time else {
        return Advertising::Never("the object names no expiry");
    };

    // An object with an uploader and an expiry came through a presigned PUT.
    // When it has no row, one is opened with no payment.
    let row = match row {
        Some(row) => row,
        None => match pass::take_upload(env, object_identifier, true).await {
            Ok(Upload::Row(row)) => row,
            Ok(Upload::Held) => return Advertising::Held,
            // No `CLAIMS` binding: no row is kept.
            Ok(Upload::None) => return Advertising::NotYet("no CLAIMS binding"),
            Err(e) => return Advertising::Unrecorded(e),
        },
    };

    // ── The object's identity, on the row ─────────────────────────────────
    // The first delivery that sees the object records which upload it is; a
    // later one advertises that file and no other.
    match row.identity {
        Some(seen) if seen.same_upload(&identity) => identity = seen,
        Some(seen) if seen.etag != identity.etag => {
            return Advertising::Never(renewal::OTHER_FILE);
        }
        _ => {
            if let Err(e) = pass::upload_seen(env, object_identifier, &identity).await {
                return Advertising::Unrecorded(e);
            }
        }
    }

    // ── Dup-advert guard ──────────────────────────────────────────────────
    // `/renew` writes nothing to the stored object, so a renewal fires no
    // object-create event. CF Queues deliver at least once, and an event
    // carries the object's ORIGINAL custom-time (the upload's expiry plus the
    // 300 s buffer). The advert minted from that event has exactly that
    // expiry, and a renewal only moves the advert's expiry later, so the
    // file's current advert, the original or the renewed one, reaches
    // `custom-time − 300` while it is unexpired and unspent. Ground truth
    // lives in the wallet: such an advert, taken by a broadcaster, stands.
    match standing_advert(env, object_identifier, expiry_time).await {
        Ok(Some((txid, advert_url))) => {
            // It is this object's when it names its bytes.
            let url = match identity.uhrp_url.clone() {
                Some(url) => url,
                None => match hash_r2_object(env, UHRP_BINDING, key, &identity).await {
                    Ok(hash) => uhrp_url_of(&hash),
                    Err(code) => return Advertising::NotYet(code),
                },
            };
            if advert_url.is_some_and(|advert_url| advert_url != url) {
                return Advertising::Never(renewal::OTHER_FILE);
            }
            identity.uhrp_url = Some(url);
            return Advertising::Stands(txid, identity);
        }
        Ok(None) => {}
        // Fail closed: a failed read, or an advert with no word yet, must not
        // mint a possibly-duplicate advert. A later delivery asks again.
        Err(code) => return Advertising::NotYet(code),
    }

    // An advert past its term advertises nothing.
    if expiry_time <= (js_sys::Date::now() / 1000.0) as u64 {
        return Advertising::Never("the upload's term has ended");
    }

    // ── Stream bytes and SHA-256 them (UHRP hash derivation) ─────────────
    let hash = match hash_r2_object(env, UHRP_BINDING, key, &identity).await {
        Ok(h) => h,
        Err(code) => return Advertising::NotYet(code),
    };
    let uhrp_url = uhrp_url_of(&hash);
    identity.uhrp_url = Some(uhrp_url.clone());

    // ── Delegate to the shared advertisement builder ─────────────────────
    let advert = Advert {
        uhrp_url: &uhrp_url,
        object_identifier,
        uploader_identity_key: &uploader_identity_key,
        content_length: head.size,
        expiry_time,
        hash,
        payment_txid: &row.payment_txid,
    };
    match create_advertisement(env, &advert).await {
        Ok((txid, _)) => Advertising::Made(txid, identity),
        // Network flukes (wallet-infra unreachable) are retryable;
        // everything else is likely a permanent shape bug (bad env var, bad
        // secret). We lean toward retry: the queue caps its retries at
        // `max_retries` in wrangler.toml, and the pass its runs.
        Err(err) => Advertising::NotYet(err.description),
    }
}

/// An event of an upload whose advert stands: nothing is made. The object is
/// the one advertised, or the same bytes put again (the row then names that
/// upload), or another file.
async fn advertised_object(
    env: &Env,
    key: &str,
    object_identifier: &str,
    row: &UploadRow,
    mut identity: Identity,
) -> Advertising {
    if row
        .identity
        .as_ref()
        .is_some_and(|seen| seen.same_upload(&identity))
    {
        return Advertising::Unchanged;
    }
    let url = match hash_r2_object(env, UHRP_BINDING, key, &identity).await {
        Ok(hash) => uhrp_url_of(&hash),
        Err(code) => return Advertising::NotYet(code),
    };
    let advertised = row
        .identity
        .as_ref()
        .and_then(|seen| seen.uhrp_url.as_ref());
    if advertised != Some(&url) {
        return Advertising::OtherFile;
    }
    identity.uhrp_url = Some(url);
    match pass::upload_seen(env, object_identifier, &identity).await {
        Ok(()) => Advertising::Unchanged,
        Err(e) => Advertising::Unrecorded(e),
    }
}

fn uhrp_url_of(hash: &[u8; 32]) -> String {
    format!("uhrp://{}", url_from_hash(hash))
}

/// The object-create event of an upload's object, as the pass puts it on the
/// queue. The consumer reads the bucket it is bound to, whatever the event's
/// says.
#[must_use]
pub fn upload_event(object_identifier: &str) -> R2EventMessage {
    R2EventMessage {
        action: R2EventAction::PutObject,
        bucket: String::new(),
        object: R2EventObject {
            key: format!("{UHRP_KEY_PREFIX}{object_identifier}"),
            size: None,
            e_tag: None,
        },
    }
}

/// Put `event` on the queue again, as a new message, after
/// [`ROW_DELAY_SECONDS`].
async fn send_again(event: &R2EventMessage, env: &Env) -> worker::Result<()> {
    let message = worker::MessageBuilder::new(QueueMessage::R2(event.clone()))
        .delay_seconds(ROW_DELAY_SECONDS)
        .build();
    env.queue(pass::QUEUE_BINDING)?.send(message).await
}

/// Extract the object identifier portion of a `cdn/<id>` key, or `None` if
/// the key doesn't belong to the UHRP prefix. Pulled out for test
/// coverage — the prefix test is the TS notifier's guard verbatim.
fn extract_object_identifier(key: &str) -> Option<&str> {
    let remainder = key.strip_prefix(UHRP_KEY_PREFIX)?;
    if remainder.len() < MIN_OBJECT_IDENTIFIER_LEN {
        return None;
    }
    // Guard against nested paths like `cdn/subdir/file`. TS's
    // `file.name.split('/').pop()` would pick up `file`; we reject
    // because our `/upload` route never produces nested keys and a
    // nested key means the event came from an out-of-band write.
    if remainder.contains('/') {
        return None;
    }
    Some(remainder)
}

/// Parse a custom-time header value into Unix seconds.
///
/// Our `/upload` route writes ISO-8601 with millisecond precision
/// (matches TS `new Date(ms).toISOString()`, e.g. `"2025-05-10T12:34:56.123Z"`).
/// We also accept a plain integer (Unix seconds) for forward-compat with
/// callers that might bypass the presigned route — e.g. future admin
/// tooling that writes directly to R2.
///
/// Matches TS notifier's `Math.round(new Date(metadata.customTime).getTime() / 1000)`
/// semantics.
fn parse_custom_time_to_unix_seconds(raw: &str) -> Option<u64> {
    // Fast path: bare integer seconds (future tooling).
    if let Ok(n) = raw.parse::<u64>() {
        return Some(n);
    }

    // ISO-8601 with optional fractional seconds + `Z` suffix. Parse via
    // chrono so we don't hand-roll calendar math.
    let parsed = chrono::DateTime::parse_from_rfc3339(raw).ok()?;
    let secs = parsed.timestamp();
    if secs < 0 {
        return None;
    }
    Some(secs as u64)
}

/// The advert of `object_identifier` that stands and covers the object's
/// `custom-time` horizon: its txid and the UHRP URL its tag names. `None`
/// when a new one may be made; an error when the wallet was not read, or one
/// it lists has no word yet.
///
/// Queries the `uhrp advertisements` basket by `object_identifier_<hex>`
/// tag — the same tag both `/advertise`-created and `/renew`-created
/// adverts carry — with `include_tags` so [`covering_adverts`] can read each
/// output's `expiry_time_*`. The wallet lists an advert before a broadcaster
/// took it, so its record of each is read ([`renewal::listed_advert`]).
async fn standing_advert(
    env: &Env,
    object_identifier: &str,
    custom_time_secs: u64,
) -> Result<Option<(String, Option<String>)>, &'static str> {
    let wallet = Wallet::from_env(env)?;
    let list_req = ListOutputsRequest {
        basket: UHRP_BASKET.to_string(),
        tags: vec![format!(
            "{OBJECT_ID_TAG_PREFIX}{}",
            hex::encode(object_identifier.as_bytes())
        )],
        tag_query_mode: Some("all".to_string()),
        // Tags only — no locking scripts / transactions; this is the cheap
        // query variant (cf. `/renew`'s "entire transactions").
        include: None,
        include_tags: Some(true),
        include_locking_scripts: None,
        limit: Some(200),
        offset: Some(0),
    };
    let list_result = wallet.list_outputs(&list_req).await?;
    let now_secs = (js_sys::Date::now() / 1000.0) as u64;
    let mut waiting = false;
    for advert in covering_adverts(&list_result.outputs, custom_time_secs, now_secs) {
        let txid = &advert.outpoint.txid;
        let record = match wallet.find_proven_tx_reqs(txid).await {
            Ok(rows) => Ok(renewal::read_record(&rows, txid)),
            Err(failure) => {
                console_error!("queue: findProvenTxReqs of {txid}: {failure:?}");
                Err(())
            }
        };
        match renewal::listed_advert(&record) {
            Outcome::Taken => return Ok(Some((txid.clone(), url_tag(advert)))),
            Outcome::NoWord => waiting = true,
            Outcome::NotMade => {}
        }
    }
    if waiting {
        return Err(NO_WORD_YET);
    }
    Ok(None)
}

/// The UHRP URL an advert's tag names.
fn url_tag(advert: &OutputItem) -> Option<String> {
    let tags = advert.tags.as_ref()?;
    let hex = tags
        .iter()
        .find_map(|t| t.strip_prefix(UHRP_URL_TAG_PREFIX))?;
    String::from_utf8(hex::decode(hex).ok()?).ok()
}

/// The unexpired, unspent adverts that cover `custom_time_secs`.
///
/// The advert this consumer would mint from the event carries
/// `expiryTime == custom_time_secs` verbatim (see `process_message`); the
/// custom time is the upload's expiry plus the 300 s buffer
/// (`custom-time = expiry + 300`), and a `/renew` only moves an advert's
/// expiry later and writes no custom time. Tolerate the buffer: any
/// spendable advert whose expiry reaches `custom_time_secs − 300` — and
/// hasn't already lapsed — covers this object, so a fresh advert would be a
/// duplicate.
fn covering_adverts(
    outputs: &[OutputItem],
    custom_time_secs: u64,
    now_secs: u64,
) -> impl Iterator<Item = &OutputItem> {
    let threshold = custom_time_secs.saturating_sub(CUSTOM_TIME_BUFFER_SECONDS);
    outputs.iter().filter(move |out| {
        out.spendable
            && out.tags.as_ref().is_some_and(|tags| {
                tags.iter().any(|t| {
                    t.strip_prefix(EXPIRY_TAG_PREFIX)
                        .and_then(|s| s.parse::<u64>().ok())
                        .is_some_and(|expiry| expiry >= threshold && expiry > now_secs)
                })
            })
    })
}

/// SHA-256 of an R2 object's bytes, read as a stream: one chunk is held at a
/// time, whatever the object's size. The object must be `seen`, the upload the
/// caller's HEAD named.
async fn hash_r2_object(
    env: &Env,
    binding: &str,
    key: &str,
    seen: &Identity,
) -> Result<[u8; 32], &'static str> {
    use futures_util::StreamExt;
    use sha2::Digest;

    let bucket = env.bucket(binding).map_err(|_| "ERR_R2_BINDING")?;
    let maybe_obj = bucket
        .get(key.to_string())
        .execute()
        .await
        .map_err(|_| "ERR_R2_GET")?;
    let obj = maybe_obj.ok_or("ERR_R2_NOT_FOUND")?;
    if obj.version() != seen.version {
        return Err("ERR_R2_CHANGED");
    }
    let body = obj.body().ok_or("ERR_R2_EMPTY_BODY")?;
    let size = obj.size();
    let mut chunks = body.stream().map_err(|_| "ERR_R2_READ")?;
    let mut hasher = sha2::Sha256::new();
    let mut read = 0u64;
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|_| "ERR_R2_READ")?;
        read += chunk.len() as u64;
        hasher.update(&chunk);
    }
    // A stream that ends early is not the object.
    if read != size {
        return Err("ERR_R2_READ");
    }
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    // ── R2EventMessage parsing (pure JSON, no runtime) ────────────────────

    #[test]
    fn the_queue_reads_an_r2_event_and_a_renewal_re_submit_apart() {
        let event = r#"{"action":"PutObject","bucket":"uhrp-prod","object":{"key":"cdn/a"}}"#;
        assert!(matches!(
            serde_json::from_str::<QueueMessage>(event).unwrap(),
            QueueMessage::R2(_)
        ));
        let resubmit = serde_json::to_string(&QueueMessage::RenewalAdvert(RenewalAdvert {
            renewal_advert: "prefix-1".into(),
        }))
        .unwrap();
        assert_eq!(resubmit, r#"{"renewalAdvert":"prefix-1"}"#);
        assert_eq!(
            serde_json::from_str::<QueueMessage>(&resubmit).unwrap(),
            QueueMessage::RenewalAdvert(RenewalAdvert {
                renewal_advert: "prefix-1".into()
            })
        );
        // An event that also names the field is still read as an event.
        let both =
            r#"{"renewalAdvert":"p","action":"PutObject","bucket":"b","object":{"key":"cdn/a"}}"#;
        assert!(matches!(
            serde_json::from_str::<QueueMessage>(both).unwrap(),
            QueueMessage::R2(_)
        ));
    }

    /// A paid upload's row is taken before the object store or the wallet is
    /// asked anything, every end of a delivery writes it, and an event whose
    /// row could not be written is kept on the queue.
    #[test]
    fn every_delivery_of_an_upload_is_on_its_row() {
        let src = include_str!("mod.rs");
        let code = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        let of = |name: &str| {
            let f = &code[code.find(name).unwrap()..];
            &f[..f.find("\n}\n").unwrap()]
        };
        let process = of("pub async fn process_message(");
        let opened = process
            .find("pass::take_upload(env, object_identifier, false)")
            .unwrap();
        assert!(opened < process.find("advertise_object(").unwrap());
        for (end, write) in [
            (
                "Advertising::Made(txid, identity) =>",
                "pass::upload_advertised(",
            ),
            (
                "Advertising::Stands(txid, identity) =>",
                "pass::upload_advertised(",
            ),
            ("Advertising::OtherFile =>", "pass::other_file("),
            ("Advertising::Never(why) =>", "pass::stop_upload("),
            ("Advertising::NotYet(why) =>", "pass::upload_waits("),
        ] {
            let arm = &process[process.find(end).unwrap()..];
            let arm = &arm[..arm.find("ProcessOutcome::").unwrap()];
            assert!(arm.contains(write), "{end}");
        }
        let batch = of("pub async fn handle_batch(");
        assert!(batch.contains(
            "ProcessOutcome::Unrecorded => match send_again(event, env).await {\n                Ok(()) => msg.ack(),"
        ));
        // The object is hashed as it is read.
        let hash = of("async fn hash_r2_object(");
        assert!(hash.contains("body.stream()"));
        // The object is on its row before anything is made from it.
        let advertise = of("async fn advertise_object(");
        let seen = advertise.find("pass::upload_seen(").unwrap();
        assert!(seen < advertise.find("standing_advert(").unwrap());
        assert!(seen < advertise.find("create_advertisement(").unwrap());
        // The event the pass puts on the queue reads as an R2 event of the key.
        let event = serde_json::to_string(&QueueMessage::R2(upload_event("abc"))).unwrap();
        match serde_json::from_str::<QueueMessage>(&event).unwrap() {
            QueueMessage::R2(event) => {
                assert!(event.action.creates_object());
                assert_eq!(extract_object_identifier(&event.object.key), Some("abc"));
            }
            other => panic!("{other:?}"),
        }
    }

    /// Each deployed config gives the consumer one message an invocation and
    /// the platform's longest CPU time, in which the largest object `/upload`
    /// admits is hashed at 18 MB a second.
    #[test]
    fn the_largest_upload_is_hashed_inside_the_consumers_cpu_limit() {
        for config in [
            include_str!("../../wrangler.toml"),
            include_str!("../../wrangler.composer.toml"),
        ] {
            let setting = |table: &str, name: &str| -> f64 {
                let at = config.find(&format!("\n{table}\n")).unwrap() + 1;
                let body = &config[at + table.len()..];
                let body = &body[..body.find("\n[").unwrap_or(body.len())];
                let line = body
                    .lines()
                    .find(|l| l.starts_with(&format!("{name} = ")))
                    .unwrap();
                line[name.len() + 3..].parse().unwrap()
            };
            assert_eq!(setting("[[queues.consumers]]", "max_batch_size"), 1.0);
            let seconds = setting("[limits]", "cpu_ms") / 1000.0;
            assert_eq!(seconds, 300.0);
            assert!(crate::routes::upload::MAX_UPLOAD_BYTES / seconds < 18_000_000.0);
        }
    }

    #[test]
    fn the_queue_reads_an_adverts_fan_out_apart() {
        let fan_out = serde_json::to_string(&QueueMessage::AdvertFanOut(AdvertFanOut {
            advert_fan_out: "prefix-1".into(),
        }))
        .unwrap();
        assert_eq!(fan_out, r#"{"advertFanOut":"prefix-1"}"#);
        assert_eq!(
            serde_json::from_str::<QueueMessage>(&fan_out).unwrap(),
            QueueMessage::AdvertFanOut(AdvertFanOut {
                advert_fan_out: "prefix-1".into()
            })
        );
        // A re-submit and an R2 event each read as its own kind.
        assert!(matches!(
            serde_json::from_str::<QueueMessage>(r#"{"renewalAdvert":"p"}"#).unwrap(),
            QueueMessage::RenewalAdvert(_)
        ));
        let both =
            r#"{"advertFanOut":"p","action":"PutObject","bucket":"b","object":{"key":"cdn/a"}}"#;
        assert!(matches!(
            serde_json::from_str::<QueueMessage>(both).unwrap(),
            QueueMessage::R2(_)
        ));
    }

    fn covering_advert_exists(outputs: &[OutputItem], custom_time: u64, now: u64) -> bool {
        covering_adverts(outputs, custom_time, now).next().is_some()
    }

    #[test]
    fn an_adverts_url_is_read_from_its_tag() {
        let mut advert = advert_output(Some(10), true);
        assert_eq!(url_tag(&advert), None);
        let tag = format!("{UHRP_URL_TAG_PREFIX}{}", hex::encode("uhrp://abc"));
        advert.tags.as_mut().unwrap().push(tag);
        assert_eq!(url_tag(&advert).as_deref(), Some("uhrp://abc"));
    }

    #[test]
    fn the_guard_still_skips_a_redelivered_upload_event_after_a_renewal() {
        // The upload's advert expires at its custom-time (minted from the
        // event); a renewal spends it and the renewed advert expires later.
        // A redelivered or re-PUT event carries the original custom-time.
        let custom_time = 2_000_000_000u64;
        let now = 1_900_000_000u64;
        let renewed = OutputItem {
            satoshis: 1,
            outpoint: crate::wallet::types::Outpoint {
                txid: "00".repeat(32),
                vout: 0,
            },
            spendable: true,
            tags: Some(vec![format!("expiry_time_{}", custom_time + 30 * 60)]),
            locking_script: None,
        };
        let spent_original = OutputItem {
            spendable: false,
            tags: Some(vec![format!("expiry_time_{custom_time}")]),
            ..renewed.clone()
        };
        assert!(covering_advert_exists(
            &[spent_original.clone(), renewed],
            custom_time,
            now
        ));
        assert!(!covering_advert_exists(&[spent_original], custom_time, now));
    }

    #[test]
    fn parses_real_r2_put_event() {
        // Shape from Cloudflare's R2 event-notification docs as of 2026-04.
        let raw = r#"{
            "account": "0123456789abcdef0123456789abcdef",
            "action": "PutObject",
            "bucket": "uhrp-prod",
            "object": {
                "key": "cdn/abc123xyz",
                "size": 4096,
                "eTag": "d41d8cd98f00b204e9800998ecf8427e"
            },
            "eventTime": "2026-04-20T12:00:00.000Z",
            "copySource": {}
        }"#;
        let msg: R2EventMessage = serde_json::from_str(raw).unwrap();
        assert_eq!(msg.action, R2EventAction::PutObject);
        assert_eq!(msg.bucket, "uhrp-prod");
        assert_eq!(msg.object.key, "cdn/abc123xyz");
        assert_eq!(msg.object.size, Some(4096));
        assert_eq!(
            msg.object.e_tag.as_deref(),
            Some("d41d8cd98f00b204e9800998ecf8427e")
        );
    }

    #[test]
    fn parses_minimal_event_without_optional_fields() {
        // Some event variants omit size / eTag (e.g. DeleteObject).
        let raw = r#"{
            "action": "DeleteObject",
            "bucket": "uhrp-prod",
            "object": { "key": "cdn/gone" }
        }"#;
        let msg: R2EventMessage = serde_json::from_str(raw).unwrap();
        assert_eq!(msg.action, R2EventAction::DeleteObject);
        assert_eq!(msg.object.size, None);
        assert_eq!(msg.object.e_tag, None);
    }

    #[test]
    fn rejects_unknown_action_variant() {
        // Forward-compat: if CF adds a new action we don't know about, we
        // reject the message rather than silently skipping. The queue
        // handler catches the deserialize error and moves on; better to
        // surface than to misclassify.
        let raw = r#"{
            "action": "FutureAction",
            "bucket": "uhrp-prod",
            "object": { "key": "cdn/future" }
        }"#;
        assert!(serde_json::from_str::<R2EventMessage>(raw).is_err());
    }

    #[test]
    fn creates_object_only_for_write_actions() {
        assert!(R2EventAction::PutObject.creates_object());
        assert!(R2EventAction::CopyObject.creates_object());
        assert!(R2EventAction::CompleteMultipartUpload.creates_object());
        assert!(!R2EventAction::DeleteObject.creates_object());
        assert!(!R2EventAction::AbortMultipartUpload.creates_object());
        assert!(!R2EventAction::LifecycleDeletion.creates_object());
    }

    // ── extract_object_identifier ─────────────────────────────────────────

    #[test]
    fn extract_object_identifier_accepts_cdn_prefix() {
        assert_eq!(extract_object_identifier("cdn/abc123"), Some("abc123"));
        // Base58 of 16 bytes is 22 chars; verify we accept a realistic ID.
        assert_eq!(
            extract_object_identifier("cdn/1Ax2tjhWYxGx8vtcdE9W3b"),
            Some("1Ax2tjhWYxGx8vtcdE9W3b")
        );
    }

    #[test]
    fn extract_object_identifier_rejects_non_cdn() {
        // Matches TS: `if (!file.name.startsWith('cdn/')) return`.
        assert_eq!(extract_object_identifier("other/abc"), None);
        assert_eq!(extract_object_identifier("abc"), None);
        assert_eq!(extract_object_identifier(""), None);
    }

    #[test]
    fn extract_object_identifier_rejects_empty_id() {
        // `cdn/` alone is a folder marker, not an object.
        assert_eq!(extract_object_identifier("cdn/"), None);
    }

    #[test]
    fn extract_object_identifier_rejects_nested_paths() {
        // Defense-in-depth: our `/upload` route never produces `cdn/sub/x`,
        // so an event at that key is out-of-band. Skip rather than advertise
        // whatever is there.
        assert_eq!(extract_object_identifier("cdn/sub/deep"), None);
        assert_eq!(extract_object_identifier("cdn/a/b/c"), None);
    }

    // ── parse_custom_time_to_unix_seconds ─────────────────────────────────

    #[test]
    fn parses_iso8601_millisecond_format() {
        // The exact shape our `/upload` route produces via
        // `iso8601_millis`. Timestamp is 2025-05-10T12:34:56Z + 123ms,
        // which is 1746880496.123s; `.timestamp()` truncates to seconds.
        let got = parse_custom_time_to_unix_seconds("2025-05-10T12:34:56.123Z").unwrap();
        assert_eq!(got, 1_746_880_496);
    }

    #[test]
    fn parses_iso8601_no_fractional_seconds() {
        let got = parse_custom_time_to_unix_seconds("2025-05-10T12:34:56Z").unwrap();
        assert_eq!(got, 1_746_880_496);
    }

    #[test]
    fn parses_bare_integer_seconds() {
        // Forward-compat for admin tooling bypassing the presigner.
        assert_eq!(
            parse_custom_time_to_unix_seconds("1746880496"),
            Some(1_746_880_496)
        );
    }

    #[test]
    fn rejects_empty_and_garbage() {
        assert_eq!(parse_custom_time_to_unix_seconds(""), None);
        assert_eq!(parse_custom_time_to_unix_seconds("not-a-time"), None);
        // A partial ISO prefix without the required `T` separator must fail —
        // the bare-integer fast-path requires full-string digit parsing, so
        // `"2025-05-10"` hits the RFC-3339 branch and is rejected there.
        assert_eq!(parse_custom_time_to_unix_seconds("2025-05-10"), None);
    }

    #[test]
    fn rejects_pre_epoch() {
        // Timestamps before 1970-01-01 yield a negative Unix time; we
        // reject rather than silently wrapping.
        assert_eq!(
            parse_custom_time_to_unix_seconds("1900-01-01T00:00:00Z"),
            None
        );
    }

    // ── Dup-advert guard predicate ────────────────────────────────────────

    use crate::wallet::types::Outpoint;

    fn advert_output(expiry_tag: Option<u64>, spendable: bool) -> OutputItem {
        let mut tags = vec![format!(
            "{OBJECT_ID_TAG_PREFIX}{}",
            hex::encode("obj1".as_bytes())
        )];
        if let Some(e) = expiry_tag {
            tags.push(format!("{EXPIRY_TAG_PREFIX}{e}"));
        }
        OutputItem {
            satoshis: 1,
            outpoint: Outpoint {
                txid: "00".repeat(32),
                vout: 0,
            },
            spendable,
            tags: Some(tags),
            locking_script: None,
        }
    }

    #[test]
    fn dup_guard_skips_when_unexpired_advert_covers_custom_time() {
        // An advert at the term the custom time was made from: expiry
        // 10_000, custom-time = 10_300. It covers the event.
        let outputs = vec![advert_output(Some(10_000), true)];
        assert!(covering_advert_exists(&outputs, 10_300, 5_000));
    }

    #[test]
    fn dup_guard_skips_on_redelivery_of_original_upload_event() {
        // Original upload shape: the queue-created advert's expiry equals
        // the custom-time verbatim. At-least-once redelivery must skip.
        let outputs = vec![advert_output(Some(10_300), true)];
        assert!(covering_advert_exists(&outputs, 10_300, 5_000));
    }

    #[test]
    fn dup_guard_allows_when_no_advert_exists() {
        // Fresh upload: nothing in the basket yet — advertise it.
        assert!(!covering_advert_exists(&[], 10_300, 5_000));
    }

    #[test]
    fn dup_guard_allows_when_advert_already_lapsed() {
        // An advert that covers the horizon on paper but is already past
        // expiry doesn't serve anyone — mint a fresh one.
        let outputs = vec![advert_output(Some(10_000), true)];
        assert!(!covering_advert_exists(&outputs, 10_300, 11_000));
    }

    #[test]
    fn dup_guard_allows_when_advert_below_buffer_threshold() {
        // Advert expiry short of (custom-time − 300 s buffer): the object's
        // term is past what's advertised — a new advert is due.
        let outputs = vec![advert_output(Some(9_999), true)];
        assert!(!covering_advert_exists(&outputs, 10_300, 5_000));
    }

    #[test]
    fn dup_guard_tolerates_exactly_the_custom_time_buffer() {
        // Boundary: expiry == custom-time − 300 (the term the custom time
        // was made from).
        let outputs = vec![advert_output(Some(10_000), true)];
        assert!(covering_advert_exists(&outputs, 10_300, 9_999));
    }

    #[test]
    fn dup_guard_ignores_spent_and_untagged_outputs() {
        // A spent (renewed-away) advert or one without an expiry tag never
        // counts as coverage.
        let spent = advert_output(Some(999_999), false);
        let untagged = advert_output(None, true);
        assert!(!covering_advert_exists(&[spent, untagged], 10_300, 5_000));
    }

    // ── ProcessOutcome is a pure enum; assert the triage logic ────────────

    #[test]
    fn process_outcome_distinguishes_three_states() {
        // The handler's ack/retry decision lives in `handle_batch`; we
        // keep these variants distinct so a future refactor can't collapse
        // "skip this message permanently" into "retry forever".
        assert_ne!(ProcessOutcome::Advertised, ProcessOutcome::Skipped);
        assert_ne!(ProcessOutcome::Advertised, ProcessOutcome::Retry);
        assert_ne!(ProcessOutcome::Skipped, ProcessOutcome::Retry);
    }

    // ── Round-trip: R2EventAction serializes stably ───────────────────────

    #[test]
    fn action_round_trips_through_json() {
        for a in [
            R2EventAction::PutObject,
            R2EventAction::CopyObject,
            R2EventAction::CompleteMultipartUpload,
            R2EventAction::DeleteObject,
            R2EventAction::AbortMultipartUpload,
            R2EventAction::LifecycleDeletion,
        ] {
            let s = serde_json::to_string(&a).unwrap();
            let back: R2EventAction = serde_json::from_str(&s).unwrap();
            assert_eq!(a, back);
        }
    }
}
