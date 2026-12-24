//! The paid `/renew`'s duties after its answer, and an advert's admission,
//! on the `CLAIMS` database's `renewals` table ([`crate::renewal`]):
//!
//! - [`record`]: the route's row for a renewing step, and the one queue
//!   message that re-submits a renewed advert whose admission is pending,
//!   or the one that fans out an advert the overlay admitted;
//! - [`open_advert`]: an advert's row, before `/advertise` hands the advert
//!   to the wallet ([`stop_advert`] when the wallet does not take it);
//! - [`record_advert`]: the same as [`record`] for an advert `/advertise`
//!   sent;
//! - [`take_upload`], [`upload_seen`], [`upload_advertised`],
//!   [`upload_waits`], [`stop_upload`], [`other_file`]: a paid upload's row,
//!   from the first delivery of its object's event until its advert stands
//!   (the row itself is written with the grant,
//!   `crate::claims::grants::paid`), and [`upload_identity`], the object it
//!   was seen with;
//! - [`deliver`]: the queue consumer's delivery of a re-submit;
//! - [`fan_out`]: the queue consumer's fan-out of an admitted advert;
//! - [`run`]: the hourly pass, the Worker's only scheduled act.
//!
//! The pass reads at most [`renewal::PASS_ROWS`] rows a run, fewest runs
//! first and then oldest, and reads each once: a served row whose grant
//! still reads `paid` has its grant set `granted`; a pending advert
//! gets one submit to the overlay, one no broadcaster is known to have taken
//! only after the wallet, asked first, names a take; a `paid` grant whose
//! renewing transaction has no word gets one `findProvenTxReqs` question to the wallet (a take
//! serves the grant and submits its advert in the same run); an upload still
//! owed its advert has its object's event put on the queue again, for the
//! consumer to advertise. A paid upload whose file was not seen has its
//! object asked for, one HEAD, at most [`renewal::UNSEEN_ROWS`] a run:
//! present, it is owed and its event is put on the queue; absent, it is
//! asked for again on the next run, until its deadline, when no file was put
//! and the row ends. The pass makes
//! and signs no transaction, reads and writes no byte of a stored object,
//! touches no row of any other kind, and no request's answer waits on it.

use base64::Engine as _;
use serde_json::Value;
use wasm_bindgen::JsValue;
use worker::{D1Database, Env};

use crate::claims::CLAIMS_BINDING;
use crate::overlay::{
    admit_uhrp_advert, fan_out_advert, overlay_url_from_env, ADMISSION_DEADLINE_MS,
};
use crate::queue::{upload_event, AdvertFanOut, QueueMessage, RenewalAdvert};
use crate::renewal::{self, Admission, Identity, Outcome, Step, Unseen, Waiting};
use crate::routes::renew::StepRecord;
use crate::storage::head::{head_object, UHRP_BINDING};
use crate::wallet::client::Wallet;

/// The queue the re-submit goes on: the post-upload queue's producer.
pub const QUEUE_BINDING: &str = "POST_UPLOAD_QUEUE";

/// The largest advert a row keeps to submit again, in bytes (its base64
/// text is a third longer). A larger one is not kept: its row is `stopped`
/// if the overlay has not admitted it.
pub const BEEF_KEPT_MAX_BYTES: usize = 512 * 1024;

/// The reason a row carries when its advert's bytes are not kept.
const NOT_KEPT: &str = "the advert's bytes are not kept";

/// The reasons of an advert's row with no take: the wallet's record reads a
/// failure or it refused the advert by name; or it has no word yet.
const NOT_MADE: &str = "processAction: not made";
const NO_TAKE: &str = "the wallet names no broadcaster that took the advert yet";

fn text(s: Option<&str>) -> JsValue {
    s.map_or(JsValue::NULL, JsValue::from_str)
}

fn num(n: Option<i64>) -> JsValue {
    n.map_or(JsValue::NULL, |n| JsValue::from_f64(n as f64))
}

fn now_secs() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

async fn exec(db: &D1Database, sql: &str, values: &[JsValue]) -> Result<(), String> {
    db.prepare(sql)
        .bind(values)
        .map_err(|e| e.to_string())?
        .run()
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// The advert's bytes as a row keeps them, when they are within
/// [`BEEF_KEPT_MAX_BYTES`].
#[must_use]
pub fn kept(beef: Option<&[u8]>) -> Option<String> {
    beef.filter(|b| b.len() <= BEEF_KEPT_MAX_BYTES)
        .map(|b| base64::engine::general_purpose::STANDARD.encode(b))
}

/// The `advert`, `reason` and queue columns for an admission, given
/// whether the advert's bytes are kept to submit again.
fn advert_columns(admission: &Admission, kept: bool) -> (&'static str, Option<String>, bool) {
    match renewal::advert_column(admission) {
        (renewal::PENDING, _, true) if !kept => ("stopped", Some(NOT_KEPT.to_string()), false),
        other => other,
    }
}

/// Where a paid renewal's row is written: the `CLAIMS` database, the won
/// claim's prefix, and the payment's txid.
pub struct Ledger<'a> {
    pub db: &'a D1Database,
    pub prefix: &'a str,
    pub payment_txid: &'a str,
}

/// Open the renewal's row before its renewing transaction is handed to the
/// wallet ([`renewal::OPEN_SQL`]): the renewing txid, the expiry it carries,
/// the advert's bytes, the outcome no word. An error when the row was not
/// written (a row of the prefix stands, or the database failed); then the
/// transaction is not handed over.
pub async fn open(
    ledger: &Ledger<'_>,
    renewing_txid: &str,
    new_expiry: u64,
    beef: &[u8],
) -> Result<(), String> {
    let beef = kept(Some(beef));
    let written = ledger
        .db
        .prepare(renewal::OPEN_SQL)
        .bind(&[
            ledger.prefix.into(),
            ledger.payment_txid.into(),
            renewing_txid.into(),
            num(Some(new_expiry as i64)),
            text(beef.as_deref()),
        ])
        .map_err(|e| e.to_string())?
        .first::<Value>(None)
        .await
        .map_err(|e| e.to_string())?;
    match written {
        Some(_) => Ok(()),
        None => Err("a row of the prefix stands".to_string()),
    }
}

/// Record what the route's renewing step came to, under the payment's
/// `prefix`: the row opened before `processAction` is settled while it
/// still reads no word, and a renewal not made before any transaction was
/// handed over is written whole ([`renewal::RECORD_SQL`]). The re-submit
/// goes on the queue when the admission is pending, and the advert's
/// fan-out when the overlay admitted it inside the request.
pub async fn record(
    env: &Env,
    db: &D1Database,
    prefix: &str,
    payment_txid: &str,
    step: &StepRecord,
) -> Result<(), String> {
    record_as(env, db, prefix, payment_txid, step.outcome.column(), step).await
}

/// Open the row of the advert `/advertise` is about to hand to the wallet,
/// the transaction `txid`, before it is handed over
/// ([`renewal::ADVERT_OPEN_SQL`]): under [`renewal::advert_prefix`], its
/// admission pending and its bytes kept, naming the payment it was paid with
/// (`payment_txid`, empty for none), the pass's once
/// [`renewal::QUEUE_WINDOW_SECONDS`] have passed. A request that ends at any
/// later point leaves it to the pass. An error when the row was not
/// written; then the advert is not handed over.
pub async fn open_advert(
    env: &Env,
    txid: &str,
    beef: &[u8],
    payment_txid: &str,
) -> Result<(), String> {
    let db = env.d1(CLAIMS_BINDING).map_err(|e| e.to_string())?;
    let beef = kept(Some(beef));
    let written = db
        .prepare(renewal::ADVERT_OPEN_SQL)
        .bind(&[
            renewal::advert_prefix(txid).into(),
            txid.into(),
            text(beef.as_deref()),
            num(Some(now_secs() + renewal::QUEUE_WINDOW_SECONDS)),
            payment_txid.into(),
        ])
        .map_err(|e| e.to_string())?
        .first::<Value>(None)
        .await
        .map_err(|e| e.to_string())?;
    match written {
        Some(_) => Ok(()),
        None => Err("a row of the prefix stands".to_string()),
    }
}

/// The row of an advert the wallet did not make, the transaction `txid`:
/// `stopped`. A failure is logged; the pass then asks the wallet about it.
pub async fn stop_advert(env: &Env, txid: &str) {
    let prefix = renewal::advert_prefix(txid);
    let written = match env.d1(CLAIMS_BINDING) {
        Ok(db) => advert_owed(&db, &prefix, 0, "stopped", Some(NOT_MADE)).await,
        Err(e) => Err(e.to_string()),
    };
    if let Err(e) = written {
        worker::console_error!("advert {txid}: its row was not stopped: {e}");
    }
}

/// An advert's row the wallet names no take for ([`renewal::ADVERT_OWED_SQL`]).
async fn advert_owed(
    db: &D1Database,
    prefix: &str,
    runs: i64,
    advert: &str,
    why: Option<&str>,
) -> Result<(), String> {
    let values = [prefix.into(), num(Some(runs)), advert.into(), text(why)];
    exec(db, renewal::ADVERT_OWED_SQL, &values).await
}

/// Record an advert a broadcaster took, the transaction `txid`, under
/// [`renewal::advert_prefix`] with the outcome [`renewal::ADVERTISED`]: its
/// admission's word on the row [`open_advert`] opened, and the re-submit or
/// the fan-out on the queue as [`record`] puts them. A failure is logged;
/// the row reads pending and the pass takes it.
pub async fn record_advert(env: &Env, txid: &str, beef: &[u8], admission: &Admission) {
    let Ok(db) = env.d1(CLAIMS_BINDING) else {
        worker::console_error!("advert {txid}: no CLAIMS binding; its admission is not recorded");
        return;
    };
    let step = StepRecord {
        // Not written: the row's outcome is `renewal::ADVERTISED`.
        outcome: Outcome::Taken,
        renewing_txid: Some(txid.to_string()),
        new_expiry: None,
        admission: Some(admission.clone()),
        beef: Some(beef.to_vec()),
    };
    let prefix = renewal::advert_prefix(txid);
    if let Err(e) = record_as(env, &db, &prefix, "", renewal::ADVERTISED, &step).await {
        worker::console_error!("advert {txid}: its row was not written: {e}");
    }
}

/// A paid upload's row as a delivery finds it.
pub enum Upload {
    /// The object has no row.
    None,
    /// Another delivery has the row.
    Held,
    /// This delivery's, or one whose advert stands.
    Row(UploadRow),
}

pub struct UploadRow {
    /// The payment's txid, empty for none.
    pub payment_txid: String,
    /// Whether its advert stands.
    pub advertised: bool,
    /// The object it was seen with.
    pub identity: Option<Identity>,
}

/// Take the row of the paid upload of `object_identifier` for this delivery,
/// by its key ([`renewal::UPLOAD_TAKE_SQL`]), before its object is read: this
/// delivery's alone until [`renewal::OWED_WINDOW_SECONDS`] have passed, then
/// the pass's. With no row, `unnamed` opens one that names no payment. With no
/// `CLAIMS` binding there is no row (then no payment is taken either). An
/// error when the row could not be written.
pub async fn take_upload(
    env: &Env,
    object_identifier: &str,
    unnamed: bool,
) -> Result<Upload, String> {
    let Ok(db) = env.d1(CLAIMS_BINDING) else {
        return Ok(Upload::None);
    };
    let now = now_secs();
    let row = db
        .prepare(renewal::UPLOAD_TAKE_SQL)
        .bind(&[
            object_identifier.into(),
            num(Some(now + renewal::OWED_WINDOW_SECONDS)),
            num(Some(i64::from(unnamed))),
            num(Some(now)),
        ])
        .map_err(|e| e.to_string())?
        .first::<Value>(None)
        .await
        .map_err(|e| e.to_string())?;
    if let Some(row) = row {
        return Ok(Upload::Row(UploadRow {
            payment_txid: row["payment_txid"].as_str().unwrap_or_default().to_string(),
            advertised: row["outcome"].as_str() == Some(renewal::ADVERTISED),
            identity: row["advert_beef"].as_str().and_then(Identity::read),
        }));
    }
    match upload_row(&db, object_identifier).await? {
        Some(_) => Ok(Upload::Held),
        None => Ok(Upload::None),
    }
}

/// An upload's row, by its key.
async fn upload_row(db: &D1Database, object_identifier: &str) -> Result<Option<Value>, String> {
    db.prepare(renewal::UPLOAD_ROW_SQL)
        .bind(&[object_identifier.into()])
        .map_err(|e| e.to_string())?
        .first::<Value>(None)
        .await
        .map_err(|e| e.to_string())
}

/// The object the paid upload of `object_identifier` was seen with; `None`
/// when it has no row, or one that has not seen its object.
pub async fn upload_identity(
    env: &Env,
    object_identifier: &str,
) -> Result<Option<Identity>, String> {
    let db = env.d1(CLAIMS_BINDING).map_err(|e| e.to_string())?;
    let row = upload_row(&db, object_identifier).await?;
    Ok(row.and_then(|r| r["advert_beef"].as_str().and_then(Identity::read)))
}

/// Keep the object an upload's row is seen with. An error when it was not
/// written; then nothing is made from it.
pub async fn upload_seen(
    env: &Env,
    object_identifier: &str,
    identity: &Identity,
) -> Result<(), String> {
    let db = env.d1(CLAIMS_BINDING).map_err(|e| e.to_string())?;
    let prefix = renewal::upload_prefix(object_identifier);
    let values = [prefix.as_str().into(), identity.text().as_str().into()];
    exec(&db, renewal::UPLOAD_SEEN_SQL, &values).await
}

/// The advert `txid` of an upload stands, for the object `identity`.
pub async fn upload_advertised(
    env: &Env,
    object_identifier: &str,
    txid: &str,
    identity: &Identity,
) {
    let prefix = renewal::upload_prefix(object_identifier);
    let values = [
        prefix.as_str().into(),
        txid.into(),
        identity.text().as_str().into(),
    ];
    write_upload(env, &prefix, renewal::UPLOAD_ADVERTISED_SQL, &values).await;
    let advert = renewal::advert_prefix(txid);
    let values = [advert.as_str().into()];
    write_upload(env, &advert, renewal::ADVERT_TAKEN_SQL, &values).await;
}

/// The object of an advertised upload is another one now: listed for an
/// operator.
pub async fn other_file(env: &Env, object_identifier: &str) {
    let prefix = renewal::upload_prefix(object_identifier);
    let values = [prefix.as_str().into(), renewal::OTHER_FILE.into()];
    write_upload(env, &prefix, renewal::UPLOAD_OTHER_SQL, &values).await;
}

/// Why this delivery did not advertise an owed upload; a later one may.
pub async fn upload_waits(env: &Env, object_identifier: &str, why: &str) {
    let prefix = renewal::upload_prefix(object_identifier);
    let why = renewal::reason(why);
    let values = [prefix.as_str().into(), JsValue::NULL, why.as_str().into()];
    write_upload(env, &prefix, renewal::UPLOAD_REASON_SQL, &values).await;
}

/// Why no delivery can advertise an owed upload: it is `stopped`, listed for
/// an operator.
pub async fn stop_upload(env: &Env, object_identifier: &str, why: &str) {
    let prefix = renewal::upload_prefix(object_identifier);
    let values = [prefix.as_str().into(), "stopped".into(), why.into()];
    write_upload(env, &prefix, renewal::UPLOAD_REASON_SQL, &values).await;
}

/// One write of an upload's row. A failure is logged: the row still reads
/// owed, and the pass takes it.
async fn write_upload(env: &Env, prefix: &str, sql: &str, values: &[JsValue]) {
    let Ok(db) = env.d1(CLAIMS_BINDING) else {
        return;
    };
    if let Err(e) = exec(&db, sql, values).await {
        worker::console_error!("{prefix}: its row was not written: {e}");
    }
}

/// [`record`], with the row's `outcome` column given.
async fn record_as(
    env: &Env,
    db: &D1Database,
    prefix: &str,
    payment_txid: &str,
    outcome: &str,
    step: &StepRecord,
) -> Result<(), String> {
    let beef = kept(step.beef.as_deref());
    let (advert, reason, queue) = match &step.admission {
        Some(admission) => {
            let (advert, reason, queue) = advert_columns(admission, beef.is_some());
            (Some(advert), reason, queue)
        }
        None => (None, None, false),
    };
    let fan_out = step.admission == Some(Admission::Admitted);
    let queued_until = queue.then(|| now_secs() + renewal::QUEUE_WINDOW_SECONDS);
    exec(
        db,
        renewal::RECORD_SQL,
        &[
            prefix.into(),
            payment_txid.into(),
            text(step.renewing_txid.as_deref()),
            outcome.into(),
            text(advert),
            text(reason.as_deref()),
            num(step.new_expiry.map(|e| e as i64)),
            text(beef.as_deref()),
            num(queued_until),
        ],
    )
    .await?;
    if queue {
        enqueue(env, db, prefix).await;
    }
    if fan_out {
        enqueue_fan_out(env, prefix).await;
    }
    Ok(())
}

/// One fan-out message for the advert of the row under `prefix`, which the
/// overlay admitted inside a request. If it cannot be sent it is logged:
/// the fan-out is best effort.
async fn enqueue_fan_out(env: &Env, prefix: &str) {
    let message = QueueMessage::AdvertFanOut(AdvertFanOut {
        advert_fan_out: prefix.to_string(),
    });
    let sent = match env.queue(QUEUE_BINDING) {
        Ok(queue) => queue.send(message).await.map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    if let Err(e) = sent {
        worker::console_error!("advert {prefix}: the fan-out was not queued: {e}");
    }
}

/// The queue's fan-out of an advert the overlay admitted inside a request:
/// the row's kept bytes posted to mainnet peers
/// ([`crate::overlay::fan_out_advert`]), once, its outcome only logged.
pub async fn fan_out(env: &Env, prefix: &str) {
    let Ok(db) = env.d1(CLAIMS_BINDING) else {
        worker::console_error!("advert {prefix}: no CLAIMS binding");
        return;
    };
    let Some(beef) = beef_of(&stored(&db, prefix).await) else {
        worker::console_log!("advert {prefix}: no kept bytes to fan out");
        return;
    };
    fan_out_advert(&overlay_url_from_env(env), &beef, ADMISSION_DEADLINE_MS).await;
}

/// One re-submit message for the row under `prefix`. If it cannot be sent,
/// the row is left to the pass at once.
async fn enqueue(env: &Env, db: &D1Database, prefix: &str) {
    let message = QueueMessage::RenewalAdvert(RenewalAdvert {
        renewal_advert: prefix.to_string(),
    });
    let sent = match env.queue(QUEUE_BINDING) {
        Ok(queue) => queue.send(message).await.map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    if let Err(e) = sent {
        worker::console_error!("renewal {prefix}: the re-submit was not queued: {e}");
        if let Err(e) = exec(db, renewal::UNQUEUED_SQL, &[prefix.into()]).await {
            worker::console_error!("renewal {prefix}: {e}");
        }
    }
}

/// The advert's bytes a row keeps.
fn beef_of(row: &Value) -> Option<Vec<u8>> {
    let text = row["advert_beef"].as_str()?;
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

/// The queue's delivery of a re-submit: one submit of the row's advert.
/// Returns whether the message is to be delivered again.
pub async fn deliver(env: &Env, prefix: &str) -> bool {
    worker::console_log!("renewal {prefix}: a re-submit delivered");
    let Ok(db) = env.d1(CLAIMS_BINDING) else {
        worker::console_error!("renewal {prefix}: no CLAIMS binding");
        return true;
    };
    let row = match db.prepare(renewal::QUEUE_TRY_SQL).bind(&[prefix.into()]) {
        Ok(statement) => statement.first::<Value>(None).await,
        Err(e) => Err(e),
    };
    let row = match row {
        Ok(Some(row)) => row,
        // Nothing of that kind waits under the prefix.
        Ok(None) => {
            worker::console_log!("renewal {prefix}: no re-submit waits");
            return false;
        }
        Err(e) => {
            worker::console_error!("renewal {prefix}: {e}");
            return true;
        }
    };
    let tries = row["queue_tries"].as_f64().unwrap_or(0.0) as i64;
    let txid = row["renewing_txid"].as_str().unwrap_or_default();
    let admission = match beef_of(&row) {
        Some(beef) => {
            admit_uhrp_advert(
                env,
                &overlay_url_from_env(env),
                &beef,
                txid,
                ADMISSION_DEADLINE_MS,
                true,
            )
            .await
        }
        None => Admission::Fault(NOT_KEPT.to_string()),
    };
    let (step, again) = renewal::after_delivery(tries, &admission);
    let written = match step {
        Some(Step::Admitted) => {
            exec(
                &db,
                renewal::ADMISSION_SQL,
                &[prefix.into(), "admitted".into(), JsValue::NULL],
            )
            .await
        }
        Some(Step::Refused(why)) => {
            exec(
                &db,
                renewal::ADMISSION_SQL,
                &[prefix.into(), "refused".into(), why.as_str().into()],
            )
            .await
        }
        _ => {
            // A fault: its kind is kept on the row; when the deliveries are
            // spent the row is the pass's.
            let why = match &admission {
                Admission::Fault(why) => renewal::reason(why),
                _ => String::new(),
            };
            match exec(
                &db,
                renewal::FAULT_SQL,
                &[prefix.into(), why.as_str().into()],
            )
            .await
            {
                Ok(()) if !again => exec(&db, renewal::UNQUEUED_SQL, &[prefix.into()]).await,
                other => other,
            }
        }
    };
    if let Err(e) = written {
        worker::console_error!("renewal {prefix}: {e}");
    }
    worker::console_log!("renewal {prefix}: delivery {tries}: {admission:?}");
    again
}

/// What one run did, for its log line.
#[derive(Default)]
struct Ran {
    rows: usize,
    granted: usize,
    admitted: usize,
    refused: usize,
    counted: usize,
    stopped: usize,
    served: usize,
    not_made: usize,
    owed: usize,
    seen: usize,
    waiting: usize,
    no_file: usize,
}

/// The hourly pass, its run of `now` (seconds).
pub async fn run(env: &Env, now: i64) {
    let Ok(db) = env.d1(CLAIMS_BINDING) else {
        worker::console_error!("pass: no CLAIMS binding");
        return;
    };
    let rows = match db.prepare(renewal::WAITING_SQL).bind(&[num(Some(now))]) {
        Ok(statement) => statement.all().await,
        Err(e) => Err(e),
    };
    let rows: Vec<Value> = match rows.and_then(|r| r.results::<Value>()) {
        Ok(rows) => rows,
        Err(e) => {
            worker::console_error!("pass: the waiting rows could not be read: {e}");
            return;
        }
    };
    let overlay = overlay_url_from_env(env);
    let wallet = Wallet::from_env(env).ok();
    let mut ran = Ran::default();
    for row in rows.iter().take(renewal::PASS_ROWS as usize) {
        let Some(prefix) = row["prefix"].as_str() else {
            continue;
        };
        let runs = row["runs"].as_f64().unwrap_or(0.0) as i64;
        let txid = row["renewing_txid"].as_str().unwrap_or_default();
        let new_expiry = row["new_expiry_time"].as_f64().map(|e| e as i64);
        let queued = row["queued_until"]
            .as_f64()
            .is_some_and(|q| (q as i64) > now);
        let kinds = renewal::waiting(
            row["outcome"].as_str().unwrap_or_default(),
            row["advert"].as_str(),
            row["grant_state"].as_str(),
            queued,
        );
        ran.rows += 1;
        for kind in kinds {
            let written = match kind {
                Waiting::Grant => {
                    // The row reads served and its grant's second write did
                    // not land: the grant is set `granted`.
                    ran.granted += 1;
                    exec(
                        &db,
                        renewal::GRANT_SERVED_SQL,
                        &[prefix.into(), num(new_expiry)],
                    )
                    .await
                }
                Waiting::Admit => {
                    submit_step(env, &db, &overlay, prefix, txid, runs, &mut ran).await
                }
                Waiting::Advert => {
                    let step = renewal::after_word(runs, word_of(&wallet, prefix, txid).await);
                    tally(&mut ran, &step);
                    match step {
                        Step::Served => {
                            let taken = renewal::ADVERT_TAKEN_SQL;
                            match exec(&db, taken, &[prefix.into()]).await {
                                Ok(()) => {
                                    submit_step(env, &db, &overlay, prefix, txid, 0, &mut ran).await
                                }
                                Err(e) => Err(e),
                            }
                        }
                        Step::NotMade => {
                            advert_owed(&db, prefix, runs, "stopped", Some(NOT_MADE)).await
                        }
                        Step::Stopped(runs) => {
                            advert_owed(&db, prefix, runs, "stopped", Some(NO_TAKE)).await
                        }
                        Step::Counted(runs) => {
                            advert_owed(&db, prefix, runs, renewal::PENDING, Some(NO_TAKE)).await
                        }
                        Step::Admitted | Step::Refused(_) => Ok(()),
                    }
                }
                Waiting::Word => {
                    let step = renewal::after_word(runs, word_of(&wallet, prefix, txid).await);
                    tally(&mut ran, &step);
                    word_step(env, &db, &overlay, prefix, txid, &step, new_expiry).await
                }
                Waiting::Owed => {
                    ran.owed += 1;
                    owed_step(env, &db, now, prefix, &renewal::after_owed(runs)).await
                }
            };
            if let Err(e) = written {
                worker::console_error!("pass {prefix}: {e}");
            }
        }
    }
    unseen(env, &db, now, &mut ran).await;
    worker::console_log!(
        "pass: {} rows; grants set granted {}, admitted {}, refused {}, counted {}, stopped {}, served {}, not made {}, uploads owed {}; files found {}, asked for again {}, not put {}",
        ran.rows,
        ran.granted,
        ran.admitted,
        ran.refused,
        ran.counted,
        ran.stopped,
        ran.served,
        ran.not_made,
        ran.owed,
        ran.seen,
        ran.waiting,
        ran.no_file
    );
}

fn tally(ran: &mut Ran, step: &Step) {
    match step {
        Step::Admitted => ran.admitted += 1,
        Step::Refused(_) => ran.refused += 1,
        Step::Counted(_) => ran.counted += 1,
        Step::Stopped(_) => ran.stopped += 1,
        Step::Served => ran.served += 1,
        Step::NotMade => ran.not_made += 1,
    }
}

/// The row's kept advert bytes.
async fn stored(db: &D1Database, prefix: &str) -> Value {
    let row = match db.prepare(renewal::BEEF_SQL).bind(&[prefix.into()]) {
        Ok(statement) => statement.first::<Value>(None).await,
        Err(e) => Err(e),
    };
    row.ok().flatten().unwrap_or(Value::Null)
}

/// The wallet's word for the transaction `txid` of the row under `prefix`:
/// one question.
async fn word_of(wallet: &Option<Wallet<'_>>, prefix: &str, txid: &str) -> Outcome {
    let Some(wallet) = wallet else {
        return Outcome::NoWord;
    };
    match wallet.find_proven_tx_reqs(txid).await {
        Ok(reqs) => renewal::read_req_status(&reqs, txid),
        Err(e) => {
            worker::console_log!("pass {prefix}: findProvenTxReqs: {e:?}");
            Outcome::NoWord
        }
    }
}

/// One submit of a pending row's advert, and its step after `runs` runs.
async fn submit_step(
    env: &Env,
    db: &D1Database,
    overlay: &str,
    prefix: &str,
    txid: &str,
    runs: i64,
    ran: &mut Ran,
) -> Result<(), String> {
    let admission = match beef_of(&stored(db, prefix).await) {
        Some(beef) => {
            admit_uhrp_advert(env, overlay, &beef, txid, ADMISSION_DEADLINE_MS, true).await
        }
        None => Admission::Fault(NOT_KEPT.to_string()),
    };
    let step = renewal::after_submit(runs, &admission);
    let reason = match &admission {
        Admission::Fault(why) => Some(renewal::reason(why)),
        _ => None,
    };
    tally(ran, &step);
    admit_step(db, prefix, &step, reason.as_deref()).await
}

/// Write a pending row's step.
async fn admit_step(
    db: &D1Database,
    prefix: &str,
    step: &Step,
    reason: Option<&str>,
) -> Result<(), String> {
    match step {
        Step::Admitted => {
            exec(
                db,
                renewal::ADMISSION_SQL,
                &[prefix.into(), "admitted".into(), JsValue::NULL],
            )
            .await
        }
        Step::Refused(why) => {
            exec(
                db,
                renewal::ADMISSION_SQL,
                &[prefix.into(), "refused".into(), why.as_str().into()],
            )
            .await
        }
        Step::Counted(runs) | Step::Stopped(runs) => {
            let advert = if matches!(step, Step::Stopped(_)) {
                "stopped"
            } else {
                renewal::PENDING
            };
            exec(
                db,
                renewal::COUNTED_ADMIT_SQL,
                &[prefix.into(), num(Some(*runs)), advert.into(), text(reason)],
            )
            .await
        }
        Step::Served | Step::NotMade => Ok(()),
    }
}

/// An upload still owed its advert: its run counted, then its object's event
/// on the queue; or its stop.
async fn owed_step(
    env: &Env,
    db: &D1Database,
    now: i64,
    prefix: &str,
    step: &Step,
) -> Result<(), String> {
    let (runs, advert, queued_until) = match step {
        Step::Counted(runs) => (*runs, None, Some(now_secs() + renewal::OWED_WINDOW_SECONDS)),
        Step::Stopped(runs) => (*runs, Some("stopped"), None),
        _ => return Ok(()),
    };
    let counted = db
        .prepare(renewal::COUNTED_OWED_SQL)
        .bind(&[
            prefix.into(),
            num(Some(runs)),
            text(advert),
            num(queued_until),
            num(Some(now)),
        ])
        .map_err(|e| e.to_string())?
        .first::<Value>(None)
        .await
        .map_err(|e| e.to_string())?;
    // A delivery that came first has the row.
    if counted.is_none() {
        return Ok(());
    }
    let object_identifier = prefix.strip_prefix(&renewal::upload_prefix(""));
    if let (Some(object_identifier), Some(_)) = (object_identifier, queued_until) {
        env.queue(QUEUE_BINDING)
            .map_err(|e| e.to_string())?
            .send(QueueMessage::R2(upload_event(object_identifier)))
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The paid uploads whose file was not seen ([`renewal::UNSEEN_SQL`]), each
/// asked for once in this run.
async fn unseen(env: &Env, db: &D1Database, now: i64, ran: &mut Ran) {
    let rows = match db.prepare(renewal::UNSEEN_SQL).bind(&[num(Some(now))]) {
        Ok(statement) => statement.all().await,
        Err(e) => Err(e),
    };
    let rows: Vec<Value> = match rows.and_then(|r| r.results::<Value>()) {
        Ok(rows) => rows,
        Err(e) => {
            worker::console_error!("pass: the unseen uploads could not be read: {e}");
            return;
        }
    };
    for row in &rows {
        let Some(prefix) = row["prefix"].as_str() else {
            continue;
        };
        let runs = row["runs"].as_f64().unwrap_or(0.0) as i64;
        let paid_at = row["created_at"].as_f64().map_or(now, |at| at as i64);
        if let Err(e) = unseen_step(env, db, now, prefix, (paid_at, runs), ran).await {
            worker::console_error!("pass {prefix}: {e}");
        }
    }
}

/// One HEAD of an unseen upload's object, and its step
/// ([`renewal::after_ask`]): owed, its event goes on the queue.
async fn unseen_step(
    env: &Env,
    db: &D1Database,
    now: i64,
    prefix: &str,
    (paid_at, runs): (i64, i64),
    ran: &mut Ran,
) -> Result<(), String> {
    let Some(object_identifier) = prefix.strip_prefix(&renewal::upload_prefix("")) else {
        return Ok(());
    };
    let event = upload_event(object_identifier);
    let head = head_object(env, UHRP_BINDING, &event.object.key).await;
    let failure = head.as_ref().err().copied();
    let stored = head.map(|h| h.map(|h| h.uploaded)).map_err(|_| ());
    let (outcome, queued_until) = match renewal::after_ask(now, paid_at, runs, stored) {
        Unseen::Owed => (
            renewal::OWED,
            Some(now_secs() + renewal::OWED_WINDOW_SECONDS),
        ),
        Unseen::NoFile => (renewal::NO_FILE, None),
        again => {
            let (runs, advert) = match &again {
                Unseen::Failed(step) => {
                    tally(ran, step);
                    match step {
                        Step::Stopped(runs) => (*runs, Some("stopped")),
                        _ => (runs + 1, None),
                    }
                }
                _ => (runs, None),
            };
            let values = [
                prefix.into(),
                num(Some(runs)),
                text(advert),
                text(failure),
                num(Some(now)),
            ];
            ran.waiting += 1;
            return exec(db, renewal::UNSEEN_AGAIN_SQL, &values).await;
        }
    };
    let moved = db
        .prepare(renewal::SEEN_SQL)
        .bind(&[prefix.into(), outcome.into(), num(queued_until)])
        .map_err(|e| e.to_string())?
        .first::<Value>(None)
        .await
        .map_err(|e| e.to_string())?;
    // A delivery that came first has the row.
    if moved.is_none() {
        return Ok(());
    }
    if outcome == renewal::NO_FILE {
        ran.no_file += 1;
        return Ok(());
    }
    ran.seen += 1;
    env.queue(QUEUE_BINDING)
        .map_err(|e| e.to_string())?
        .send(QueueMessage::R2(event))
        .await
        .map_err(|e| e.to_string())
}

/// Write the step of a row that waited on the wallet's word. A take serves
/// the grant and puts its advert to the overlay as the route does.
async fn word_step(
    env: &Env,
    db: &D1Database,
    overlay: &str,
    prefix: &str,
    txid: &str,
    step: &Step,
    new_expiry: Option<i64>,
) -> Result<(), String> {
    match step {
        Step::Served => {
            let beef = beef_of(&stored(db, prefix).await);
            let admission = match &beef {
                Some(beef) => {
                    admit_uhrp_advert(env, overlay, beef, txid, ADMISSION_DEADLINE_MS, true).await
                }
                None => Admission::Fault(NOT_KEPT.to_string()),
            };
            let (advert, reason, queue) = advert_columns(&admission, beef.is_some());
            let queued_until = queue.then(|| now_secs() + renewal::QUEUE_WINDOW_SECONDS);
            exec(
                db,
                renewal::WORD_SQL,
                &[
                    prefix.into(),
                    "served".into(),
                    advert.into(),
                    text(reason.as_deref()),
                    num(queued_until),
                ],
            )
            .await?;
            exec(
                db,
                renewal::GRANT_SERVED_SQL,
                &[prefix.into(), num(new_expiry)],
            )
            .await?;
            if queue {
                enqueue(env, db, prefix).await;
            }
            Ok(())
        }
        Step::NotMade => {
            exec(
                db,
                renewal::WORD_SQL,
                &[
                    prefix.into(),
                    "not_made".into(),
                    JsValue::NULL,
                    JsValue::NULL,
                    JsValue::NULL,
                ],
            )
            .await
        }
        Step::Counted(runs) => {
            exec(
                db,
                renewal::COUNTED_WORD_SQL,
                &[prefix.into(), num(Some(*runs)), JsValue::NULL],
            )
            .await
        }
        Step::Stopped(runs) => {
            exec(
                db,
                renewal::COUNTED_WORD_SQL,
                &[prefix.into(), num(Some(*runs)), "stopped".into()],
            )
            .await
        }
        Step::Admitted | Step::Refused(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_pass_makes_no_transaction_and_touches_no_byte_of_a_stored_object() {
        let src = include_str!("pass.rs");
        let code = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        for never in [
            "create_action",
            "process_action",
            "sign_transaction",
            "internalize",
            ".bucket(",
            "Delay",
        ] {
            assert!(!code.contains(never), "{never}");
        }
        // The object store is asked one thing, a HEAD of an unseen upload.
        assert_eq!(code.matches("head_object(").count(), 1);
        // The wallet is asked one thing.
        assert_eq!(code.matches("wallet.find_proven_tx_reqs(").count(), 1);
        assert_eq!(code.matches("wallet.").count(), 1);
        // One statement reads the rows, and the loop takes at most the cap.
        assert_eq!(code.matches("renewal::WAITING_SQL").count(), 1);
        assert!(code.contains(".take(renewal::PASS_ROWS as usize)"));
    }

    #[test]
    fn a_large_advert_is_not_kept_and_its_fault_stops() {
        assert!(kept(Some(&[1u8, 2, 3][..])).is_some());
        let at = vec![0u8; BEEF_KEPT_MAX_BYTES];
        assert!(kept(Some(at.as_slice())).is_some());
        let over = vec![0u8; BEEF_KEPT_MAX_BYTES + 1];
        assert!(kept(Some(over.as_slice())).is_none());
        assert!(kept(None).is_none());
        let fault = Admission::Fault("503".into());
        assert_eq!(
            advert_columns(&fault, true),
            ("pending", Some("503".into()), true)
        );
        assert_eq!(
            advert_columns(&fault, false),
            ("stopped", Some(NOT_KEPT.to_string()), false)
        );
        assert_eq!(
            advert_columns(&Admission::Admitted, false),
            ("admitted", None, false)
        );
    }

    /// An advert the overlay admitted inside a request has its fan-out put
    /// on the queue; the queue's and the pass's own submits fan out after
    /// an admission, under the longer deadline.
    #[test]
    fn an_admission_in_a_request_leaves_its_fan_out_to_the_queue() {
        let src = include_str!("pass.rs");
        let code = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        let record = &code[code.find("async fn record_as(").unwrap()..];
        let record = &record[..record.find("\n}\n").unwrap()];
        assert!(record.contains("if fan_out {\n        enqueue_fan_out(env, prefix).await;"));
        let calls: Vec<&str> = code.split("admit_uhrp_advert(").skip(1).collect();
        assert_eq!(calls.len(), 3);
        for call in calls {
            let call = &call[..call.find(".await").unwrap()];
            assert!(call.contains("ADMISSION_DEADLINE_MS"), "{call}");
            assert!(call.contains("true") && !call.contains("false"), "{call}");
        }
        let fan_out = &code[code.find("pub async fn fan_out(").unwrap()..];
        let fan_out = &fan_out[..fan_out.find("\n}\n").unwrap()];
        assert!(fan_out
            .contains("fan_out_advert(&overlay_url_from_env(env), &beef, ADMISSION_DEADLINE_MS)"));
    }

    #[test]
    fn the_cron_runs_hourly() {
        let wrangler = include_str!("../wrangler.toml");
        let triggers = &wrangler[wrangler.find("[triggers]").unwrap()..];
        assert!(triggers.starts_with("[triggers]\ncrons = [\"0 * * * *\"]\n"));
        assert_eq!(wrangler.matches("crons").count(), 1);
    }
}
