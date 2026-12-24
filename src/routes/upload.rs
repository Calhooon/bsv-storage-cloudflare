//! POST /upload — see PROTOCOL.md §2. BRC-31 auth + BRC-29 payment required.
//!
//! Port of `src/routes/upload.ts` + `src/utils/getUploadURL.ts`. Validation
//! order, error codes, error strings, and response field order are all copied
//! verbatim from the TS source so the parity harness against
//! nanostore.babbage.systems stays green.
//!
//! **One deliberate hardening deviation** (the-composer #43): the presigned
//! PUT additionally signs `content-length = fileSize`, so R2 rejects any
//! upload whose size differs from what was quoted and paid. The TS reference
//! binds nothing about size (see [`required_put_headers`]). It signs
//! `if-none-match: *` too, so R2 stores one file under an upload URL and
//! answers a second PUT 412. `requiredHeaders` in the response gains a
//! `content-length` and an `if-none-match` entry accordingly (the parity
//! fixture treats the map as `$VOLATILE:string_map$`, so the parity contract
//! is unaffected).
//!
//! **Payment ordering**: BRC-29 payment verification runs in `lib.rs` BEFORE
//! this handler. By the time we're here, the client has paid (or this is a
//! zero-price free pass, which lib.rs produces for malformed bodies — matching
//! the TS payment middleware's `if (!fileSize || !retentionPeriod) return 0`
//! short-circuit in `src/index.ts:105–114`).
//!
//! A body [`pricing_inputs`] does not price (a size that is not a whole
//! number, a retention under `MIN_HOSTING_MINUTES` or over
//! [`MAX_RETENTION_MINUTES`], a size over [`MAX_UPLOAD_BYTES`]) and an object
//! identifier that could not be drawn ([`new_object_identifier`]) are priced
//! at 0 by `lib.rs`, a free pass, and the handler answers each with its 400 or
//! 500. What the route needs from the deployment is checked before the price
//! ([`crate::ready`]).

use crate::error::{
    ERR_INTERNAL_UPLOAD, ERR_INVALID_RETENTION_PERIOD, ERR_INVALID_SIZE, ERR_MISSING_IDENTITY_KEY,
    ERR_NO_RETENTION_PERIOD,
};
use crate::ready;
use crate::routes::quote::MAX_RETENTION_MINUTES;
use crate::storage::presign::{format_amz_date, presign_put, PresignParams};
use crate::types::{ErrorBody, UploadRequest, UploadResponse};
use bsv_rs::primitives::encoding::to_base58;
use getrandom::getrandom;
use serde_json::{json, Value};
use worker::Env;

/// The largest file one PUT stores: R2's single-part limit, 5 MiB less than
/// 5 GiB (<https://developers.cloudflare.com/r2/platform/limits/>). `/quote`
/// answers the same bound.
pub(crate) const MAX_UPLOAD_BYTES: f64 = 5_363_466_240.0;

/// The refusal of a larger file, on `/quote` and `/upload`.
pub(crate) fn too_large() -> String {
    format!("Max supported file size is {MAX_UPLOAD_BYTES} bytes.")
}

/// GCS presigned URL validity in TS (`getUploadURL.ts:59`: `Date.now() + 604000 * 1000`).
/// Preserved verbatim — note this is 604000 seconds, NOT the full 604800 (7d) S3 max.
pub(crate) const UPLOAD_URL_EXPIRES_SECONDS: u64 = 604_000;

/// Custom-time buffer past expiry, `getUploadURL.ts:52`. `pub(crate)`: the
/// queue consumer's dup-advert guard tolerates it when comparing on-chain
/// expiries against custom-time.
pub(crate) const CUSTOM_TIME_BUFFER_SECONDS: u64 = 300;

/// Handle `POST /upload`.
///
/// `amount` is pre-computed by `lib.rs` (via the payment middleware's price
/// calculation) and passed in so the handler returns the exact satoshi figure
/// the client paid. Recomputing here would risk a drift vs. the middleware if
/// the WhatsOnChain rate shifts between calls.
///
/// With the answer, what it grants when it is a success: the object
/// identifier, the size and the minutes signed into the presigned PUT, and
/// the expiry the advert carries (the PUT's expiry and the custom-time
/// buffer).
///
/// `object_identifier` is the identifier `lib.rs` drew before the price
/// ([`new_object_identifier`]); `None` when it could not be drawn.
pub async fn handle_granting(
    body: &[u8],
    identity_key: &str,
    amount: u64,
    object_identifier: Option<String>,
    env: &Env,
) -> ((Value, u16), Option<crate::claims::Granted>) {
    let answer = |a: (Value, u16)| (a, None);
    // TS: `if (!req.auth.identityKey)` — middleware guarantees identity_key is
    // set for authenticated routes; defensive check preserved for parity.
    if identity_key.is_empty() {
        return answer(error(
            ERR_MISSING_IDENTITY_KEY,
            "Missing authfetch identityKey.",
            400,
        ));
    }

    let req: UploadRequest = serde_json::from_slice(body).unwrap_or(UploadRequest {
        file_size: None,
        retention_period: None,
    });

    // ── Validation (order matches TS upload.ts:40–69 exactly) ───────────────

    // TS: `if (!fileSize || !Number.isInteger(fileSize) || fileSize <= 0)`
    // — a single branch with a single error code. `!fileSize` covers both
    // missing and 0; `Number.isInteger` rejects fractional; `<= 0` rejects
    // negatives. One error code: `ERR_INVALID_SIZE`.
    let file_size = match req.file_size {
        Some(v) if v.is_finite() && v > 0.0 && v.fract() == 0.0 => v,
        _ => {
            return answer(error(
                ERR_INVALID_SIZE,
                "The file size must be a positive integer.",
                400,
            ));
        }
    };

    // TS: `if (!retentionPeriod)` — missing or 0.
    let retention_period = match req.retention_period {
        Some(v) if v.is_finite() && v != 0.0 => v,
        _ => {
            return answer(error(
                ERR_NO_RETENTION_PERIOD,
                "You must specify the number of minutes to host the file.",
                400,
            ));
        }
    };

    let min_hosting_minutes = min_hosting_minutes(env);

    if retention_period < min_hosting_minutes {
        return answer(error(
            ERR_INVALID_RETENTION_PERIOD,
            format!("The retention period must be >= {min_hosting_minutes} minutes"),
            400,
        ));
    }

    // The longest term `/quote` prices.
    if retention_period > MAX_RETENTION_MINUTES {
        return answer(error(
            ERR_INVALID_RETENTION_PERIOD,
            format!("The retention period must be <= {MAX_RETENTION_MINUTES} minutes"),
            400,
        ));
    }

    // The largest file one PUT stores.
    if file_size > MAX_UPLOAD_BYTES {
        return answer(error(ERR_INVALID_SIZE, too_large(), 400));
    }

    // ── Generate object identifier + expiry ──────────────────────────────────

    // Drawn before the price (`new_object_identifier`).
    let Some(object_identifier) = object_identifier else {
        return answer(internal_error());
    };

    // TS: `(retentionPeriod * 60) + Math.round(Date.now() / 1000)`.
    //
    // JS `Date.now()` returns ms; `/ 1000` then `Math.round` matches what
    // `js_sys::Date::now()` gives us (an `f64` of ms since epoch).
    let now_seconds = (js_sys::Date::now() / 1000.0).round();
    let expiry_time = (retention_period * 60.0 + now_seconds) as u64;

    // ── Generate presigned URL ───────────────────────────────────────────────

    // `file_size` is a validated positive integer of at most ten digits, so the cast is
    // lossless. Signing it into the PUT binds the paid-for size (#43).
    let (upload_url, required_headers) = match build_presigned_upload(
        env,
        &object_identifier,
        identity_key,
        expiry_time,
        file_size as u64,
    ) {
        Ok(pair) => pair,
        Err(_) => return answer(internal_error()),
    };

    // ── Success response (field order: status, uploadURL, requiredHeaders,
    // amount, description — matches TS upload.ts:83–89 exactly) ─────────────

    let granted = crate::claims::Granted {
        object_identifier: Some(object_identifier),
        file_size: Some(file_size as u64),
        minutes: Some(retention_period),
        // The expiry the advert carries: the queue advertises the object's
        // custom-time, the PUT's expiry and its buffer.
        expiry_time: Some(expiry_time + CUSTOM_TIME_BUFFER_SECONDS),
        ..Default::default()
    };
    (
        (
            json!(UploadResponse {
                status: "success",
                upload_url,
                required_headers,
                amount,
                description: "File can now be uploaded.",
            }),
            200,
        ),
        Some(granted),
    )
}

fn error(code: &'static str, description: impl Into<String>, status: u16) -> (Value, u16) {
    (json!(ErrorBody::new(code, description.into())), status)
}

/// A new object identifier, drawn before the price so that a failure to
/// draw one is answered on a free pass. TS:
/// `Utils.toBase58(Array.from(crypto.randomBytes(16)))`.
#[must_use]
pub fn new_object_identifier() -> Option<String> {
    let mut obj_bytes = [0u8; 16];
    getrandom(&mut obj_bytes).ok()?;
    Some(to_base58(&obj_bytes))
}

/// `MIN_HOSTING_MINUTES`, read as TS reads it: `Number(MIN_HOSTING_MINUTES) || 0`.
#[must_use]
pub fn min_hosting_minutes(env: &Env) -> f64 {
    ready::var(env, "MIN_HOSTING_MINUTES")
        .unwrap_or_default()
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .unwrap_or(0.0)
}

/// The R2 settings of the presigned PUT: the access key id, its secret,
/// the S3-API host, and the bucket.
fn r2_settings(env: &Env) -> Option<(String, String, String, String)> {
    // R2 credentials — set via `wrangler secret put`.
    let access_key_id = ready::secret(env, "R2_ACCESS_KEY_ID")?;
    let secret_access_key = ready::secret(env, "R2_SECRET_ACCESS_KEY")?;
    // R2 S3-API endpoint host: `<account_id>.r2.cloudflarestorage.com`. Stored
    // as a Worker var so we don't bake the account id into code.
    let r2_host = ready::var(env, "R2_S3_ENDPOINT_HOST")?;
    let bucket = ready::var(env, "R2_BUCKET")?;
    Some((access_key_id, secret_access_key, r2_host, bucket))
}

fn internal_error() -> (Value, u16) {
    error(
        ERR_INTERNAL_UPLOAD,
        "An internal error occurred while handling upload.",
        500,
    )
}

/// Headers that are part of the presigned-PUT signature and MUST therefore
/// be echoed (or, for `content-length`, matched) by the client's PUT.
///
/// The two `x-amz-meta-*` headers mirror the TS reference's GCS extension
/// headers (`getUploadURL.ts:59–66`). `content-length` is signed beside
/// them (the-composer #43): the PUT is signed for the size paid for, and R2
/// takes a PUT of exactly that `Content-Length` — SigV4 verifies every header listed in
/// `X-Amz-SignedHeaders` against the actual request (AWS SigV4 query-auth
/// spec; Cloudflare's R2 presigned-URL docs document exactly this pattern
/// for constraining upload size). HTTP clients set `Content-Length` from
/// the real body, so an honest upload of exactly `fileSize` bytes needs no
/// extra work, while a mismatched body fails at R2 with 403 — before any
/// storage or advertisement cost exists.
///
/// `if-none-match: *` is R2's create-only condition on `PutObject`
/// (<https://developers.cloudflare.com/r2/api/s3/conditional-operations/>):
/// the PUT stores the file when none is there, and is answered 412 otherwise.
/// Signed, it cannot be left out.
///
/// Pure so the binding is unit-testable.
fn required_put_headers(
    identity_key: &str,
    custom_time: &str,
    file_size: u64,
) -> Vec<(String, String)> {
    vec![
        (
            "x-amz-meta-uploaderidentitykey".to_string(),
            identity_key.to_string(),
        ),
        (
            "x-amz-meta-custom-time".to_string(),
            custom_time.to_string(),
        ),
        ("content-length".to_string(), file_size.to_string()),
        ("if-none-match".to_string(), "*".to_string()),
    ]
}

/// Assemble R2 SigV4 params from env vars + call [`presign_put`]. Returns
/// `(uploadURL, requiredHeaders)` on success.
fn build_presigned_upload(
    env: &Env,
    object_identifier: &str,
    identity_key: &str,
    expiry_time: u64,
    file_size: u64,
) -> Result<(String, serde_json::Map<String, Value>), ()> {
    let (access_key_id, secret_access_key, r2_host, bucket) = r2_settings(env).ok_or(())?;

    let key = format!("cdn/{object_identifier}");

    // Custom time = (expiry + 300s buffer), ISO-8601 with ms = .000Z, matching
    // JS `new Date(ms).toISOString()` output for TS parity.
    let custom_time = iso8601_millis((expiry_time + CUSTOM_TIME_BUFFER_SECONDS) * 1000);

    // Headers that are part of the signature and must be echoed by the PUT.
    // Backend-mapped from TS GCS names:
    //   x-goog-meta-uploaderidentitykey → x-amz-meta-uploaderidentitykey
    //   x-goog-custom-time              → x-amz-meta-custom-time
    // plus the size-binding `content-length` and the create-only
    // `if-none-match` (see `required_put_headers`).
    // See PROTOCOL.md §C and the ambiguity note in `storage/mod.rs`.
    let signed_headers = required_put_headers(identity_key, &custom_time, file_size);

    let now_secs = (js_sys::Date::now() / 1000.0) as u64;
    let (amz_date, date_stamp) = format_amz_date(now_secs);

    let upload_url = presign_put(&PresignParams {
        access_key_id: &access_key_id,
        secret_access_key: &secret_access_key,
        host: &r2_host,
        bucket: &bucket,
        key: &key,
        expires_in_seconds: UPLOAD_URL_EXPIRES_SECONDS,
        amz_date: &amz_date,
        date_stamp: &date_stamp,
        signed_headers: &signed_headers,
    });

    // Use serde_json::Map to preserve insertion order for the JSON output.
    // `content-length` rides along in `requiredHeaders` so non-browser
    // clients know the PUT must carry exactly the paid-for byte count;
    // browsers ignore it as a forbidden header name and set the real
    // Content-Length from the body, which is what the signature checks.
    let mut required_headers = serde_json::Map::new();
    for (k, v) in signed_headers {
        required_headers.insert(k, Value::String(v));
    }

    Ok((upload_url, required_headers))
}

/// Format Unix-epoch **milliseconds** as ISO-8601 with `.NNNZ` suffix, matching
/// JS `new Date(ms).toISOString()` output: the shape of the `custom-time`
/// the presigner stamps at upload time.
pub(crate) fn iso8601_millis(ms: u64) -> String {
    let secs = ms / 1000;
    let milli = (ms % 1000) as u32;
    let (amz, _) = format_amz_date(secs);
    // `amz` is "YYYYMMDDTHHMMSSZ"; rebuild as "YYYY-MM-DDTHH:MM:SS.mmmZ".
    // Positions: 0..4 yyyy, 4..6 mm, 6..8 dd, 9..11 HH, 11..13 MM, 13..15 SS.
    format!(
        "{y}-{mo}-{da}T{h}:{m}:{s}.{ms:03}Z",
        y = &amz[0..4],
        mo = &amz[4..6],
        da = &amz[6..8],
        h = &amz[9..11],
        m = &amz[11..13],
        s = &amz[13..15],
        ms = milli,
    )
}

/// Pure, synchronous pricing helper used by **both** the payment middleware
/// (in `lib.rs`) and the `/upload` handler. Extracted here so there's one
/// source of truth for "does this body parse into a price-able request?".
///
/// Returns `None` if the body is missing, malformed, or doesn't contain
/// positive `fileSize` + `retentionPeriod` fields — matching the TS payment
/// middleware's `if (!fileSize || !retentionPeriod) return 0` short-circuit.
/// Caller turns `None` into a price of 0 (a free pass for the payment
/// middleware; the handler's own validation then produces the 400 response).
pub fn parse_pricing_inputs(body: &[u8]) -> Option<(f64, f64)> {
    let req: UploadRequest = serde_json::from_slice(body).ok()?;
    let fs = req.file_size?;
    let rp = req.retention_period?;
    if !fs.is_finite() || fs <= 0.0 || !rp.is_finite() || rp <= 0.0 {
        return None;
    }
    Some((fs, rp))
}

/// The pricing inputs of a body the handler serves: [`parse_pricing_inputs`],
/// and the handler's checks that need nothing but the body and
/// `MIN_HOSTING_MINUTES` (`min_hosting_minutes`): a size that is a whole
/// number, a retention from the minimum to [`MAX_RETENTION_MINUTES`], a size
/// not over [`MAX_UPLOAD_BYTES`]. `None` = price 0, a free pass, and the handler's
/// own 400.
#[must_use]
pub fn pricing_inputs(body: &[u8], min_hosting_minutes: f64) -> Option<(f64, f64)> {
    let (fs, rp) = parse_pricing_inputs(body)?;
    if fs.fract() != 0.0
        || rp < min_hosting_minutes
        || rp > MAX_RETENTION_MINUTES
        || fs > MAX_UPLOAD_BYTES
    {
        return None;
    }
    Some((fs, rp))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A term over the longest `/quote` prices is not priced: its expiry is
    /// always one the object's custom time can carry.
    #[test]
    fn a_term_over_the_longest_quoted_is_a_free_400() {
        let body = |minutes: f64| {
            serde_json::to_vec(&json!({ "fileSize": 1, "retentionPeriod": minutes })).unwrap()
        };
        let most = MAX_RETENTION_MINUTES;
        assert!(pricing_inputs(&body(most), 15.0).is_some());
        for over in [most + 1.0, 4_300_000_000.0, 1e300] {
            assert_eq!(pricing_inputs(&body(over), 15.0), None, "{over}");
        }
    }

    #[test]
    fn parse_pricing_inputs_happy_path() {
        let body = br#"{"fileSize":1000000,"retentionPeriod":1440}"#;
        assert_eq!(parse_pricing_inputs(body), Some((1_000_000.0, 1440.0)));
    }

    #[test]
    fn parse_pricing_inputs_missing_fields_returns_none() {
        assert_eq!(parse_pricing_inputs(br#"{}"#), None);
        assert_eq!(
            parse_pricing_inputs(br#"{"fileSize":100}"#),
            None,
            "missing retentionPeriod"
        );
        assert_eq!(
            parse_pricing_inputs(br#"{"retentionPeriod":100}"#),
            None,
            "missing fileSize"
        );
    }

    #[test]
    fn parse_pricing_inputs_zero_returns_none() {
        // JS: !0 is truthy → `if (!fileSize || !retentionPeriod) return 0`.
        assert_eq!(
            parse_pricing_inputs(br#"{"fileSize":0,"retentionPeriod":1}"#),
            None
        );
        assert_eq!(
            parse_pricing_inputs(br#"{"fileSize":1,"retentionPeriod":0}"#),
            None
        );
    }

    #[test]
    fn parse_pricing_inputs_negative_returns_none() {
        assert_eq!(
            parse_pricing_inputs(br#"{"fileSize":-1,"retentionPeriod":1}"#),
            None
        );
    }

    #[test]
    fn parse_pricing_inputs_invalid_json_returns_none() {
        assert_eq!(parse_pricing_inputs(b"not json"), None);
        assert_eq!(parse_pricing_inputs(b""), None);
    }

    // ── #43: the presigned PUT binds the paid-for object size ────────────

    #[test]
    fn required_put_headers_bind_the_exact_content_length() {
        let headers = required_put_headers("02abc", "2025-05-10T12:00:00.000Z", 1_048_576);
        assert_eq!(headers.len(), 4);
        assert_eq!(headers[3], ("if-none-match".to_string(), "*".to_string()));
        assert_eq!(
            headers[0],
            (
                "x-amz-meta-uploaderidentitykey".to_string(),
                "02abc".to_string()
            )
        );
        assert_eq!(
            headers[1],
            (
                "x-amz-meta-custom-time".to_string(),
                "2025-05-10T12:00:00.000Z".to_string()
            )
        );
        assert_eq!(
            headers[2],
            ("content-length".to_string(), "1048576".to_string())
        );
    }

    #[test]
    fn required_put_headers_one_byte_quote_binds_one_byte() {
        // A quote of one byte signs a content length of one byte.
        let headers = required_put_headers("02abc", "t", 1);
        assert!(headers.contains(&("content-length".to_string(), "1".to_string())));
    }

    #[test]
    fn iso8601_millis_matches_js_output() {
        // JS: `new Date(1746880496123).toISOString()` === "2025-05-10T12:34:56.123Z"
        assert_eq!(
            iso8601_millis(1_746_880_496_123),
            "2025-05-10T12:34:56.123Z"
        );
    }

    #[test]
    fn iso8601_millis_zero_padded_ms() {
        assert_eq!(
            iso8601_millis(1_746_880_496_007),
            "2025-05-10T12:34:56.007Z"
        );
        assert_eq!(
            iso8601_millis(1_746_880_496_000),
            "2025-05-10T12:34:56.000Z"
        );
    }

    // ── /upload's checks are free ───────────────────────────────────────

    #[test]
    fn a_body_the_upload_refuses_is_not_priced() {
        // A size that is not a whole number, a retention under the minimum,
        // a size over R2's single-part limit: no price (a free pass, and the
        // handler's 400).
        assert_eq!(
            pricing_inputs(br#"{"fileSize":1.5,"retentionPeriod":1440}"#, 0.0),
            None
        );
        assert_eq!(
            pricing_inputs(br#"{"fileSize":100,"retentionPeriod":59}"#, 60.0),
            None
        );
        assert_eq!(
            pricing_inputs(br#"{"fileSize":5363466241,"retentionPeriod":1440}"#, 0.0),
            None
        );
        // At the bounds, and within them: priced.
        assert_eq!(
            pricing_inputs(br#"{"fileSize":5363466240,"retentionPeriod":60}"#, 60.0),
            Some((5_363_466_240.0, 60.0))
        );
        assert_eq!(
            pricing_inputs(br#"{"fileSize":100,"retentionPeriod":1440}"#, 0.0),
            Some((100.0, 1440.0))
        );
        // These bodies are not priced either.
        for body in [
            &br#"{}"#[..],
            br#"{"fileSize":0,"retentionPeriod":1}"#,
            br#"{"fileSize":1,"retentionPeriod":0}"#,
            b"not json",
        ] {
            assert_eq!(pricing_inputs(body, 0.0), None);
        }
    }

    /// The object's identifier is drawn before the price; the handler answers
    /// a failure on a free pass.
    #[test]
    fn the_identifier_comes_before_the_price() {
        let lib = include_str!("../lib.rs");
        let route = &lib[lib
            .find("if method == Method::Post && path == \"/upload\" {")
            .unwrap()..];
        let route = &route[..route.find("\n    }\n").unwrap()];
        let drawn = route
            .find("routes::upload::new_object_identifier()")
            .unwrap();
        let priced = route.find("compute_price_from_env(").unwrap();
        assert!(drawn < priced, "{route}");
        assert!(route.contains("routes::upload::pricing_inputs("));
        assert!(route.contains("PaidRoute::Upload(object_identifier)"));
        let src = include_str!("upload.rs");
        let code = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        let handler = &code[code.find("pub async fn handle_granting(").unwrap()..];
        let handler = &handler[..handler.find("\n}\n").unwrap()];
        assert!(handler.contains("let Some(object_identifier) = object_identifier else {"));
        let presign = &code[code.find("fn build_presigned_upload(").unwrap()..];
        assert!(presign[..presign.find("\n}\n").unwrap()].contains("r2_settings(env).ok_or(())?"));
    }
}
