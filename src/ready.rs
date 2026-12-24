//! What this Worker reads from its configuration, whole ([`SETTINGS`]): each
//! variable, secret and binding, which paid route needs it, and the shape its
//! value must have to be used. A paid route walks the table before its price
//! ([`check`]); when a row it needs is absent, or its value is not of a form
//! the code can use, it answers a free 503 (`lib.rs`, `not_ready`), and the
//! log names the row and what is wrong with it, never its value.
//!
//! That is what the check finds, and no more: a value that is well formed and
//! wrong (another account's host, a bucket's name mistyped) passes it. A host
//! proves its settings, before it opens and after any change of them, by one
//! paid upload, one fetch of the file by its public address and one paid
//! renewal (DEPLOYMENT.md, Step 8). Two rows are read before the check, by
//! the authentication of the request: `SERVER_PRIVATE_KEY` and
//! `AUTH_SESSIONS`. Without either there is no key to sign an answer with or
//! no session to sign it for, and the answer is an unsigned 500.
//!
//! A variable or a secret is read in one place ([`var`], [`secret`]), by the
//! check and by the code that uses it alike, exactly as it is set: nothing is
//! trimmed, so a value with a space around it is of another shape. (Two
//! readers take what the shape allows: an address's trailing slash is dropped
//! before a path is added, and spaces around the commas of
//! `ADMIN_IDENTITY_KEYS` are ignored.)
//!
//! The table is walked on every paid request; that is a look at the
//! environment, with no call. The `CLAIMS` tables and their columns are read
//! once in an isolate's life, in one statement that returns no row
//! ([`TABLES_SQL`]): once it has answered it is not asked again, and until
//! then every paid request asks it.

use std::cell::Cell;

use bsv_rs::primitives::ec::{PrivateKey, PublicKey};
use worker::Env;

use crate::claims::CLAIMS_BINDING;
use crate::overlay::DEFAULT_OVERLAY_URL;

/// A paid route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Upload,
    Renew,
}

/// What a row is in the deployment's configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Var,
    Secret,
    Kv,
    D1,
    Bucket,
    Queue,
    Service,
}

/// Which paid route needs a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Needed {
    Both,
    Upload,
    /// By `/upload`, which does without it when it is not set.
    UploadWhenSet,
    /// By both. It may be unset, or the tracked configuration's own, where
    /// the overlay is reached through its binding.
    BothOrOverlay,
    /// By neither.
    No,
}

/// What a value must be to be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// A binding of its kind.
    Bound,
    AnyText,
    PrivateKey,
    /// This many lowercase hex digits.
    Hex(usize),
    PublicKeys,
    /// The wallet storage server's address.
    WalletUrl,
    /// The address files are served under.
    PublicUrl,
    /// The overlay's address.
    OverlayUrl,
    /// The host of the bucket's S3 endpoint.
    S3Host,
    BucketName,
    Price,
    Minimum,
}

/// One row: something this Worker reads from its configuration.
struct Setting {
    name: &'static str,
    kind: Kind,
    needed: Needed,
    shape: Shape,
}

const fn row(name: &'static str, kind: Kind, needed: Needed, shape: Shape) -> Setting {
    Setting {
        name,
        kind,
        needed,
        shape,
    }
}

/// Everything any code of this Worker reads from its configuration: the
/// routes, the queue's consumer, the hourly pass, and the clients they call
/// with. A test reads the sources and fails when a name is read that is not
/// here, or one is here that nothing reads.
const SETTINGS: [Setting; 19] = [
    row("PUBLIC_URL_BASE", Kind::Var, Needed::Both, Shape::PublicUrl),
    row("PRICE_PER_GB_MO", Kind::Var, Needed::Both, Shape::Price),
    row(
        "WALLET_STORAGE_URL",
        Kind::Var,
        Needed::Both,
        Shape::WalletUrl,
    ),
    row(
        "OVERLAY_SUBMIT_URL",
        Kind::Var,
        Needed::BothOrOverlay,
        Shape::OverlayUrl,
    ),
    row(
        "R2_S3_ENDPOINT_HOST",
        Kind::Var,
        Needed::Upload,
        Shape::S3Host,
    ),
    row("R2_BUCKET", Kind::Var, Needed::Upload, Shape::BucketName),
    row(
        "MIN_HOSTING_MINUTES",
        Kind::Var,
        Needed::UploadWhenSet,
        Shape::Minimum,
    ),
    row("SERVICE_NAME", Kind::Var, Needed::No, Shape::AnyText),
    row(
        "SERVER_PRIVATE_KEY",
        Kind::Secret,
        Needed::Both,
        Shape::PrivateKey,
    ),
    row(
        "ADMIN_WALLET_PRIVATE_KEY",
        Kind::Secret,
        Needed::Both,
        Shape::PrivateKey,
    ),
    row(
        "R2_ACCESS_KEY_ID",
        Kind::Secret,
        Needed::Upload,
        Shape::Hex(32),
    ),
    row(
        "R2_SECRET_ACCESS_KEY",
        Kind::Secret,
        Needed::Upload,
        Shape::Hex(64),
    ),
    row(
        "ADMIN_IDENTITY_KEYS",
        Kind::Secret,
        Needed::No,
        Shape::PublicKeys,
    ),
    row("AUTH_SESSIONS", Kind::Kv, Needed::Both, Shape::Bound),
    row("CLAIMS", Kind::D1, Needed::Both, Shape::Bound),
    row("UHRP_FILES", Kind::Bucket, Needed::Both, Shape::Bound),
    row("POST_UPLOAD_QUEUE", Kind::Queue, Needed::Both, Shape::Bound),
    row(OVERLAY, Kind::Service, Needed::No, Shape::Bound),
    row("COMPOSER_DRAFTS", Kind::Kv, Needed::No, Shape::Bound),
];
const OVERLAY: &str = crate::overlay::OVERLAY_SERVICE_BINDING;

/// What the configuration holds under a row's name.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Held {
    Absent,
    /// Something, but not of the row's kind.
    OtherKind,
    Text(String),
    Bound,
}

/// The variable `name` as it is set; `None` when it is not set to a text.
#[must_use]
pub fn var(env: &Env, name: &str) -> Option<String> {
    env.var(name).ok().map(|v| v.to_string())
}

/// The secret `name` as it is set; `None` when it is not set.
#[must_use]
pub fn secret(env: &Env, name: &str) -> Option<String> {
    env.secret(name).ok().map(|v| v.to_string())
}

/// What `env` holds for `setting`, read as the code that uses it reads it.
fn held(env: &Env, setting: &Setting) -> Held {
    let name = setting.name;
    let found = match setting.kind {
        Kind::Var => var(env, name).map(Held::Text),
        Kind::Secret => secret(env, name).map(Held::Text),
        Kind::Kv => env.kv(name).ok().map(|_| Held::Bound),
        Kind::D1 => env.d1(name).ok().map(|_| Held::Bound),
        Kind::Bucket => env.bucket(name).ok().map(|_| Held::Bound),
        Kind::Queue => env.queue(name).ok().map(|_| Held::Bound),
        Kind::Service => env.service(name).ok().map(|_| Held::Bound),
    };
    found.unwrap_or_else(|| match js_sys::Reflect::get(env, &name.into()) {
        Ok(value) if !value.is_undefined() => Held::OtherKind,
        _ => Held::Absent,
    })
}

/// An address this Worker adds a path to: `https`, or `http` to this machine.
struct Address<'a> {
    host: &'a str,
    /// The parts of its path, none of them empty.
    path: Vec<&'a str>,
}

impl Address<'_> {
    /// `v` as an address, when it is written as one: the scheme, the host, a
    /// port and a path if there are any, and nothing else.
    fn read(v: &str) -> Option<Address<'_>> {
        let (rest, secure) = match v.strip_prefix("https://") {
            Some(rest) => (rest, true),
            None => (v.strip_prefix("http://")?, false),
        };
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !authority.ends_with(']') => (host, Some(port)),
            _ => (authority, None),
        };
        let local = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
        let path = match path {
            "" => Vec::new(),
            path => path.strip_suffix('/').unwrap_or(path).split('/').collect(),
        };
        let written = (local || (secure && is_name(host)))
            && port.is_none_or(is_port)
            && path.iter().all(|part| is_path_part(part));
        // The host is the one a request made of it goes to.
        let same = || worker::Url::parse(v).is_ok_and(|u| u.host_str() == Some(host));
        (written && same()).then_some(Address { host, path })
    }

    /// Whether the host is `name` or a name under it.
    fn is_under(&self, name: &str) -> bool {
        self.host
            .strip_suffix(name)
            .is_some_and(|before| before.is_empty() || before.ends_with('.'))
    }

    /// Whether the path's last part is one of `parts`, in any case.
    fn ends_in(&self, parts: &[&str]) -> bool {
        self.path
            .last()
            .is_some_and(|last| parts.iter().any(|part| last.eq_ignore_ascii_case(part)))
    }
}

/// Whether `v` is a host's full name: two labels or more, the last beginning
/// with a letter.
fn is_name(v: &str) -> bool {
    v.len() <= 253
        && v.split('.').all(is_label)
        && v.rsplit_once('.')
            .is_some_and(|(_, last)| last.starts_with(|c: char| c.is_ascii_lowercase()))
}

/// Whether `v` is 1 to 63 lowercase letters, digits and hyphens, with no
/// hyphen at either end.
fn is_label(v: &str) -> bool {
    (1..=63).contains(&v.len())
        && !v.starts_with('-')
        && !v.ends_with('-')
        && v.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// Whether `v` is a port as it is written: 1 to 65535, digits alone.
fn is_port(v: &str) -> bool {
    v.parse::<u16>()
        .is_ok_and(|port| port > 0 && port.to_string() == v)
}

/// Whether `v` is a part of a path that reads the same in every URL.
fn is_path_part(v: &str) -> bool {
    !matches!(v, "" | "." | "..")
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Whether `v` is the host of an account's S3 endpoint, with the bucket's
/// jurisdiction or without one
/// (<https://developers.cloudflare.com/r2/reference/data-location/>).
fn is_s3_host(v: &str) -> bool {
    v.strip_suffix(S3_ENDPOINTS)
        .and_then(|account| account.strip_suffix('.'))
        .is_some_and(|account| match account.split_once('.') {
            Some((account, jurisdiction)) => is_hex(account, 32) && is_label(jurisdiction),
            None => is_hex(account, 32),
        })
}

/// The name the S3 endpoints of every account are under.
const S3_ENDPOINTS: &str = "r2.cloudflarestorage.com";

/// The most `PRICE_PER_GB_MO` may be, in USD: at it the largest file for the
/// longest term is still priced at an amount of satoshis there is.
const HIGHEST_PRICE: f64 = 1000.0;

fn is_hex(v: &str, digits: usize) -> bool {
    v.len() == digits && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_number(v: &str, holds: impl Fn(f64) -> bool) -> bool {
    v.parse::<f64>().is_ok_and(|n| n.is_finite() && holds(n))
}

impl Shape {
    /// What the value must be, in words.
    fn words(self) -> String {
        match self {
            Shape::Bound => "bound".into(),
            Shape::AnyText => "any text".into(),
            Shape::PrivateKey => "a private key: 64 hex digits, a secp256k1 scalar".into(),
            Shape::Hex(digits) => format!("{digits} lowercase hex digits"),
            Shape::PublicKeys => {
                "public keys of 66 lowercase hex digits each, commas between them".into()
            }
            Shape::WalletUrl => {
                format!("{ADDRESS}; without the `/.well-known/auth` this Worker adds")
            }
            Shape::PublicUrl => format!(
                "{ADDRESS}; without the `/cdn` this Worker adds; an `r2.dev` one with no path, the bucket being served at its root; not the bucket's S3 endpoint, which serves no public read"
            ),
            Shape::OverlayUrl => format!(
                "{ADDRESS}; without the `/submit` or `/lookup` this Worker adds; not the tracked configuration's own host, unless `OVERLAY` is bound"
            ),
            Shape::S3Host => format!(
                "the bucket's S3 endpoint, the host's name alone: the account's id (32 lowercase hex digits), the bucket's jurisdiction if it has one (`.eu`), and `.{S3_ENDPOINTS}`; no scheme, port, slash or bucket's name"
            ),
            Shape::BucketName => {
                "a bucket's name: 3 to 63 lowercase letters, digits and hyphens, no hyphen at either end".into()
            }
            Shape::Price => format!("a number above 0, {HIGHEST_PRICE} at most"),
            Shape::Minimum => "a number, 0 or more".into(),
        }
    }

    fn holds(self, v: &str) -> bool {
        match self {
            Shape::Bound => false,
            Shape::AnyText => true,
            Shape::PrivateKey => v.len() == 64 && PrivateKey::from_hex(v).is_ok(),
            Shape::Hex(digits) => is_hex(v, digits),
            Shape::PublicKeys => {
                let mut keys = v.split(',').map(str::trim).filter(|key| !key.is_empty());
                let is_key = |key: &str| is_hex(key, 66) && PublicKey::from_hex(key).is_ok();
                keys.next().is_some_and(is_key) && keys.all(is_key)
            }
            Shape::WalletUrl => Address::read(v).is_some_and(|a| {
                !a.path
                    .iter()
                    .any(|part| part.eq_ignore_ascii_case(".well-known"))
            }),
            Shape::PublicUrl => Address::read(v).is_some_and(|a| {
                !a.ends_in(&["cdn"])
                    && (a.path.is_empty() || !a.is_under("r2.dev"))
                    && !a.is_under(S3_ENDPOINTS)
            }),
            Shape::OverlayUrl => {
                Address::read(v).is_some_and(|a| !a.ends_in(&["submit", "lookup"]))
            }
            Shape::S3Host => is_s3_host(v),
            Shape::BucketName => (3..=63).contains(&v.len()) && is_label(v),
            Shape::Price => is_number(v, |n| n > 0.0 && n <= HIGHEST_PRICE),
            Shape::Minimum => is_number(v, |n| n >= 0.0),
        }
    }

    /// What is wrong with a value that is set, without the value.
    fn fault(self, v: &str) -> Option<String> {
        if self == Shape::AnyText {
            None
        } else if v.trim().is_empty() {
            Some("is empty".into())
        } else if v.contains('<') {
            Some("still carries a placeholder of the tracked configuration".into())
        } else if self != Shape::PublicKeys && v.trim() != v {
            Some("has a space or a line's end around it".into())
        } else if self != Shape::PublicKeys
            && v.contains(|c: char| c.is_whitespace() || c.is_control())
        {
            Some("has a space in it".into())
        } else if !self.holds(v) {
            Some(format!("is not {}", self.words()))
        } else {
            None
        }
    }
}

/// The shape of an address this Worker calls or prints.
const ADDRESS: &str = "`https://` and a host's full name in lower case (this machine alone may be `http://localhost`), with a port or a path when it has one, the path's parts of letters, digits, `-`, `.`, `_` and `~` and none of them empty; no user, query or fragment";

impl Setting {
    /// What keeps `route` from being served with what is `held` under this
    /// row, when anything does.
    fn fault(&self, route: Route, overlay_bound: bool, held: &Held) -> Option<String> {
        let (needed, may_be_unset) = match self.needed {
            Needed::Both => (true, false),
            Needed::Upload => (route == Route::Upload, false),
            Needed::UploadWhenSet => (route == Route::Upload, true),
            Needed::BothOrOverlay => (true, overlay_bound),
            Needed::No => (false, true),
        };
        if !needed {
            return None;
        }
        match held {
            Held::Bound => None,
            Held::Absent if may_be_unset => None,
            Held::Absent => Some("is not set".into()),
            Held::OtherKind => Some("is set to something of another kind".into()),
            // An empty least term is one that is not set.
            Held::Text(v) if self.needed == Needed::UploadWhenSet && v.is_empty() => None,
            Held::Text(v) => self.shape.fault(v).or_else(|| {
                (self.shape == Shape::OverlayUrl
                    && !overlay_bound
                    && Address::read(v).map(|a| a.host)
                        == Address::read(DEFAULT_OVERLAY_URL).map(|a| a.host))
                .then(|| "is still the tracked configuration's".into())
            }),
        }
    }
}

/// The rows `route` cannot be served with, each named with what is wrong,
/// from what the configuration holds.
fn faults(route: Route, held: impl Fn(&Setting) -> Held) -> Vec<String> {
    let overlay_bound = SETTINGS
        .iter()
        .any(|s| s.name == OVERLAY && held(s) == Held::Bound);
    SETTINGS
        .iter()
        .filter_map(|s| {
            s.fault(route, overlay_bound, &held(s))
                .map(|fault| format!("{} {fault}", s.name))
        })
        .collect()
}

/// Every table and column of `CLAIMS` the paid routes, the queue's consumer
/// and the hourly pass name (`migrations/`), in one read of no row.
pub const TABLES_SQL: &str = "SELECT \
    EXISTS (SELECT nonce, agent, created_at, txid, released FROM payment_claims LIMIT 0) \
    + EXISTS (SELECT prefix, txid, route, identity_key, satoshis, paid_at, state, status, \
    object_identifier, uhrp_url, file_size, minutes, expiry_time, answered_at \
    FROM payment_grants LIMIT 0) \
    + EXISTS (SELECT prefix, payment_txid, renewing_txid, outcome, advert, runs, reason, \
    new_expiry_time, advert_beef, queued_until, queue_tries, created_at, updated_at \
    FROM renewals LIMIT 0) AS ready";

thread_local! {
    /// Whether this isolate has read [`TABLES_SQL`].
    static TABLES: Cell<bool> = const { Cell::new(false) };
}

/// Whether the deployment has what `route` needs, each in its shape. What it
/// lacks is logged.
pub async fn check(env: &Env, route: Route) -> bool {
    let faults = faults(route, |setting| held(env, setting));
    if !faults.is_empty() {
        worker::console_error!("{route:?}: not served: {}", faults.join("; "));
        return false;
    }
    let Ok(claims) = env.d1(CLAIMS_BINDING) else {
        return false;
    };
    if TABLES.get() {
        return true;
    }
    match claims
        .prepare(TABLES_SQL)
        .first::<serde_json::Value>(None)
        .await
    {
        Ok(_) => {
            TABLES.set(true);
            true
        }
        Err(e) => {
            worker::console_error!(
                "{route:?}: not served: the CLAIMS tables are not as migrations/ makes them: {e}"
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn text(v: &str) -> Held {
        Held::Text(v.to_string())
    }

    /// A deployment whose every row is right, the overlay bound or not.
    fn right(setting: &Setting, bound: bool) -> Held {
        match setting.name {
            "PUBLIC_URL_BASE" => text("https://files.example.com"),
            "PRICE_PER_GB_MO" => text("0.05"),
            "WALLET_STORAGE_URL" => text("https://wallet.example.com"),
            "OVERLAY_SUBMIT_URL" => text("https://overlay.example.com/"),
            "R2_S3_ENDPOINT_HOST" => {
                text(&format!("{}.eu.r2.cloudflarestorage.com", "0a".repeat(16)))
            }
            "R2_BUCKET" => text("uhrp-prod"),
            "MIN_HOSTING_MINUTES" => text("15"),
            "SERVICE_NAME" => text("a name"),
            "SERVER_PRIVATE_KEY" | "ADMIN_WALLET_PRIVATE_KEY" => text(&format!("{:064x}", 3)),
            "R2_ACCESS_KEY_ID" => text(&"0a".repeat(16)),
            "R2_SECRET_ACCESS_KEY" => text(&"0a".repeat(32)),
            "ADMIN_IDENTITY_KEYS" => {
                let key = PrivateKey::from_hex(&format!("{:064x}", 4)).unwrap();
                text(&format!("{0} , {0},", key.public_key().to_hex()))
            }
            OVERLAY if !bound => Held::Absent,
            _ => Held::Bound,
        }
    }

    /// The rows named when `name` holds `value` and the others are right.
    fn named(route: Route, bound: bool, name: &str, value: &Held) -> Vec<String> {
        faults(route, |s| {
            if s.name == name {
                value.clone()
            } else {
                right(s, bound)
            }
        })
    }

    #[test]
    fn a_deployment_whose_settings_are_right_lacks_nothing() {
        for bound in [true, false] {
            for route in [Route::Upload, Route::Renew] {
                assert_eq!(faults(route, |s| right(s, bound)), Vec::<String>::new());
            }
        }
        for s in &SETTINGS {
            if let Held::Text(v) = right(s, true) {
                assert!(s.shape.holds(&v), "{}", s.name);
            }
        }
    }

    /// Every row a route needs, absent, of another kind, empty, a
    /// placeholder, or with a space around it.
    #[test]
    fn each_row_a_route_needs_is_named_when_it_cannot_be_used() {
        for s in &SETTINGS {
            let needs = |route| match s.needed {
                Needed::Both | Needed::BothOrOverlay => true,
                Needed::Upload | Needed::UploadWhenSet => route == Route::Upload,
                Needed::No => false,
            };
            for route in [Route::Upload, Route::Renew] {
                for bound in [true, false] {
                    if s.name == OVERLAY {
                        continue;
                    }
                    let named = |value: &Held| {
                        let faults = named(route, bound, s.name, value);
                        assert!(faults.len() <= 1, "{faults:?}");
                        assert!(faults.iter().all(|f| f.starts_with(s.name)), "{faults:?}");
                        faults.len() == 1
                    };
                    let may_be_unset = s.needed == Needed::UploadWhenSet
                        || (s.needed == Needed::BothOrOverlay && bound);
                    assert_eq!(
                        named(&Held::Absent),
                        needs(route) && !may_be_unset,
                        "{}",
                        s.name
                    );
                    assert_eq!(named(&Held::OtherKind), needs(route), "{}", s.name);
                    let Held::Text(v) = right(s, bound) else {
                        continue;
                    };
                    for wrong in [
                        "  ".to_string(),
                        format!(" {v}"),
                        format!("{v} "),
                        format!("{v}\n"),
                        format!("{v}<your-own>"),
                    ] {
                        assert_eq!(named(&text(&wrong)), needs(route), "{} {wrong:?}", s.name);
                    }
                    let empty = needs(route) && s.needed != Needed::UploadWhenSet;
                    assert_eq!(named(&text("")), empty, "{}", s.name);
                }
            }
        }
    }

    /// Each row's own shape: what does not have it, and what does.
    #[test]
    fn a_value_of_another_shape_is_named_and_not_told() {
        let hex = |digit: &str, n: usize| digit.repeat(n);
        let rows: [(&str, Vec<String>, Vec<String>); 10] = [
            (
                "PUBLIC_URL_BASE",
                [
                    "files.example.com",
                    "not-a-url",
                    "http://files.example.com",
                    "ftp://files.example.com",
                    "https://",
                    "https:files.example.com",
                    "https://files.example.com/a b",
                    "https://files.example.com?v=1",
                    "https://files.example.com/#top",
                    "https://me:word@files.example.com",
                    "https://pub-0a1b.r2.dev/uhrp-prod",
                ]
                .map(String::from)
                .to_vec(),
                [
                    "https://files.example.com/",
                    "https://files.example.com/under/a/path",
                    "https://pub-0a1b.r2.dev",
                    "https://pub-0a1b.r2.dev/",
                    "http://127.0.0.1:8787",
                    "http://localhost:8787",
                ]
                .map(String::from)
                .to_vec(),
            ),
            (
                "WALLET_STORAGE_URL",
                [
                    "wallet",
                    "wallet.example.com",
                    "http://wallet.example.com",
                    "https://wallet .example.com",
                    "https://wallet.example.com?a",
                ]
                .map(String::from)
                .to_vec(),
                ["https://wallet.example.com/", "http://127.0.0.1:8787"]
                    .map(String::from)
                    .to_vec(),
            ),
            (
                "OVERLAY_SUBMIT_URL",
                [
                    "overlay.example.com",
                    "/submit",
                    "ftp://overlay.example.com",
                    "http://overlay.example.com",
                    "https://overlay.example.com/submit",
                    "https://overlay.example.com/submit/",
                ]
                .map(String::from)
                .to_vec(),
                vec!["https://overlay.example.com".into()],
            ),
            (
                "PRICE_PER_GB_MO",
                [
                    "five", "NaN", "inf", "0", "-0.05", "0,05", "$0.05", "1000.01", "1e308",
                ]
                .map(String::from)
                .to_vec(),
                ["0.001", "5", "5e-2", "1000"].map(String::from).to_vec(),
            ),
            (
                "MIN_HOSTING_MINUTES",
                ["soon", "NaN", "inf", "-15", "15 minutes"]
                    .map(String::from)
                    .to_vec(),
                ["0", "0.5", "15"].map(String::from).to_vec(),
            ),
            (
                "R2_S3_ENDPOINT_HOST",
                [
                    "https://ID.r2.cloudflarestorage.com",
                    "https://https://ID.r2.cloudflarestorage.com",
                    "ID.r2.cloudflarestorage.com/",
                    "ID.r2.cloudflarestorage.com/uhrp-prod",
                    "ID.r2 .cloudflarestorage.com",
                    "ID.r2.cloudflarestorage.com:443",
                    "ID.r2.cloudflarestorage.com.",
                    "ID..r2.cloudflarestorage.com",
                    "ID.-eu.r2.cloudflarestorage.com",
                    "ID.EU.r2.cloudflarestorage.com",
                    "ID.eu.west.r2.cloudflarestorage.com",
                    "ID.cloudflarestorage.com",
                    "ID",
                    "uhrp-prod.ID.r2.cloudflarestorage.com",
                    "0a1b.r2.cloudflarestorage.com",
                    "0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A.r2.cloudflarestorage.com",
                    ".r2.cloudflarestorage.com",
                    "r2.cloudflarestorage.com",
                    "files.example.com",
                    "pub-ID.r2.dev",
                    "1.2.3.4",
                ]
                .map(|v| v.replace("ID", &hex("0a", 16)))
                .to_vec(),
                ["", ".eu", ".fedramp", ".us"]
                    .map(|j| format!("{}{j}.r2.cloudflarestorage.com", hex("0a", 16)))
                    .to_vec(),
            ),
            (
                "R2_BUCKET",
                [
                    "uhrp/prod",
                    "/uhrp-prod",
                    "uhrp prod",
                    "Uhrp-Prod",
                    "uhrp_prod",
                    "-uhrp",
                    "up",
                ]
                .map(String::from)
                .to_vec(),
                vec!["abc".into(), hex("a", 63)],
            ),
            (
                "R2_ACCESS_KEY_ID",
                vec![
                    "a-key".into(),
                    hex("a", 31),
                    hex("a", 64),
                    hex("A", 32),
                    hex("g", 32),
                ],
                vec![hex("9", 32)],
            ),
            (
                "R2_SECRET_ACCESS_KEY",
                vec!["a-secret".into(), hex("a", 40), hex("a", 63), hex("A", 64)],
                vec![hex("9", 64)],
            ),
            (
                "ADMIN_WALLET_PRIVATE_KEY",
                vec![
                    "not hex".into(),
                    hex("1", 62),
                    hex("0", 64),
                    hex("f", 64),
                    hex("g", 64),
                ],
                vec![hex("1", 64), hex("A", 64)],
            ),
        ];
        let mut admitted = Vec::new();
        for (name, wrong, fine) in rows {
            let upload = [Route::Upload];
            let both = [Route::Upload, Route::Renew];
            let row = SETTINGS.iter().find(|s| s.name == name).unwrap();
            let routes = match row.needed {
                Needed::Both | Needed::BothOrOverlay => &both[..],
                _ => &upload[..],
            };
            for route in routes {
                for bound in [true, false] {
                    for v in &wrong {
                        let faults = named(*route, bound, name, &text(v));
                        if faults.is_empty() {
                            admitted.push(format!("{name} {v}"));
                        }
                        assert!(faults.len() <= 1, "{name} {v:?}: {faults:?}");
                        for fault in faults {
                            assert!(fault.starts_with(name), "{fault}");
                            // (One may be among the row's own words.)
                            let own = row.shape.words().contains(v);
                            assert!(own || !fault.contains(v), "{fault}");
                        }
                    }
                    for v in &fine {
                        let faults = named(*route, bound, name, &text(v));
                        assert_eq!(faults, Vec::<String>::new(), "{name} {v:?}");
                    }
                }
            }
        }
        admitted.dedup();
        assert!(admitted.is_empty(), "admitted:\n{}", admitted.join("\n"));
        // The tracked configuration's own overlay is never called: it does
        // where the overlay is bound.
        for own in [
            DEFAULT_OVERLAY_URL.to_string(),
            format!("{DEFAULT_OVERLAY_URL}/"),
        ] {
            let named = |bound| named(Route::Renew, bound, "OVERLAY_SUBMIT_URL", &text(&own)).len();
            assert_eq!([named(true), named(false)], [0, 1]);
        }
        let keys = |v: &str| Shape::PublicKeys.holds(v);
        assert!(!keys(",") && !keys(" , "));
        assert!(!keys("02ab") && !keys(&hex("0", 66)) && !keys("one two"));
    }

    /// The three rows an address is built from, and what this Worker adds to
    /// each.
    const ADDRESSES: [(&str, &[&str]); 3] = [
        ("PUBLIC_URL_BASE", &["/cdn/ID"]),
        ("WALLET_STORAGE_URL", &["/", "/.well-known/auth"]),
        ("OVERLAY_SUBMIT_URL", &["/submit", "/lookup"]),
    ];

    /// Every form an address row does not admit, on both routes, with the
    /// overlay bound and without it.
    #[test]
    fn a_value_no_address_can_be_built_from_is_named() {
        let long = format!("https://{}.example.com", "a".repeat(64));
        let longest = format!("https://{}com", "a.".repeat(126));
        let every = [
            // The scheme.
            "https://https://files.example.com",
            "https://https://pub-0a1b.r2.dev/x",
            "HTTPS://files.example.com",
            "Https://files.example.com",
            "http://files.example.com",
            "https:/files.example.com",
            "https:///files.example.com",
            "https:\\\\files.example.com",
            "//files.example.com",
            // The user.
            "https://@files.example.com",
            "https://:@files.example.com",
            "https://me@files.example.com",
            "https://me:word@files.example.com",
            // The host.
            "https://files",
            "https://uhrp-prod",
            "https://rust-overlay",
            "https://wallet-infra",
            "https://a.example.com,https://b.example.com",
            "https://a.example.com,b.example.com",
            "https://files..example.com",
            "https://.example.com",
            "https://files.example.com.",
            "https://files.example.com./a",
            "https://-files.example.com",
            "https://files-.example.com",
            "https://files_1.example.com",
            "https://Files.example.com",
            "https://fil\u{e9}s.example.com",
            "https://files%2eexample.com",
            "https://1.2.3.4",
            "https://[::2]",
            long.as_str(),
            longest.as_str(),
            // The port.
            "https://files.example.com:",
            "https://files.example.com:/a",
            "https://files.example.com:0",
            "https://files.example.com:+443",
            "https://files.example.com:0443",
            "https://files.example.com:65536",
            "https://files.example.com:https",
            "https://files.example.com:443:443",
            // The path.
            "https://files.example.com//",
            "https://files.example.com//a",
            "https://files.example.com/a//",
            "https://files.example.com/a//b",
            "https://files.example.com\\",
            "https://files.example.com/a\\b",
            "https://files.example.com/.",
            "https://files.example.com/a/../b",
            "https://files.example.com/%2e%2e/b",
            "https://files.example.com/a,b",
            // The query and the fragment.
            "https://files.example.com?",
            "https://files.example.com/?a=1",
            "https://files.example.com#",
            "https://files.example.com/#a",
        ];
        let id = "0a".repeat(16);
        let of_one = [
            ("PUBLIC_URL_BASE", "https://pub-ID.r2.dev/uhrp-prod"),
            ("PUBLIC_URL_BASE", "https://pub-ID.r2.dev./uhrp-prod"),
            ("PUBLIC_URL_BASE", "https://ID.r2.cloudflarestorage.com"),
            ("PUBLIC_URL_BASE", "https://ID.r2.cloudflarestorage.com/b"),
            ("PUBLIC_URL_BASE", "https://ID.eu.r2.cloudflarestorage.com"),
            ("PUBLIC_URL_BASE", "https://b.ID.r2.cloudflarestorage.com"),
            ("PUBLIC_URL_BASE", "https://files.example.com/cdn"),
            ("PUBLIC_URL_BASE", "https://files.example.com/cdn/"),
            ("PUBLIC_URL_BASE", "https://files.example.com/a/CDN"),
            (
                "WALLET_STORAGE_URL",
                "https://wallet.example.com/.well-known",
            ),
            (
                "WALLET_STORAGE_URL",
                "https://wallet.example.com/.well-known/auth",
            ),
            (
                "WALLET_STORAGE_URL",
                "https://wallet.example.com/.Well-Known/Auth/",
            ),
            ("OVERLAY_SUBMIT_URL", "https://overlay.example.com/submit"),
            ("OVERLAY_SUBMIT_URL", "https://overlay.example.com/submit/"),
            ("OVERLAY_SUBMIT_URL", "https://overlay.example.com/SUBMIT"),
            ("OVERLAY_SUBMIT_URL", "https://overlay.example.com/a/Submit"),
            ("OVERLAY_SUBMIT_URL", "https://overlay.example.com/lookup"),
        ]
        .map(|(row, v)| (row, v.replace("ID", &id)));
        let values = ADDRESSES
            .iter()
            .flat_map(|(row, _)| every.map(|v| (*row, v.to_string())))
            .chain(of_one);
        let mut admitted = Vec::new();
        for (row, v) in values {
            for route in [Route::Upload, Route::Renew] {
                for bound in [true, false] {
                    let faults = named(route, bound, row, &text(&v));
                    if faults.is_empty() {
                        admitted.push(format!("{row} {v}"));
                    }
                    assert!(faults.iter().all(|f| f.starts_with(row) && !f.contains(&v)));
                }
            }
        }
        // The tracked configuration's own overlay, in the forms its host has.
        for v in [
            DEFAULT_OVERLAY_URL.replace("your-worker", "YOUR-WORKER"),
            format!("{DEFAULT_OVERLAY_URL}/"),
            format!("{DEFAULT_OVERLAY_URL}:443"),
            format!("{DEFAULT_OVERLAY_URL}/a"),
        ] {
            if named(Route::Renew, false, "OVERLAY_SUBMIT_URL", &text(&v)).is_empty() {
                admitted.push(format!("OVERLAY_SUBMIT_URL, OVERLAY not bound, {v}"));
            }
        }
        admitted.dedup();
        assert!(admitted.is_empty(), "admitted:\n{}", admitted.join("\n"));
    }

    /// What the address rows admit, and the addresses this Worker builds from
    /// each: the value's own host and path, then what is added, once.
    #[test]
    fn every_address_built_from_an_admitted_value_is_the_one_meant() {
        let r2_dev = format!("https://pub-{}.r2.dev", "0a".repeat(16));
        let forms = [
            ("https://files.example.com", "files.example.com", ""),
            ("https://files.example.com/", "files.example.com", ""),
            ("https://example.com", "example.com", ""),
            ("https://a.b.c.example.com", "a.b.c.example.com", ""),
            (
                "https://xn--fils-dpa.example.com",
                "xn--fils-dpa.example.com",
                "",
            ),
            ("https://files.example.com:443", "files.example.com", ""),
            (
                "https://files.example.com:8443/",
                "files.example.com:8443",
                "",
            ),
            (
                "https://files.example.com:65535",
                "files.example.com:65535",
                "",
            ),
            ("https://files.example.com/a", "files.example.com", "/a"),
            ("https://files.example.com/a/", "files.example.com", "/a"),
            (
                "https://files.example.com/under/A/path_1",
                "files.example.com",
                "/under/A/path_1",
            ),
            ("http://localhost:8787", "localhost:8787", ""),
            ("http://127.0.0.1:8787/", "127.0.0.1:8787", ""),
            ("http://[::1]:8787", "[::1]:8787", ""),
            ("https://localhost", "localhost", ""),
        ];
        for (row, added) in ADDRESSES {
            let of_one = match row {
                "PUBLIC_URL_BASE" => vec![(r2_dev.as_str(), &r2_dev[8..], "")],
                _ => vec![],
            };
            for (v, host, path) in forms.into_iter().chain(of_one) {
                for bound in [true, false] {
                    let faults = named(Route::Upload, bound, row, &text(v));
                    assert_eq!(faults, Vec::<String>::new(), "{row} {v}");
                }
                for add in added {
                    let built = format!("{}{add}", v.trim_end_matches('/'));
                    let read = worker::Url::parse(&built).unwrap();
                    let scheme = v.split_once("://").unwrap().0;
                    assert_eq!(
                        read.as_str(),
                        format!("{scheme}://{host}{path}{add}"),
                        "{v}"
                    );
                }
            }
        }
    }

    /// The addresses above are built as the code builds them: each place that
    /// adds a path to one of the three.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn a_path_is_added_to_an_address_in_one_way() {
        let sources = sources();
        let places = |text: &str| -> Vec<&str> {
            let mut files: Vec<&str> = sources
                .iter()
                .filter(|(_, code)| code.contains(text))
                .map(|(file, _)| file.as_str())
                .collect();
            files.sort_unstable();
            files
        };
        let cdn = "format!(\"{}/cdn/{}\",public_url_base.trim_end_matches('/'),";
        assert_eq!(places(cdn), ["routes/advertise.rs", "routes/renew.rs"]);
        let manifest = "public_url_base:public_url_base.trim_end_matches('/')";
        assert_eq!(places(manifest), ["routes/manifest.rs"]);
        for add in ["submit", "lookup"] {
            let built = format!("format!(\"{{}}/{add}\",overlay_host.trim_end_matches('/'))");
            assert_eq!(places(&built), ["overlay/mod.rs"]);
        }
    }

    /// At the most `PRICE_PER_GB_MO` may be, the largest file for the longest
    /// term, at the fallback rate, is priced under all the satoshis there are.
    #[test]
    fn the_highest_price_is_an_amount_that_can_be_paid() {
        use crate::routes::quote::{
            compute_sat_price, FALLBACK_EXCHANGE_RATE_USD_PER_BSV, MAX_RETENTION_MINUTES,
        };
        use crate::routes::upload::MAX_UPLOAD_BYTES;
        let at = |price| {
            compute_sat_price(
                MAX_UPLOAD_BYTES,
                MAX_RETENTION_MINUTES,
                price,
                FALLBACK_EXCHANGE_RATE_USD_PER_BSV,
            )
        };
        assert!(at(1000.0) < 21_000_000 * 100_000_000);
        assert!(!Shape::Price.holds("1000.01"));
    }

    /// DEPLOYMENT.md's table of the settings is this one.
    #[test]
    fn the_operators_table_is_this_one() {
        let mut table =
            String::from("| name | kind | needed by | what it must be |\n|---|---|---|---|\n");
        for s in &SETTINGS {
            let kind = match s.kind {
                Kind::Var => "variable",
                Kind::Secret => "secret",
                Kind::Kv => "key-value namespace",
                Kind::D1 => "D1 database",
                Kind::Bucket => "R2 bucket",
                Kind::Queue => "queue",
                Kind::Service => "service",
            };
            let needed = match s.needed {
                Needed::Both => "`/upload`, `/renew`",
                Needed::Upload => "`/upload`",
                Needed::UploadWhenSet => "`/upload`, when it is set",
                Needed::BothOrOverlay => {
                    "`/upload`, `/renew`; where `OVERLAY` is bound, when it is set"
                }
                Needed::No => "neither",
            };
            let words = s.shape.words();
            table += &format!("| `{}` | {kind} | {needed} | {words} |\n", s.name);
        }
        let deployment = include_str!("../DEPLOYMENT.md");
        assert!(deployment.contains(&table), "DEPLOYMENT.md lacks:\n{table}");
    }

    /// This crate's sources, each without its comment lines, its test module
    /// and its white space.
    #[cfg(not(target_arch = "wasm32"))]
    fn sources() -> Vec<(String, String)> {
        let mut found = Vec::new();
        let mut folders = vec![std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let file = entry.unwrap().path();
                if file.is_dir() {
                    folders.push(file);
                } else if file.extension().is_some_and(|e| e == "rs") {
                    let source = std::fs::read_to_string(&file).unwrap();
                    let name = file.display().to_string();
                    let name = name.rsplit_once("/src/").unwrap().1.to_string();
                    found.push((name, squeezed(&source)));
                }
            }
        }
        found
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn squeezed(source: &str) -> String {
        let code = match source.split_once("\n#[cfg(test)]\nmod tests {") {
            Some((before, module)) => {
                let after = module.split_once("\n}\n").map_or("", |(_, after)| after);
                format!("{before}\n{after}")
            }
            None => source.to_string(),
        };
        code.lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .flat_map(str::chars)
            .filter(|c| !c.is_whitespace())
            .collect()
    }

    /// Every name `sources` ask the environment for, with its kind; an error
    /// for a read whose name or kind this cannot tell.
    ///
    /// The calls matched, each by its text: the one reading of a variable and
    /// of a secret (`ready::var(`, `ready::secret(`); `Env`'s own for each
    /// kind of binding (`.kv(`, `.d1(`, `.bucket(`, `.queue(`, `.service(`);
    /// and the two functions that take a bucket's binding as an argument
    /// (`head_object(`, `hash_r2_object(`). `Env`'s own `.var(` and
    /// `.secret(` are this module's alone, and what it offers for the kinds
    /// this Worker has none of is refused, as is a look at `Env` around it.
    #[cfg(not(target_arch = "wasm32"))]
    fn reads(sources: &[(String, String)]) -> Result<Vec<(Kind, String)>, String> {
        let constant = |name: &str| {
            sources.iter().find_map(|(_, code)| {
                let is = format!("const{name}:&str=\"");
                let from = code.find(&is)? + is.len();
                Some(code[from..].split('"').next()?.to_string())
            })
        };
        let mut found = Vec::new();
        for (file, code) in sources {
            for refused in [
                ".get_binding(",
                ".get_binding::<",
                ".object_var(",
                ".object_var::<",
                ".durable_object(",
                ".dynamic_dispatcher(",
                ".analytics_engine(",
                ".hyperdrive(",
                ".secret_store(",
                ".rate_limiter(",
                ".send_email(",
                ".assets(",
                ".ai(",
                "Env::",
                "Reflect::get(env,",
                "Reflect::get(&env,",
            ] {
                if code.contains(refused) && !(file == "ready.rs" && refused == "Reflect::get(env,")
                {
                    return Err(format!("{file}: {refused}"));
                }
            }
            for (call, kind) in [
                ("ready::var(", Kind::Var),
                ("ready::secret(", Kind::Secret),
                (".var(", Kind::Var),
                (".secret(", Kind::Secret),
                (".kv(", Kind::Kv),
                (".d1(", Kind::D1),
                (".bucket(", Kind::Bucket),
                (".queue(", Kind::Queue),
                (".service(", Kind::Service),
                ("head_object(", Kind::Bucket),
                ("hash_r2_object(", Kind::Bucket),
            ] {
                for (at, _) in code.match_indices(call) {
                    if code[..at].ends_with("fn") {
                        continue;
                    }
                    let mut arguments = code[at + call.len()..].split([',', ')']);
                    let mut argument = arguments.next().unwrap();
                    if !call.starts_with('.') {
                        argument = arguments.next().unwrap();
                    }
                    let name = match argument.strip_prefix('"') {
                        Some(literal) => literal.strip_suffix('"').map(str::to_string),
                        None => constant(argument.rsplit("::").next().unwrap()),
                    };
                    let of_all = file == "ready.rs" && argument == "name";
                    let raw = matches!(call, ".var(" | ".secret(");
                    let handed_on = argument == "binding"
                        && ["storage/head.rs", "queue/mod.rs"].contains(&file.as_str());
                    match name {
                        Some(name) if !raw => found.push((kind, name)),
                        None if of_all || (handed_on && call == ".bucket(") => {}
                        _ => return Err(format!("{file}: {call}{argument}")),
                    }
                }
            }
        }
        found.sort();
        found.dedup();
        Ok(found)
    }

    /// The table is whole: each name the sources read has its row, of its
    /// kind, and each row is read.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn the_table_holds_every_name_this_worker_reads_and_no_other() {
        let sources = sources();
        let mut rows: Vec<(Kind, String)> = SETTINGS
            .iter()
            .map(|s| (s.kind, s.name.to_string()))
            .collect();
        rows.sort();
        assert_eq!(reads(&sources), Ok(rows.clone()));
        // A read added anywhere, in any of the forms, is seen or refused.
        let with = |line: &str| {
            let mut sources = sources.clone();
            sources.push(("routes/new.rs".into(), squeezed(line)));
            reads(&sources)
        };
        for (line, kind) in [
            ("ready::var(env, \"NEW\")", Kind::Var),
            (
                "crate::ready::secret(\n    &env,\n    \"NEW\",\n)",
                Kind::Secret,
            ),
            (
                "const NEW_NAME: &str = \"NEW\";\nready::var(env, NEW_NAME)",
                Kind::Var,
            ),
            ("env\n    .kv(\"NEW\")", Kind::Kv),
            ("env.d1(\"NEW\")", Kind::D1),
            ("env.queue(\"NEW\")", Kind::Queue),
            ("env.service(\"NEW\")", Kind::Service),
            ("env.bucket(\"NEW\")", Kind::Bucket),
            ("head_object(env, \"NEW\", &key)", Kind::Bucket),
        ] {
            let found = with(line).unwrap();
            assert!(found.contains(&(kind, "NEW".into())), "{line}");
            assert_ne!(found, rows, "{line}");
        }
        for line in [
            "env.var(\"PUBLIC_URL_BASE\")",
            "env.secret(\"SERVER_PRIVATE_KEY\")",
            "ready::var(env, which)",
            "env.kv(binding)",
            "env.durable_object(\"NEW\")",
            "env.get_binding::<Fetcher>(\"NEW\")",
        ] {
            assert!(with(line).is_err(), "{line}");
        }
    }

    /// The columns read are the tables' own, every one.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn the_tables_are_read_whole() {
        use rusqlite::Connection;
        let claims = include_str!("../migrations/0001_payment_claims.sql");
        let renewals = include_str!("../migrations/0002_renewals.sql");
        let read = |db: &Connection| db.query_row(TABLES_SQL, [], |r| r.get::<_, i64>(0));
        let db = Connection::open_in_memory().unwrap();
        assert!(read(&db).is_err());
        db.execute_batch(claims).unwrap();
        assert!(read(&db).unwrap_err().to_string().contains("renewals"));
        db.execute_batch(renewals).unwrap();
        assert_eq!(read(&db).unwrap(), 0);
        for table in ["payment_claims", "payment_grants", "renewals"] {
            let mut columns = db
                .prepare("SELECT name FROM pragma_table_info(?1)")
                .unwrap();
            let columns: Vec<String> = columns
                .query_map([table], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(columns.len() >= 5);
            for column in columns {
                let without = Connection::open_in_memory().unwrap();
                without.execute_batch(claims).unwrap();
                without.execute_batch(renewals).unwrap();
                without
                    .execute_batch(&format!(
                        "DROP INDEX renewals_by_age; ALTER TABLE {table} RENAME COLUMN {column} TO gone"
                    ))
                    .unwrap();
                let error = read(&without).unwrap_err().to_string();
                assert!(error.contains(&column), "{table}.{column}: {error}");
            }
        }
    }

    /// Both paid routes read it before their price.
    #[test]
    fn it_is_read_before_the_price() {
        let lib = include_str!("lib.rs");
        for (route, check) in [
            ("/upload", "ready::check(&env, ready::Route::Upload).await"),
            ("/renew", "ready::check(&env, ready::Route::Renew).await"),
        ] {
            let from = format!("if method == Method::Post && path == \"{route}\" {{");
            let of = &lib[lib.find(&from).unwrap()..];
            let of = &of[..of.find("\n    }\n").unwrap()];
            let at = of.find(check).unwrap();
            assert!(at < of.find("compute_price_from_env(").unwrap(), "{route}");
            assert!(at < of.find("paid_route(").unwrap(), "{route}");
            if let Some(prepare) = of.find("renew::prepare(") {
                assert!(at < prepare);
            }
        }
    }
}
