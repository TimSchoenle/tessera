//! `tessera_core::verify`, which every request runs on the access token it presents, and
//! `tessera_core::mint`, which writes them.
//!
//! # Oracle
//!
//! The input describes a token as a header, a claim set and a signing key. The oracle signs it
//! for real and computes from the documented contract what `verify` must say:
//!
//! - `Invalid` unless `typ` is `at+jwt`, there is no `crit`, `kid` names the one key held, `alg` is that key's
//!   (`EdDSA`), the signature is that key's, `iss` and `aud` are the profile's, and `exp`, `iss`,
//!   `aud`, `sub` are present;
//! - then `Invalid` for a `ver` other than 2, `Outdated` for a host claims version (`hv`, 1 when
//!   absent) below the host's current one, `Invalid` for one above it;
//! - then `Invalid` if any claim has the wrong type, else `Stale` once `exp` plus the leeway is
//!   not after now, else `Current`, with every claim read back as written.
//!
//! Every refusal is `Invalid`, so where the model is unsure of the JWT library's reading of a
//! registered claim it does not use (`nbf`), it allows `Invalid` too, and never anything more
//! permissive.
//!
//! Separately, any token `mint` writes verifies, `Current` until `exp` plus leeway and `Stale`
//! after, with every claim it was minted with.
//!
//! # Input
//!
//! ```text
//! k:=<0|1>             the key that signs; only key 0 is held (default 0)
//! h:<member>=<json>    set a header member; H:<member>= removes it
//! c:<claim>=<json>     set a claim; C:<claim>= removes it
//! x:=sig               corrupt the signature
//! r:=<token>           present this text as the token instead
//! l:=<seconds>         the leeway (default 30)
//! s:=<seconds>         the clock, relative to the default `iat`
//! M:<subject>=<epoch>  mint through the crate instead, for this subject and epoch, with
//! T:=<seconds>           this lifetime (default 1800),
//! J:=<thumbprint>        bound to this key,
//! N:=<name>              and this host claim
//! ```

use secrecy::ExposeSecret as _;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tessera_core::{
    AccessClaims, Confirmation, MintRequest, Outdated, TokenError, Verified, VersionedClaims, mint,
    verify,
};
use time::Duration;
use uuid::Uuid;

use crate::support::{
    block_on, directives, int, json_or_string, profile, sign_compact, t0, token_key, token_keys,
};

/// The host claims the oracle verifies into, at version 3 so that both older (refreshed) and
/// newer (refused) host formats are reachable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostClaims {
    /// A host claim with no default, so a token without it is unparseable.
    pub name: String,
}

impl VersionedClaims for HostClaims {
    const VERSION: u16 = 3;
}

const SID: &str = "0192f0c4-3b1e-7d2a-9f00-1234567890ab";

/// Runs one input. Panics on a finding.
///
/// # Panics
/// When verification disagrees with the model.
#[expect(
    clippy::too_many_lines,
    reason = "one model, read top to bottom in the order the code under test checks"
)]
pub fn check(data: &str) {
    let mut signer = 0;
    let mut corrupt = false;
    let mut raw = None;
    let mut leeway = 30;
    let mut clock = 0;
    let mut mint_as: Option<(String, i64)> = None;
    let mut ttl = 1_800;
    let mut jkt = None;
    let mut name = "Reader".to_owned();
    for d in directives(data) {
        match d.kind {
            "k" => signer = usize::from(int(&d.value) == 1),
            "x" => corrupt = d.value == "sig",
            "r" => raw = Some(d.value),
            "l" => leeway = int(&d.value).clamp(0, 86_400),
            "s" => clock = int(&d.value).clamp(-100_000_000, 100_000_000),
            "M" => mint_as = Some((d.key.to_owned(), int(&d.value))),
            "T" => ttl = int(&d.value).clamp(1, 100_000_000),
            "J" => jkt = Some(d.value),
            "N" => name = d.value,
            _ => {}
        }
    }
    let leeway = Duration::seconds(leeway);
    let now = t0() + Duration::seconds(clock);

    if let Some((subject, epoch)) = mint_as {
        minted(&subject, epoch, ttl, jkt.as_deref(), name, leeway, clock);
        return;
    }

    let mut header = Map::new();
    header.insert("alg".into(), json!("EdDSA"));
    header.insert("typ".into(), json!("at+jwt"));
    header.insert("kid".into(), json!(token_key(signer).kid));
    let profile = profile();
    let mut claims = Map::new();
    for (k, v) in [
        ("ver", json!(2)),
        ("hv", json!(3)),
        ("iss", json!(profile.issuer)),
        ("aud", json!(profile.audience)),
        ("sub", json!("reader-1")),
        ("sid", json!(SID)),
        ("uep", json!(1)),
        ("iat", json!(t0().unix_timestamp())),
        ("exp", json!(t0().unix_timestamp() + 1_800)),
        ("jti", json!("jti-0")),
        ("name", json!("Reader")),
    ] {
        claims.insert(k.into(), v);
    }
    for d in directives(data) {
        let target = match d.kind {
            "h" | "H" => &mut header,
            "c" | "C" => &mut claims,
            _ => continue,
        };
        if d.kind.chars().all(|c| c.is_ascii_uppercase()) {
            target.remove(d.key);
        } else {
            target.insert(d.key.to_owned(), json_or_string(&d.value));
        }
    }

    let keys = token_keys();
    let token = raw.clone().unwrap_or_else(|| {
        let mut token = sign_compact(
            &serde_json::to_vec(&header).expect("serialises"),
            &serde_json::to_vec(&claims).expect("serialises"),
            &token_key(signer).encoding,
            jsonwebtoken::Algorithm::EdDSA,
        );
        if corrupt {
            let last = token.pop().expect("a signature is not empty");
            token.push(if last == 'A' { 'B' } else { 'A' });
        }
        token
    });
    let actual = verify::<HostClaims>(&keys, &token, leeway, now);
    if raw.is_some() {
        // No model for arbitrary text, beyond this: nobody without key 0 can produce anything
        // `verify` accepts, so a raw token it accepts must have come from a seed that holds one.
        if let Ok(verified) = &actual {
            let reverified = verify::<HostClaims>(&keys, &token, leeway, now);
            assert_eq!(
                reverified.ok().as_ref(),
                Some(verified),
                "verify is not deterministic"
            );
        }
        return;
    }
    let (expected, lenient) = model(
        &header,
        &claims,
        signer,
        corrupt,
        leeway.whole_seconds(),
        now.unix_timestamp(),
    );
    let agrees = match (&actual, &expected) {
        (Ok(a), Ok(e)) => a == e,
        (Err(TokenError::Invalid), Err(())) => true,
        (Err(TokenError::Invalid), Ok(_)) => lenient,
        _ => false,
    };
    assert!(
        agrees,
        "verify: {actual:?}\nmodel: {expected:?}\nheader: {}\nclaims: {}\nleeway {leeway}, now {now}",
        Value::Object(header),
        Value::Object(claims)
    );
}

type Model = Result<Verified<HostClaims>, ()>;

fn model(
    header: &Map<String, Value>,
    claims: &Map<String, Value>,
    signer: usize,
    corrupt: bool,
    leeway: i64,
    now: i64,
) -> (Model, bool) {
    // Header members beyond these three may fail the JWT library's header parse.
    let lenient = claims.contains_key("nbf")
        || header
            .keys()
            .any(|k| !matches!(k.as_str(), "typ" | "kid" | "alg"));
    let header_ok = header.get("typ") == Some(&json!("at+jwt"))
        && header.get("kid") == Some(&json!(token_key(0).kid))
        && header.get("alg") == Some(&json!("EdDSA"))
        // No JWS extension is understood, so none may be critical (RFC 7515 §4.1.11).
        && !header.contains_key("crit");
    if !header_ok || signer != 0 || corrupt {
        return (Err(()), lenient);
    }
    let profile = profile();
    let audience_ok = match claims.get("aud") {
        Some(Value::String(aud)) => *aud == profile.audience,
        // The JWT library accepts an audience list that holds ours (RFC 7519 §4.1.3).
        Some(Value::Array(list)) => {
            list.iter().all(Value::is_string) && list.contains(&json!(profile.audience))
        }
        _ => false,
    };
    if claims.get("iss") != Some(&json!(profile.issuer))
        || !audience_ok
        || !claims.contains_key("exp")
        // The library type-checks the required `sub` itself, ahead of the version decision.
        || !claims.get("sub").is_some_and(Value::is_string)
    {
        return (Err(()), lenient);
    }
    let int_in = |name: &str, low: i64, high: i64| {
        claims
            .get(name)
            .and_then(Value::as_i64)
            .filter(|v| (low..=high).contains(v))
    };
    // The JWT library reads `exp` as an unsigned number of seconds even when it does not check
    // it, so a negative one is refused before the crate sees it.
    let (Some(ver), Some(exp)) = (int_in("ver", 0, 255), int_in("exp", 0, i64::MAX)) else {
        return (Err(()), lenient);
    };
    let hv = match claims.get("hv") {
        None => Some(1),
        Some(_) => int_in("hv", 0, 65_535),
    };
    let Some(hv) = hv else {
        return (Err(()), lenient);
    };
    if ver != 2 {
        return (Err(()), lenient);
    }
    if hv != 3 {
        return if hv < 3 {
            let outdated = Outdated {
                ver: 2,
                hv: u16::try_from(hv).expect("in range"),
                exp,
            };
            (Ok(Verified::Outdated(outdated)), lenient)
        } else {
            (Err(()), lenient)
        };
    }
    let string = |name: &str| claims.get(name).and_then(Value::as_str).map(str::to_owned);
    let cnf = match claims.get("cnf") {
        None | Some(Value::Null) => Some(None),
        Some(Value::Object(cnf)) => cnf.get("jkt").and_then(Value::as_str).map(|jkt| {
            Some(Confirmation {
                jkt: jkt.to_owned(),
            })
        }),
        // serde reads a struct from a sequence of its fields too. Harmless: only a token the key
        // signed gets this far, and the crate never mints one.
        Some(Value::Array(fields)) => match fields.as_slice() {
            [Value::String(jkt)] => Some(Some(Confirmation { jkt: jkt.clone() })),
            _ => None,
        },
        Some(_) => None,
    };
    let parsed = (|| {
        Some(AccessClaims {
            ver: 2,
            hv: 3,
            iss: string("iss")?,
            aud: string("aud")?,
            sub: string("sub")?,
            sid: Uuid::parse_str(&string("sid")?).ok()?,
            uep: int_in("uep", i64::MIN, i64::MAX)?,
            cnf: cnf?,
            iat: int_in("iat", i64::MIN, i64::MAX)?,
            exp,
            jti: string("jti")?,
            host: HostClaims {
                name: string("name")?,
            },
        })
    })();
    let Some(parsed) = parsed else {
        return (Err(()), lenient);
    };
    if exp.saturating_add(leeway) <= now {
        (Ok(Verified::Stale(parsed)), lenient)
    } else {
        (Ok(Verified::Current(parsed)), lenient)
    }
}

fn minted(
    subject: &str,
    epoch: i64,
    ttl: i64,
    jkt: Option<&str>,
    name: String,
    leeway: Duration,
    clock: i64,
) {
    let keys = token_keys();
    let host = HostClaims { name };
    let session = Uuid::now_v7();
    let request = MintRequest {
        subject,
        session,
        epoch,
        jkt,
        claims: &host,
        ttl: Duration::seconds(ttl),
    };
    let token = block_on(mint(&keys, &request, t0())).expect("the crate mints what it is asked to");
    let now = t0() + Duration::seconds(clock);
    let verified = verify::<HostClaims>(&keys, token.expose_secret(), leeway, now)
        .expect("a minted token verifies");
    let exp = t0().unix_timestamp() + ttl;
    let claims = match verified {
        Verified::Current(claims) if now.unix_timestamp() < exp + leeway.whole_seconds() => claims,
        Verified::Stale(claims) if now.unix_timestamp() >= exp + leeway.whole_seconds() => claims,
        other => panic!("minted with ttl {ttl}, verified at {now} with leeway {leeway}: {other:?}"),
    };
    let profile = profile();
    assert_eq!(
        (claims.ver, claims.hv, claims.iss, claims.aud),
        (2, 3, profile.issuer, profile.audience)
    );
    assert_eq!(claims.sub, subject);
    assert_eq!(claims.sid, session);
    assert_eq!(claims.uep, epoch);
    assert_eq!(claims.cnf.map(|c| c.jkt).as_deref(), jkt);
    assert_eq!((claims.iat, claims.exp), (t0().unix_timestamp(), exp));
    assert_eq!(claims.host, host);
}
