//! `tessera_core::dpop::verify_proof` and `verify_proof_once`, on proofs built from scratch.
//!
//! They decide whether a `DPoP` proof (RFC 9449) binds a request to the key a token or session
//! is bound to. The proof is client input from end to end.
//!
//! # Oracle
//!
//! The input describes a proof as a header, a claim set and a signing key, and the request it is
//! presented with. The oracle signs it for real (so a header or claim set the crate's own client
//! would never produce still carries a valid signature) and computes, from the RFC and the
//! crate's documented check order, which refusal it must get, or that it must verify:
//!
//! 1. shape, `typ` and no `crit` (`Malformed`), then `alg`: `ES256` or `EdDSA` (`Algorithm`),
//!    then the embedded key as sent, of the type `alg` names (`Key`): P-256 for `ES256`, Ed25519
//!    for `EdDSA`;
//! 2. the signature, under the embedded key (`Signature`), then well-typed claims (`Malformed`);
//! 3. `htm` (`Method`), `htu` against the configured origin (`Target`), the nonce (`UseNonce`),
//!    `iat` within the window (`Clock`), `ath` (`TokenBinding`), the bound key (`KeyBinding`);
//! 4. then replay: a proof that verified once is `Replayed` the second time, on both paths.
//!
//! Registered JWT claims a proof does not use (`aud`, `exp`, `nbf`, `iss`, `sub`) are ignored
//! when well-typed; an ill-typed one may be refused as `Malformed`.
//! Where the input steps outside what the model claims to know (header or JWK members beyond the
//! ones RFC 9449 names), the JWT library may also
//! refuse it as `Malformed` or `Signature`; it may never accept what the model refuses. A
//! `UseNonce` refusal must come with a retry nonce that the same proof key can use.
//!
//! # Input
//!
//! ```text
//! k:=<0|1|2>          the key that signs (default 0); 0 and 1 are P-256, 2 is Ed25519
//! j:=<0|1|2>          the key whose public JWK the header embeds (default: the signer)
//! m:=<method>         the request method (default GET)
//! p:=<path>           the request path (default /v1/me)
//! o:=<origin>         the configured origin (default https://reader.example)
//! t:=<token>          the access token presented with the proof (default: none)
//! b:=<0|1|2|text>     the thumbprint the token is bound to: a key's, or literal text
//! s:=<seconds>        the server clock, relative to the proof's `iat` (default 0)
//! n:=<fresh|prev|stale|next|foreign|none|text>   the nonce the proof carries (default fresh)
//! h:<member>=<json>   set a header member; H:<member>= removes it
//! w:<member>=<json>   set a member of the embedded JWK; W:<member>= removes it
//! c:<claim>=<json>    set a claim; C:<claim>= removes it
//! x:=sig              corrupt the signature; x:=dot appends a fourth segment
//! r:=<proof>          present this text as the proof instead
//! ```
//!
//! A `<json>` that is not JSON is taken as a string. The header's `alg` defaults to the embedded
//! key's algorithm; the proof is always signed with the signer's.

use secrecy::SecretSlice;
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use tessera_core::NonceKeys;
use tessera_core::dpop::{
    DpopConfig, DpopError, JtiWheel, Nonces, ProofCheck, VerifiedProof, verify_proof,
    verify_proof_once,
};
use tessera_memory::{MemoryReplayGuard, MemoryStore};
use time::{Duration, OffsetDateTime};
use url::Url;

use crate::support::{b64, block_on, directives, int, json_or_string, proof_key, sign_compact, t0};

const ORIGIN: &str = "https://reader.example";
const BUCKET: i64 = 120;
const IAT_WINDOW: i64 = 300;

fn config(origin: Url) -> DpopConfig {
    DpopConfig {
        origin,
        iat_window: Duration::seconds(IAT_WINDOW),
        nonces: Nonces::new(
            Duration::seconds(BUCKET),
            NonceKeys::new(
                SecretSlice::from(b"tessera-fuzz nonce key, 32 bytes".to_vec()),
                None,
            )
            .expect("a 32-byte key"),
        ),
    }
}

/// What the request side of the input says.
struct Request {
    signer: usize,
    embedded: usize,
    method: String,
    path: String,
    origin: String,
    token: Option<String>,
    bound: Option<String>,
    clock: i64,
    nonce: String,
    corrupt: Option<String>,
    raw: Option<String>,
}

impl Request {
    fn parse(data: &str) -> Self {
        let mut request = Self {
            signer: 0,
            embedded: usize::MAX,
            method: "GET".to_owned(),
            path: "/v1/me".to_owned(),
            origin: ORIGIN.to_owned(),
            token: None,
            bound: None,
            clock: 0,
            nonce: "fresh".to_owned(),
            corrupt: None,
            raw: None,
        };
        for d in directives(data) {
            let value = d.value;
            match d.kind {
                "k" => request.signer = key_index(&value),
                "j" => request.embedded = key_index(&value),
                "m" => request.method = value,
                "p" => request.path = value,
                "o" => request.origin = value,
                "t" => request.token = Some(value),
                "b" => {
                    request.bound = Some(match value.as_str() {
                        "0" | "1" | "2" => proof_key(key_index(&value)).jkt.clone(),
                        _ => value,
                    });
                }
                "s" => request.clock = int(&value).clamp(-1_000_000, 1_000_000),
                "n" => request.nonce = value,
                "x" => request.corrupt = Some(value),
                "r" => request.raw = Some(value),
                _ => {}
            }
        }
        if request.embedded == usize::MAX {
            request.embedded = request.signer;
        }
        request
    }
}

/// Key 1 or 2 by number; anything else is key 0.
fn key_index(value: &str) -> usize {
    match int(value) {
        1 => 1,
        2 => 2,
        _ => 0,
    }
}

/// Which refusals the model allows: exactly one, or that one and the library's own.
#[derive(Debug)]
struct Expected {
    outcome: Result<(), DpopError>,
    /// The library may refuse with `Malformed` or `Signature` instead.
    lenient: bool,
    /// The crate may also refuse the key (`Key`): an Ed25519 point the model cannot judge, which
    /// may be of small order.
    key_too: bool,
}

/// Runs one input. Panics on a finding.
///
/// # Panics
/// When verification disagrees with the model.
#[expect(
    clippy::too_many_lines,
    reason = "one model, read top to bottom in the order the code under test checks"
)]
pub fn check(data: &str) {
    let request = Request::parse(data);
    let Ok(origin) = Url::parse(&request.origin) else {
        return;
    };
    let config = config(origin);
    let now = t0() + Duration::seconds(request.clock);
    let embedded = proof_key(request.embedded);

    let nonce = match request.nonce.as_str() {
        "fresh" => Some(config.nonces.issue(&embedded.jkt, now)),
        "prev" => Some(
            config
                .nonces
                .issue(&embedded.jkt, now - Duration::seconds(BUCKET)),
        ),
        "stale" => Some(
            config
                .nonces
                .issue(&embedded.jkt, now - Duration::seconds(2 * BUCKET)),
        ),
        "next" => Some(
            config
                .nonces
                .issue(&embedded.jkt, now + Duration::seconds(BUCKET)),
        ),
        "foreign" => Some(
            config
                .nonces
                .issue(&proof_key(request.embedded + 1).jkt, now),
        ),
        "none" => None,
        other => Some(other.to_owned()),
    };
    let mut header = Map::new();
    header.insert("typ".into(), json!("dpop+jwt"));
    header.insert("alg".into(), json!(alg_name(embedded.algorithm)));
    let mut jwk = embedded
        .jwk
        .as_object()
        .cloned()
        .expect("a JWK is an object");
    let mut claims = Map::new();
    claims.insert("jti".into(), json!("jti-0"));
    claims.insert("htm".into(), json!(request.method));
    claims.insert(
        "htu".into(),
        json!(format!(
            "{}{}",
            request.origin.trim_end_matches('/'),
            request.path
        )),
    );
    claims.insert("iat".into(), json!(t0().unix_timestamp()));
    if let Some(nonce) = &nonce {
        claims.insert("nonce".into(), json!(nonce));
    }
    if let Some(token) = &request.token {
        claims.insert("ath".into(), json!(ath(token)));
    }
    for d in directives(data) {
        let target = match d.kind {
            "h" | "H" => &mut header,
            "w" | "W" => &mut jwk,
            "c" | "C" => &mut claims,
            _ => continue,
        };
        if d.kind.chars().all(|c| c.is_ascii_uppercase()) {
            target.remove(d.key);
        } else {
            target.insert(d.key.to_owned(), json_or_string(&d.value));
        }
    }
    if !header.contains_key("jwk") {
        header.insert("jwk".into(), Value::Object(jwk.clone()));
    }
    // A `h:jwk=` line replaces the embedded key outright; the `w:` lines edit the default one.
    let header = Value::Object(header);
    let claims = Value::Object(claims);

    let proof = request.raw.clone().unwrap_or_else(|| {
        let mut proof = sign_compact(
            &serde_json::to_vec(&header).expect("serialises"),
            &serde_json::to_vec(&claims).expect("serialises"),
            &proof_key(request.signer).encoding,
            proof_key(request.signer).algorithm,
        );
        match request.corrupt.as_deref() {
            Some("sig") => {
                // A character well inside the signature, so the segment stays canonical
                // base64 and only the signature check can catch it.
                let at = proof.len() - 10;
                let flipped = if proof.as_bytes()[at] == b'A' {
                    "B"
                } else {
                    "A"
                };
                proof.replace_range(at..=at, flipped);
            }
            Some("dot") => proof.push_str(".x"),
            _ => {}
        }
        proof
    });

    let check = ProofCheck {
        method: &request.method,
        path: &request.path,
        access_token: request.token.as_deref(),
        bound_jkt: request.bound.as_deref(),
    };
    let wheel = JtiWheel::new(64);
    let first = verify_proof(&proof, &check, &config, &wheel, now);
    let guard = MemoryReplayGuard::new(MemoryStore::new());
    let once = block_on(verify_proof_once(&proof, &check, &config, &guard, now)).map_err(|error| {
        match error {
            tessera_core::dpop::ClaimError::Proof(error) => error,
            tessera_core::dpop::ClaimError::Unavailable(error) => {
                panic!("the in-memory guard failed: {error}")
            }
        }
    });
    assert_eq!(
        first, once,
        "the instance-local and the shared path disagree on {proof:?}"
    );

    if let Err(error) = &first {
        retry_nonce(&config, *error, &proof, now);
    }
    if let Ok(verified) = &first {
        assert_eq!(
            verify_proof(&proof, &check, &config, &wheel, now),
            Err(DpopError::Replayed),
            "a proof verified twice on one wheel"
        );
        let again = block_on(verify_proof_once(&proof, &check, &config, &guard, now));
        assert!(
            matches!(
                again,
                Err(tessera_core::dpop::ClaimError::Proof(DpopError::Replayed))
            ),
            "a proof claimed twice in one guard: {again:?}"
        );
        assert!(
            request.raw.is_some() || verified.jkt == embedded.jkt,
            "verified under {}, embedded {}",
            verified.jkt,
            embedded.jkt
        );
    }
    if request.raw.is_some() {
        return;
    }

    let expected = model(&request, &config, &header, &claims, now);
    let agrees = match (&first, &expected.outcome) {
        (Ok(VerifiedProof { jti, .. }), Ok(())) => claims["jti"].as_str() == Some(jti.as_str()),
        (Err(actual), Err(model)) => {
            actual == model
                || (expected.lenient
                    && matches!(actual, DpopError::Malformed | DpopError::Signature))
                || (expected.key_too && *actual == DpopError::Key)
        }
        (Err(actual), Ok(())) => {
            expected.lenient && matches!(actual, DpopError::Malformed | DpopError::Signature)
        }
        (Ok(_), Err(_)) => false,
    };
    assert!(
        agrees,
        "verify_proof: {first:?}, model: {expected:?}\nheader: {header}\nclaims: {claims}\n\
         method {:?}, path {:?}, origin {:?}, token {:?}, bound {:?}, now {now}",
        request.method, request.path, request.origin, request.token, request.bound
    );
}

fn alg_name(algorithm: jsonwebtoken::Algorithm) -> &'static str {
    match algorithm {
        jsonwebtoken::Algorithm::EdDSA => "EdDSA",
        _ => "ES256",
    }
}

fn ath(token: &str) -> String {
    b64(&Sha256::digest(token.as_bytes()))
}

/// A refusal asking for a nonce carries one for the proof's key, and that nonce is current.
fn retry_nonce(config: &DpopConfig, error: DpopError, proof: &str, now: OffsetDateTime) {
    let nonce = config.retry_nonce(error, Some(proof), now);
    if error != DpopError::UseNonce {
        assert_eq!(nonce, None, "a {error:?} refusal carries a nonce");
        return;
    }
    if let Some(nonce) = nonce {
        let jkt = tessera_core::dpop::proof_key_thumbprint(proof).expect("a nonce needs a key");
        assert_eq!(
            nonce,
            config.nonces.issue(&jkt, now),
            "the retry nonce is the current one"
        );
    }
}

fn canonical_coordinate(value: Option<&Value>) -> bool {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    value.and_then(Value::as_str).is_some_and(|text| {
        engine
            .decode(text)
            .is_ok_and(|bytes| bytes.len() == 32 && engine.encode(&bytes) == text)
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "one model, read top to bottom in the order the code under test checks"
)]
fn model(
    request: &Request,
    config: &DpopConfig,
    header: &Value,
    claims: &Value,
    now: OffsetDateTime,
) -> Expected {
    let header = header.as_object().expect("built as an object");
    let claims_map = claims.as_object().expect("built as an object");
    // Members the model knows the meaning of; anything else is the JWT library's business.
    // A registered claim of the wrong JSON type may be refused by the library's own claim
    // parsing; one of the right type is ignored.
    let ill_typed_registered = claims_map.iter().any(|(name, value)| match name.as_str() {
        "exp" | "nbf" => !value.is_number(),
        "iss" | "sub" => !value.is_string(),
        "aud" => {
            !(value.is_string()
                || value
                    .as_array()
                    .is_some_and(|list| list.iter().all(Value::is_string)))
        }
        _ => false,
    });
    let lenient = ill_typed_registered
        || header
            .keys()
            .any(|k| !matches!(k.as_str(), "typ" | "alg" | "jwk"));
    let refuse = |error, lenient| Expected {
        outcome: Err(error),
        lenient,
        key_too: false,
    };

    if request.corrupt.as_deref() == Some("dot") {
        return refuse(DpopError::Malformed, false);
    }
    // No JWS extension is understood, so none may be critical (RFC 7515 §4.1.11).
    if header.get("typ") != Some(&json!("dpop+jwt")) || header.contains_key("crit") {
        return refuse(DpopError::Malformed, false);
    }
    // The key decides the algorithm; `alg` must name the one it decides.
    let ec = match header.get("alg").and_then(Value::as_str) {
        Some("ES256") => true,
        Some("EdDSA") => false,
        _ => return refuse(DpopError::Algorithm, false),
    };
    let Some(jwk) = header.get("jwk").and_then(Value::as_object) else {
        return refuse(DpopError::Malformed, false);
    };
    let key_ok = if ec {
        jwk.get("kty") == Some(&json!("EC"))
            && jwk.get("crv") == Some(&json!("P-256"))
            && canonical_coordinate(jwk.get("x"))
            && canonical_coordinate(jwk.get("y"))
    } else {
        jwk.get("kty") == Some(&json!("OKP"))
            && jwk.get("crv") == Some(&json!("Ed25519"))
            && canonical_coordinate(jwk.get("x"))
    };
    if jwk.contains_key("d") || !key_ok {
        return refuse(DpopError::Key, false);
    }
    let known: &[&str] = if ec {
        &["kty", "crv", "x", "y"]
    } else {
        &["kty", "crv", "x"]
    };
    let lenient = lenient || jwk.keys().any(|k| !known.contains(&k.as_str()));
    let embedded = proof_key(request.embedded);
    let signer = proof_key(request.signer);
    let same_point = signer.algorithm
        == if ec {
            jsonwebtoken::Algorithm::ES256
        } else {
            jsonwebtoken::Algorithm::EdDSA
        }
        && jwk.get("x") == signer.jwk.get("x")
        && (!ec || jwk.get("y") == signer.jwk.get("y"));
    if !same_point {
        // Another key's point, or 32 bytes that may not be a point at all: the crate may refuse
        // the key when it builds it, or the signature when it checks it. Either is a refusal.
        // An Ed25519 point may also be of small order, which the crate refuses as `Key`.
        return Expected {
            outcome: Err(DpopError::Signature),
            lenient: true,
            key_too: !ec,
        };
    }
    if request.corrupt.as_deref() == Some("sig") {
        return refuse(DpopError::Signature, lenient);
    }
    let string = |name: &str| claims_map.get(name).and_then(Value::as_str);
    let optional_string = |name: &str| {
        matches!(
            claims_map.get(name),
            None | Some(Value::Null | Value::String(_))
        )
    };
    let well_typed = string("jti").is_some()
        && string("htm").is_some()
        && string("htu").is_some()
        && claims_map.get("iat").is_some_and(Value::is_i64)
        && optional_string("ath")
        && optional_string("nonce");
    if !well_typed {
        // Genuinely signed, so the proof is broken rather than forged.
        return refuse(DpopError::Malformed, lenient);
    }
    let lenient_after = |error| refuse(error, lenient);
    if string("htm") != Some(request.method.as_str()) {
        return lenient_after(DpopError::Method);
    }
    let expected_htu = format!(
        "{}{}",
        config.origin.as_str().trim_end_matches('/'),
        request.path
    );
    match (
        normalise(string("htu").expect("typed")),
        normalise(&expected_htu),
    ) {
        (Some(a), Some(b)) if a == b => {}
        _ => return lenient_after(DpopError::Target),
    }
    let jkt = &embedded.jkt;
    let nonce_ok = string("nonce").is_some_and(|nonce| {
        nonce == config.nonces.issue(jkt, now)
            || nonce == config.nonces.issue(jkt, now - Duration::seconds(BUCKET))
    });
    if !nonce_ok {
        return lenient_after(DpopError::UseNonce);
    }
    let iat = claims_map["iat"].as_i64().expect("typed");
    if now.unix_timestamp().abs_diff(iat) > IAT_WINDOW.unsigned_abs() {
        return lenient_after(DpopError::Clock);
    }
    let ath_ok = match (request.token.as_deref(), string("ath")) {
        (Some(token), Some(presented)) => ath(token) == presented,
        (None, None) => true,
        _ => false,
    };
    if !ath_ok {
        return lenient_after(DpopError::TokenBinding);
    }
    if request.bound.as_deref().is_some_and(|bound| bound != jkt) {
        return lenient_after(DpopError::KeyBinding);
    }
    Expected {
        outcome: Ok(()),
        lenient,
        key_too: false,
    }
}

/// RFC 9449 §4.3's comparison form, written from the RFC: an absolute `http(s)` URI without
/// credentials, query or fragment, with scheme and host case and the default port normalised
/// (which `url` does on parse).
fn normalise(uri: &str) -> Option<String> {
    let mut url = Url::parse(uri).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.has_host()
        || url.host_str() == Some("")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    url.set_query(None);
    url.set_fragment(None);
    Some(url.to_string())
}
