//! Verifying a proof (RFC 9449 §4.3), in a fixed order where every failure refuses, then
//! remembering it so it cannot be presented again.

use super::error::{ClaimError, DpopError};
use super::htu::normalise_htu;
use super::jti::{JtiClaim, JtiWheel, ReplayGuard, replay_key};
use super::key::{
    access_token_hash, canonical_coordinate, proof_algorithm, proof_key_thumbprint, thumbprint,
};
use super::nonce::Nonces;
use crate::keys::NonceKeys;
use base64::Engine as _;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use subtle::ConstantTimeEq as _;
use time::{Duration, OffsetDateTime};
use url::Url;

/// The deployment's side of verification.
#[derive(Debug, Clone)]
pub struct DpopConfig {
    /// The public origin (and any path prefix) proofs name: configured, never read from the
    /// request's `Host`, which the client controls.
    pub origin: Url,
    /// How far `iat` may stray from the server's clock. Wide, because the nonce supplies
    /// freshness.
    pub iat_window: Duration,
    /// The nonce buckets.
    pub nonces: Nonces,
}

/// The part of a [`DpopConfig`] a deployment configures, without the nonce keys.
///
/// With the `serde` feature it reads from configuration: `origin` is required, the durations are
/// strings such as `2m` and default to [`Self::DEFAULT_IAT_WINDOW`] and
/// [`Self::DEFAULT_NONCE_BUCKET`]. The keys come from wherever the application keeps secrets;
/// [`Self::into_config`] joins the two.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
// The `Authenticator` holding the resulting `DpopConfig` is built once.
#[cfg_attr(
    feature = "describe",
    derive(terrace_describe::Describe),
    config(reload = "restart")
)]
pub struct DpopSettings {
    /// The public origin (and any path prefix) proofs name, such as `https://app.example.com`.
    /// Configured, never read from the request's `Host`, which the client controls.
    #[cfg_attr(feature = "describe", config(scalar_from = "UrlText"))]
    pub origin: Url,
    /// How far a proof's `iat` may stray from the server's clock. Wide, because the nonce supplies
    /// freshness.
    #[cfg_attr(
        feature = "serde",
        serde(with = "crate::duration", default = "DpopSettings::default_iat_window")
    )]
    #[cfg_attr(
        feature = "describe",
        config(scalar_from = "crate::duration::DurationText")
    )]
    pub iat_window: Duration,
    /// The length of one nonce bucket. A nonce is accepted for between one and two buckets.
    #[cfg_attr(
        feature = "serde",
        serde(
            with = "crate::duration",
            default = "DpopSettings::default_nonce_bucket"
        )
    )]
    #[cfg_attr(
        feature = "describe",
        config(scalar_from = "crate::duration::DurationText")
    )]
    pub nonce_bucket: Duration,
}

/// The wire form of [`DpopSettings::origin`]: a URL string, as `url`'s `Deserialize` reads it.
///
/// No pattern: `url` accepts more spellings than a portable pattern could state without refusing
/// some of them.
#[cfg(feature = "describe")]
#[derive(Debug)]
pub struct UrlText;

#[cfg(feature = "describe")]
impl terrace_describe::Scalar for UrlText {
    const FORM: terrace_describe::Form =
        terrace_describe::Form::string("url").examples(&["https://app.example.com"]);
}

impl DpopSettings {
    /// The `iat_window` used when none is configured.
    pub const DEFAULT_IAT_WINDOW: Duration = Duration::minutes(5);
    /// The `nonce_bucket` used when none is configured.
    pub const DEFAULT_NONCE_BUCKET: Duration = Duration::minutes(2);

    /// Settings for `origin`, with the default window and bucket.
    #[must_use]
    pub const fn new(origin: Url) -> Self {
        Self {
            origin,
            iat_window: Self::DEFAULT_IAT_WINDOW,
            nonce_bucket: Self::DEFAULT_NONCE_BUCKET,
        }
    }

    /// The verification config these settings describe, issuing nonces under `keys`.
    #[must_use]
    pub fn into_config(self, keys: NonceKeys) -> DpopConfig {
        DpopConfig {
            origin: self.origin,
            iat_window: self.iat_window,
            nonces: Nonces::new(self.nonce_bucket, keys),
        }
    }

    #[cfg(feature = "serde")]
    const fn default_iat_window() -> Duration {
        Self::DEFAULT_IAT_WINDOW
    }

    #[cfg(feature = "serde")]
    const fn default_nonce_bucket() -> Duration {
        Self::DEFAULT_NONCE_BUCKET
    }
}

impl DpopConfig {
    /// Until when a proof verified at `now` must stay claimed in a [`ReplayGuard`]: past the
    /// last moment its nonce is accepted, plus `iat_window` for instances whose clocks disagree
    /// about which bucket that moment falls in.
    #[must_use]
    pub fn claim_expiry(&self, now: OffsetDateTime) -> OffsetDateTime {
        // `abs`: the skew `check_proof` accepts is the window's magnitude, whatever its sign.
        now + self.nonces.lifetime() + self.iat_window.abs()
    }

    /// The nonce to send with a refusal for `error`: one for the refused proof's key, when the
    /// error asks for a nonce and the proof names a readable key.
    #[must_use]
    pub fn retry_nonce(
        &self,
        error: DpopError,
        proof: Option<&str>,
        now: OffsetDateTime,
    ) -> Option<String> {
        if !error.wants_nonce() {
            return None;
        }
        proof
            .and_then(proof_key_thumbprint)
            .map(|jkt| self.nonces.issue(&jkt, now))
    }
}

/// The request a proof must match.
///
/// The token is a borrowed `&str`, not a `secrecy` type: it is borrowed from a request header
/// the caller can neither own nor zeroize, so a wrapper would add an allocation and no
/// protection. `Debug` redacts it instead.
#[derive(Clone, Copy)]
pub struct ProofCheck<'a> {
    /// The request method.
    pub method: &'a str,
    /// The request path, as routed (no query).
    pub path: &'a str,
    /// The access token presented with the proof; `None` on sign-in and refresh.
    pub access_token: Option<&'a str>,
    /// The thumbprint the token or session is bound to, when there is one to match.
    pub bound_jkt: Option<&'a str>,
}

impl std::fmt::Debug for ProofCheck<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProofCheck")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("access_token", &self.access_token.map(|_| "<redacted>"))
            .field("bound_jkt", &self.bound_jkt)
            .finish()
    }
}

/// A proof that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedProof {
    /// Its key's thumbprint.
    pub jkt: String,
    /// Its id, for the shared replay check on state-changing requests.
    pub jti: String,
}

#[derive(Deserialize)]
struct ProofClaims {
    jti: String,
    htm: String,
    htu: String,
    iat: i64,
    #[serde(default)]
    ath: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
}

/// Whether a request with `method` may change state, so that its proof must be claimed in the
/// [`ReplayGuard`] every instance shares, not only remembered by the instance that saw it.
#[must_use]
pub fn changes_state(method: &str) -> bool {
    !matches!(method, "GET" | "HEAD" | "OPTIONS")
}

/// Verifies `proof` against `check` and remembers it in this instance's `wheel`.
///
/// For a request that presents an access token, which has already been verified: only holders
/// of a genuine token can add to the wheel. A proof without a token goes through
/// [`verify_proof_once`] instead.
///
/// A proof is signed with `ES256` by a P-256 key, or with `EdDSA` by an Ed25519 key; the key it
/// embeds decides which.
///
/// # Errors
/// The first check that fails: shape, algorithm, key, signature, the claims' shape
/// ([`DpopError::Malformed`]), method, URI, nonce, issue time, token binding, key binding, then
/// replay. A full wheel is [`DpopError::UseNonce`].
pub fn verify_proof(
    proof: &str,
    check: &ProofCheck<'_>,
    config: &DpopConfig,
    wheel: &JtiWheel,
    now: OffsetDateTime,
) -> Result<VerifiedProof, DpopError> {
    let verified = check_proof(proof, check, config, now)?;
    match wheel.claim(&verified.jkt, &verified.jti, config.nonces.bucket_of(now)) {
        JtiClaim::Fresh => Ok(verified),
        JtiClaim::Replayed => Err(DpopError::Replayed),
        JtiClaim::Full => Err(DpopError::UseNonce),
    }
}

/// Verifies `proof` against `check` and claims it in the shared `guard`, without touching any
/// instance's wheel.
///
/// For sign-in and refresh, where no token vouches for the caller: anyone may send these, so
/// remembering them in a capped wheel would let an anonymous client fill it and have every
/// instance-local check refused until it drains.
///
/// # Errors
/// [`ClaimError::Proof`] as [`verify_proof`] reports it (a proof claimed before is
/// [`DpopError::Replayed`]); [`ClaimError::Unavailable`] when the guard fails.
pub async fn verify_proof_once<G: ReplayGuard>(
    proof: &str,
    check: &ProofCheck<'_>,
    config: &DpopConfig,
    guard: &G,
    now: OffsetDateTime,
) -> Result<VerifiedProof, ClaimError<G::Error>> {
    let verified = check_proof(proof, check, config, now)?;
    claim_shared(&verified, config, guard, now).await?;
    Ok(verified)
}

/// Claims a verified proof in the shared `guard` until [`DpopConfig::claim_expiry`].
///
/// # Errors
/// [`DpopError::Replayed`] if it was claimed before; [`ClaimError::Unavailable`] when the guard
/// fails.
pub async fn claim_shared<G: ReplayGuard>(
    proof: &VerifiedProof,
    config: &DpopConfig,
    guard: &G,
    now: OffsetDateTime,
) -> Result<(), ClaimError<G::Error>> {
    match guard
        .claim(replay_key(&proof.jkt, &proof.jti), config.claim_expiry(now))
        .await
    {
        Ok(true) => Ok(()),
        Ok(false) => Err(DpopError::Replayed.into()),
        Err(error) => Err(ClaimError::Unavailable(error)),
    }
}

/// Every check but replay, in RFC 9449's order. Replay comes last in every caller so a proof
/// that fails a binding check is never remembered.
pub(crate) fn check_proof(
    proof: &str,
    check: &ProofCheck<'_>,
    config: &DpopConfig,
    now: OffsetDateTime,
) -> Result<VerifiedProof, DpopError> {
    check_raw_header(proof)?;
    let header = decode_header(proof).map_err(|_| DpopError::Malformed)?;
    let jwk = header.jwk.ok_or(DpopError::Malformed)?;
    let jkt = thumbprint(&jwk)?;
    let algorithm = proof_algorithm(&jwk).ok_or(DpopError::Key)?;
    let key = DecodingKey::from_jwk(&jwk).map_err(|_| DpopError::Key)?;
    let mut validation = Validation::new(algorithm);
    validation.validate_exp = false;
    // A proof's audience is its `htu`; RFC 9449 gives `aud` no meaning, and the library's default
    // would refuse any proof carrying one.
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    let claims = decode::<ProofClaims>(proof, &key, &validation)
        .map_err(|error| match error.kind() {
            // The signature verified, but the claims do not parse: the client sent a broken
            // proof, not a forged one.
            ErrorKind::Json(_) | ErrorKind::Base64(_) | ErrorKind::Utf8(_) => DpopError::Malformed,
            _ => DpopError::Signature,
        })?
        .claims;

    if claims.htm != check.method {
        return Err(DpopError::Method);
    }
    let expected = format!(
        "{}{}",
        config.origin.as_str().trim_end_matches('/'),
        check.path
    );
    match (normalise_htu(&claims.htu), normalise_htu(&expected)) {
        (Some(presented), Some(expected)) if presented == expected => {}
        _ => return Err(DpopError::Target),
    }
    let nonce = claims.nonce.as_deref().ok_or(DpopError::UseNonce)?;
    if !config.nonces.accepts(&jkt, nonce, now) {
        return Err(DpopError::UseNonce);
    }
    // `abs_diff`: `iat` is client input, and `i64::MIN` must be refused, not overflow.
    let window = config.iat_window.whole_seconds().unsigned_abs();
    if now.unix_timestamp().abs_diff(claims.iat) > window {
        return Err(DpopError::Clock);
    }
    // Constant time: neither comparison leaks a secret today (`ath` hashes a token the caller
    // already holds), but a timing-dependent compare of a credential digest is what every
    // audit flags, and it costs nothing here. A length mismatch may still return early.
    let ath_ok = match (check.access_token, claims.ath.as_deref()) {
        (Some(token), Some(ath)) => {
            bool::from(access_token_hash(token).as_bytes().ct_eq(ath.as_bytes()))
        }
        (None, None) => true,
        _ => false,
    };
    if !ath_ok {
        return Err(DpopError::TokenBinding);
    }
    if check
        .bound_jkt
        .is_some_and(|bound| !bool::from(bound.as_bytes().ct_eq(jkt.as_bytes())))
    {
        return Err(DpopError::KeyBinding);
    }
    Ok(VerifiedProof {
        jkt,
        jti: claims.jti,
    })
}

/// Checks the header as sent, before any library parses it: `typ`, an `alg` of `ES256` or
/// `EdDSA`, and a public key of the type that `alg` names (P-256 or Ed25519). A parser that
/// ignores unknown members would silently accept a private key (`d`).
fn check_raw_header(proof: &str) -> Result<(), DpopError> {
    let mut segments = proof.split('.');
    let (Some(header), Some(_), Some(_), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return Err(DpopError::Malformed);
    };
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header)
        .map_err(|_| DpopError::Malformed)?;
    let header: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| DpopError::Malformed)?;
    // This crate understands no JWS extension, so any critical one is refused (RFC 7515
    // §4.1.11); the JWT library would otherwise ignore `crit`.
    if header["typ"] != "dpop+jwt" || header.get("crit").is_some() {
        return Err(DpopError::Malformed);
    }
    let ec = match header["alg"].as_str() {
        Some("ES256") => true,
        Some("EdDSA") => false,
        _ => return Err(DpopError::Algorithm),
    };
    let jwk = header["jwk"].as_object().ok_or(DpopError::Malformed)?;
    let member = |name: &str| jwk.get(name).and_then(|v| v.as_str());
    let coordinate = |name: &str| member(name).is_some_and(canonical_coordinate);
    let key_ok = if ec {
        member("kty") == Some("EC")
            && member("crv") == Some("P-256")
            && coordinate("x")
            && coordinate("y")
    } else {
        member("kty") == Some("OKP") && member("crv") == Some("Ed25519") && coordinate("x")
    };
    if jwk.contains_key("d") || !key_ok {
        return Err(DpopError::Key);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dpop::key::ProofKey;
    use crate::dpop::test_keys::{Down, TestGuard, key_a, key_b, key_ed};
    use secrecy::SecretSlice;

    const ORIGIN: &str = "https://reader.example";

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("timestamp")
    }

    fn config() -> DpopConfig {
        DpopConfig {
            origin: Url::parse(ORIGIN).expect("origin"),
            iat_window: Duration::seconds(300),
            nonces: Nonces::new(
                Duration::seconds(120),
                crate::NonceKeys::new(
                    SecretSlice::from(b"nonce-key-0123456789abcdefghijkl".to_vec()),
                    None,
                )
                .expect("keys"),
            ),
        }
    }

    fn check<'a>(token: Option<&'a str>, bound: Option<&'a str>) -> ProofCheck<'a> {
        ProofCheck {
            method: "GET",
            path: "/v1/me",
            access_token: token,
            bound_jkt: bound,
        }
    }

    fn nonce_for(key: &ProofKey) -> String {
        config()
            .nonces
            .issue(&key.thumbprint().expect("thumbprint"), now())
    }

    fn proof(key: &ProofKey, method: &str, htu: &str, token: Option<&str>) -> String {
        key.sign(method, htu, token, Some(&nonce_for(key)), now())
            .expect("signs")
    }

    fn run(proof: &str, check: &ProofCheck<'_>) -> Result<VerifiedProof, DpopError> {
        verify_proof(proof, check, &config(), &JtiWheel::new(100), now())
    }

    #[test]
    fn a_well_formed_bound_proof_verifies() {
        let key = key_a();
        let jkt = key.thumbprint().expect("thumbprint");
        let p = proof(&key, "GET", "https://reader.example/v1/me?x=1", Some("tok"));
        let verified = run(&p, &check(Some("tok"), Some(&jkt))).expect("verifies");
        assert_eq!(verified.jkt, jkt);
    }

    #[test]
    fn the_method_and_uri_must_match_the_request() {
        let key = key_a();
        assert_eq!(
            run(
                &proof(&key, "POST", "https://reader.example/v1/me", None),
                &check(None, None)
            ),
            Err(DpopError::Method)
        );
        for htu in [
            "https://reader.example/v1/other",
            "https://evil.example/v1/me",
            "https://reader.example:8443/v1/me",
        ] {
            assert_eq!(
                run(&proof(&key, "GET", htu, None), &check(None, None)),
                Err(DpopError::Target),
                "{htu}"
            );
        }
    }

    #[test]
    fn a_missing_stale_or_foreign_nonce_asks_for_a_new_one() {
        let key = key_a();
        let htu = "https://reader.example/v1/me";
        let none = key.sign("GET", htu, None, None, now()).expect("signs");
        assert_eq!(run(&none, &check(None, None)), Err(DpopError::UseNonce));
        let foreign = key
            .sign("GET", htu, None, Some(&nonce_for(&key_b())), now())
            .expect("signs");
        assert_eq!(run(&foreign, &check(None, None)), Err(DpopError::UseNonce));
        let old = config().nonces.issue(
            &key.thumbprint().expect("thumbprint"),
            now() - Duration::seconds(600),
        );
        let stale = key
            .sign("GET", htu, None, Some(&old), now())
            .expect("signs");
        assert_eq!(run(&stale, &check(None, None)), Err(DpopError::UseNonce));
    }

    #[test]
    fn the_issue_time_must_be_within_the_window() {
        let key = key_a();
        let htu = "https://reader.example/v1/me";
        let nonce = nonce_for(&key);
        let inside = key
            .sign(
                "GET",
                htu,
                None,
                Some(&nonce),
                now() - Duration::seconds(299),
            )
            .expect("signs");
        assert!(run(&inside, &check(None, None)).is_ok());
        let outside = key
            .sign(
                "GET",
                htu,
                None,
                Some(&nonce),
                now() - Duration::seconds(301),
            )
            .expect("signs");
        assert_eq!(run(&outside, &check(None, None)), Err(DpopError::Clock));
    }

    #[test]
    fn a_replayed_proof_is_refused() {
        let key = key_a();
        let p = proof(&key, "GET", "https://reader.example/v1/me", None);
        let wheel = JtiWheel::new(100);
        let go = || verify_proof(&p, &check(None, None), &config(), &wheel, now());
        assert!(go().is_ok());
        assert_eq!(go(), Err(DpopError::Replayed));
    }

    /// A stolen access token presented with a proof from the thief's own key, or a proof made
    /// for another token, must be refused.
    #[test]
    fn the_proof_must_bind_this_token_and_the_bound_key() {
        let key = key_a();
        let htu = "https://reader.example/v1/me";
        let jkt_a = key.thumbprint().expect("thumbprint");
        assert_eq!(
            run(
                &proof(&key, "GET", htu, Some("other")),
                &check(Some("tok"), Some(&jkt_a))
            ),
            Err(DpopError::TokenBinding)
        );
        assert_eq!(
            run(
                &proof(&key, "GET", htu, None),
                &check(Some("tok"), Some(&jkt_a))
            ),
            Err(DpopError::TokenBinding),
            "a resource request without ath"
        );
        let thief = key_b();
        assert_eq!(
            run(
                &proof(&thief, "GET", htu, Some("tok")),
                &check(Some("tok"), Some(&jkt_a))
            ),
            Err(DpopError::KeyBinding)
        );
    }

    /// A proof refused for its binding used to be remembered first, so the client's own
    /// correctly bound retry of it was refused as a replay.
    #[test]
    fn a_proof_refused_for_its_binding_is_not_remembered() {
        let key = key_a();
        let p = proof(&key, "GET", "https://reader.example/v1/me", Some("tok"));
        let wheel = JtiWheel::new(100);
        let go = |bound| {
            verify_proof(
                &p,
                &check(Some("tok"), Some(bound)),
                &config(),
                &wheel,
                now(),
            )
        };
        let other = key_b().thumbprint().expect("thumbprint");
        assert_eq!(go(&other), Err(DpopError::KeyBinding));
        assert!(go(&key.thumbprint().expect("thumbprint")).is_ok());
    }

    /// Sign-in and refresh proofs are claimed only in the shared guard: once there, and refused
    /// when it cannot be asked.
    #[test]
    fn a_proof_without_a_token_is_claimed_once_in_the_shared_guard() {
        let key = key_a();
        let p = proof(&key, "POST", "https://reader.example/v1/me", None);
        let post = ProofCheck {
            method: "POST",
            ..check(None, None)
        };
        let once = |guard: &TestGuard| {
            futures_executor::block_on(verify_proof_once(&p, &post, &config(), guard, now()))
        };
        let guard = TestGuard::default();
        assert!(once(&guard).is_ok());
        assert!(matches!(
            once(&guard),
            Err(ClaimError::Proof(DpopError::Replayed))
        ));
        let down = TestGuard {
            down: true,
            ..TestGuard::default()
        };
        assert!(matches!(once(&down), Err(ClaimError::Unavailable(Down))));
    }

    #[test]
    fn a_claim_outlives_every_nonce_the_proof_could_carry() {
        let config = config();
        assert_eq!(
            config.claim_expiry(now()),
            now() + config.nonces.lifetime() + config.iat_window
        );
    }

    /// A negative window accepts the same skew as its magnitude, so it must not shorten the
    /// claim: the proof could otherwise be presented again while still inside the window.
    #[test]
    fn a_negative_iat_window_does_not_shorten_a_claim() {
        let mut negative = config();
        negative.iat_window = -negative.iat_window;
        assert_eq!(negative.claim_expiry(now()), config().claim_expiry(now()));
    }

    #[test]
    fn only_a_nonce_refusal_with_a_readable_key_carries_a_nonce() {
        let key = key_a();
        let p = proof(&key, "GET", "https://reader.example/v1/me", None);
        let config = config();
        let nonce = config
            .retry_nonce(DpopError::UseNonce, Some(&p), now())
            .expect("a nonce");
        assert!(
            config
                .nonces
                .accepts(&key.thumbprint().expect("thumbprint"), &nonce, now())
        );
        assert_eq!(
            config.retry_nonce(DpopError::Signature, Some(&p), now()),
            None
        );
        assert_eq!(
            config.retry_nonce(DpopError::UseNonce, Some("garbage"), now()),
            None
        );
        assert_eq!(config.retry_nonce(DpopError::UseNonce, None, now()), None);
    }

    type Edit<'a> = &'a dyn Fn(&mut serde_json::Value);

    /// The header must never choose the algorithm, and a private key in it is refused outright.
    #[test]
    fn the_header_is_checked_as_sent() {
        let key = key_a();
        let p = proof(&key, "GET", "https://reader.example/v1/me", None);
        let parts: Vec<&str> = p.split('.').collect();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header: serde_json::Value =
            serde_json::from_slice(&b64.decode(parts[0]).expect("b64")).expect("json");
        let forge = |edit: &dyn Fn(&mut serde_json::Value)| {
            let mut h = header.clone();
            edit(&mut h);
            format!("{}.{}.{}", b64.encode(h.to_string()), parts[1], parts[2])
        };
        let cases: [(Edit<'_>, DpopError); 9] = [
            // RFC 7515 §4.1.11: no extension is understood, so none may be critical.
            (
                &|h| h["crit"] = serde_json::json!(["b64"]),
                DpopError::Malformed,
            ),
            (&|h| h["alg"] = "HS256".into(), DpopError::Algorithm),
            (&|h| h["alg"] = "none".into(), DpopError::Algorithm),
            (&|h| h["typ"] = "JWT".into(), DpopError::Malformed),
            (&|h| h["jwk"]["d"] = "c2VjcmV0".into(), DpopError::Key),
            (&|h| h["jwk"]["crv"] = "P-384".into(), DpopError::Key),
            (&|h| h["alg"] = "ES384".into(), DpopError::Algorithm),
            // The key decides the algorithm: an `EdDSA` header over a P-256 key is refused.
            (&|h| h["alg"] = "EdDSA".into(), DpopError::Key),
            (
                &|h| {
                    h["alg"] = "EdDSA".into();
                    h["jwk"] =
                        serde_json::json!({ "kty": "OKP", "crv": "P-256", "x": h["jwk"]["x"] });
                },
                DpopError::Key,
            ),
        ];
        for (edit, expected) in cases {
            assert_eq!(run(&forge(edit), &check(None, None)), Err(expected));
        }
        assert_eq!(
            run("not-a-proof", &check(None, None)),
            Err(DpopError::Malformed)
        );
    }

    #[test]
    fn an_ed25519_proof_verifies_and_binds_like_a_p256_one() {
        let key = key_ed();
        let jkt = key.thumbprint().expect("thumbprint");
        assert_ne!(Some(&jkt), key_a().thumbprint().ok().as_ref());
        let p = proof(&key, "GET", "https://reader.example/v1/me", Some("tok"));
        let header: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(p.split('.').next().expect("header"))
                .expect("b64"),
        )
        .expect("json");
        assert_eq!(header["alg"], "EdDSA");
        assert_eq!(header["jwk"]["kty"], "OKP");
        let verified = run(&p, &check(Some("tok"), Some(&jkt))).expect("verifies");
        assert_eq!(verified.jkt, jkt);
        assert_eq!(
            run(&p, &check(Some("other"), Some(&jkt))),
            Err(DpopError::TokenBinding)
        );
        let other = key_a().thumbprint().expect("thumbprint");
        assert_eq!(
            run(&p, &check(Some("tok"), Some(&other))),
            Err(DpopError::KeyBinding)
        );
    }

    /// An Ed25519 proof whose header claims `ES256`, or whose key is a small-order point under
    /// which anyone can forge a signature, is refused before its signature is checked.
    #[test]
    fn an_ed25519_proof_with_the_wrong_alg_or_a_weak_key_is_refused() {
        let key = key_ed();
        let p = proof(&key, "GET", "https://reader.example/v1/me", None);
        let parts: Vec<&str> = p.split('.').collect();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header: serde_json::Value =
            serde_json::from_slice(&b64.decode(parts[0]).expect("b64")).expect("json");
        let forge = |edit: &dyn Fn(&mut serde_json::Value)| {
            let mut h = header.clone();
            edit(&mut h);
            format!("{}.{}.{}", b64.encode(h.to_string()), parts[1], parts[2])
        };
        assert_eq!(
            run(&forge(&|h| h["alg"] = "ES256".into()), &check(None, None)),
            Err(DpopError::Key)
        );
        // The identity point: valid, canonical, and of small order.
        let mut identity = [0_u8; 32];
        identity[0] = 1;
        let weak = b64.encode(identity);
        assert_eq!(
            run(
                &forge(&|h| h["jwk"]["x"] = weak.clone().into()),
                &check(None, None)
            ),
            Err(DpopError::Key)
        );
    }

    #[test]
    fn a_tampered_payload_fails_the_signature() {
        let key = key_a();
        let p = proof(&key, "GET", "https://reader.example/v1/me", None);
        let parts: Vec<&str> = p.split('.').collect();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut claims: serde_json::Value =
            serde_json::from_slice(&b64.decode(parts[1]).expect("b64")).expect("json");
        claims["htm"] = "DELETE".into();
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            b64.encode(claims.to_string()),
            parts[2]
        );
        assert_eq!(run(&forged, &check(None, None)), Err(DpopError::Signature));
    }

    #[test]
    fn settings_build_the_config_they_describe() {
        let keys = crate::NonceKeys::new(
            SecretSlice::from(b"nonce-key-0123456789abcdefghijkl".to_vec()),
            None,
        )
        .expect("keys");
        let built = DpopSettings::new(Url::parse(ORIGIN).expect("origin")).into_config(keys);
        let expected = config();
        assert_eq!(built.origin, expected.origin);
        assert_eq!(built.iat_window, expected.iat_window);
        assert_eq!(built.nonces.lifetime(), expected.nonces.lifetime());
        // Same bucket and keys, so the same nonce.
        assert_eq!(
            built.nonces.issue("jkt", now()),
            expected.nonces.issue("jkt", now())
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn settings_read_from_configuration() {
        let read: DpopSettings =
            serde_json::from_str(r#"{"origin": "https://reader.example"}"#).expect("defaults");
        assert_eq!(read, DpopSettings::new(Url::parse(ORIGIN).expect("origin")));

        let read: DpopSettings = serde_json::from_str(
            r#"{"origin": "https://reader.example/app/", "iat_window": "1m", "nonce_bucket": "30s"}"#,
        )
        .expect("explicit");
        assert_eq!(read.origin.path(), "/app/");
        assert_eq!(read.iat_window, Duration::minutes(1));
        assert_eq!(read.nonce_bucket, Duration::seconds(30));

        for refused in [
            "{}",
            r#"{"origin": "not a url"}"#,
            r#"{"origin": "https://reader.example", "nonce_bucket": "-1m"}"#,
            r#"{"origin": "https://reader.example", "nonces": "2m"}"#,
        ] {
            assert!(
                serde_json::from_str::<DpopSettings>(refused).is_err(),
                "{refused}"
            );
        }
    }

    #[cfg(feature = "describe")]
    #[test]
    fn settings_describe_every_key_they_read() {
        use terrace_describe::{Description, Node, Reload, Scalar as _};

        let description = Description::of::<DpopSettings>();
        let [Node::Reload(Reload::Restart, inner)] = description.nodes.as_slice() else {
            panic!("not one restart scope: {description:?}");
        };
        let [Node::DenyUnknownFields, keys @ ..] = inner.nodes.as_slice() else {
            panic!("unknown keys are not refused: {inner:?}");
        };
        let fields: Vec<_> = keys
            .iter()
            .map(|node| match node {
                Node::Field(field) => field,
                other => panic!("not a key: {other:?}"),
            })
            .collect();
        let names: Vec<&str> = fields.iter().map(|field| field.name.as_str()).collect();
        assert_eq!(names, ["origin", "iat_window", "nonce_bucket"]);
        let required: Vec<bool> = fields.iter().map(|field| field.required).collect();
        assert_eq!(required, [true, false, false]);
        assert_eq!(fields[0].form, Some(UrlText::FORM));
        assert_eq!(fields[1].form, Some(crate::duration::DurationText::FORM));
        assert_eq!(fields[2].form, Some(crate::duration::DurationText::FORM));
        assert!(fields.iter().all(|field| !field.docs.is_empty()));
    }
}
