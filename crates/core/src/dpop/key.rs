//! Proof keys: thumbprints, the access-token hash, and a signer for tests and tooling.
//!
//! A proof key is a public P-256 key (`ES256`, the RFC 9449 baseline every client supports) or a
//! public Ed25519 key (`EdDSA`, RFC 8037).

use super::error::DpopError;
use base64::Engine as _;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, ThumbprintHash};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rand::Rng as _;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;

use crate::token_keys::strong_ed25519_point;

/// The RFC 7638 SHA-256 thumbprint of a public P-256 or Ed25519 key, as tokens and sessions are
/// bound to.
///
/// # Errors
/// [`DpopError::Key`] for anything but a canonically encoded public P-256 key or a canonically
/// encoded Ed25519 key that is a valid point not of small order. The thumbprint hashes the
/// coordinates as written, so a second spelling of one key would have a second thumbprint; and
/// under a small-order Ed25519 key anyone can forge a signature.
pub fn thumbprint(jwk: &Jwk) -> Result<String, DpopError> {
    let acceptable = match &jwk.algorithm {
        AlgorithmParameters::EllipticCurve(params) => {
            params.curve == EllipticCurve::P256
                && canonical_coordinate(&params.x)
                && canonical_coordinate(&params.y)
        }
        AlgorithmParameters::OctetKeyPair(params) => {
            params.curve == EllipticCurve::Ed25519
                && canonical_coordinate(&params.x)
                && strong_ed25519_point(&params.x)
        }
        _ => false,
    };
    if !acceptable {
        return Err(DpopError::Key);
    }
    jwk.thumbprint(ThumbprintHash::SHA256)
        .map_err(|_| DpopError::Key)
}

/// The algorithm a proof by the key `jwk` must be signed with: the key decides it, never the
/// header. `None` for a key [`thumbprint`] refuses the type of.
pub(super) fn proof_algorithm(jwk: &Jwk) -> Option<Algorithm> {
    match &jwk.algorithm {
        AlgorithmParameters::EllipticCurve(params) if params.curve == EllipticCurve::P256 => {
            Some(Algorithm::ES256)
        }
        AlgorithmParameters::OctetKeyPair(params) if params.curve == EllipticCurve::Ed25519 => {
            Some(Algorithm::EdDSA)
        }
        _ => None,
    }
}

/// The thumbprint of the key a proof carries, read without verifying it: what a fresh nonce is
/// bound to when a proof is refused for lack of one. `None` for anything unreadable.
#[must_use]
pub fn proof_key_thumbprint(proof: &str) -> Option<String> {
    let header = jsonwebtoken::decode_header(proof).ok()?;
    thumbprint(&header.jwk?).ok()
}

/// Whether `coordinate` is a 32-byte value in unpadded base64url, written the one way it can be.
pub(super) fn canonical_coordinate(coordinate: &str) -> bool {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    engine
        .decode(coordinate)
        .is_ok_and(|bytes| bytes.len() == 32 && engine.encode(&bytes) == coordinate)
}

/// The `ath` a proof must carry for `access_token`: base64url of its SHA-256.
#[must_use]
pub fn access_token_hash(access_token: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(access_token.as_bytes()))
}

/// A P-256 or Ed25519 key that signs proofs: what the test harness and the operator tooling use.
/// Clients hold their key in `WebCrypto` or the OS key store and never construct one of these.
pub struct ProofKey {
    algorithm: Algorithm,
    encoding: EncodingKey,
    jwk: Jwk,
}

#[derive(Serialize)]
struct ProofClaims<'a> {
    jti: String,
    htm: &'a str,
    htu: &'a str,
    iat: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    ath: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<&'a str>,
}

impl ProofKey {
    /// Loads a P-256 key from PKCS#8 DER; it signs `ES256` proofs.
    ///
    /// # Errors
    /// [`DpopError::Key`] if it is not a P-256 private key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, DpopError> {
        Self::load(EncodingKey::from_ec_der(der), Algorithm::ES256)
    }

    /// Loads an Ed25519 key from PKCS#8 DER (RFC 8410); it signs `EdDSA` proofs.
    ///
    /// # Errors
    /// [`DpopError::Key`] if it is not an Ed25519 private key, or its public key is of small
    /// order.
    pub fn from_ed25519_pkcs8_der(der: &[u8]) -> Result<Self, DpopError> {
        Self::load(EncodingKey::from_ed_der(der), Algorithm::EdDSA)
    }

    fn load(encoding: EncodingKey, algorithm: Algorithm) -> Result<Self, DpopError> {
        let jwk = Jwk::from_encoding_key(&encoding, algorithm).map_err(|_| DpopError::Key)?;
        thumbprint(&jwk)?;
        Ok(Self {
            algorithm,
            encoding,
            jwk,
        })
    }

    /// This key's thumbprint.
    ///
    /// # Errors
    /// None in practice: the key was checked when it was loaded.
    pub fn thumbprint(&self) -> Result<String, DpopError> {
        thumbprint(&self.jwk)
    }

    /// Signs a proof for `method` on `htu`, bound to `access_token` and carrying `nonce`.
    ///
    /// # Errors
    /// [`DpopError::Malformed`] if encoding fails.
    pub fn sign(
        &self,
        method: &str,
        htu: &str,
        access_token: Option<&str>,
        nonce: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<String, DpopError> {
        let mut jti = [0u8; 16];
        rand::rng().fill_bytes(&mut jti);
        let claims = ProofClaims {
            jti: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(jti),
            htm: method,
            htu,
            iat: now.unix_timestamp(),
            ath: access_token.map(access_token_hash),
            nonce,
        };
        let mut header = Header::new(self.algorithm);
        header.typ = Some("dpop+jwt".to_owned());
        header.jwk = Some(self.jwk.clone());
        encode(&header, &claims, &self.encoding).map_err(|_| DpopError::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dpop::test_keys::{key_a, key_b, key_ed};

    #[test]
    fn a_key_has_one_stable_thumbprint_and_two_keys_have_two() {
        let a = key_a();
        assert_eq!(a.thumbprint(), a.thumbprint());
        assert_eq!(a.thumbprint().expect("thumbprint").len(), 43);
        assert_ne!(a.thumbprint(), key_b().thumbprint());
    }

    /// The thumbprint hashes coordinates as written: an alternative spelling of the same key
    /// must be refused, not given a second thumbprint.
    #[test]
    fn a_non_canonical_coordinate_is_refused() {
        let mut jwk = key_a().jwk.clone();
        if let AlgorithmParameters::EllipticCurve(params) = &mut jwk.algorithm {
            params.x.push('=');
        }
        assert_eq!(thumbprint(&jwk), Err(DpopError::Key));
    }

    #[test]
    fn a_proof_names_its_key_thumbprint() {
        let key = key_a();
        let proof = key
            .sign(
                "GET",
                "https://reader.example/",
                None,
                None,
                OffsetDateTime::now_utc(),
            )
            .expect("sign");
        assert_eq!(proof_key_thumbprint(&proof), key.thumbprint().ok());
        assert_eq!(proof_key_thumbprint("garbage"), None);
    }

    /// RFC 8037 Appendix A.3: the thumbprint of its Ed25519 example key.
    #[test]
    fn an_ed25519_thumbprint_matches_rfc_8037() {
        let jwk: Jwk = serde_json::from_str(
            r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
        )
        .expect("jwk");
        assert_eq!(
            thumbprint(&jwk).as_deref(),
            Ok("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k")
        );
        assert_eq!(key_ed().thumbprint(), key_ed().thumbprint());
    }

    /// A point with `y + p` written instead of `y` decodes to the same point; refused, or one key
    /// would have two thumbprints.
    #[test]
    fn a_non_canonical_ed25519_encoding_has_no_thumbprint() {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        // p = 2^255 - 19, little-endian. For y < 19, y + p still fits in 255 bits.
        let mut modulus = [0xff_u8; 32];
        modulus[0] = 0xed;
        modulus[31] = 0x7f;
        let jwk = |bytes: &[u8; 32]| -> Jwk {
            serde_json::from_value(serde_json::json!({
                "kty": "OKP", "crv": "Ed25519", "x": engine.encode(bytes)
            }))
            .expect("jwk")
        };
        let mut found = false;
        for y in 2_u8..19 {
            let mut canonical = [0_u8; 32];
            canonical[0] = y;
            if thumbprint(&jwk(&canonical)).is_err() {
                continue;
            }
            let mut offset = modulus;
            offset[0] = modulus[0] + y;
            assert_eq!(thumbprint(&jwk(&offset)), Err(DpopError::Key), "y = {y}");
            found = true;
        }
        assert!(found, "some y below 19 is a usable point");
    }

    #[test]
    fn a_small_order_ed25519_key_has_no_thumbprint() {
        let jwk: Jwk = serde_json::from_str(
            r#"{"kty":"OKP","crv":"Ed25519","x":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
        )
        .expect("jwk");
        assert_eq!(thumbprint(&jwk), Err(DpopError::Key));
    }

    #[test]
    fn the_token_hash_is_base64url_sha256() {
        assert_eq!(
            access_token_hash("abc"),
            "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
        );
    }
}
