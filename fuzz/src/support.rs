//! The input grammar the oracles share, and the fixed keys and clock they run against.
//!
//! Every oracle takes **readable text** rather than a derived `Arbitrary` struct: seeds stay
//! greppable, and a crash artefact can be read without a decoder. One directive per line,
//! `kind:key=value`; a line that does not parse is skipped, so a mutation that corrupts one line
//! still exercises the rest.

use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, EncodingKey};
use secrecy::SecretSlice;
use tessera_core::{Ed25519Signer, Rotation, TokenKeys, TokenProfile};
use time::OffsetDateTime;

/// The most directives one input acts on. An unbounded input would be an unbounded loop per
/// iteration, which a campaign reports as a timeout that says nothing about the crate.
pub const MAX_DIRECTIVES: usize = 64;

/// One parsed line: `kind:key=value`, with `value` unescaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive<'a> {
    /// Before the first `:`.
    pub kind: &'a str,
    /// Between the `:` and the first `=`; may be empty.
    pub key: &'a str,
    /// After the first `=`, through [`unescape`]; empty when the line has no `=`.
    pub value: String,
}

/// Parses the line grammar, skipping lines without a `:`.
pub fn directives(data: &str) -> impl Iterator<Item = Directive<'_>> {
    data.lines().take(MAX_DIRECTIVES).filter_map(|line| {
        let (kind, rest) = line.split_once(':')?;
        let (key, value) = rest.split_once('=').unwrap_or((rest, ""));
        Some(Directive {
            kind,
            key,
            value: unescape(value),
        })
    })
}

/// Decodes `\n`, `\r`, `\t`, `\\` and `\xNN`, so one input line can carry any byte a header or a
/// JSON string might hold. An `\xNN` that is not valid UTF-8 on its own becomes U+FFFD.
pub fn unescape(raw: &str) -> String {
    String::from_utf8_lossy(&unescape_bytes(raw)).into_owned()
}

/// As [`unescape`], keeping bytes that are not UTF-8: header values may carry them.
pub fn unescape_bytes(raw: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            let mut buf = [0; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        match chars.next() {
            Some('n') => out.push(b'\n'),
            Some('r') => out.push(b'\r'),
            Some('t') => out.push(b'\t'),
            Some('x') => {
                let hex: String = chars.by_ref().take(2).collect();
                match u8::from_str_radix(&hex, 16) {
                    Ok(byte) if hex.len() == 2 => out.push(byte),
                    _ => {
                        out.extend_from_slice(b"\\x");
                        out.extend_from_slice(hex.as_bytes());
                    }
                }
            }
            // An escaped backslash, and a trailing one with nothing after it, are one backslash.
            Some('\\') | None => out.push(b'\\'),
            Some(other) => {
                out.push(b'\\');
                let mut buf = [0; 4];
                out.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out
}

/// Parses `value` as JSON, or takes it as a JSON string when it is not JSON. Lets a directive set
/// a member to any type while a plain word still means the obvious string.
pub fn json_or_string(value: &str) -> serde_json::Value {
    serde_json::from_str(value).unwrap_or_else(|_| serde_json::Value::String(value.to_owned()))
}

/// Parses a signed integer, saturating anything out of range and reading garbage as zero: the
/// grammar is for steering, and a value the fuzzer mangled should still steer somewhere.
pub fn int(value: &str) -> i64 {
    let value = value.trim();
    value.parse().unwrap_or_else(|_| {
        if value.starts_with('-')
            && value.len() > 1
            && value[1..].bytes().all(|b| b.is_ascii_digit())
        {
            i64::MIN
        } else if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
            i64::MAX
        } else {
            0
        }
    })
}

/// The clock every oracle starts at. Far from both ends of `OffsetDateTime`'s range, so offsets
/// the grammar allows stay representable.
///
/// # Panics
/// Never: the timestamp is in range.
pub fn t0() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("in range")
}

/// URL-safe unpadded base64, the encoding of every JOSE segment.
pub fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Joins `header` and `claims` as a JWS signing input and signs it under `key` with `algorithm`.
///
/// # Panics
/// If signing fails, which for the fixed keys here would be a harness bug.
pub fn sign_compact(
    header: &[u8],
    claims: &[u8],
    key: &EncodingKey,
    algorithm: Algorithm,
) -> String {
    let input = format!("{}.{}", b64(header), b64(claims));
    let signature =
        jsonwebtoken::crypto::sign(input.as_bytes(), key, algorithm).expect("fixed key signs");
    format!("{input}.{signature}")
}

/// Throwaway P-256 keys, generated for these oracles; they protect nothing.
const PROOF_KEYS: [&str; 2] = [
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgo/bg2K0F/NAbYH5esUsjRn9eEHtwj5bjmUCPKY1XtwihRANCAARA8CQxf9TtU0MNXuKmpFMbYa6CF7NBrYsx4GY0fmOCAGLhQWlIf4GUJlgD3NJe8q89wTLfFTptFp0rwLnCtDHF",
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgI+nMdASBt/qh+DPwkRD9S2zDJRMko5bD/BtRTYBj2M2hRANCAAT4JfO4CO+M8YYAYyGvSKEUFRcPu12k9231m8x8VwcNTiO6Yaaeuu8t3ZJbeTnQEk6Y+31P9l31V0XS12ekHU7J",
];

/// The seed of the fixed Ed25519 proof key.
const ED25519_PROOF_SEED: u8 = 0x33;

/// A fixed proof key: what signs, the public JWK it embeds, and its RFC 7638 thumbprint.
pub struct ProofKey {
    /// `ES256` for a P-256 key, `EdDSA` for the Ed25519 one.
    pub algorithm: Algorithm,
    /// Signs proofs (both algorithms are deterministic here, ES256 by RFC 6979, so an input
    /// reproduces exactly).
    pub encoding: EncodingKey,
    /// The public JWK, as a JSON object.
    pub jwk: serde_json::Value,
    /// The thumbprint, as `tessera_core::dpop::thumbprint` computes it.
    pub jkt: String,
}

/// How many fixed proof keys there are.
pub const PROOF_KEY_COUNT: usize = 3;

/// Proof key `index` (mod [`PROOF_KEY_COUNT`]): 0 and 1 are P-256, 2 is Ed25519.
///
/// # Panics
/// If a fixed key does not load, which would be a harness bug.
pub fn proof_key(index: usize) -> &'static ProofKey {
    static KEYS: OnceLock<[ProofKey; PROOF_KEY_COUNT]> = OnceLock::new();
    &KEYS.get_or_init(|| {
        let load = |encoding: EncodingKey, algorithm| {
            let jwk = Jwk::from_encoding_key(&encoding, algorithm).expect("public JWK");
            let jkt = tessera_core::dpop::thumbprint(&jwk).expect("thumbprint");
            let jwk = serde_json::to_value(&jwk).expect("JWK serialises");
            ProofKey {
                algorithm,
                encoding,
                jwk,
                jkt,
            }
        };
        let [a, b] = PROOF_KEYS.map(|der| {
            let der = base64::engine::general_purpose::STANDARD
                .decode(der)
                .expect("fixed key decodes");
            load(EncodingKey::from_ec_der(&der), Algorithm::ES256)
        });
        let mut der = PKCS8_ED25519_PREFIX.to_vec();
        der.extend_from_slice(&[ED25519_PROOF_SEED; 32]);
        [a, b, load(EncodingKey::from_ed_der(&der), Algorithm::EdDSA)]
    })[index % PROOF_KEY_COUNT]
}

/// The RFC 8410 PKCS#8 prefix of an Ed25519 private key; the 32-byte seed follows it.
const PKCS8_ED25519_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// The issuer and audience every token oracle runs under.
pub fn profile() -> TokenProfile {
    TokenProfile {
        issuer: "https://reader.example".to_owned(),
        audience: "tessera-fuzz".to_owned(),
    }
}

/// A fixed Ed25519 token key: the crate's signer, and the same key for the oracle to sign with.
pub struct TokenKey {
    /// The crate's signer, for [`TokenKeys::signing`].
    pub signer: Arc<Ed25519Signer>,
    /// The same key, for [`sign_compact`].
    pub encoding: EncodingKey,
    /// Its `kid`.
    pub kid: String,
}

/// Token key `index` (0 or 1), derived from a fixed seed.
///
/// # Panics
/// If the crate refuses a well-formed key, which is itself a finding.
pub fn token_key(index: usize) -> &'static TokenKey {
    static KEYS: OnceLock<[TokenKey; 2]> = OnceLock::new();
    &KEYS.get_or_init(|| {
        [0x11_u8, 0x22].map(|seed| {
            let mut der = PKCS8_ED25519_PREFIX.to_vec();
            der.extend_from_slice(&[seed; 32]);
            let signer = Arc::new(
                Ed25519Signer::from_pkcs8_der(&SecretSlice::from(der.clone()))
                    .expect("a well-formed Ed25519 key loads"),
            );
            let kid = tessera_core::TokenSigner::public_key(signer.as_ref())
                .kid()
                .to_owned();
            TokenKey {
                signer,
                encoding: EncodingKey::from_ed_der(&der),
                kid,
            }
        })
    })[index % 2]
}

/// Keys that sign with token key 0 and verify only it.
///
/// # Panics
/// If the crate refuses a well-formed key set.
pub fn token_keys() -> TokenKeys {
    TokenKeys::signing(profile(), token_key(0).signer.clone(), Rotation::default())
        .expect("a well-formed key set")
}

/// Runs `future` to completion on a fresh current-thread runtime.
///
/// # Panics
/// If the runtime cannot be built.
pub fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
        .block_on(future)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directives_split_on_the_first_colon_and_equals() {
        let parsed: Vec<_> = directives("c:a=b=c\nnot a directive\nx:k\ny:=v\\n").collect();
        assert_eq!(
            parsed,
            [
                Directive {
                    kind: "c",
                    key: "a",
                    value: "b=c".into()
                },
                Directive {
                    kind: "x",
                    key: "k",
                    value: String::new()
                },
                Directive {
                    kind: "y",
                    key: "",
                    value: "v\n".into()
                },
            ]
        );
    }

    #[test]
    fn escapes_decode_and_malformed_ones_stay_literal() {
        assert_eq!(unescape_bytes(r"a\x41\xff\xzz\q\"), b"aA\xff\\xzz\\q\\");
    }

    #[test]
    fn ints_saturate_and_garbage_is_zero() {
        assert_eq!(int("12"), 12);
        assert_eq!(int("99999999999999999999"), i64::MAX);
        assert_eq!(int("-99999999999999999999"), i64::MIN);
        assert_eq!(int("x"), 0);
    }
}
