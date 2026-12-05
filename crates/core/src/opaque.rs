//! Opaque bearer handles and the digest they are stored as.
//!
//! Several credentials share one shape: a refresh token, the handle a pending sign-in resumes
//! by, a step-up grant, a recovery code, an OAuth link `state`. None is user-chosen, all are
//! high-entropy, and all are stored as a digest so the row is not itself a usable credential.
//!
//! The stored representation must be identical across them, because a lookup matches on it. A
//! second, subtly different encoder (upper-case hex, base64, another digest) would pass every
//! test and never find the row.
//!
//! The digest is plain SHA-256 by default ([`hash_handle`]). A [`HandleHasher`] can key it with
//! a server-side secret instead (HMAC-SHA-256), so that write access to the store alone is not
//! enough to plant a handle that verifies: whoever writes a row also needs the key to compute its
//! digest.

use crate::keys::{Key, KeyError};
use base64::Engine as _;
use hmac::{Hmac, KeyInit as _, Mac as _};
use rand::Rng as _;
use secrecy::{ExposeSecret as _, SecretSlice, SecretString};
use sha2::{Digest as _, Sha256};
use std::fmt::Write as _;

/// Separates handle digests from any other use of a handle key.
const DOMAIN: &[u8] = b"tessera opaque handle v1";

/// The entropy behind a generated handle, in bytes.
const HANDLE_BYTES: usize = 32;

/// Generates a fresh opaque handle, as unpadded URL-safe base64.
///
/// The raw value goes to the client and is never persisted; [`hash_handle`] of it is.
#[must_use]
pub fn generate_handle() -> SecretString {
    let mut bytes = [0u8; HANDLE_BYTES];
    rand::rng().fill_bytes(&mut bytes);
    SecretString::from(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// Returns the stored representation of a handle: lower-case hex SHA-256.
///
/// Not wrapped in a `secrecy` type: the digest discloses nothing about its input, and wrapping
/// it would put an `expose_secret()` on every database call that stores or looks one up.
///
/// A fast hash on purpose. These are 256-bit server-generated tokens, so there is no dictionary
/// for a slow KDF to defend against, and the lookup has to be an indexed equality.
#[must_use]
pub fn hash_handle(raw: &SecretString) -> String {
    sha256_hex(raw.expose_secret().as_bytes())
}

/// Returns the lower-case hex SHA-256 of `bytes`: the one encoding every stored digest uses.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    lower_hex(&Sha256::digest(bytes))
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// One way of digesting a handle for storage.
pub enum HandleScheme {
    /// Lower-case hex SHA-256, as [`hash_handle`] computes it: the default.
    Sha256,
    /// Lower-case hex HMAC-SHA-256 under this key, domain-separated from any other use of it.
    /// The key must be at least [`crate::MIN_KEY_BYTES`] long.
    Hmac(SecretSlice<u8>),
}

impl std::fmt::Debug for HandleScheme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sha256 => f.write_str("Sha256"),
            Self::Hmac(_) => f.write_str("Hmac(<redacted>)"),
        }
    }
}

#[derive(Debug)]
enum Scheme {
    Sha256,
    Hmac(Key),
}

impl Scheme {
    fn new(scheme: HandleScheme) -> Result<Self, KeyError> {
        Ok(match scheme {
            HandleScheme::Sha256 => Self::Sha256,
            HandleScheme::Hmac(secret) => Self::Hmac(Key::new(secret)?),
        })
    }

    fn same_as(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Sha256, Self::Sha256) => true,
            (Self::Hmac(a), Self::Hmac(b)) => a.id == b.id,
            _ => false,
        }
    }

    fn digest(&self, raw: &SecretString) -> String {
        match self {
            Self::Sha256 => hash_handle(raw),
            Self::Hmac(key) => {
                // HMAC accepts any key length (short keys are padded, long ones hashed), so
                // `new_from_slice` cannot fail here.
                let mut mac = <Hmac<Sha256>>::new_from_slice(key.secret.expose_secret())
                    .unwrap_or_else(|_| unreachable!("HMAC accepts a key of any length"));
                mac.update(DOMAIN);
                mac.update(raw.expose_secret().as_bytes());
                lower_hex(&mac.finalize().into_bytes())
            }
        }
    }
}

/// How handles are digested for storage: a current scheme that every new digest uses, and at
/// most one previous scheme whose digests are still looked up.
///
/// The default is plain SHA-256 with no previous scheme, which is what [`hash_handle`] computes.
/// Every scheme produces 64 lower-case hex characters, so switching needs no schema change.
///
/// # Switching schemes
///
/// A stored digest cannot be converted, because the raw handle is gone. Instead, move the old
/// scheme to `previous` and set the new one as `current`: handles stored under either are found,
/// and each refresh stores its successor under the new one.
///
/// A handle still stored under a dropped scheme is no longer found: presenting it is
/// [`NoSession`](crate::SessionError::NoSession), and nothing else happens. That has two
/// consequences, so choose when to drop `previous` with both in mind:
///
/// - A refresh token not refreshed since the switch can no longer refresh, but its session is
///   **not** ended: its access tokens stay valid until they expire, and bringing the scheme back
///   would make the refresh token work again. End such sessions explicitly if they must end.
/// - A token rotated before the switch is no longer recognised when replayed, so its replay no
///   longer ends the session as reuse. Reuse detection for those tokens lasts only while
///   `previous` is kept.
///
/// Keeping `previous` for the session policy's idle limit is the minimum for the first; keeping
/// it for the absolute lifetime preserves reuse detection for every session that predates the
/// switch.
///
/// The same steps move from SHA-256 to a key (`previous: Some(HandleScheme::Sha256)`), from one
/// key to the next, or back to SHA-256. While SHA-256 is the previous scheme, a planted SHA-256
/// digest is still accepted, so keep that window short.
///
/// Thread-safe: it holds only immutable keys.
#[derive(Debug)]
pub struct HandleHasher {
    current: Scheme,
    previous: Option<Scheme>,
}

impl Default for HandleHasher {
    fn default() -> Self {
        Self {
            current: Scheme::Sha256,
            previous: None,
        }
    }
}

impl HandleHasher {
    /// Digests with `current` and also looks up digests made with `previous`.
    ///
    /// # Errors
    /// [`KeyError::Empty`] or [`KeyError::TooShort`] for an unusable HMAC key,
    /// [`KeyError::Repeated`] if both schemes are the same.
    pub fn new(current: HandleScheme, previous: Option<HandleScheme>) -> Result<Self, KeyError> {
        let current = Scheme::new(current)?;
        let previous = previous.map(Scheme::new).transpose()?;
        if previous.as_ref().is_some_and(|p| p.same_as(&current)) {
            return Err(KeyError::Repeated);
        }
        Ok(Self { current, previous })
    }

    /// The digest a new handle is stored under.
    #[must_use]
    pub fn digest(&self, raw: &SecretString) -> String {
        self.current.digest(raw)
    }

    /// Every digest a presented handle may be stored under, current scheme first: look each up
    /// in turn and use the first that matches.
    pub fn candidates<'a>(&'a self, raw: &'a SecretString) -> impl Iterator<Item = String> + 'a {
        std::iter::once(&self.current)
            .chain(&self.previous)
            .map(move |scheme| scheme.digest(raw))
    }
}

#[cfg(test)]
mod tests {
    use super::{HandleHasher, HandleScheme, generate_handle, hash_handle};
    use crate::KeyError;
    use secrecy::{ExposeSecret as _, SecretSlice, SecretString};

    fn key(bytes: &[u8]) -> HandleScheme {
        HandleScheme::Hmac(SecretSlice::from(bytes.to_vec()))
    }

    const KEY_A: &[u8] = b"handle-key-a-0123456789abcdefghi";
    const KEY_B: &[u8] = b"handle-key-b-0123456789abcdefghi";

    #[test]
    fn a_handle_is_url_safe_and_hashes_to_stable_lower_case_hex() {
        let handle = generate_handle();
        assert!(
            handle
                .expose_secret()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "a handle travels in a JSON body and a header; it must need no escaping"
        );

        let digest = hash_handle(&handle);
        assert_eq!(digest.len(), 64);
        assert!(
            digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(
            digest,
            hash_handle(&handle),
            "hashing must be deterministic"
        );
    }

    /// The stored encoding must never change, or every handle already hashed into a database
    /// (refresh tokens among them) stops matching. Pinned to the SHA-256 test vector.
    #[test]
    fn the_stored_encoding_never_changes() {
        assert_eq!(
            hash_handle(&SecretString::from("abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn the_default_hasher_is_plain_sha256() {
        let raw = SecretString::from("abc");
        let hasher = HandleHasher::default();
        assert_eq!(hasher.digest(&raw), hash_handle(&raw));
        assert_eq!(hasher.candidates(&raw).count(), 1);
    }

    /// Pinned like the SHA-256 encoding: a change would orphan every keyed digest stored.
    #[test]
    fn a_keyed_digest_is_domain_separated_hmac_in_lower_case_hex() {
        let raw = SecretString::from("abc");
        let hasher = HandleHasher::new(key(KEY_A), None).expect("hasher");
        let digest = hasher.digest(&raw);
        assert_eq!(
            digest,
            "56ec785bcfa4d4b7512da67ea9a36f73bf899018ea63974b3ff91ecea096959d"
        );
        assert_ne!(digest, hash_handle(&raw));
        let other = HandleHasher::new(key(KEY_B), None).expect("hasher");
        assert_ne!(digest, other.digest(&raw), "the key must matter");
    }

    #[test]
    fn a_switch_looks_up_both_schemes_current_first() {
        let raw = SecretString::from("abc");
        let migrating = HandleHasher::new(key(KEY_A), Some(HandleScheme::Sha256)).expect("hasher");
        let keyed = HandleHasher::new(key(KEY_A), None).expect("hasher");
        let candidates: Vec<String> = migrating.candidates(&raw).collect();
        assert_eq!(candidates, [keyed.digest(&raw), hash_handle(&raw)]);
        assert_eq!(migrating.digest(&raw), keyed.digest(&raw));
    }

    #[test]
    fn an_unusable_or_repeated_scheme_is_refused() {
        assert_eq!(
            HandleHasher::new(key(b""), None).err(),
            Some(KeyError::Empty)
        );
        assert_eq!(
            HandleHasher::new(key(b"short"), None).err(),
            Some(KeyError::TooShort)
        );
        assert_eq!(
            HandleHasher::new(key(KEY_A), Some(key(KEY_A))).err(),
            Some(KeyError::Repeated)
        );
        assert_eq!(
            HandleHasher::new(HandleScheme::Sha256, Some(HandleScheme::Sha256)).err(),
            Some(KeyError::Repeated)
        );
        assert!(HandleHasher::new(HandleScheme::Sha256, Some(key(KEY_A))).is_ok());
    }

    #[test]
    fn debug_shows_no_key() {
        let shown = format!("{:?}", key(KEY_A));
        assert!(!shown.contains("handle-key"), "{shown}");
    }
}
