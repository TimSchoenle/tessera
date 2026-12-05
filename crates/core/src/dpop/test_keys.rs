//! Throwaway P-256 keys and an Ed25519 key for the tests (generated for this purpose; they protect nothing), and a
//! shared replay guard in memory.

use super::jti::ReplayGuard;
use super::key::ProofKey;
use base64::Engine as _;

const KEY_A: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgo/bg2K0F/NAbYH5esUsjRn9eEHtwj5bjmUCPKY1XtwihRANCAARA8CQxf9TtU0MNXuKmpFMbYa6CF7NBrYsx4GY0fmOCAGLhQWlIf4GUJlgD3NJe8q89wTLfFTptFp0rwLnCtDHF";
const KEY_B: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgI+nMdASBt/qh+DPwkRD9S2zDJRMko5bD/BtRTYBj2M2hRANCAAT4JfO4CO+M8YYAYyGvSKEUFRcPu12k9231m8x8VwcNTiO6Yaaeuu8t3ZJbeTnQEk6Y+31P9l31V0XS12ekHU7J";

fn load(der_base64: &str) -> ProofKey {
    let der = base64::engine::general_purpose::STANDARD
        .decode(der_base64)
        .expect("test key decodes");
    ProofKey::from_pkcs8_der(&der).expect("test key loads")
}

pub(crate) fn key_a() -> ProofKey {
    load(KEY_A)
}

pub(crate) fn key_b() -> ProofKey {
    load(KEY_B)
}

/// An Ed25519 key from a fixed seed, wrapped in its RFC 8410 PKCS#8 prefix.
pub(crate) fn key_ed() -> ProofKey {
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&[0x5a; 32]);
    ProofKey::from_ed25519_pkcs8_der(&der).expect("test key loads")
}

/// A shared guard in memory, or one whose store is down.
#[derive(Default)]
pub(crate) struct TestGuard {
    pub(crate) claimed: std::sync::Mutex<std::collections::HashSet<[u8; 32]>>,
    pub(crate) down: bool,
}

/// The error of a guard that is down.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("the guard is down")]
pub(crate) struct Down;

impl ReplayGuard for TestGuard {
    type Error = Down;

    fn claim(
        &self,
        key: [u8; 32],
        _expires_at: time::OffsetDateTime,
    ) -> impl std::future::Future<Output = Result<bool, Down>> + Send {
        std::future::ready(if self.down {
            Err(Down)
        } else {
            Ok(self.claimed.lock().expect("lock").insert(key))
        })
    }
}
