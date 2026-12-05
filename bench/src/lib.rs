//! Fixtures shared by the criterion (`benches/wall.rs`) and gungraun (`benches/instructions.rs`)
//! benchmarks, so both measure exactly the same work.
//!
//! Every key is derived from a fixed seed, and the clock is fixed, so instruction counts are
//! comparable across runs and machines. Only `Uuid::now_v7` and the `jti` of a proof stay random,
//! and they cost the same whatever their value.

use std::sync::Arc;

use secrecy::{ExposeSecret as _, SecretSlice, SecretString};
use sqlx::sqlite::SqlitePoolOptions;
use tessera_core::dpop::{DpopConfig, JtiWheel, Nonces, ProofKey};
use tessera_core::{
    Ed25519Signer, Event, Gate, MintRequest, NonceKeys, Policy, RevocationCache, Rotation,
    Sessions, TokenKeys, TokenProfile, mint,
};
use tessera_memory::MemoryStore;
use tessera_sqlite::SqliteStore;
use tessera_testkit::sessions::{Claims, Reader, TestHost};
use time::{Duration, OffsetDateTime};
use url::Url;
use uuid::Uuid;

/// The host claims every token carries.
pub type HostClaims = Claims;

/// The fixed clock.
///
/// # Panics
/// Never: the timestamp is in range.
pub fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("in range")
}

/// The policy every benchmark runs under: the testkit's, with a cap that never degrades the
/// largest cache measured.
pub fn policy() -> Policy {
    Policy {
        cache_cap: 10_000_000,
        ..tessera_testkit::sessions::policy()
    }
}

const PKCS8_ED25519_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// A throwaway P-256 key (it protects nothing), so proofs are signed by the same key every run.
const PROOF_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgo/bg2K0F/NAbYH5esUsjRn9eEHtwj5bjmUCPKY1XtwihRANCAARA8CQxf9TtU0MNXuKmpFMbYa6CF7NBrYsx4GY0fmOCAGLhQWlIf4GUJlgD3NJe8q89wTLfFTptFp0rwLnCtDHF";

/// Token keys that sign with an Ed25519 key from a fixed seed.
///
/// # Panics
/// If the crate refuses a well-formed key.
pub fn token_keys() -> TokenKeys {
    let mut der = PKCS8_ED25519_PREFIX.to_vec();
    der.extend_from_slice(&[0x42; 32]);
    let signer =
        Ed25519Signer::from_pkcs8_der(&SecretSlice::from(der)).expect("a well-formed key loads");
    TokenKeys::signing(
        TokenProfile {
            issuer: "https://reader.example".to_owned(),
            audience: "tessera-testkit".to_owned(),
        },
        Arc::new(signer),
        Rotation::default(),
    )
    .expect("a well-formed key set")
}

/// The proof key.
///
/// # Panics
/// If the fixed key does not load.
pub fn proof_key() -> ProofKey {
    use base64::Engine as _;
    let der = base64::engine::general_purpose::STANDARD
        .decode(PROOF_KEY)
        .expect("fixed key decodes");
    ProofKey::from_pkcs8_der(&der).expect("fixed key loads")
}

/// The deployment's `DPoP` settings.
///
/// # Panics
/// Never: the origin and key are fixed and valid.
pub fn dpop_config() -> DpopConfig {
    DpopConfig {
        origin: Url::parse("https://reader.example").expect("origin"),
        iat_window: Duration::seconds(300),
        nonces: Nonces::new(
            Duration::seconds(120),
            NonceKeys::new(
                SecretSlice::from(b"tessera-bench nonce key 32 bytes".to_vec()),
                None,
            )
            .expect("a 32-byte key"),
        ),
    }
}

/// Runs `future` on a fresh current-thread runtime.
///
/// # Panics
/// If the runtime cannot be built.
pub fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

/// An access token for `reader-1`, bound to the proof key when `bound`.
///
/// # Panics
/// If minting fails.
pub fn access_token(keys: &TokenKeys, bound: bool) -> String {
    let jkt = bound.then(|| proof_key().thumbprint().expect("thumbprint"));
    let claims = Claims {
        name: "Reader".to_owned(),
    };
    let request = MintRequest {
        subject: "reader-1",
        session: Uuid::from_u128(0x0192_f0c4_3b1e_7d2a_9f00_1234_5678_90ab),
        epoch: 1,
        jkt: jkt.as_deref(),
        claims: &claims,
        ttl: Duration::minutes(30),
    };
    block_on(mint(keys, &request, now()))
        .expect("mints")
        .expose_secret()
        .to_owned()
}

/// The same token with one signature character flipped: the forged-token path, which pays for
/// the full signature check.
///
/// Not the last character: of an Ed25519 signature's 86 base64 characters, the last carries only
/// 2 bits, and flipping one of its 4 padding bits leaves a non-canonical encoding the decoder
/// refuses before any curve arithmetic. The `jti` makes each run's signature differ, so the old
/// choice measured the cheap path or the full check depending on that run's last character.
pub fn forged(token: &str) -> String {
    let mut chars: Vec<char> = token.chars().collect();
    let at = chars.len().saturating_sub(10);
    if let Some(c) = chars.get_mut(at) {
        *c = if *c == 'A' { 'B' } else { 'A' };
    }
    chars.into_iter().collect()
}

/// A fresh proof for `method` on `/v1/me`, bound to `token`, with a current nonce.
///
/// # Panics
/// If signing fails.
pub fn proof(key: &ProofKey, config: &DpopConfig, method: &str, token: Option<&str>) -> String {
    let jkt = key.thumbprint().expect("thumbprint");
    let nonce = config.nonces.issue(&jkt, now());
    key.sign(
        method,
        "https://reader.example/v1/me",
        token,
        Some(&nonce),
        now(),
    )
    .expect("signs")
}

/// A healthy cache holding `markers` markers, none of them about `reader-1` or its session, so
/// a lookup walks the map and finds nothing.
pub fn cache(markers: usize) -> RevocationCache {
    let cache = RevocationCache::new(policy(), now());
    cache.load(
        (0..markers).map(|i| {
            if i % 2 == 0 {
                Event::Epoch {
                    subject: format!("subject-{i}"),
                    epoch: 2,
                    at: now(),
                }
            } else {
                Event::SessionEnded {
                    session: Uuid::from_u128(i as u128 + 1),
                    at: now(),
                }
            }
        }),
        now(),
    );
    cache
}

/// One change, as the feed would deliver it.
pub fn event(i: u64) -> Event {
    Event::Epoch {
        subject: format!("fresh-{i}"),
        epoch: 2,
        at: now(),
    }
}

/// Everything a [`Gate`] borrows.
pub struct GateParts {
    /// Token keys.
    pub keys: TokenKeys,
    /// The cache, with 1 000 unrelated markers.
    pub cache: RevocationCache,
    /// `DPoP` settings.
    pub dpop: DpopConfig,
    /// A wheel with room for every proof a run presents.
    pub wheel: JtiWheel,
}

impl GateParts {
    /// The parts, with the cache holding `markers` markers.
    pub fn new(markers: usize) -> Self {
        Self {
            keys: token_keys(),
            cache: cache(markers),
            dpop: dpop_config(),
            wheel: JtiWheel::new(10_000_000),
        }
    }

    /// The gate, binding not required.
    pub fn gate(&self) -> Gate<'_> {
        Gate {
            keys: &self.keys,
            cache: &self.cache,
            dpop: &self.dpop,
            wheel: &self.wheel,
            leeway: Duration::seconds(30),
            require_binding: false,
        }
    }
}

/// The session system over memory, holding `others` sessions of other subjects and one for
/// `reader-1`; returns the system and that session's refresh token.
///
/// # Panics
/// If starting a session fails.
pub async fn memory_sessions(others: usize) -> (Sessions<TestHost, MemoryStore>, SecretString) {
    let sessions = Sessions::new(
        TestHost::default(),
        MemoryStore::new(),
        token_keys(),
        policy(),
    );
    for i in 0..others {
        sessions
            .start(&Reader(format!("other-{i}")), None, None, now())
            .await
            .expect("starts");
    }
    let minted = sessions
        .start(&Reader("reader-1".to_owned()), None, None, now())
        .await
        .expect("starts");
    (sessions, minted.refresh)
}

/// The session system over a fresh, migrated SQLite file, with one session started.
///
/// # Panics
/// If the database cannot be created or the session started.
pub async fn sqlite_sessions() -> (Sessions<TestHost, SqliteStore>, SecretString) {
    let path = std::env::temp_dir().join(format!("tessera-bench-{}.db", Uuid::new_v4().simple()));
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(tessera_sqlite::connect_options(path))
        .await
        .expect("open the database");
    tessera_sqlite::migrate(&pool).await.expect("migrate");
    let sessions = Sessions::new(
        TestHost::default(),
        SqliteStore::new(pool),
        token_keys(),
        policy(),
    );
    let minted = sessions
        .start(&Reader("reader-1".to_owned()), None, None, now())
        .await
        .expect("starts");
    (sessions, minted.refresh)
}
