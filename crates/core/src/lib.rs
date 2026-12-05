//! The I/O-free core of the tessera session system: the token keys, access-token mint and
//! verify, the in-memory revocation cache that lets a request skip the database, and the
//! decisions a refresh-token rotation makes.
//!
//! Host-agnostic: a host supplies its subject type ([`Subject`]), its own claims (flattened
//! beside the reserved ones, [`RESERVED_CLAIMS`]), its storage ([`Store`]) and, if it likes, its
//! own signer ([`TokenSigner`]). Tokens can be sender-constrained with `DPoP` ([`dpop`]).
//!
//! # Features
//!
//! - `serde`: [`Policy`] and [`dpop::DpopSettings`] read from and write to configuration, with
//!   durations as strings such as `15m` (the `duration` module).
//! - `describe`: both also implement `terrace_describe::Describe`, so terrace-config can render
//!   their reference table, JSON Schema and contract. Pulls `terrace-describe` from git.

mod cache;
mod device;
pub mod dpop;
#[cfg(feature = "serde")]
pub mod duration;
mod gate;
mod keys;
pub mod opaque;
mod policy;
mod refresh;
mod sessions;
mod staged;
mod subject;
mod token;
mod token_keys;

pub use cache::{Event, Health, RevocationCache, Verdict};
pub use device::{BrowserFamily, DeviceLabel, OsFamily};
pub use gate::{AdmitError, Admitted, Gate, Presented, Rejection};
pub use keys::{KeyError, MIN_KEY_BYTES, NonceKeys};
pub use opaque::{HandleHasher, HandleScheme};
pub use policy::{Policy, PolicyError};
pub use refresh::{Decision, Refusal, SessionState, TokenState, decide};
pub use sessions::{
    AccessTokenType, Admission, AuditEvent, EndReason, Ended, Host, HostReason, InvalidReason,
    Minted, NewSession, NewToken, SessionError, SessionInfo, SessionRow, Sessions, Standing, Store,
    TokenRow,
};
pub use staged::StagedKeys;
pub use subject::{Subject, valid_ref};
pub use token::{
    AccessClaims, Confirmation, MintRequest, Outdated, RESERVED_CLAIMS, TOKEN_TYPE, TOKEN_VERSION,
    TokenError, Verified, VersionPolicy, VersionedClaims, mint, reserved_claim_collision, verify,
};
pub use token_keys::{
    Ed25519Signer, PublicKey, Rotation, SharedKeys, SignError, SigningAlgorithm, TokenKeyError,
    TokenKeys, TokenProfile, TokenSigner, generate_signing_key,
};
