//! tessera's settings loaded with terrace-config: the configuration type an application would
//! write, and the step that turns it into what tessera's constructors take.
//!
//! Tessera itself never depends on terrace-config. Its `describe` feature implements
//! `terrace_describe::Describe` on [`Policy`], [`DpopSettings`] and [`FeedConfig`], so a root like
//! [`Config`] can nest them, and terrace-config renders their keys with the application's own.

use secrecy::{ExposeSecret as _, SecretSlice, SecretString};
use serde::Deserialize;
use terrace_config::Terrace;
use terrace_config::schema::Describe;
use tessera_core::dpop::{DpopConfig, DpopSettings};
use tessera_core::{KeyError, NonceKeys, Policy, PolicyError};
use tessera_feed::FeedConfig;

/// The prefix every layer's names derive from: `TESSERA_CONFIG`, `TESSERA_POLICY__ACCESS_TTL`,
/// `TESSERA_SECRETS_DIR`.
pub const PREFIX: &str = "TESSERA_";

/// The loader, shared by the service and its schema generator so both spell keys the same way.
#[must_use]
pub fn loader() -> Terrace {
    Terrace::new(PREFIX)
}

/// The application's configuration, as far as tessera is concerned.
#[derive(Debug, Deserialize, Describe)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Token and session lifetimes.
    #[config(nested)]
    pub policy: Policy,
    /// `DPoP` proof verification.
    #[config(nested)]
    pub dpop: DpopSettings,
    /// The key `DPoP` nonces are authenticated with, at least 32 bytes. Supply it from the
    /// secrets directory or a `_FILE` variable, never from the TOML file.
    #[config(secret)]
    pub dpop_nonce_key: SecretString,
    /// The change feed's intervals.
    #[config(nested)]
    #[serde(default)]
    pub feed: FeedConfig,
}

/// [`Config`], checked and turned into what tessera's constructors take.
#[derive(Debug)]
pub struct Built {
    /// For `Sessions::new` and `RevocationCache::new`.
    pub policy: Policy,
    /// For the `Authenticator`.
    pub dpop: DpopConfig,
    /// For `run_feed`.
    pub feed: FeedConfig,
}

/// Why a loaded [`Config`] cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// The policy is meaningless as configured.
    #[error(transparent)]
    Policy(#[from] PolicyError),
    /// The nonce key is unusable.
    #[error("dpop_nonce_key: {0}")]
    NonceKey(#[from] KeyError),
}

impl Config {
    /// Checks the policy and builds the `DPoP` config under the configured nonce key.
    ///
    /// # Errors
    /// [`BuildError::Policy`] when [`Policy::validate`] refuses, [`BuildError::NonceKey`] when
    /// the key is empty or shorter than tessera's minimum.
    pub fn build(self) -> Result<Built, BuildError> {
        self.policy.validate()?;
        let key = SecretSlice::from(self.dpop_nonce_key.expose_secret().as_bytes().to_vec());
        let keys = NonceKeys::new(key, None)?;
        Ok(Built {
            policy: self.policy,
            dpop: self.dpop.into_config(keys),
            feed: self.feed,
        })
    }
}

/// The defaults a schema rendering shows: those of the sections that have them.
///
/// Not a whole [`Config`]: the policy has no defaults, and a rendering that showed one would
/// suggest a value nobody chose.
///
/// # Panics
/// Not in practice: the origin is a valid literal, and both sections serialize to plain strings.
#[must_use]
pub fn documented_defaults() -> serde_json::Value {
    let dpop = DpopSettings::new("https://app.example".parse().expect("a valid URL literal"));
    let mut dpop = serde_json::to_value(dpop).expect("settings serialize");
    if let Some(dpop) = dpop.as_object_mut() {
        dpop.remove("origin");
    }
    serde_json::json!({
        "dpop": dpop,
        "feed": FeedConfig::default(),
    })
}
