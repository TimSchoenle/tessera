//! The configuration through terrace-config's real layers, in a sandbox.

use terrace_config::testing::Harness;
use tessera_core::{PolicyError, dpop::DpopSettings};
use tessera_terrace_example::{BuildError, Config, loader};
use time::Duration;

const TOML: &str = r#"
[policy]
access_ttl = "15m"
leeway = "30s"
idle = "30d"
absolute = "90d"
rotation_grace = "1m"
revocation_lag = "5s"
cache_cap = 100000

[dpop]
origin = "https://app.example"

[feed]
poll = "10s"
"#;

const KEY: &str = "nonce-key-0123456789abcdefghijklmnop";

fn harness() -> Harness {
    Harness::over(loader())
}

#[test]
fn loads_every_section_from_its_layer() {
    let built = harness().run(|jail| {
        jail.config(TOML)?;
        jail.secret("dpop_nonce_key", KEY)?;
        jail.env_key("policy.access_ttl", "10m");
        let config: Config = jail.load()?;
        Ok(config.build().expect("valid"))
    });
    assert_eq!(built.policy.access_ttl, Duration::minutes(10));
    assert_eq!(built.policy.absolute, Duration::days(90));
    assert_eq!(built.dpop.origin.as_str(), "https://app.example/");
    assert_eq!(built.dpop.iat_window, DpopSettings::DEFAULT_IAT_WINDOW);
    assert_eq!(built.feed.poll, std::time::Duration::from_secs(10));
    assert_eq!(
        built.feed.heartbeat,
        tessera_feed::FeedConfig::default().heartbeat
    );
}

#[test]
fn refuses_an_invalid_policy_after_loading() {
    let error = harness().run(|jail| {
        jail.config(TOML.replace(r#"idle = "30d""#, r#"idle = "91d""#))?;
        jail.secret("dpop_nonce_key", KEY)?;
        let config: Config = jail.load()?;
        Ok(config.build().expect_err("idle beyond absolute"))
    });
    assert!(matches!(
        error,
        BuildError::Policy(PolicyError::IdleExceedsAbsolute)
    ));
}

#[test]
fn refuses_a_malformed_duration_while_loading() {
    let failed = harness().run(|jail| {
        jail.config(TOML.replace(r#"leeway = "30s""#, r#"leeway = "30""#))?;
        jail.secret("dpop_nonce_key", KEY)?;
        Ok(jail.load::<Config>().is_err())
    });
    assert!(failed);
}

#[test]
fn refuses_a_short_nonce_key() {
    let error = harness().run(|jail| {
        jail.config(TOML)?;
        jail.secret("dpop_nonce_key", "short")?;
        let config: Config = jail.load()?;
        Ok(config.build().expect_err("short key"))
    });
    assert!(matches!(error, BuildError::NonceKey(_)));
}
