# Configuration

Reading tessera's settings from configuration files and the environment, with any serde loader, and with terrace-config's reference table, JSON Schema and contract.

## What is configurable

| Type | Crate | Keys | Defaults |
| --- | --- | --- | --- |
| `Policy` | `tessera-core` | `access_ttl`, `leeway`, `idle`, `absolute`, `rotation_grace`, `revocation_lag`, `cache_cap` | None: every key is required. |
| `DpopSettings` | `tessera-core` | `origin`, `iat_window`, `nonce_bucket` | `iat_window = "5m"`, `nonce_bucket = "2m"`; `origin` is required. |
| `FeedConfig` | `tessera-feed` | `heartbeat`, `poll`, `reconnect_delay` | `FeedConfig::default()`. |

Each refuses a key it does not declare. Key material is not configuration here: the nonce key and
the signing keys come from wherever the application keeps secrets.
`DpopSettings::into_config(nonce_keys)` joins the settings with the nonce key into the
`DpopConfig` the authenticator takes.

## Features

| Feature | On | Gives |
| --- | --- | --- |
| `serde` | `tessera-core`, `tessera-feed` | `Serialize` and `Deserialize` on the types above. No new dependency. |
| `describe` | `tessera-core`, `tessera-feed` | `terrace_describe::Describe` on the same types. Implies `serde`. |

```toml
[dependencies]
tessera-core = { git = "https://github.com/TimSchoenle/tessera", tag = "v0.1.0", features = ["describe"] }
tessera-feed = { git = "https://github.com/TimSchoenle/tessera", tag = "v0.1.0", features = ["describe"] }
```

## Durations

A duration is a string of one or more terms, each a whole number and a unit, optionally separated
by spaces: `30s`, `15m`, `1h 30m`, `90d`. The units are `ns`, `us`, `ms`, `s`, `m`, `h` and `d`,
and a day is 86 400 seconds. There is no sign and no fraction, so a configured duration is never
negative. A bare number such as `900` is refused rather than guessed at.

`tessera_core::duration` holds the parser and the `serde(with = "…")` modules, for an
application's own durations. With `describe`, `tessera_core::duration::DurationText` publishes the
format as a `Scalar` form, so terrace-config's JSON Schema holds each duration key to a string
pattern: point an application's own duration fields at it with
`#[config(scalar_from = "tessera_core::duration::DurationText")]`.

## Checking a policy

Deserializing checks the syntax of each value, not whether the policy makes sense. Call
`Policy::validate` after loading. It refuses a zero or negative `access_ttl`, `idle`, `absolute`
or `revocation_lag`, a negative `leeway` or `rotation_grace`, an `idle` longer than `absolute`, and
a zero `cache_cap`. A policy built in code is not checked, so an existing deployment keeps booting.

## With terrace-config

Nest the types in the application's configuration root:

```rust
use secrecy::SecretString;
use serde::Deserialize;
use terrace_config::schema::Describe;
use tessera_core::{Policy, dpop::DpopSettings};
use tessera_feed::FeedConfig;

#[derive(Deserialize, Describe)]
#[serde(deny_unknown_fields)]
struct Config {
    #[config(nested)]
    policy: Policy,
    #[config(nested)]
    dpop: DpopSettings,
    /// At least 32 bytes. From the secrets directory, never the TOML file.
    #[config(secret)]
    dpop_nonce_key: SecretString,
    #[config(nested)]
    #[serde(default)]
    feed: FeedConfig,
}
```

Every key is then in the application's reference table and JSON Schema, such as
`TESSERA_POLICY__ACCESS_TTL` for `policy.access_ttl`. All three types are marked `reload =
"restart"`: tessera reads them when its components are built, so a reload does not apply a change.

[`examples/terrace/`](../examples/terrace) is this in full: loading through every layer,
`Policy::validate`, building the `DpopConfig`, and a `schema` binary that renders the reference
table, the example file and the JSON Schema.

### Matching tags

terrace-describe is a git dependency, and Cargo does not unify git dependencies across tags. The
application must use a terrace-config release that depends on the same terrace-describe tag as
tessera, which is `terrace-describe-v1.1.0`, the first with the `Scalar` forms tessera's
durations and URL publish. With mismatched tags
the build fails, because tessera's `Describe` is then a different trait from the one
terrace-config asks for.

While terrace-describe is not on crates.io, a crates.io release of tessera cannot include the
`describe` feature. `serde` has no such limit.
