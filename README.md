<!--
Generated from .github/templates/README.md.hbs. Edit that file, not this one.

CI renders it on every pull request and commits the result back to the branch. A push to `main`
whose README.md does not match its template fails the `readme` job in .github/workflows/docs.yml,
which is a required check.

The payload is collected by TimSchoenle/actions/actions/common/readme-variables, which reads
Cargo.toml and walks docs/. The tag the install snippets pin, the MSRV and the licence all
come from there, so the release pull request is the commit that corrects them.

Nothing in this comment may contain a mustache that is not a real reference.
-->

# tessera

Sessions with DPoP-bound access tokens, refresh rotation and fleet-wide revocation for Rust services and clients.

[![Release](https://img.shields.io/github/v/release/TimSchoenle/tessera?sort=semver&filter=v*)](https://github.com/TimSchoenle/tessera/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/TimSchoenle/tessera/ci.yml?branch=main&label=ci)](https://github.com/TimSchoenle/tessera/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/TimSchoenle/tessera/graph/badge.svg)](https://codecov.io/gh/TimSchoenle/tessera)
[![Licence](https://img.shields.io/github/license/TimSchoenle/tessera)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.100-blue)](Cargo.toml)

## What this is

A session system for an HTTP service and its clients. Access tokens carry their own claims and
are checked without a database read; a per-subject epoch, kept current on every instance by a
change feed, refuses them once their session ends. Refresh tokens rotate on every use, and
replaying a rotated one ends the session. Tokens can be bound to a client key with `DPoP`
(RFC 9449), so a stolen token is useless without the key that signs its proofs.

The server crates store sessions in Postgres, SQLite or memory. The client crates handle refresh
and proof signing in a browser (WebAssembly, with a non-extractable WebCrypto key) or a native
application.

## Quick start

```toml
[dependencies]
tessera-axum = { git = "https://github.com/TimSchoenle/tessera", tag = "v0.2.0" }
tessera-memory = { git = "https://github.com/TimSchoenle/tessera", tag = "v0.2.0" }
```

The example is a complete application in memory: sign-in with a `DPoP` proof, a protected route,
refresh and sign-out, with a browser client served at `http://127.0.0.1:3000`.

```bash
git clone https://github.com/TimSchoenle/tessera && cd tessera
cargo run -p tessera-axum --example minimal
```

## Table of contents

- [Features](#features)
- [Installation](#installation)
- [Usage](#usage)
- [Compatibility](#compatibility)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Security](#security)
- [Licence](#licence)

## Features

- A request is authorized from the token and an in-memory revocation cache. The cache stays within
  a configured lag of the store, and when it cannot vouch for a token the request says so, and the
  handler confirms against the store before acting.
- Refresh rotation with reuse detection. A rotated token stays recorded until it expires, so a
  replay ends the session even after pruning ran, while a client that lost a response to the
  network gets a short grace window instead of a sign-out.
- `DPoP` proofs are checked for method, URL, access-token hash, server nonce and replay. A shared
  replay guard (Postgres, SQLite, Redis or memory) refuses a proof seen by any instance.
- A response for an unbound session says `Bearer`, never `DPoP`, so a client detects a downgrade.
- Signing keys renewed in place, such as a Secret rotated by cert-manager, are staged: every
  instance verifies with the new key before any signs with it.
- Postgres revocations travel by `LISTEN`/`NOTIFY`, Redis hints by pub/sub. Every hint is
  confirmed against the store, and a feed that loses its source degrades the cache instead of
  trusting stale state.
- Every storage backend runs the same contract suite from `tessera-testkit`.

## Installation

The crates are a git dependency, not a crates.io release; `publish = false` keeps the names
reserved. Pin a tag: every crate in the workspace shares one version, so name the same tag for all
of them.

```toml
[dependencies]
tessera-axum = { git = "https://github.com/TimSchoenle/tessera", tag = "v0.2.0" }
tessera-pg = { git = "https://github.com/TimSchoenle/tessera", tag = "v0.2.0" }
```

| Crate | Take it for |
| --- | --- |
| `tessera-core` | Tokens, keys, the request gate and the session flows, with no I/O. Every other crate builds on it. |
| `tessera-tower` | A tower layer that authenticates each request once, for any tower-based framework. |
| `tessera-axum` | The `Authenticated` extractor, token responses and the refresh cookie for axum. Re-exports `tessera-tower`. |
| `tessera-feed` | The change feed that keeps the revocation cache current, the signing key file watch and periodic pruning. |
| `tessera-pg` | Postgres storage in its own `tessera` schema, with a `LISTEN`/`NOTIFY` change source. |
| `tessera-sqlite` | SQLite storage in `tessera_`-prefixed tables, with a polling change source. |
| `tessera-redis` | Revocation hints over Redis pub/sub in front of another store, and a shared replay guard. |
| `tessera-memory` | Storage for an application that runs as one process. Nothing survives a restart. |
| `tessera-client` | Client-side refresh: single flight, retry once on 401, one refresh shared between tabs, proof building. |
| `tessera-keys` | Proof keys: WebCrypto in IndexedDB (`web`), software P-256 (`software`), Windows CNG (`windows-cng`). |

The sqlx query caches are committed, so building `tessera-pg` or `tessera-sqlite` needs no
database and no `DATABASE_URL`.

## Usage

[`crates/axum/examples/minimal.rs`](crates/axum/examples/minimal.rs) is the whole wiring in
one file. On Postgres it is three steps:

1. Implement `Host` for your application: how a subject is spelled in a token, the claims every
   token carries, and whether a subject may hold a session.
2. Call `tessera_pg::start(pool, host, keys, policy, cancel)` before your own migrations. It runs
   the `tessera` migrations, builds `Sessions` and spawns the change feed.
3. Put `AuthLayer` in front of your routes and take `Authenticated<Claims>` in handlers.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) covers what a host must keep true once it runs:
locking order, where epochs are bumped, and how sessions end.

To read the policy, the `DPoP` settings and the feed intervals from configuration, turn on the
`serde` feature of `tessera-core` and `tessera-feed`, or `describe` for terrace-config's reference
table and JSON Schema. [docs/CONFIGURATION.md](docs/CONFIGURATION.md) covers the keys, the duration
format and the terrace-config wiring.

## Compatibility

| | Supported |
| --- | --- |
| Rust | 1.100 (edition 2024) |
| Postgres | 18, the version CI runs |
| Browsers | Chrome and Firefox in CI; Safari by hand |

## Documentation

| Document | Purpose |
| --- | --- |
| [tessera](docs/ARCHITECTURE.md) | The session system: access tokens that carry their own authorization claims, a per-subject epoch that flags them stale without a database read per request, rotating refresh tokens with reuse… |
| [Configuration](docs/CONFIGURATION.md) | Reading tessera's settings from configuration files and the environment, with any serde loader, and with terrace-config's reference table, JSON Schema and contract. |

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the commit
convention and the checks CI runs. This README is generated from
`.github/templates/README.md.hbs`; an edit to the output is overwritten by CI.

## Security

Do not open a public issue for a vulnerability. [SECURITY.md](SECURITY.md) has the reporting
instructions and the supported versions.

## Licence

`MIT`. See [LICENSE](LICENSE) for the terms.
