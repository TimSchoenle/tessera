# Contributing

## Commits

Every commit message and pull request title is a [Conventional Commit](https://www.conventionalcommits.org):
`type(scope): subject`, with an imperative, lower-case subject and no trailing period. The scope is
the crate without its `tessera-` prefix (`core`, `pg`, `client`, …) or the surface (`ci`, `deps`).
release-please reads these to write the changelog and pick the next version, so a mistyped type
mis-versions the release instead of failing anything. A breaking change says so with `!` before
the colon and a `BREAKING CHANGE:` footer.

## Checks

CI runs everything below. Locally, the offline set is:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --features integration -- -D warnings
cargo test --workspace
cargo check -p tessera-keys --features web --target wasm32-unknown-unknown
```

The integration suites need Docker for Postgres and Redis:

```bash
cargo test --workspace --features integration
```

## Generated files

`README.md` is rendered from `.github/templates/README.md.hbs` by CI; edit the template. Each
`crates/*/.sqlx` directory is the offline query cache: after changing a `query!`, run
`cargo sqlx prepare -- --all-targets --features integration` in that crate against a migrated
database.

## Code

- `#[expect(…, reason = "…")]`, never `#[allow]`.
- Every secret value is a `secrecy` type, never a `String` or `Vec<u8>`.
- A fix that could silently come back gets a test whose doc comment names the bug.
