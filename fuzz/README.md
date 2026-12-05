# Fuzzing

Seven oracles over the parts of tessera that read untrusted input or hold security state,
reachable two ways.

## Without libFuzzer, on any toolchain

```bash
cd fuzz && cargo test
```

Replays every committed seed, and everything a campaign promoted into `corpus/`, through the
matching oracle, then runs a deterministic generated sweep over the tokens that sit on a rule
boundary. This is what CI gates on, and it is why the oracle bodies live in `src/oracle/` rather
than in the target binaries: `cargo fuzz` needs a nightly-only sanitizer, and an oracle that only
runs under one toolchain is an oracle nobody checks.

`TESSERA_FUZZ_ITERATIONS` sets the sweep budget per oracle. It defaults to 500, so the suite
stays a few seconds; CI raises it. The directory's `rust-toolchain.toml` selects nightly, so this
needs a nightly toolchain installed but no sanitizer.

## With libFuzzer

Run from the **repository root**, not from here.

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run dpop_proof fuzz/corpus/dpop_proof fuzz/seeds/dpop_proof -- -dict=fuzz/dictionaries/tessera.dict
```

Any target name from the table below works in place of `dpop_proof`. `+nightly` is explicit
because `cargo fuzz` runs from the root, where this directory's `rust-toolchain.toml` does not
apply.

The **first** directory on the command line is the one libFuzzer writes newly discovered inputs
into, which is why `corpus/` comes before `seeds/`: `seeds/` is committed and only ever read.

A crash leaves its input under `fuzz/artifacts/<target>/`. Every input is readable text, so read
it, decide whether the crate or the oracle is wrong, and keep it as a named file in
`seeds/<target>/` once it is fixed: from then on `cargo test` replays it everywhere.

## The targets

| Target | Code under test | The claim it defends |
|---|---|---|
| `dpop_proof` | `tessera_core::dpop::verify_proof`, `verify_proof_once` | a proof verifies only if every RFC 9449 check passes, each refusal is the documented one in the documented order, and a verified proof is refused as a replay on both paths |
| `access_token` | `tessera_core::verify`, `mint` | only a well-formed token signed by a held key for this profile verifies; version and expiry decide `Current`, `Stale` or `Outdated` exactly; whatever `mint` writes verifies |
| `session_lifecycle` | `tessera_core::Sessions` over `tessera_memory::MemoryStore` | rotation, reuse detection, race recovery, key binding, logout and ending every session agree with a model of the documented rules, and a session never holds two live refresh tokens |
| `revocation_cache` | `tessera_core::RevocationCache` | a delivered, unexpired revocation always refuses, whatever order, duplication or sweeps the feed brought; nothing else does |
| `credentials` | `tessera_tower::credentials` | the `Authorization` and `DPoP` headers are read exactly as documented, and `Debug` never shows a credential |
| `hint` | `tessera_feed::hint` | a decoded hint carries exactly what its payload says, and every encoded event reads back |
| `http_date` | `tessera_client::parse_http_date` | IMF-fixdate is read exactly, and nothing else is |

Each oracle computes, independently of the code under test, what the input it built *should*
produce, then asserts it. Totality (an `Ok` or a typed error, never a panic) is the floor, not the
point: a verifier that accepts what it should refuse without crashing is the failure mode these
are aimed at, because it is the one that reaches production. Each oracle's module doc states its
oracle, its input grammar, and where it defers to the JWT library.

## Input shape

Readable text rather than a derived `Arbitrary` struct, so seeds stay greppable and a crash
artefact can be read without a decoder. One directive per line, `kind:key=value`; anything that
does not parse is skipped, so a mutation that corrupts one line still exercises the rest.
`\n`, `\r`, `\t`, `\\` and `\xNN` are decoded in values, so one line can carry any byte a header
or a JSON string might hold.

The proof and token oracles sign what they build with fixed throwaway keys (`src/support.rs`),
so a header or claim set the crate's own minting could never produce still carries a valid
signature, and the verifier's checks past the signature are reachable. Both signature schemes are
deterministic, so an input reproduces exactly.
