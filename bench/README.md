# Benchmarks

Two harnesses over the same fixtures (`src/lib.rs`), in a workspace of their own so their
dependency trees stay out of the libraries' lockfile and `cargo deny` budget.

| Harness | File | Measures | Use |
|---|---|---|---|
| gungraun (callgrind) | `benches/instructions.rs` | instruction counts, cache hits | the PR gate: deterministic, so a threshold does not flake on shared runners |
| criterion | `benches/wall.rs` | wall-clock time | on demand: real timings, including the SQLite store |

```bash
cd bench
cargo bench --bench wall                 # criterion
cargo install gungraun-runner --version 0.20.1 --locked   # once; must match `gungraun` in Cargo.lock
cargo bench --bench instructions         # needs valgrind
```

Keys and the clock are fixed, so counts compare across runs and machines. A gungraun run keeps
the previous run's numbers and prints the change beside each; `--save-baseline=<name>` and
`--baseline=<name>` compare against a named one.

## What is measured

- `token`: `verify` of a current and of a forged token, and `mint`.
- `dpop/verify_proof`: a bound GET proof.
- `gate`: `Gate::admit` for a bearer token and for a `DPoP` GET and POST: the whole request path.
- `cache`: `verdict` and `apply` at 1 000, 10 000 and 100 000 markers.
- `headers/credentials`: reading `Authorization` and `DPoP`.
- `sessions`: `refresh` over memory (alone, and beside 1 000 and 4 000 other sessions) and over
  SQLite, and `start` over SQLite.

In the gungraun benches, setup and the drop of whatever setup built happen outside the
measurement (`teardown = discard`): dropping a 100 000-marker cache costs far more than a lookup.
