//! Instruction-count benchmarks (gungraun, under callgrind): the PR gate.
//!
//! Instruction counts do not move with a neighbour's load the way wall-clock time does, so a
//! threshold on them catches a real regression without flaking. Only CPU-bound work is here;
//! anything that waits on a database is in `wall.rs`. Setup (keys, minted tokens, signed proofs,
//! filled caches) runs outside the measurement.

#![expect(
    missing_docs,
    reason = "the gungraun macros generate undocumented modules"
)]

use std::hint::black_box;

use gungraun::prelude::*;
use tessera_bench::{
    GateParts, HostClaims, access_token, block_on, cache, dpop_config, event, forged,
    memory_sessions, now, proof, proof_key, token_keys,
};
use tessera_core::dpop::{DpopConfig, JtiWheel, ProofCheck, VerifiedProof, verify_proof};
use tessera_core::{Presented, RevocationCache, TokenKeys, Verdict, verify};
use tessera_memory::{MemoryReplayGuard, MemoryStore};
use time::Duration;
use uuid::Uuid;

/// Drops a benchmark's return value, and with it the setup it hands back, outside the
/// measurement: dropping a 100 000-marker cache costs more than the lookup being measured.
fn discard<T>(value: T) {
    drop(black_box(value));
}

fn keys_and_token(bound: bool) -> (TokenKeys, String) {
    let keys = token_keys();
    let token = access_token(&keys, bound);
    (keys, token)
}

fn keys_and_forged() -> (TokenKeys, String) {
    let (keys, token) = keys_and_token(false);
    let forged = forged(&token);
    (keys, forged)
}

#[library_benchmark]
#[bench::current(args = (false), setup = keys_and_token, teardown = discard)]
#[bench::forged(setup = keys_and_forged, teardown = discard)]
fn token_verify((keys, token): (TokenKeys, String)) -> (bool, TokenKeys, String) {
    let ok = verify::<HostClaims>(&keys, black_box(&token), Duration::seconds(30), now()).is_ok();
    (black_box(ok), keys, token)
}

struct ProofSetup {
    token: String,
    jkt: String,
    proof: String,
    config: DpopConfig,
    wheel: JtiWheel,
}

fn proof_setup() -> ProofSetup {
    let (_, token) = keys_and_token(true);
    let key = proof_key();
    let config = dpop_config();
    ProofSetup {
        jkt: key.thumbprint().expect("thumbprint"),
        proof: proof(&key, &config, "GET", Some(&token)),
        token,
        config,
        wheel: JtiWheel::new(1_000),
    }
}

#[library_benchmark]
#[bench::get(setup = proof_setup, teardown = discard)]
fn dpop_verify_proof(setup: ProofSetup) -> (Option<VerifiedProof>, ProofSetup) {
    let check = ProofCheck {
        method: "GET",
        path: "/v1/me",
        access_token: Some(&setup.token),
        bound_jkt: Some(&setup.jkt),
    };
    let verified = verify_proof(
        black_box(&setup.proof),
        &check,
        &setup.config,
        &setup.wheel,
        now(),
    )
    .ok();
    (black_box(verified), setup)
}

struct GateSetup {
    parts: GateParts,
    token: String,
    proof: Option<String>,
    guard: MemoryReplayGuard,
}

fn gate_setup(bound: bool) -> GateSetup {
    let parts = GateParts::new(1_000);
    let token = access_token(&parts.keys, bound);
    let proof = bound.then(|| proof(&proof_key(), &parts.dpop, "GET", Some(&token)));
    GateSetup {
        parts,
        token,
        proof,
        guard: MemoryReplayGuard::new(MemoryStore::new()),
    }
}

#[library_benchmark]
#[bench::bearer(args = (false), setup = gate_setup, teardown = discard)]
#[bench::dpop_get(args = (true), setup = gate_setup, teardown = discard)]
fn gate_admit(setup: GateSetup) -> (bool, GateSetup) {
    let presented = Presented {
        token: black_box(&setup.token),
        dpop: setup.proof.is_some(),
        proof: setup.proof.as_deref(),
        method: "GET",
        path: "/v1/me",
    };
    let gate = setup.parts.gate();
    let ok = block_on(gate.admit::<HostClaims, _>(&presented, &setup.guard, now())).is_ok();
    (black_box(ok), setup)
}

#[library_benchmark]
#[bench::markers_1k(args = (1_000), setup = cache, teardown = discard)]
#[bench::markers_100k(args = (100_000), setup = cache, teardown = discard)]
fn cache_verdict(cache: RevocationCache) -> (Verdict, RevocationCache) {
    let verdict = cache.verdict(black_box("reader-1"), Uuid::nil(), 1, now());
    (black_box(verdict), cache)
}

#[library_benchmark]
#[bench::markers_1k(args = (1_000), setup = cache, teardown = discard)]
#[bench::markers_10k(args = (10_000), setup = cache, teardown = discard)]
#[bench::markers_100k(args = (100_000), setup = cache, teardown = discard)]
fn cache_apply(cache: RevocationCache) -> RevocationCache {
    cache.apply(black_box(&event(0)), now());
    cache
}

fn refresh_setup(
    others: usize,
) -> (
    tessera_core::Sessions<tessera_testkit::sessions::TestHost, MemoryStore>,
    secrecy::SecretString,
) {
    block_on(memory_sessions(others))
}

#[library_benchmark]
#[bench::memory_alone(args = (0), setup = refresh_setup, teardown = discard)]
#[bench::memory_beside_1k(args = (1_000), setup = refresh_setup, teardown = discard)]
#[bench::memory_beside_4k(args = (4_000), setup = refresh_setup, teardown = discard)]
fn sessions_refresh(
    (sessions, token): (
        tessera_core::Sessions<tessera_testkit::sessions::TestHost, MemoryStore>,
        secrecy::SecretString,
    ),
) -> (
    bool,
    tessera_core::Sessions<tessera_testkit::sessions::TestHost, MemoryStore>,
) {
    let ok = block_on(sessions.refresh(&token, None, now())).is_ok();
    (black_box(ok), sessions)
}

library_benchmark_group!(
    name = request_path,
    benchmarks = [token_verify, dpop_verify_proof, gate_admit, cache_verdict]
);
library_benchmark_group!(name = feed, benchmarks = [cache_apply]);
library_benchmark_group!(name = sessions, benchmarks = [sessions_refresh]);

main!(library_benchmark_groups = request_path, feed, sessions);
