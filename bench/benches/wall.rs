//! Wall-clock benchmarks (criterion): what a request, a refresh and a feed event cost in real
//! time. Noisy on shared runners, so these run on demand; the PR gate counts instructions
//! instead (`instructions.rs`).

use std::hint::black_box;

use criterion::{BatchSize, BenchmarkId, Criterion, criterion_group, criterion_main};
use http::{HeaderMap, HeaderValue};
use tessera_bench::{
    GateParts, HostClaims, access_token, cache, dpop_config, event, forged, memory_sessions, now,
    proof, proof_key, sqlite_sessions, token_keys,
};
use tessera_core::dpop::{JtiWheel, ProofCheck, verify_proof};
use tessera_core::{MintRequest, Presented, mint, verify};
use tessera_memory::{MemoryReplayGuard, MemoryStore};
use time::Duration;
use uuid::Uuid;

fn tokens(c: &mut Criterion) {
    let keys = token_keys();
    let token = access_token(&keys, false);
    let forged = forged(&token);
    let mut group = c.benchmark_group("token");
    group.bench_function("verify", |b| {
        b.iter(|| verify::<HostClaims>(&keys, black_box(&token), Duration::seconds(30), now()));
    });
    group.bench_function("verify_forged", |b| {
        b.iter(|| verify::<HostClaims>(&keys, black_box(&forged), Duration::seconds(30), now()));
    });
    let claims = HostClaims {
        name: "Reader".to_owned(),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    group.bench_function("mint", |b| {
        b.iter(|| {
            let request = MintRequest {
                subject: "reader-1",
                session: Uuid::nil(),
                epoch: 1,
                jkt: None,
                claims: &claims,
                ttl: Duration::minutes(30),
            };
            runtime.block_on(mint(&keys, black_box(&request), now()))
        });
    });
    group.finish();
}

fn proofs(c: &mut Criterion) {
    let keys = token_keys();
    let token = access_token(&keys, true);
    let key = proof_key();
    let config = dpop_config();
    let jkt = key.thumbprint().expect("thumbprint");
    let wheel = JtiWheel::new(100_000_000);
    c.bench_function("dpop/verify_proof", |b| {
        b.iter_batched(
            || proof(&key, &config, "GET", Some(&token)),
            |proof| {
                let check = ProofCheck {
                    method: "GET",
                    path: "/v1/me",
                    access_token: Some(&token),
                    bound_jkt: Some(&jkt),
                };
                verify_proof(black_box(&proof), &check, &config, &wheel, now())
            },
            BatchSize::SmallInput,
        );
    });
}

fn gate(c: &mut Criterion) {
    let parts = GateParts::new(1_000);
    let gate = parts.gate();
    let bearer = access_token(&parts.keys, false);
    let bound = access_token(&parts.keys, true);
    let key = proof_key();
    let guard = MemoryReplayGuard::new(MemoryStore::new());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let mut group = c.benchmark_group("gate");
    group.bench_function("admit_bearer", |b| {
        b.iter(|| {
            let presented = Presented {
                token: black_box(&bearer),
                dpop: false,
                proof: None,
                method: "GET",
                path: "/v1/me",
            };
            runtime.block_on(gate.admit::<HostClaims, _>(&presented, &guard, now()))
        });
    });
    for method in ["GET", "POST"] {
        group.bench_function(BenchmarkId::new("admit_dpop", method), |b| {
            b.iter_batched(
                || proof(&key, &parts.dpop, method, Some(&bound)),
                |proof| {
                    let presented = Presented {
                        token: &bound,
                        dpop: true,
                        proof: Some(&proof),
                        method,
                        path: "/v1/me",
                    };
                    runtime.block_on(gate.admit::<HostClaims, _>(&presented, &guard, now()))
                },
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

fn revocation_cache(c: &mut Criterion) {
    let mut group = c.benchmark_group("cache");
    for markers in [1_000, 10_000, 100_000] {
        let cache = cache(markers);
        group.bench_with_input(BenchmarkId::new("verdict", markers), &cache, |b, cache| {
            b.iter(|| cache.verdict(black_box("reader-1"), Uuid::nil(), 1, now()));
        });
        // The same change every time: it merges into an existing marker, so the cache stays at
        // `markers` and the measurement is the cost of one event at that size.
        let change = event(0);
        cache.apply(&change, now());
        group.bench_with_input(BenchmarkId::new("apply", markers), &cache, |b, cache| {
            b.iter(|| cache.apply(black_box(&change), now()));
        });
    }
    group.finish();
}

fn headers(c: &mut Criterion) {
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_static("DPoP eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJyIn0.c2ln"),
    );
    headers.insert(
        "dpop",
        HeaderValue::from_static("eyJ0eXAiOiJkcG9wK2p3dCJ9.e30.c2ln"),
    );
    c.bench_function("headers/credentials", |b| {
        b.iter(|| {
            tessera_tower::credentials(black_box(&headers)).map(|c| c.map(|c| c.token.len()))
        });
    });
}

fn sessions(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let mut group = c.benchmark_group("sessions");
    let (memory, mut token) = runtime.block_on(memory_sessions(0));
    group.bench_function("refresh/memory", |b| {
        b.iter(|| {
            let minted = runtime
                .block_on(memory.refresh(&token, None, now()))
                .expect("refreshes");
            token = minted.refresh;
        });
    });
    let (sqlite, mut token) = runtime.block_on(sqlite_sessions());
    group.bench_function("refresh/sqlite", |b| {
        b.iter(|| {
            let minted = runtime
                .block_on(sqlite.refresh(&token, None, now()))
                .expect("refreshes");
            token = minted.refresh;
        });
    });
    let reader = tessera_testkit::sessions::Reader("reader-2".to_owned());
    group.bench_function("start/sqlite", |b| {
        b.iter(|| {
            runtime
                .block_on(sqlite.start(&reader, None, None, now()))
                .expect("starts")
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    tokens,
    proofs,
    gate,
    revocation_cache,
    headers,
    sessions
);
criterion_main!(benches);
