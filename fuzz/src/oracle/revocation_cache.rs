//! `tessera_core::RevocationCache`, fed the way a real change feed feeds it.
//!
//! It is the per-instance memory that refuses stale tokens and ended sessions without a database
//! read, and its feed may deliver late, twice, out of order, or after a sweep.
//!
//! # Oracle
//!
//! The input writes a true history of changes (epochs only ever rise, a session ends once, and a
//! deleted subject changes no more), then delivers any of them, in any order, any number of times. Asked about a
//! token, a healthy cache must answer:
//!
//! - `SessionEnded` iff an end of that session was delivered and its marker window has not passed;
//! - otherwise `Stale` iff a delivered epoch above the token's, or the subject's deletion, is
//!   within its window (a deletion counts as epoch `i64::MAX`);
//! - otherwise `Current`.
//!
//! Its health is predicted exactly: degraded until the first load and after a feed loss until the
//! next load, healthy otherwise, unless more distinct markers were delivered than the cap allows,
//! after which either answer is accepted. A degraded cache answers `Degraded` and nothing else.
//!
//! # Input
//!
//! ```text
//! cap:=<n>              the policy's marker cap (before anything else; default 1000)
//! e:<subject>=          the subject's epoch rises, now
//! g:<subject>=          the subject is deleted, now
//! x:<session>=          the session ends, now (once); the session is a number
//! d:=<n>                deliver change n of the history (mod its length)
//! l:=                   a full reload: every change so far
//! D:=                   the feed is lost
//! s:=                   sweep
//! w:=<seconds>          time passes (0 to ten days)
//! q:<subject>=<session>,<epoch>   ask about a token
//! ```

use std::collections::{HashMap, HashSet};

use tessera_core::{Event, Health, Policy, RevocationCache, Verdict};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::support::{directives, int, t0, unescape};

fn policy(cap: usize) -> Policy {
    Policy {
        access_ttl: Duration::minutes(30),
        leeway: Duration::seconds(30),
        idle: Duration::days(30),
        absolute: Duration::days(90),
        rotation_grace: Duration::seconds(60),
        revocation_lag: Duration::seconds(5),
        cache_cap: cap,
    }
}

fn session(key: &str) -> Uuid {
    Uuid::from_u64_pair(0, u64::from_ne_bytes(int(key).to_ne_bytes()))
}

fn marker_key(event: &Event) -> String {
    match event {
        Event::Epoch { subject, .. } | Event::SubjectGone { subject, .. } => format!("s:{subject}"),
        Event::SessionEnded { session, .. } => format!("x:{session}"),
    }
}

/// Runs one input. Panics on a finding.
///
/// # Panics
/// When the cache's verdict or health disagrees with the model.
pub fn check(data: &str) {
    let mut cap = 1_000;
    let mut now = t0();
    let mut cache: Option<RevocationCache> = None;
    let mut history: Vec<Event> = Vec::new();
    let mut epochs: HashMap<String, i64> = HashMap::new();
    let mut gone: HashSet<String> = HashSet::new();
    let mut ended: HashSet<Uuid> = HashSet::new();
    let mut delivered: Vec<Event> = Vec::new();
    let mut keys: HashSet<String> = HashSet::new();
    let mut healthy = false;

    for directive in directives(data) {
        if directive.kind == "cap" && cache.is_none() {
            cap = usize::try_from(int(&directive.value))
                .unwrap_or(0)
                .min(1_000_000);
            continue;
        }
        let window = policy(cap).marker_window();
        let cache = cache.get_or_insert_with(|| RevocationCache::new(policy(cap), now));
        let subject = unescape(directive.key).chars().take(32).collect::<String>();
        match directive.kind {
            "e" if !gone.contains(&subject) => {
                let epoch = epochs.entry(subject.clone()).or_insert(1);
                *epoch += 1;
                history.push(Event::Epoch {
                    subject,
                    epoch: *epoch,
                    at: now,
                });
            }
            "g" if !gone.contains(&subject) => {
                gone.insert(subject.clone());
                history.push(Event::SubjectGone { subject, at: now });
            }
            "x" if ended.insert(session(directive.key)) => history.push(Event::SessionEnded {
                session: session(directive.key),
                at: now,
            }),
            "d" if !history.is_empty() => {
                let index =
                    usize::try_from(int(&directive.value).unsigned_abs() % history.len() as u64)
                        .expect("below the history's length");
                let event = history[index].clone();
                cache.apply(&event, now);
                keys.insert(marker_key(&event));
                delivered.push(event);
            }
            "l" => {
                cache.load(history.iter().cloned(), now);
                for event in &history {
                    keys.insert(marker_key(event));
                }
                delivered.extend(history.iter().cloned());
                healthy = true;
            }
            "D" => {
                cache.mark_degraded(now);
                healthy = false;
            }
            "s" => cache.sweep(now),
            "w" => {
                now += Duration::seconds(int(&directive.value).clamp(0, 864_000));
            }
            "q" => {
                let (sid, epoch) = directive
                    .value
                    .split_once(',')
                    .unwrap_or((&directive.value, "0"));
                let (sid, epoch) = (session(sid), int(epoch));
                let actual = cache.verdict(&subject, sid, epoch, now);
                let over_cap = keys.len() > cap;
                let expected = if healthy {
                    expected(&delivered, &subject, sid, epoch, now, window)
                } else {
                    Verdict::Degraded
                };
                assert!(
                    actual == expected || (over_cap && actual == Verdict::Degraded),
                    "verdict({subject:?}, {sid}, {epoch}) at {now}: {actual:?}, expected {expected:?}\n\
                     delivered: {delivered:?}"
                );
                let health = cache.health();
                assert!(
                    matches!(health, Health::Healthy) == healthy
                        || (over_cap && healthy && matches!(health, Health::Degraded { .. })),
                    "health {health:?}, expected healthy = {healthy}"
                );
                assert!(
                    cache.len() <= keys.len(),
                    "more markers than distinct changes delivered"
                );
            }
            _ => {}
        }
    }
}

fn expected(
    delivered: &[Event],
    subject: &str,
    sid: Uuid,
    epoch: i64,
    now: OffsetDateTime,
    window: Duration,
) -> Verdict {
    let live = |at: &OffsetDateTime| at.saturating_add(window) > now;
    let ended = delivered
        .iter()
        .any(|e| matches!(e, Event::SessionEnded { session, at } if *session == sid && live(at)));
    if ended {
        return Verdict::SessionEnded;
    }
    let stale = delivered.iter().any(|e| match e {
        Event::Epoch {
            subject: s,
            epoch: e,
            at,
        } => s == subject && *e > epoch && live(at),
        // A deletion is recorded as epoch `i64::MAX`, above every epoch a store can reach before
        // saturating; a token claiming that epoch itself was never minted.
        Event::SubjectGone { subject: s, at } => s == subject && epoch < i64::MAX && live(at),
        Event::SessionEnded { .. } => false,
    });
    if stale {
        Verdict::Stale
    } else {
        Verdict::Current
    }
}
