//! `tessera_feed::hint`, the JSON a store publishes on `NOTIFY` or pub/sub when a session ends or
//! an epoch moves. Anyone who can publish on the channel can send one, so `decode` reads
//! untrusted text.
//!
//! # Oracle
//!
//! - Whatever `decode` accepts carries exactly the members it was read from: the kind named by
//!   `k`, the subject in `s`, the epoch in `e`, the session in `id`, and a time within float
//!   precision of `t`.
//! - Every event `encode` writes decodes back to the same event, its time within float
//!   precision: `t` is seconds as an `f64`, so nanoseconds survive only as far as 53 bits do.
//!
//! # Input
//!
//! ```text
//! r:=<payload>                     a raw payload for `decode`
//! e:<subject>=<epoch>,<s>,<ns>     an epoch event to encode and decode
//! g:<subject>=<s>,<ns>             a subject-gone event
//! x:<session>=<s>,<ns>             a session-ended event; the session is a number
//! ```

use tessera_core::Event;
use tessera_feed::hint::{decode, encode};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::support::{directives, int, unescape};

/// Runs one input. Panics on a finding.
///
/// # Panics
/// When a decoded event disagrees with its payload, or an encoded one does not read back.
pub fn check(data: &str) {
    for directive in directives(data) {
        let fields: Vec<i64> = directive.value.split(',').map(int).collect();
        let field = |i: usize| fields.get(i).copied().unwrap_or(0);
        let event = match directive.kind {
            "r" => {
                raw(&directive.value);
                continue;
            }
            "e" => at(field(1), field(2)).map(|at| Event::Epoch {
                subject: unescape(directive.key),
                epoch: field(0),
                at,
            }),
            "g" => at(field(0), field(1)).map(|at| Event::SubjectGone {
                subject: unescape(directive.key),
                at,
            }),
            "x" => at(field(0), field(1)).map(|at| Event::SessionEnded {
                session: session(directive.key),
                at,
            }),
            _ => None,
        };
        if let Some(event) = event {
            round_trip(&event);
        }
    }
}

fn session(key: &str) -> Uuid {
    Uuid::from_u64_pair(0, u64::from_ne_bytes(int(key).to_ne_bytes()))
}

/// A time `seconds` and `nanos` past the epoch, kept to ±3000 years so the float round trip has
/// headroom inside `OffsetDateTime`'s range. The range ends themselves are not this oracle's
/// question: no store writes a change dated in the year 9999.
fn at(seconds: i64, nanos: i64) -> Option<OffsetDateTime> {
    let seconds = seconds.clamp(-95_000_000_000, 95_000_000_000);
    let nanos = i128::from(nanos.rem_euclid(1_000_000_000));
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(seconds) * 1_000_000_000 + nanos).ok()
}

/// Whether `a` and `b` agree within what an `f64` of seconds can carry at their magnitude.
fn close(a: OffsetDateTime, b: OffsetDateTime) -> bool {
    let (a, b) = (a.unix_timestamp_nanos(), b.unix_timestamp_nanos());
    #[expect(clippy::cast_precision_loss, reason = "a tolerance, not a value")]
    let tolerance = (a.unsigned_abs() as f64 * 1e-15).max(1_000.0);
    #[expect(clippy::cast_precision_loss, reason = "compared against a tolerance")]
    let difference = (a - b).unsigned_abs() as f64;
    difference <= tolerance
}

fn same(sent: &Event, read: &Event) -> bool {
    match (sent, read) {
        (
            Event::Epoch { subject, epoch, at },
            Event::Epoch {
                subject: read_subject,
                epoch: read_epoch,
                at: read_at,
            },
        ) => subject == read_subject && epoch == read_epoch && close(*at, *read_at),
        (
            Event::SubjectGone { subject, at },
            Event::SubjectGone {
                subject: read_subject,
                at: read_at,
            },
        ) => subject == read_subject && close(*at, *read_at),
        (
            Event::SessionEnded { session, at },
            Event::SessionEnded {
                session: read_session,
                at: read_at,
            },
        ) => session == read_session && close(*at, *read_at),
        _ => false,
    }
}

fn round_trip(event: &Event) {
    let payload = encode(event);
    let decoded = decode(&payload);
    assert!(
        decoded.as_ref().is_some_and(|d| same(event, d)),
        "{event:?} encoded as {payload:?} decoded as {decoded:?}"
    );
}

fn raw(payload: &str) {
    let Some(event) = decode(payload) else {
        return;
    };
    let value: serde_json::Value =
        serde_json::from_str(payload).expect("decode accepted it, so it is JSON");
    let seconds = value["t"]
        .as_f64()
        .expect("decode accepted it, so `t` is a number");
    let (kind, at) = match &event {
        Event::Epoch { subject, epoch, at } => {
            assert_eq!(value["s"].as_str(), Some(subject.as_str()), "{payload:?}");
            assert_eq!(value["e"].as_i64(), Some(*epoch), "{payload:?}");
            ("epoch", at)
        }
        Event::SubjectGone { subject, at } => {
            assert_eq!(value["s"].as_str(), Some(subject.as_str()), "{payload:?}");
            ("gone", at)
        }
        Event::SessionEnded { session, at } => {
            let id: Uuid = value["id"]
                .as_str()
                .and_then(|id| id.parse().ok())
                .expect("decode accepted it, so `id` is a UUID");
            assert_eq!(&id, session, "{payload:?}");
            ("session", at)
        }
    };
    assert_eq!(value["k"].as_str(), Some(kind), "{payload:?}");
    #[expect(
        clippy::cast_precision_loss,
        reason = "compared within float precision"
    )]
    let decoded_seconds = at.unix_timestamp_nanos() as f64 / 1e9;
    assert!(
        (decoded_seconds - seconds).abs() <= (seconds.abs() * 1e-15).max(1e-6),
        "{payload:?} decoded at {at}"
    );
    round_trip(&event);
}
