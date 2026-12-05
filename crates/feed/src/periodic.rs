//! The loop a backend's periodic cleanup runs in.

use std::fmt::Display;
use std::future::Future;
use std::time::Duration;

use tessera_core::Policy;
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;

/// How often a backend's `spawn_maintenance` prunes spent `DPoP` proof claims.
pub const REPLAY_PRUNE_EVERY: Duration = Duration::from_secs(300);

/// How often a backend's `spawn_maintenance` prunes ended sessions and dead refresh tokens.
pub const SESSION_PRUNE_EVERY: Duration = Duration::from_secs(3600);

/// The time before which a sweep at `now` deletes what it keeps for `keep`; `None` when that
/// reaches before the earliest representable time, so nothing is old enough to go.
#[must_use]
pub fn cutoff(now: OffsetDateTime, keep: time::Duration) -> Option<OffsetDateTime> {
    now.checked_sub(keep)
}

/// Runs `task` with the current time every `every` until `cancel` fires, the first time at once.
///
/// `task` answers how many rows it deleted. A failure is logged under `name` and the loop goes
/// on: a missed sweep only leaves rows for the next. A sweep still running when `cancel` fires
/// is dropped, so `task`'s future must be safe to drop at any await.
///
/// # Panics
/// Outside a Tokio runtime, because it spawns the loop, and if `every` is zero, as
/// `tokio::time::interval` does.
pub fn spawn_periodic<F, Fut, E>(
    name: &'static str,
    every: Duration,
    cancel: CancellationToken,
    mut task: F,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut(OffsetDateTime) -> Fut + Send + 'static,
    Fut: Future<Output = Result<u64, E>> + Send,
    E: Display,
{
    let mut tick = tokio::time::interval(every);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = cancel.cancelled() => return,
                _ = tick.tick() => {}
            }
            let swept = tokio::select! {
                () = cancel.cancelled() => return,
                swept = task(OffsetDateTime::now_utc()) => swept,
            };
            match swept {
                Ok(deleted) => tracing::debug!(task = name, deleted, "pruned"),
                Err(error) => tracing::warn!(task = name, %error, "pruning failed"),
            }
        }
    })
}

/// Spawns a backend's session sweep, the part of `spawn_maintenance` every backend shares.
///
/// Every [`SESSION_PRUNE_EVERY`] until `cancel` fires, `prune` deletes the ended sessions and dead
/// refresh tokens from before the cutoff it is given and answers how many of each it deleted.
///
/// `history` is how long an ended session stays listable. It is raised to
/// [`Policy::marker_window`] if shorter, because an ended session's record is what refuses its
/// last access tokens until they expire, and a feed that starts afresh loads its markers from it.
/// Failures are logged and the loop goes on, as [`spawn_periodic`] does.
///
/// # Panics
/// Outside a Tokio runtime, because it spawns the sweep task. Not on its period:
/// [`SESSION_PRUNE_EVERY`] is not zero.
pub fn spawn_session_prune<F, Fut, E>(
    policy: &Policy,
    history: time::Duration,
    cancel: CancellationToken,
    mut prune: F,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut(OffsetDateTime) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(u64, u64), E>> + Send,
    E: Display,
{
    let history = history.max(policy.marker_window());
    spawn_periodic(
        "tessera sessions",
        SESSION_PRUNE_EVERY,
        cancel,
        move |now| {
            let sweep = cutoff(now, history).map(&mut prune);
            async move {
                match sweep {
                    Some(sweep) => sweep.await.map(|(sessions, tokens)| sessions + tokens),
                    None => Ok(0),
                }
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{cutoff, spawn_periodic, spawn_session_prune};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;

    /// A failing sweep does not end the loop, and cancellation does.
    #[tokio::test]
    async fn a_failed_sweep_keeps_the_loop_running_until_cancelled() {
        let runs = Arc::new(AtomicU32::new(0));
        let cancel = CancellationToken::new();
        let counted = Arc::clone(&runs);
        let task = spawn_periodic(
            "test",
            Duration::from_millis(10),
            cancel.clone(),
            move |_| {
                let run = counted.fetch_add(1, Ordering::SeqCst);
                async move { if run == 0 { Err("down") } else { Ok(1) } }
            },
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while runs.load(Ordering::SeqCst) < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the loop runs on after the failed sweep");
        cancel.cancel();
        task.await.expect("the loop stops on cancellation");
    }

    /// An extreme retention keeps everything instead of panicking.
    ///
    /// The bug this pins: `now - history` panicked for a `history` reaching before the earliest
    /// representable time, which ended the maintenance task silently and stopped pruning for the
    /// life of the process.
    #[test]
    fn an_out_of_range_retention_keeps_everything() {
        let now = time::OffsetDateTime::now_utc();
        assert_eq!(cutoff(now, time::Duration::MAX), None);
        assert_eq!(
            cutoff(now, time::Duration::hours(1)),
            Some(now - time::Duration::hours(1))
        );
    }

    /// Cancellation stops the loop while a sweep is still waiting.
    ///
    /// The bug this pins: the sweep was awaited outside the `select!`, so a sweep stuck behind a
    /// lock (an open `MemoryTx`, a busy database) held shutdown up until it finished.
    #[tokio::test]
    async fn cancellation_stops_a_sweep_that_is_still_waiting() {
        let cancel = CancellationToken::new();
        let started = Arc::new(tokio::sync::Notify::new());
        let notify = Arc::clone(&started);
        let task = spawn_periodic(
            "test",
            Duration::from_secs(3600),
            cancel.clone(),
            move |_| {
                notify.notify_one();
                std::future::pending::<Result<u64, &str>>()
            },
        );
        started.notified().await;
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the pending sweep does not hold up cancellation")
            .expect("the loop stops cleanly");
    }

    /// A `history` shorter than the marker window is raised to it: pruning an ended session's
    /// record sooner would let its last access tokens through.
    #[tokio::test]
    async fn the_session_sweep_keeps_at_least_the_marker_window() {
        let policy = tessera_core::Policy {
            access_ttl: time::Duration::minutes(30),
            leeway: time::Duration::seconds(30),
            idle: time::Duration::days(30),
            absolute: time::Duration::days(90),
            rotation_grace: time::Duration::seconds(60),
            revocation_lag: time::Duration::seconds(5),
            cache_cap: 1_000,
        };
        let (sent, mut seen) = tokio::sync::mpsc::unbounded_channel();
        let cancel = CancellationToken::new();
        let started = time::OffsetDateTime::now_utc();
        let task = spawn_session_prune(
            &policy,
            time::Duration::ZERO,
            cancel.clone(),
            move |before| {
                let sent = sent.clone();
                async move {
                    sent.send(before).map_err(|_| "closed")?;
                    Ok::<_, &str>((2, 3))
                }
            },
        );
        let before = tokio::time::timeout(Duration::from_secs(5), seen.recv())
            .await
            .expect("the first sweep runs at once")
            .expect("a cutoff");
        let received = time::OffsetDateTime::now_utc();
        cancel.cancel();
        task.await.expect("the loop stops on cancellation");
        // The sweep ran somewhere between `started` and `received`, so its cutoff lies the
        // marker window before some instant in that span, however late the first tick came.
        assert!(before >= started - policy.marker_window());
        assert!(before <= received - policy.marker_window());
    }
}
