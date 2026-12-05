//! Async test helpers, so the crate needs no runtime to test itself.

use std::task::Poll;

pub(crate) use futures_executor::block_on;

/// Suspends once, waking itself, so other futures joined with the caller get to run.
pub(crate) async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}
