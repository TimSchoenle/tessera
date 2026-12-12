//! The client half of the tessera session system: keeps an access token fresh without ever
//! running two refreshes at once, retries a call once when its token was refused, and defines
//! the messages browser tabs use to share a single refresh.
//!
//! It also builds the `DPoP` proofs (RFC 9449) that bind tokens to a key, tracking the nonce and
//! clock offset the server reports; the key itself is a [`ProofSigner`] held elsewhere.
//!
//! [`classify_401`] reads a refusal's `WWW-Authenticate` challenges, so a client renews a stale
//! token and leaves a session that is gone alone.
//!
//! Renderer-free and transport-free: the host supplies the refresh itself through
//! [`Refresher`] and the message transport (a `BroadcastChannel` on the web), so the policy here
//! is testable without either.

mod backoff;
mod challenge;
mod http_date;
mod keeper;
mod pending;
mod proof;
mod tabs;

pub use backoff::Backoff;
pub use challenge::{Refusal, classify_401, classify_challenge};
pub use http_date::parse_http_date;
pub use keeper::{
    Classified, Freshness, Generation, Keeper, Mode, RefreshOutcome, Refresher, Renewed,
    needs_refresh,
};
pub use pending::Pending;
pub use proof::{
    KeyError, ProofSigner, ProofState, PublicJwk, access_token_hash, is_bound_token_type,
};
pub use tabs::{
    CHANNEL, CLAIM_WINDOW_MS, Claim, ELECTION_MS, Election, FOLLOWER_WAIT_MS, TabMessage,
};

#[cfg(test)]
mod test_executor;
