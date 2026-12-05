//! One module per fuzz target. Each exposes `check(&str)`, which panics on a finding.
//!
//! Totality (an `Ok` or a typed error, never a panic) is the floor, not the point. Each oracle
//! computes, independently of the code under test, what the input it built *should* produce, and
//! asserts it: a verifier that accepts what it should refuse without crashing is the failure that
//! reaches production. Each module's doc states its oracle and its input grammar.

pub mod access_token;
pub mod credentials;
pub mod dpop_proof;
pub mod hint;
pub mod http_date;
pub mod revocation_cache;
pub mod session_lifecycle;
