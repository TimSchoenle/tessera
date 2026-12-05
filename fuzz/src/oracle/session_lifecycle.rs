//! `tessera_core::Sessions` over `tessera_memory::MemoryStore`: sign-in, refresh rotation,
//! reuse detection, race recovery, logout and ending every session of a subject, driven in any
//! order and at any time.
//!
//! # Oracle
//!
//! A model of every session and refresh token, written from the crate's documented rules and kept
//! beside the real store. Before each refresh it predicts the outcome:
//!
//! - a live session bound to a key, refreshed with another proof key or none: `KeyMismatch`, and
//!   the session ends;
//! - a live token: refused as `SessionEnded`, `Expired`, `AbsoluteExpired` or `IdleExpired`, in
//!   that order, else rotated;
//! - a token revoked without a successor: `SessionEnded` if its session ended or within the grace
//!   window of its revocation, else `ReuseDetected`;
//! - a rotated token: recovered (every live token of the session replaced by one new one) only
//!   within the grace window, while its successor is live and its session live and holding a
//!   live token; else `ReuseDetected`, which ends the session;
//! - a host that refuses the subject: `Refused`, and the session ends;
//! - a token stored under a digest scheme the system no longer looks up: `NoSession`, and
//!   nothing changes (logout is a no-op).
//!
//! After every operation the store's count of live refresh tokens, and whether each session has
//! ended, must match the model's, and a session never holds more than one live token. Every
//! minted access token verifies, for its session, subject, binding and the subject's current
//! epoch, which moves by one each time every session of the subject is ended.
//!
//! # Input
//!
//! ```text
//! start:<subject>=<none|0|1>     sign in subject 0 to 3, bound to proof key 0 or 1, or unbound
//! refresh:<token>=<none|0|1>     refresh token n (mod the number issued) with that proof key
//! logout:<token>=                sign out with token n
//! endall:<subject>=              end every session of the subject
//! forge:=                        refresh with a token nobody issued
//! refuse:=                       the host refuses every subject from now on
//! wait:=<seconds>                time passes (0 to 200 days)
//! rekey:=<plain|0|1>             restart on a new refresh-token digest scheme (plain SHA-256 or
//!                                HMAC key 0 or 1), still looking up the one it replaces
//! unkey:=                        restart without looking up the replaced scheme any more
//! ```

use std::collections::HashMap;

use secrecy::{ExposeSecret as _, SecretSlice, SecretString};
use tessera_core::{
    EndReason, HandleHasher, HandleScheme, Policy, SessionError, Sessions, Store as _, Verified,
    verify,
};
use tessera_memory::{MemoryStore, MemoryStoreError};
use tessera_testkit::sessions::{Claims, Reader, TestHost};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::support::{block_on, directives, int, t0};

type System = Sessions<TestHost, MemoryStore>;
type Error = SessionError<MemoryStoreError, &'static str>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Minted,
    NoSession,
    Expired,
    SessionEnded,
    IdleExpired,
    AbsoluteExpired,
    ReuseDetected,
    KeyMismatch,
    Refused,
}

fn outcome(error: &Error) -> Outcome {
    match error {
        SessionError::NoSession => Outcome::NoSession,
        SessionError::Expired => Outcome::Expired,
        SessionError::SessionEnded => Outcome::SessionEnded,
        SessionError::IdleExpired => Outcome::IdleExpired,
        SessionError::AbsoluteExpired => Outcome::AbsoluteExpired,
        SessionError::ReuseDetected => Outcome::ReuseDetected,
        SessionError::KeyMismatch => Outcome::KeyMismatch,
        SessionError::Refused(_) => Outcome::Refused,
        other => panic!("a failure the in-memory store cannot cause: {other:?}"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Live,
    Rotated {
        at: OffsetDateTime,
        successor: usize,
    },
    Revoked {
        at: OffsetDateTime,
    },
}

/// A refresh-token digest scheme: plain SHA-256, or HMAC under fixed key 0 or 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Digest {
    Plain,
    Key(u8),
}

impl Digest {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "plain" => Some(Self::Plain),
            "0" => Some(Self::Key(0)),
            "1" => Some(Self::Key(1)),
            _ => None,
        }
    }

    fn scheme(self) -> HandleScheme {
        match self {
            Self::Plain => HandleScheme::Sha256,
            Self::Key(index) => HandleScheme::Hmac(SecretSlice::from(
                format!("tessera-fuzz handle key {index}, 32 bytes long").into_bytes(),
            )),
        }
    }
}

/// The system under test on a digest scheme, over `store`; refusing every subject if `refused`.
fn system_on(
    store: &MemoryStore,
    current: Digest,
    previous: Option<Digest>,
    refused: bool,
) -> System {
    let hasher = HandleHasher::new(current.scheme(), previous.map(Digest::scheme))
        .expect("distinct fixed schemes");
    let system = tessera_testkit::sessions::sessions(store.clone()).with_handle_hasher(hasher);
    if refused {
        system.host().refuse();
    }
    system
}

struct Token {
    raw: SecretString,
    /// The scheme it was stored under.
    digest: Digest,
    session: usize,
    expires_at: OffsetDateTime,
    state: State,
}

struct Session {
    id: Uuid,
    subject: usize,
    jkt: Option<String>,
    ended: bool,
    absolute_expires_at: OffsetDateTime,
    last_refreshed_at: OffsetDateTime,
}

struct Model {
    policy: Policy,
    sessions: Vec<Session>,
    tokens: Vec<Token>,
    /// The epoch each subject's tokens must carry: first seen, then one more per `endall`.
    epochs: HashMap<usize, i64>,
    refused: bool,
    /// The scheme new tokens are stored under, and the replaced one still looked up.
    current: Digest,
    previous: Option<Digest>,
}

impl Model {
    fn live_tokens(&self, session: usize) -> usize {
        self.tokens
            .iter()
            .filter(|t| t.session == session && t.state == State::Live)
            .count()
    }

    fn end(&mut self, session: usize, now: OffsetDateTime) {
        self.sessions[session].ended = true;
        for token in &mut self.tokens {
            if token.session == session && token.state == State::Live {
                token.state = State::Revoked { at: now };
            }
        }
    }

    /// Whether token `index` is stored under a scheme the system still looks up.
    fn findable(&self, index: usize) -> bool {
        let digest = self.tokens[index].digest;
        digest == self.current || Some(digest) == self.previous
    }

    /// What `refresh` must do with token `index`, presented with `proof`.
    fn predict(&self, index: usize, proof: Option<&str>, now: OffsetDateTime) -> Outcome {
        if !self.findable(index) {
            return Outcome::NoSession;
        }
        let token = &self.tokens[index];
        let session = &self.sessions[token.session];
        if !session.ended && session.jkt.is_some() && session.jkt.as_deref() != proof {
            return Outcome::KeyMismatch;
        }
        let grace = self.policy.rotation_grace;
        let limits = || {
            if session.ended {
                Some(Outcome::SessionEnded)
            } else if token.expires_at <= now {
                Some(Outcome::Expired)
            } else if session.absolute_expires_at <= now {
                Some(Outcome::AbsoluteExpired)
            } else if session.last_refreshed_at + self.policy.idle <= now {
                Some(Outcome::IdleExpired)
            } else {
                None
            }
        };
        let decided = match token.state {
            State::Live => limits().unwrap_or(Outcome::Minted),
            State::Revoked { at } => {
                if session.ended || now - at <= grace {
                    Outcome::SessionEnded
                } else {
                    Outcome::ReuseDetected
                }
            }
            State::Rotated { at, successor } => {
                let successor_live = self.tokens[successor].state == State::Live;
                if now - at > grace
                    || !successor_live
                    || self.live_tokens(token.session) == 0
                    || session.ended
                {
                    Outcome::ReuseDetected
                } else {
                    limits().unwrap_or(Outcome::Minted)
                }
            }
        };
        if decided == Outcome::Minted && self.refused {
            Outcome::Refused
        } else {
            decided
        }
    }
}

fn proof_key(value: &str) -> Option<String> {
    match value {
        "0" | "1" => Some(format!("jkt-{value}")),
        _ => None,
    }
}

fn subject(index: usize) -> Reader {
    Reader(format!("reader-{index}"))
}

/// Runs one input. Panics on a finding.
///
/// # Panics
/// When the session system disagrees with the model.
#[expect(
    clippy::too_many_lines,
    reason = "one model, read top to bottom in the order the code under test checks"
)]
pub fn check(data: &str) {
    let store = MemoryStore::new();
    let mut system: System = tessera_testkit::sessions::sessions(store.clone());
    let mut model = Model {
        policy: *system.policy(),
        sessions: Vec::new(),
        tokens: Vec::new(),
        epochs: HashMap::new(),
        refused: false,
        current: Digest::Plain,
        previous: None,
    };
    let mut now = t0();

    block_on(async {
        for (step, d) in directives(data).enumerate() {
            let pick = |len: usize| {
                usize::try_from(int(d.key).unsigned_abs() % (len.max(1) as u64)).expect("fits")
            };
            match d.kind {
                "start" => {
                    let who = pick(4);
                    let jkt = proof_key(&d.value);
                    let result = system.start(&subject(who), jkt.as_deref(), None, now).await;
                    if model.refused {
                        assert!(
                            matches!(result, Err(SessionError::Refused(_))),
                            "step {step}: {result:?}"
                        );
                        continue;
                    }
                    let minted =
                        result.unwrap_or_else(|e| panic!("step {step}: start failed: {e:?}"));
                    model.sessions.push(Session {
                        id: minted.session,
                        subject: who,
                        jkt: jkt.clone(),
                        ended: false,
                        absolute_expires_at: now + model.policy.absolute,
                        last_refreshed_at: now,
                    });
                    let session = model.sessions.len() - 1;
                    access(&mut model, session, &minted.access, now, step);
                    assert_eq!(minted.jkt, jkt, "step {step}: start's binding");
                    model.tokens.push(Token {
                        raw: minted.refresh,
                        digest: model.current,
                        session,
                        expires_at: now + model.policy.idle,
                        state: State::Live,
                    });
                }
                "refresh" if !model.tokens.is_empty() => {
                    let index = pick(model.tokens.len());
                    let proof = proof_key(&d.value);
                    let expected = model.predict(index, proof.as_deref(), now);
                    let raw = model.tokens[index].raw.clone();
                    let result = system.refresh(&raw, proof.as_deref(), now).await;
                    let actual = result.as_ref().map_or_else(outcome, |_| Outcome::Minted);
                    assert_eq!(
                        actual, expected,
                        "step {step}: refresh of token {index} ({:?}) at {now}",
                        model.tokens[index].state
                    );
                    let session = model.tokens[index].session;
                    match (result, expected) {
                        (Ok(minted), _) => {
                            assert_eq!(minted.session, model.sessions[session].id, "step {step}");
                            assert_eq!(minted.jkt, model.sessions[session].jkt, "step {step}");
                            access(&mut model, session, &minted.access, now, step);
                            if model.tokens[index].state == State::Live {
                                model.tokens[index].state = State::Rotated {
                                    at: now,
                                    successor: model.tokens.len(),
                                };
                            } else {
                                // A recovery: every live token of the session is replaced.
                                for token in &mut model.tokens {
                                    if token.session == session && token.state == State::Live {
                                        token.state = State::Revoked { at: now };
                                    }
                                }
                            }
                            model.sessions[session].last_refreshed_at = now;
                            model.tokens.push(Token {
                                raw: minted.refresh,
                                digest: model.current,
                                session,
                                expires_at: now + model.policy.idle,
                                state: State::Live,
                            });
                        }
                        (
                            Err(_),
                            Outcome::KeyMismatch | Outcome::ReuseDetected | Outcome::Refused,
                        ) => {
                            model.end(session, now);
                        }
                        (Err(_), _) => {}
                    }
                }
                "logout" if !model.tokens.is_empty() => {
                    let index = pick(model.tokens.len());
                    let raw = model.tokens[index].raw.clone();
                    system
                        .logout(&raw, now)
                        .await
                        .unwrap_or_else(|e| panic!("step {step}: logout failed: {e:?}"));
                    if model.findable(index) {
                        model.end(model.tokens[index].session, now);
                    }
                }
                "endall" => {
                    let who = pick(4);
                    let store = system.store();
                    let mut tx = store.begin().await.expect("begin");
                    let ended = system
                        .end_all(&mut tx, &subject(who), EndReason::Logout, now)
                        .await
                        .unwrap_or_else(|e| panic!("step {step}: end_all failed: {e:?}"));
                    store.commit(tx).await.expect("commit");
                    let mut expected: Vec<Uuid> = Vec::new();
                    for index in 0..model.sessions.len() {
                        if model.sessions[index].subject == who && !model.sessions[index].ended {
                            expected.push(model.sessions[index].id);
                            model.end(index, now);
                        }
                    }
                    let mut actual = ended.sessions().to_vec();
                    actual.sort();
                    expected.sort();
                    assert_eq!(actual, expected, "step {step}: sessions end_all ended");
                    system.finish(ended).await;
                    if let Some(epoch) = model.epochs.get_mut(&who) {
                        *epoch += 1;
                    }
                }
                "forge" => {
                    let forged = SecretString::from(format!("forged-{step}"));
                    let result = system.refresh(&forged, None, now).await;
                    assert!(
                        matches!(result, Err(SessionError::NoSession)),
                        "step {step}: {result:?}"
                    );
                    system
                        .logout(&forged, now)
                        .await
                        .expect("logout of nothing succeeds");
                }
                "refuse" => {
                    system.host().refuse();
                    model.refused = true;
                }
                "wait" => now += Duration::seconds(int(&d.value).clamp(0, 200 * 86_400)),
                "rekey" => {
                    let Some(next) = Digest::parse(&d.value) else {
                        continue;
                    };
                    if next == model.current {
                        continue;
                    }
                    model.previous = Some(model.current);
                    model.current = next;
                    system = system_on(&store, model.current, model.previous, model.refused);
                }
                "unkey" => {
                    model.previous = None;
                    system = system_on(&store, model.current, None, model.refused);
                }
                _ => continue,
            }
            invariants(&system, &model, step);
        }
    });
}

/// Checks a freshly minted access token, and records the subject's epoch the first time.
fn access(
    model: &mut Model,
    session: usize,
    token: &SecretString,
    now: OffsetDateTime,
    step: usize,
) {
    let keys = tessera_testkit::sessions::keys();
    let Ok(Verified::Current(claims)) =
        verify::<Claims>(&keys, token.expose_secret(), Duration::ZERO, now)
    else {
        panic!("step {step}: a token minted now does not verify as current");
    };
    let row = &model.sessions[session];
    assert_eq!(claims.sid, row.id, "step {step}: sid");
    assert_eq!(claims.sub, subject(row.subject).0, "step {step}: sub");
    assert_eq!(claims.cnf.map(|c| c.jkt), row.jkt, "step {step}: cnf");
    let epoch = *model.epochs.entry(row.subject).or_insert(claims.uep);
    assert_eq!(claims.uep, epoch, "step {step}: the subject's epoch");
}

fn invariants(system: &System, model: &Model, step: usize) {
    let store = system.store();
    for (index, session) in model.sessions.iter().enumerate() {
        let live = store.live_tokens(session.id);
        assert!(
            live <= 1,
            "step {step}: session {index} holds {live} live refresh tokens"
        );
        assert_eq!(
            live,
            model.live_tokens(index),
            "step {step}: live tokens of session {index}"
        );
        assert_eq!(
            store.end_reason(session.id).is_some(),
            session.ended,
            "step {step}: whether session {index} ended"
        );
    }
}
