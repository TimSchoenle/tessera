//! The data a [`crate::MemoryStore`] holds, and the queries on it. Synchronous. A transaction
//! changes it through [`crate::work::Work`], which records the changes beside it.

use std::collections::HashMap;
use tessera_core::{
    DeviceLabel, EndReason, Event, SessionInfo, SessionRow, SessionState, TokenRow, TokenState,
};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub(crate) struct Session {
    pub(crate) subject: String,
    pub(crate) jkt: Option<String>,
    pub(crate) device: Option<DeviceLabel>,
    pub(crate) created_at: OffsetDateTime,
    pub(crate) absolute_expires_at: OffsetDateTime,
    pub(crate) last_refreshed_at: OffsetDateTime,
    pub(crate) revoked_at: Option<OffsetDateTime>,
    pub(crate) reason: Option<EndReason>,
    pub(crate) tokens: Vec<Uuid>,
}

#[derive(Debug, Clone)]
pub(crate) struct Token {
    pub(crate) session: Uuid,
    pub(crate) expires_at: OffsetDateTime,
    pub(crate) revoked_at: Option<OffsetDateTime>,
    pub(crate) replaced_by: Option<Uuid>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Epoch {
    pub(crate) value: i64,
    pub(crate) bumped_at: OffsetDateTime,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct State {
    pub(crate) sessions: HashMap<Uuid, Session>,
    pub(crate) tokens: HashMap<Uuid, Token>,
    pub(crate) by_hash: HashMap<String, Uuid>,
    pub(crate) epochs: HashMap<String, Epoch>,
}

/// Changes recorded by a transaction, applied to a [`State`] on commit. `None` deletes the row.
#[derive(Debug, Default)]
pub(crate) struct Delta {
    pub(crate) sessions: HashMap<Uuid, Option<Session>>,
    pub(crate) tokens: HashMap<Uuid, Option<Token>>,
    pub(crate) by_hash: HashMap<String, Option<Uuid>>,
    pub(crate) epochs: HashMap<String, Epoch>,
}

/// Row lookups, and the queries built on them, shared by the committed data and a
/// transaction's view of it.
pub(crate) trait Rows {
    fn session(&self, id: &Uuid) -> Option<&Session>;
    fn token(&self, id: &Uuid) -> Option<&Token>;
    fn token_id(&self, hash: &str) -> Option<Uuid>;
    fn epoch_entry(&self, subject: &str) -> Option<&Epoch>;
    fn sessions(&self) -> impl Iterator<Item = (&Uuid, &Session)>;

    /// `subject`'s epoch, `1` when nothing has bumped it, recording nothing.
    fn current_epoch(&self, subject: &str) -> i64 {
        self.epoch_entry(subject).map_or(1, |epoch| epoch.value)
    }

    fn token_row(&self, hash: &str) -> Option<TokenRow> {
        let id = self.token_id(hash)?;
        let token = self.token(&id)?;
        let session = self.session(&token.session)?;
        let successor_live = token.replaced_by.is_some_and(|next| {
            self.token(&next)
                .is_some_and(|next| next.revoked_at.is_none())
        });
        Some(TokenRow {
            id,
            session: token.session,
            subject: session.subject.clone(),
            state: TokenState {
                revoked_at: token.revoked_at,
                replaced_by: token.replaced_by,
                successor_live,
                expires_at: token.expires_at,
            },
        })
    }

    fn live_tokens(&self, session: Uuid) -> usize {
        self.session(&session).map_or(0, |s| {
            s.tokens
                .iter()
                .filter(|id| self.token(id).is_some_and(|t| t.revoked_at.is_none()))
                .count()
        })
    }

    fn session_row(&self, id: Uuid) -> Option<SessionRow> {
        let has_live_token = self.live_tokens(id) > 0;
        self.session(&id).map(|s| SessionRow {
            id,
            subject: s.subject.clone(),
            jkt: s.jkt.clone(),
            state: SessionState {
                revoked_at: s.revoked_at,
                absolute_expires_at: s.absolute_expires_at,
                last_refreshed_at: s.last_refreshed_at,
                has_live_token,
            },
        })
    }

    fn list(&self, subject: &str, now: OffsetDateTime) -> Vec<SessionInfo> {
        let mut live: Vec<SessionInfo> = self
            .sessions()
            .filter(|(_, s)| {
                s.subject == subject && s.revoked_at.is_none() && s.absolute_expires_at > now
            })
            .filter_map(|(id, s)| {
                let latest = s
                    .tokens
                    .iter()
                    .filter_map(|t| self.token(t))
                    .filter(|t| t.revoked_at.is_none() && t.expires_at > now)
                    .map(|t| t.expires_at)
                    .max()?;
                Some(SessionInfo {
                    id: *id,
                    created_at: s.created_at,
                    last_refreshed_at: s.last_refreshed_at,
                    absolute_expires_at: s.absolute_expires_at,
                    renewable_until: latest.min(s.absolute_expires_at),
                    device: s.device,
                })
            })
            .collect();
        live.sort_by_key(|s| std::cmp::Reverse(s.created_at));
        live
    }
}

impl Rows for State {
    fn session(&self, id: &Uuid) -> Option<&Session> {
        self.sessions.get(id)
    }

    fn token(&self, id: &Uuid) -> Option<&Token> {
        self.tokens.get(id)
    }

    fn token_id(&self, hash: &str) -> Option<Uuid> {
        self.by_hash.get(hash).copied()
    }

    fn epoch_entry(&self, subject: &str) -> Option<&Epoch> {
        self.epochs.get(subject)
    }

    fn sessions(&self) -> impl Iterator<Item = (&Uuid, &Session)> {
        self.sessions.iter()
    }
}

impl State {
    /// Applies what a transaction recorded.
    pub(crate) fn apply(&mut self, delta: Delta) {
        apply(&mut self.sessions, delta.sessions);
        apply(&mut self.tokens, delta.tokens);
        apply(&mut self.by_hash, delta.by_hash);
        self.epochs.extend(delta.epochs);
    }

    /// Deletes sessions that ended or passed their absolute limit before `before`, with their
    /// tokens, and tokens that expired before it; returns how many sessions and tokens went.
    ///
    /// A live session's rotated token stays until it expires: its replay is what reuse detection
    /// ends the session on.
    pub(crate) fn prune(&mut self, before: OffsetDateTime) -> (u64, u64) {
        let sessions_before = self.sessions.len();
        let tokens_before = self.tokens.len();
        let ended: Vec<Uuid> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                s.revoked_at.is_some_and(|at| at < before) || s.absolute_expires_at < before
            })
            .map(|(id, _)| *id)
            .collect();
        for id in ended {
            if let Some(session) = self.sessions.remove(&id) {
                for token in session.tokens {
                    self.tokens.remove(&token);
                }
            }
        }
        self.tokens.retain(|_, t| t.expires_at >= before);
        let tokens = &self.tokens;
        for session in self.sessions.values_mut() {
            session.tokens.retain(|id| tokens.contains_key(id));
        }
        self.by_hash.retain(|_, id| tokens.contains_key(id));
        (
            (sessions_before - self.sessions.len()) as u64,
            (tokens_before - self.tokens.len()) as u64,
        )
    }

    /// Every epoch bump and ended session after `since`.
    pub(crate) fn changes_since(&self, since: OffsetDateTime) -> Vec<Event> {
        self.epochs
            .iter()
            .filter(|(_, e)| e.bumped_at > since)
            .map(|(subject, e)| Event::Epoch {
                subject: subject.clone(),
                epoch: e.value,
                at: e.bumped_at,
            })
            .chain(self.sessions.iter().filter_map(|(id, s)| {
                s.revoked_at
                    .filter(|at| *at > since)
                    .map(|at| Event::SessionEnded { session: *id, at })
            }))
            .collect()
    }

    /// The change `hint` claims, as recorded.
    pub(crate) fn confirm(&self, hint: &Event) -> Option<Event> {
        match hint {
            Event::Epoch { subject, .. } | Event::SubjectGone { subject, .. } => {
                self.epochs.get(subject).map(|e| Event::Epoch {
                    subject: subject.clone(),
                    epoch: e.value,
                    at: e.bumped_at,
                })
            }
            Event::SessionEnded { session, .. } => self
                .sessions
                .get(session)
                .and_then(|s| s.revoked_at)
                .map(|at| Event::SessionEnded {
                    session: *session,
                    at,
                }),
        }
    }
}

fn apply<K: Eq + std::hash::Hash, V>(rows: &mut HashMap<K, V>, changes: HashMap<K, Option<V>>) {
    for (key, change) in changes {
        match change {
            Some(row) => rows.insert(key, row),
            None => rows.remove(&key),
        };
    }
}
