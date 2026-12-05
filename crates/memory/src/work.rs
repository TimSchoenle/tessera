//! A transaction's view of the store: the committed data it began on, shared rather than copied,
//! and the changes it made, which only a commit applies.

use crate::state::{Delta, Epoch, Rows, Session, State, Token};
use std::sync::Arc;
use tessera_core::{EndReason, Event, NewSession, NewToken};
use time::OffsetDateTime;
use uuid::Uuid;

/// Reads see the transaction's own changes first, then the committed data. Writes copy a
/// committed row into the changes before changing it, so the cost of a transaction follows the
/// rows it touches, not the size of the store.
#[derive(Debug)]
pub(crate) struct Work {
    base: Arc<State>,
    delta: Delta,
}

impl Rows for Work {
    fn session(&self, id: &Uuid) -> Option<&Session> {
        match self.delta.sessions.get(id) {
            Some(change) => change.as_ref(),
            None => self.base.sessions.get(id),
        }
    }

    fn token(&self, id: &Uuid) -> Option<&Token> {
        match self.delta.tokens.get(id) {
            Some(change) => change.as_ref(),
            None => self.base.tokens.get(id),
        }
    }

    fn token_id(&self, hash: &str) -> Option<Uuid> {
        match self.delta.by_hash.get(hash) {
            Some(change) => *change,
            None => self.base.by_hash.get(hash).copied(),
        }
    }

    fn epoch_entry(&self, subject: &str) -> Option<&Epoch> {
        self.delta
            .epochs
            .get(subject)
            .or_else(|| self.base.epochs.get(subject))
    }

    fn sessions(&self) -> impl Iterator<Item = (&Uuid, &Session)> {
        let delta = &self.delta.sessions;
        delta
            .iter()
            .filter_map(|(id, change)| change.as_ref().map(|s| (id, s)))
            .chain(
                self.base
                    .sessions
                    .iter()
                    .filter(|(id, _)| !delta.contains_key(*id)),
            )
    }
}

impl Work {
    pub(crate) fn new(base: Arc<State>) -> Self {
        Self {
            base,
            delta: Delta::default(),
        }
    }

    /// The recorded changes. Releases the committed data, so a commit can apply them in place.
    pub(crate) fn into_delta(self) -> Delta {
        self.delta
    }

    fn session_mut(&mut self, id: Uuid) -> Option<&mut Session> {
        let Self { base, delta } = self;
        delta
            .sessions
            .entry(id)
            .or_insert_with(|| base.sessions.get(&id).cloned())
            .as_mut()
    }

    fn token_mut(&mut self, id: Uuid) -> Option<&mut Token> {
        let Self { base, delta } = self;
        delta
            .tokens
            .entry(id)
            .or_insert_with(|| base.tokens.get(&id).cloned())
            .as_mut()
    }

    pub(crate) fn epoch(&mut self, subject: &str, now: OffsetDateTime) -> i64 {
        if let Some(epoch) = self.epoch_entry(subject) {
            return epoch.value;
        }
        self.delta.epochs.insert(
            subject.to_owned(),
            Epoch {
                value: 1,
                bumped_at: now,
            },
        );
        1
    }

    /// Moves `subject` to its next epoch, as `tessera.bump_epoch` does.
    pub(crate) fn bump(&mut self, subject: &str, now: OffsetDateTime) -> Event {
        let value = self
            .epoch_entry(subject)
            .map_or(2, |epoch| epoch.value.saturating_add(1));
        self.delta.epochs.insert(
            subject.to_owned(),
            Epoch {
                value,
                bumped_at: now,
            },
        );
        Event::Epoch {
            subject: subject.to_owned(),
            epoch: value,
            at: now,
        }
    }

    /// Ends `subject` for good, as `tessera.forget_subject` does: its sessions go and its epoch
    /// becomes unreachable.
    pub(crate) fn forget(&mut self, subject: &str, now: OffsetDateTime) -> Event {
        self.delta.epochs.insert(
            subject.to_owned(),
            Epoch {
                value: i64::MAX,
                bumped_at: now,
            },
        );
        let gone: Vec<(Uuid, Vec<Uuid>)> = self
            .sessions()
            .filter(|(_, s)| s.subject == subject)
            .map(|(id, s)| (*id, s.tokens.clone()))
            .collect();
        for (id, tokens) in gone {
            self.delta.sessions.insert(id, None);
            for token in tokens {
                self.delta.tokens.insert(token, None);
            }
        }
        let stale: Vec<String> = self
            .delta
            .by_hash
            .iter()
            .filter_map(|(hash, change)| change.map(|id| (hash, id)))
            .chain(
                self.base
                    .by_hash
                    .iter()
                    .filter(|(hash, _)| !self.delta.by_hash.contains_key(*hash))
                    .map(|(hash, id)| (hash, *id)),
            )
            .filter(|(_, id)| self.token(id).is_none())
            .map(|(hash, _)| hash.clone())
            .collect();
        for hash in stale {
            self.delta.by_hash.insert(hash, None);
        }
        Event::SubjectGone {
            subject: subject.to_owned(),
            at: now,
        }
    }

    pub(crate) fn create(&mut self, session: &NewSession<'_>) {
        self.delta.sessions.insert(
            session.id,
            Some(Session {
                subject: session.subject.to_owned(),
                jkt: session.jkt.map(str::to_owned),
                device: session.device,
                created_at: session.now,
                absolute_expires_at: session.absolute_expires_at,
                last_refreshed_at: session.now,
                revoked_at: None,
                reason: None,
                tokens: Vec::new(),
            }),
        );
    }

    /// `false` when the session does not exist or the hash is taken, which the database
    /// backends refuse as a constraint violation.
    pub(crate) fn insert(&mut self, token: &NewToken<'_>) -> bool {
        if self.token_id(token.hash).is_some() || self.token(&token.id).is_some() {
            return false;
        }
        let Some(session) = self.session_mut(token.session) else {
            return false;
        };
        session.tokens.push(token.id);
        self.delta
            .by_hash
            .insert(token.hash.to_owned(), Some(token.id));
        self.delta.tokens.insert(
            token.id,
            Some(Token {
                session: token.session,
                expires_at: token.expires_at,
                revoked_at: None,
                replaced_by: None,
            }),
        );
        true
    }

    pub(crate) fn touch(&mut self, session: Uuid, now: OffsetDateTime) {
        if let Some(session) = self.session_mut(session) {
            session.last_refreshed_at = now;
        }
    }

    fn revoke_live(&mut self, session: Uuid, now: OffsetDateTime) {
        let live: Vec<Uuid> = self.session(&session).map_or_else(Vec::new, |s| {
            s.tokens
                .iter()
                .filter(|id| self.token(id).is_some_and(|t| t.revoked_at.is_none()))
                .copied()
                .collect()
        });
        for id in live {
            if let Some(token) = self.token_mut(id) {
                token.revoked_at = Some(now);
            }
        }
    }

    pub(crate) fn rotate(
        &mut self,
        old: Uuid,
        successor: &NewToken<'_>,
        now: OffsetDateTime,
    ) -> Option<bool> {
        if self.token(&old).is_none_or(|t| t.revoked_at.is_some()) {
            return Some(false);
        }
        if let Some(token) = self.token_mut(old) {
            token.revoked_at = Some(now);
            token.replaced_by = Some(successor.id);
        }
        if !self.insert(successor) {
            return None;
        }
        self.touch(successor.session, now);
        Some(true)
    }

    /// `false` when the successor could not be stored.
    pub(crate) fn collapse(&mut self, successor: &NewToken<'_>, now: OffsetDateTime) -> bool {
        // No successor link on these: one of them read as rotated could be recovered in turn.
        self.revoke_live(successor.session, now);
        if !self.insert(successor) {
            return false;
        }
        self.touch(successor.session, now);
        true
    }

    pub(crate) fn end(&mut self, id: Uuid, reason: &EndReason, now: OffsetDateTime) -> bool {
        let Some(session) = self.session_mut(id) else {
            return false;
        };
        let ended = session.revoked_at.is_none();
        if ended {
            session.revoked_at = Some(now);
            session.reason = Some(reason.clone());
        }
        self.revoke_live(id, now);
        ended
    }
}
