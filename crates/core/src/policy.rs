//! The lifetimes and bounds a deployment configures.

use time::Duration;

/// How long tokens and sessions live, and how long the cache trusts itself.
///
/// With the `serde` feature it reads from configuration, every key required and every duration a
/// string such as `15m`. Values read that way are not checked: call
/// [`Policy::validate`] after loading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct Policy {
    /// An access token's lifetime.
    #[cfg_attr(feature = "serde", serde(with = "crate::duration"))]
    pub access_ttl: Duration,
    /// Clock skew tolerated on `exp` across replicas.
    #[cfg_attr(feature = "serde", serde(with = "crate::duration"))]
    pub leeway: Duration,
    /// A session ends after this long without a refresh.
    #[cfg_attr(feature = "serde", serde(with = "crate::duration"))]
    pub idle: Duration,
    /// A session ends this long after it began, however active.
    #[cfg_attr(feature = "serde", serde(with = "crate::duration"))]
    pub absolute: Duration,
    /// How long after its own rotation a refresh token is still honoured, absorbing a raced or
    /// interrupted rotation instead of treating an honest retry as theft.
    #[cfg_attr(feature = "serde", serde(with = "crate::duration"))]
    pub rotation_grace: Duration,
    /// How long the change feed may be silent before the cache stops trusting itself.
    #[cfg_attr(feature = "serde", serde(with = "crate::duration"))]
    pub revocation_lag: Duration,
    /// Most markers the cache holds before it stops trusting itself.
    pub cache_cap: usize,
}

/// Why a [`Policy`] cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// A lifetime or interval is zero or negative.
    #[error("the policy's `{0}` must be longer than zero")]
    NotPositive(&'static str),
    /// A tolerance is negative.
    #[error("the policy's `{0}` must not be negative")]
    Negative(&'static str),
    /// `idle` is longer than `absolute`, so the idle limit can never end a session.
    #[error("the policy's `idle` is longer than its `absolute` lifetime")]
    IdleExceedsAbsolute,
    /// `cache_cap` is zero, so the cache could never trust itself.
    #[error("the policy's `cache_cap` must be at least 1")]
    ZeroCacheCap,
}

impl Policy {
    /// How long a marker has to be kept: until every token minted before it has expired on its
    /// own, leeway included.
    #[must_use]
    ///
    /// Saturating: the fields are public, and an extreme one must not panic the cache or the
    /// feed that call this.
    pub fn marker_window(&self) -> Duration {
        self.access_ttl
            .saturating_add(self.leeway.saturating_mul(2))
    }

    /// Checks the values that make the policy meaningless, for one read from configuration.
    ///
    /// Nothing else calls this: a policy built in code is trusted as written, so an existing
    /// deployment does not start refusing to boot.
    ///
    /// # Errors
    /// The first violation found, in field order: a non-positive `access_ttl`, `idle`,
    /// `absolute` or `revocation_lag`; a negative `leeway` or `rotation_grace`; `idle` longer than
    /// `absolute`; a zero `cache_cap`.
    pub fn validate(&self) -> Result<(), PolicyError> {
        let positive = [
            ("access_ttl", self.access_ttl),
            ("idle", self.idle),
            ("absolute", self.absolute),
            ("revocation_lag", self.revocation_lag),
        ];
        if let Some((name, _)) = positive.iter().find(|(_, value)| !value.is_positive()) {
            return Err(PolicyError::NotPositive(name));
        }
        let non_negative = [
            ("leeway", self.leeway),
            ("rotation_grace", self.rotation_grace),
        ];
        if let Some((name, _)) = non_negative.iter().find(|(_, value)| value.is_negative()) {
            return Err(PolicyError::Negative(name));
        }
        if self.idle > self.absolute {
            return Err(PolicyError::IdleExceedsAbsolute);
        }
        if self.cache_cap == 0 {
            return Err(PolicyError::ZeroCacheCap);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Policy, PolicyError};
    use time::Duration;

    fn policy() -> Policy {
        Policy {
            access_ttl: Duration::minutes(15),
            leeway: Duration::seconds(30),
            idle: Duration::days(30),
            absolute: Duration::days(90),
            rotation_grace: Duration::seconds(60),
            revocation_lag: Duration::seconds(5),
            cache_cap: 100_000,
        }
    }

    #[test]
    fn accepts_a_sensible_policy() {
        assert_eq!(policy().validate(), Ok(()));
        // Zero tolerances are allowed: no skew, no grace.
        let strict = Policy {
            leeway: Duration::ZERO,
            rotation_grace: Duration::ZERO,
            idle: Duration::days(90),
            ..policy()
        };
        assert_eq!(strict.validate(), Ok(()));
    }

    #[test]
    fn refuses_each_violation() {
        let cases = [
            (
                Policy {
                    access_ttl: Duration::ZERO,
                    ..policy()
                },
                PolicyError::NotPositive("access_ttl"),
            ),
            (
                Policy {
                    idle: Duration::seconds(-1),
                    ..policy()
                },
                PolicyError::NotPositive("idle"),
            ),
            (
                Policy {
                    absolute: Duration::ZERO,
                    idle: Duration::ZERO,
                    ..policy()
                },
                PolicyError::NotPositive("idle"),
            ),
            (
                Policy {
                    revocation_lag: Duration::ZERO,
                    ..policy()
                },
                PolicyError::NotPositive("revocation_lag"),
            ),
            (
                Policy {
                    leeway: Duration::seconds(-1),
                    ..policy()
                },
                PolicyError::Negative("leeway"),
            ),
            (
                Policy {
                    rotation_grace: Duration::seconds(-1),
                    ..policy()
                },
                PolicyError::Negative("rotation_grace"),
            ),
            (
                Policy {
                    idle: Duration::days(91),
                    ..policy()
                },
                PolicyError::IdleExceedsAbsolute,
            ),
            (
                Policy {
                    cache_cap: 0,
                    ..policy()
                },
                PolicyError::ZeroCacheCap,
            ),
        ];
        for (policy, expected) in cases {
            assert_eq!(policy.validate(), Err(expected), "{policy:?}");
        }
    }

    #[cfg(feature = "serde")]
    #[test]
    fn reads_and_writes_configuration() {
        let json = r#"{
            "access_ttl": "15m",
            "leeway": "30s",
            "idle": "30d",
            "absolute": "90d",
            "rotation_grace": "60s",
            "revocation_lag": "5s",
            "cache_cap": 100000
        }"#;
        let read: Policy = serde_json::from_str(json).unwrap();
        assert_eq!(read, policy());
        let written = serde_json::to_value(read).unwrap();
        assert_eq!(written["absolute"], "90d");
        assert_eq!(written["rotation_grace"], "1m");
        assert_eq!(serde_json::from_value::<Policy>(written).unwrap(), policy());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn refuses_a_missing_or_unknown_key() {
        let missing = r#"{"access_ttl": "15m"}"#;
        assert!(serde_json::from_str::<Policy>(missing).is_err());

        let mut unknown = serde_json::to_value(policy()).unwrap();
        unknown["acess_ttl"] = "15m".into();
        assert!(serde_json::from_value::<Policy>(unknown).is_err());
    }
}
