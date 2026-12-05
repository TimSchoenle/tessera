//! `terrace_describe::Describe` for the settings a deployment configures (`describe` feature).
//!
//! Written by hand rather than derived: the derive refuses a field typed `Duration` or `Url`,
//! because a type name alone does not say what a file may hold. Here every duration is reported as
//! the string [`crate::duration`] reads, and the origin as a URL string.
//!
//! The docs repeat the fields' own doc comments in configuration terms. The tests below compare
//! the reported keys with what `Serialize` writes, so a renamed or added field fails them.

use crate::Policy;
use crate::dpop::DpopSettings;
use crate::duration::describe_key;
use terrace_describe::{Bound, Bounds, Describe, Leaf, Reload, Sink};

impl Describe for Policy {
    fn describe(sink: &mut Sink) {
        // `Sessions` and `RevocationCache` take the policy by value when they are built.
        sink.reload(Reload::Restart, |sink| {
            sink.deny_unknown_fields();
            describe_key(sink, "access_ttl", "An access token's lifetime.", true);
            describe_key(
                sink,
                "leeway",
                "Clock skew tolerated on a token's expiry across replicas.",
                true,
            );
            describe_key(
                sink,
                "idle",
                "A session ends after this long without a refresh.",
                true,
            );
            describe_key(
                sink,
                "absolute",
                "A session ends this long after it began, however active.",
                true,
            );
            describe_key(
                sink,
                "rotation_grace",
                "How long after its own rotation a refresh token is still honoured, absorbing \
                     a raced or interrupted rotation instead of treating an honest retry as theft.",
                true,
            );
            describe_key(
                sink,
                "revocation_lag",
                "How long the change feed may be silent before the revocation cache stops \
                     trusting itself.",
                true,
            );
            sink.leaf(
                Leaf::new("cache_cap")
                    .docs(
                        "Most revocation markers the cache holds before it stops trusting itself.",
                    )
                    .ty("usize")
                    .bounds(Bounds::new().min(Bound::Integer(1)))
                    .required(true),
            );
        });
    }
}

impl Describe for DpopSettings {
    fn describe(sink: &mut Sink) {
        // The `Authenticator` holding the resulting `DpopConfig` is built once.
        sink.reload(Reload::Restart, |sink| {
            sink.deny_unknown_fields();
            sink.leaf(
                Leaf::new("origin")
                    .docs(
                        "The public origin (and any path prefix) DPoP proofs name, such as \
                         `https://app.example.com`. Configured, never read from the request's \
                         `Host`, which the client controls.",
                    )
                    .ty("String")
                    .required(true),
            );
            describe_key(
                sink,
                "iat_window",
                "How far a proof's `iat` may stray from the server's clock. Wide, because the \
                 nonce supplies freshness.",
                false,
            );
            describe_key(
                sink,
                "nonce_bucket",
                "The length of one nonce bucket. A nonce is accepted for between one and two \
                 buckets.",
                false,
            );
        });
    }
}

#[cfg(test)]
mod tests {
    use crate::Policy;
    use crate::dpop::DpopSettings;
    use terrace_describe::{Description, Field, Node, Reload};
    use time::Duration;

    /// The keys inside the single `restart` scope, after the unknown-field refusal.
    fn fields(description: &Description) -> Vec<&Field> {
        let [Node::Reload(Reload::Restart, inner)] = description.nodes.as_slice() else {
            panic!("not one restart scope: {description:?}");
        };
        let [Node::DenyUnknownFields, keys @ ..] = inner.nodes.as_slice() else {
            panic!("unknown fields are not refused: {inner:?}");
        };
        keys.iter()
            .map(|node| match node {
                Node::Field(field) => &**field,
                other => panic!("not a key: {other:?}"),
            })
            .collect()
    }

    /// Every key `Serialize` writes, in order.
    fn serialized_keys(value: &impl serde::Serialize) -> Vec<String> {
        let serde_json::Value::Object(map) = serde_json::to_value(value).expect("serialize") else {
            panic!("not an object");
        };
        let mut keys: Vec<String> = map.keys().cloned().collect();
        keys.sort();
        keys
    }

    fn described_keys(fields: &[&Field]) -> Vec<String> {
        let mut keys: Vec<String> = fields.iter().map(|field| field.name.clone()).collect();
        keys.sort();
        keys
    }

    #[test]
    fn policy_describes_every_key_it_reads() {
        let policy = Policy {
            access_ttl: Duration::minutes(15),
            leeway: Duration::seconds(30),
            idle: Duration::days(30),
            absolute: Duration::days(90),
            rotation_grace: Duration::seconds(60),
            revocation_lag: Duration::seconds(5),
            cache_cap: 100_000,
        };
        let description = Description::of::<Policy>();
        let fields = fields(&description);
        assert_eq!(described_keys(&fields), serialized_keys(&policy));
        for field in &fields {
            assert!(field.required, "`{}` is not required", field.name);
            assert!(!field.docs.is_empty(), "`{}` is undocumented", field.name);
            assert!(!field.secret, "`{}` is secret", field.name);
        }
        let durations: Vec<_> = fields.iter().filter(|f| f.name != "cache_cap").collect();
        assert!(
            durations
                .iter()
                .all(|f| f.ty.as_deref() == Some("String") && f.docs.contains("A duration"))
        );
    }

    #[test]
    fn dpop_settings_describe_every_key_they_read() {
        let settings = DpopSettings::new(url::Url::parse("https://app.example").expect("url"));
        let description = Description::of::<DpopSettings>();
        let fields = fields(&description);
        assert_eq!(described_keys(&fields), serialized_keys(&settings));
        let required: Vec<_> = fields
            .iter()
            .filter(|field| field.required)
            .map(|field| field.name.as_str())
            .collect();
        assert_eq!(required, ["origin"]);
        assert!(fields.iter().all(|field| !field.docs.is_empty()));
    }
}
