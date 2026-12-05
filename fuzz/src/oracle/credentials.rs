//! `tessera_tower::credentials`, which reads the `Authorization` and `DPoP` headers of
//! every request before anything else looks at them.
//!
//! # Oracle
//!
//! The contract its documentation states, modelled independently of the implementation:
//!
//! - no `Authorization` header: no credentials, whatever else is there;
//! - more than one `Authorization`, or more than one `DPoP`: `Repeated`;
//! - a value that is not visible ASCII (space and tab allowed): `Malformed`;
//! - `Authorization` is a scheme, one space, and a token that after trimming is `token68`
//!   (RFC 9110 §11.2); the scheme is `Bearer` or `DPoP` in any case; anything else: `Malformed`;
//! - `Authorization: DPoP` without a `DPoP` header: `MissingProof`.
//!
//! And whatever it returns, its `Debug` output must not contain the token or the proof.
//!
//! # Input
//!
//! ```text
//! a:=<value>          an `Authorization` header (repeatable)
//! d:=<value>          a `DPoP` header (repeatable)
//! o:<name>=<value>    any other header
//! ```
//!
//! Values take `\xNN` escapes, so bytes outside ASCII reach the parser.

use http::{HeaderMap, HeaderName, HeaderValue};
use tessera_tower::{Credentials, HeaderError, Scheme, credentials};

use crate::support::{directives, unescape_bytes};

#[derive(Debug, PartialEq, Eq)]
enum Expected {
    None,
    Some {
        scheme: Scheme,
        token: String,
        proof: Option<String>,
    },
    Err(HeaderError),
}

/// Runs one input. Panics on a finding.
///
/// # Panics
/// When the reader disagrees with the model, or leaks a credential through `Debug`.
pub fn check(data: &str) {
    let mut headers = HeaderMap::new();
    let mut authorization = Vec::new();
    let mut dpop = Vec::new();
    for directive in directives(data) {
        let name = match directive.kind {
            "a" => HeaderName::from_static("authorization"),
            "d" => HeaderName::from_static("dpop"),
            "o" => match HeaderName::from_bytes(directive.key.as_bytes()) {
                Ok(name) => name,
                Err(_) => continue,
            },
            _ => continue,
        };
        let bytes = unescape_bytes(&directive.value);
        let Ok(value) = HeaderValue::from_bytes(&bytes) else {
            continue;
        };
        // An `o:` line may name either header too; the model sees it as the reader does.
        match name.as_str() {
            "authorization" => authorization.push(bytes),
            "dpop" => dpop.push(bytes),
            _ => {}
        }
        headers.append(name, value);
    }

    let actual = credentials(&headers);
    if let Ok(Some(found)) = &actual {
        redacted(found);
    }
    let actual = match actual {
        Ok(None) => Expected::None,
        Ok(Some(found)) => Expected::Some {
            scheme: found.scheme,
            token: found.token.to_owned(),
            proof: found.proof.map(str::to_owned),
        },
        Err(error) => Expected::Err(error),
    };
    let expected = model(&authorization, &dpop);
    assert_eq!(actual, expected, "headers: {headers:?}");
}

fn text(bytes: &[u8]) -> Option<&str> {
    bytes
        .iter()
        .all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
        .then(|| std::str::from_utf8(bytes).ok())
        .flatten()
}

fn single(values: &[Vec<u8>]) -> Result<Option<&str>, HeaderError> {
    match values {
        [] => Ok(None),
        [one] => text(one).map(Some).ok_or(HeaderError::Malformed),
        _ => Err(HeaderError::Repeated),
    }
}

fn model(authorization: &[Vec<u8>], dpop: &[Vec<u8>]) -> Expected {
    let value = match single(authorization) {
        Ok(None) => return Expected::None,
        Ok(Some(value)) => value,
        Err(error) => return Expected::Err(error),
    };
    let Some((scheme, token)) = value.split_once(' ') else {
        return Expected::Err(HeaderError::Malformed);
    };
    let token = token.trim_matches([' ', '\t']);
    let body = token.trim_end_matches('=');
    let token68 = !body.is_empty()
        && body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._~+/".contains(c));
    if !token68 {
        return Expected::Err(HeaderError::Malformed);
    }
    let scheme = match scheme.to_ascii_lowercase().as_str() {
        "bearer" => Scheme::Bearer,
        "dpop" => Scheme::Dpop,
        _ => return Expected::Err(HeaderError::Malformed),
    };
    let proof = match single(dpop) {
        Ok(proof) => proof,
        Err(error) => return Expected::Err(error),
    };
    if scheme == Scheme::Dpop && proof.is_none() {
        return Expected::Err(HeaderError::MissingProof);
    }
    Expected::Some {
        scheme,
        token: token.to_owned(),
        proof: proof.map(str::to_owned),
    }
}

/// The `Debug` form names neither secret. Only checked for values long enough not to appear in
/// the fixed text by chance (`"Bearer"` is in it, and so is `"<redacted>"`).
fn redacted(found: &Credentials<'_>) {
    let debug = format!("{found:?}");
    for secret in std::iter::once(found.token).chain(found.proof) {
        if secret.len() >= 12 {
            assert!(
                !debug.contains(secret),
                "`Debug` leaks a credential: {debug}"
            );
        }
    }
}
