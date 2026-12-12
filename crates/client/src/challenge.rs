//! Reading the `WWW-Authenticate` challenges a refused request carries (RFC 9449 §7.1,
//! RFC 6750 §3), so a client can tell a token to refresh from a session that is gone.
//!
//! `tessera-tower` writes these; its tests pin each challenge it emits to the [`Refusal`] read
//! here, so the two halves cannot drift apart.

/// Why the server refused a request's credentials, as its challenge reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The token is genuine but stale (expired, or minted before its subject changed): refresh
    /// and retry.
    Stale,
    /// Retry with the nonce the response carries.
    UseNonce,
    /// The proof was refused; a new one, after a clock resync from the response's `Date`, may
    /// succeed.
    InvalidProof,
    /// No usable credentials, or the session ended. Neither a refresh nor a new proof helps.
    Unauthenticated,
}

/// The refusal one `WWW-Authenticate` value reports, or `None` for a scheme other than `DPoP`
/// or `Bearer`.
///
/// A recognised scheme with no `error`, or one this crate does not know, is
/// [`Refusal::Unauthenticated`]: retrying an unknown refusal would resend a request the server
/// already refused for a reason nobody here understood.
#[must_use]
pub fn classify_challenge(value: &str) -> Option<Refusal> {
    let value = value.trim_start();
    let (scheme, params) = value.split_once(char::is_whitespace).unwrap_or((value, ""));
    if !(scheme.eq_ignore_ascii_case("DPoP") || scheme.eq_ignore_ascii_case("Bearer")) {
        return None;
    }
    Some(match error_param(params).as_deref() {
        Some("invalid_token") => Refusal::Stale,
        Some("use_dpop_nonce") => Refusal::UseNonce,
        Some("invalid_dpop_proof") => Refusal::InvalidProof,
        _ => Refusal::Unauthenticated,
    })
}

/// The refusal a `401`'s challenges report: the first that a refresh or a new proof can answer,
/// else [`Refusal::Unauthenticated`], also when there is no challenge at all.
#[must_use]
pub fn classify_401<'a>(challenges: impl IntoIterator<Item = &'a str>) -> Refusal {
    challenges
        .into_iter()
        .filter_map(classify_challenge)
        .find(|refusal| *refusal != Refusal::Unauthenticated)
        .unwrap_or(Refusal::Unauthenticated)
}

/// The `error` auth-param of a challenge's parameter list, unquoted.
///
/// Splits on commas outside quoted strings: a quoted value such as `error_description` may
/// itself contain a comma, and a naive split would read the text after it as a parameter.
fn error_param(params: &str) -> Option<String> {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0;
    let mut found = None;
    for (index, ch) in params.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                found = found.or_else(|| error_value(&params[start..index]));
                start = index + 1;
            }
            _ => {}
        }
    }
    found.or_else(|| error_value(&params[start..]))
}

/// The value of `param` if it is the `error` parameter.
fn error_value(param: &str) -> Option<String> {
    let (name, value) = param.split_once('=')?;
    if !name.trim().eq_ignore_ascii_case("error") {
        return None;
    }
    let value = value.trim();
    let unquoted = value
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(value);
    Some(unquoted.replace("\\\"", "\"").replace("\\\\", "\\"))
}

#[cfg(test)]
mod tests {
    use super::{Refusal, classify_401, classify_challenge};

    #[test]
    fn each_rfc_error_is_read() {
        assert_eq!(
            classify_challenge(r#"DPoP error="invalid_token", algs="ES256 EdDSA""#),
            Some(Refusal::Stale)
        );
        assert_eq!(
            classify_challenge(r#"DPoP error="use_dpop_nonce""#),
            Some(Refusal::UseNonce)
        );
        assert_eq!(
            classify_challenge(r#"dpop algs="ES256", error=invalid_dpop_proof"#),
            Some(Refusal::InvalidProof)
        );
        assert_eq!(
            classify_challenge(r#"Bearer realm="api", error="invalid_token""#),
            Some(Refusal::Stale)
        );
    }

    /// A bare challenge means the session is gone: a client that refreshed and retried on it
    /// resent a wrong-password sign-in the server had already counted.
    #[test]
    fn a_challenge_without_a_known_error_is_unauthenticated() {
        assert_eq!(
            classify_challenge(r#"DPoP algs="ES256 EdDSA""#),
            Some(Refusal::Unauthenticated)
        );
        assert_eq!(classify_challenge("DPoP"), Some(Refusal::Unauthenticated));
        assert_eq!(
            classify_challenge(r#"DPoP error="insufficient_scope""#),
            Some(Refusal::Unauthenticated)
        );
        assert_eq!(classify_challenge(r#"Basic realm="x""#), None);
        assert_eq!(classify_challenge(r#"DPoPx error="invalid_token""#), None);
    }

    /// A substring or naive comma split read `error=` out of another parameter's quoted value.
    #[test]
    fn only_the_error_parameter_itself_is_read() {
        assert_eq!(
            classify_challenge(r#"DPoP error_description="was error=invalid_token""#),
            Some(Refusal::Unauthenticated)
        );
        assert_eq!(
            classify_challenge(
                r#"DPoP error_description="expired, error=invalid_token", error="use_dpop_nonce""#
            ),
            Some(Refusal::UseNonce)
        );
    }

    #[test]
    fn a_401_takes_its_first_answerable_challenge() {
        assert_eq!(
            classify_401([r#"Basic realm="x""#, r#"DPoP algs="ES256""#]),
            Refusal::Unauthenticated
        );
        assert_eq!(
            classify_401([r#"DPoP algs="ES256""#, r#"DPoP error="invalid_token""#]),
            Refusal::Stale
        );
        assert_eq!(classify_401([]), Refusal::Unauthenticated);
    }
}
