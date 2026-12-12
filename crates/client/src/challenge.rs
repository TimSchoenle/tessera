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

/// The refusal one `WWW-Authenticate` field value reports, or `None` when it holds no `DPoP`
/// or `Bearer` challenge.
///
/// A value may hold several challenges (RFC 9110 §11.6.1); each `error` is read only from its
/// own challenge, and the first that a refresh or a new proof can answer wins. A recognised
/// challenge with no `error`, or one this crate does not know, is [`Refusal::Unauthenticated`]:
/// retrying an unknown refusal would resend a request the server already refused for a reason
/// nobody here understood.
#[must_use]
pub fn classify_challenge(value: &str) -> Option<Refusal> {
    let mut seen = None;
    for challenge in challenges(value) {
        let Some(refusal) = challenge.refusal() else {
            continue;
        };
        if refusal != Refusal::Unauthenticated {
            return Some(refusal);
        }
        seen = Some(refusal);
    }
    seen
}

/// The refusal a `401`'s challenges report: the first that a refresh or a new proof can answer,
/// else [`Refusal::Unauthenticated`], also when there is no challenge at all.
#[must_use]
pub fn classify_401<'a>(values: impl IntoIterator<Item = &'a str>) -> Refusal {
    values
        .into_iter()
        .filter_map(classify_challenge)
        .find(|refusal| *refusal != Refusal::Unauthenticated)
        .unwrap_or(Refusal::Unauthenticated)
}

/// One challenge: its scheme and the `error` auth-param, if it carries one.
struct Challenge<'a> {
    scheme: &'a str,
    error: Option<String>,
}

impl Challenge<'_> {
    fn refusal(&self) -> Option<Refusal> {
        if !(self.scheme.eq_ignore_ascii_case("DPoP") || self.scheme.eq_ignore_ascii_case("Bearer"))
        {
            return None;
        }
        Some(match self.error.as_deref() {
            Some("invalid_token") => Refusal::Stale,
            Some("use_dpop_nonce") => Refusal::UseNonce,
            Some("invalid_dpop_proof") => Refusal::InvalidProof,
            _ => Refusal::Unauthenticated,
        })
    }
}

/// The challenges in a field value, in order.
///
/// The value is split on commas outside quoted strings, so a quoted value containing a comma
/// stays whole. A list element whose leading token is followed (after optional whitespace) by
/// `=` is an auth-param of the challenge before it; any other element starts a new challenge,
/// its scheme first and possibly its first auth-param or token68 after whitespace.
fn challenges(value: &str) -> Vec<Challenge<'_>> {
    let mut found: Vec<Challenge<'_>> = Vec::new();
    for element in list_elements(value) {
        let element = element.trim();
        if element.is_empty() {
            continue;
        }
        if let Some((name, param)) = auth_param(element) {
            if let Some(current) = found.last_mut()
                && current.error.is_none()
                && name.eq_ignore_ascii_case("error")
            {
                current.error = Some(param);
            }
            continue;
        }
        let (scheme, rest) = element
            .split_once(char::is_whitespace)
            .unwrap_or((element, ""));
        let error = auth_param(rest.trim())
            .filter(|(name, _)| name.eq_ignore_ascii_case("error"))
            .map(|(_, param)| param);
        found.push(Challenge { scheme, error });
    }
    found
}

/// The elements of a comma-separated list, splitting only outside quoted strings.
fn list_elements(value: &str) -> Vec<&str> {
    let mut elements = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0;
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                elements.push(&value[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    elements.push(&value[start..]);
    elements
}

/// `element` as an auth-param (`token BWS "=" BWS value`), its name and unquoted value; `None`
/// when the token is not followed by `=`, as for a scheme or a token68.
fn auth_param(element: &str) -> Option<(&str, String)> {
    let name_end = element
        .find(|ch: char| ch == '=' || ch.is_whitespace())
        .unwrap_or(element.len());
    let name = &element[..name_end];
    let value = element[name_end..].trim_start().strip_prefix('=')?;
    if name.is_empty() {
        return None;
    }
    let value = value.trim();
    let unquoted = match value
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
    {
        Some(inner) => unescape(inner),
        None => value.to_owned(),
    };
    Some((name, unquoted))
}

/// A quoted string's content with its `quoted-pair`s resolved.
fn unescape(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    out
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

    /// One field value may hold several challenges: reading only the first scheme missed a
    /// stale `DPoP` token after a `Basic` challenge, and reading params across the boundary
    /// pinned another scheme's `error` on `DPoP`.
    #[test]
    fn each_challenge_in_one_value_keeps_its_own_error() {
        assert_eq!(
            classify_challenge(r#"Basic realm="x", DPoP error="invalid_token""#),
            Some(Refusal::Stale)
        );
        assert_eq!(
            classify_challenge(r#"DPoP algs="ES256", Basic realm="x", error="invalid_token""#),
            Some(Refusal::Unauthenticated)
        );
        assert_eq!(
            classify_challenge(
                r#"Basic dXNlcjpwYXNz==, DPoP algs="ES256", error="use_dpop_nonce""#
            ),
            Some(Refusal::UseNonce)
        );
        assert_eq!(classify_challenge(r#"Basic realm="a, b""#), None);
        assert_eq!(
            classify_challenge(r#"DPoP error_description="say \"x\", error=invalid_token""#),
            Some(Refusal::Unauthenticated)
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
