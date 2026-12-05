//! Reading the credentials a request presents: `Authorization` and the `DPoP` proof.

use http::HeaderMap;
use http::header::AUTHORIZATION;

/// The `DPoP` proof header's name.
pub const DPOP: &str = "dpop";

/// How an access token was presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// `Authorization: Bearer`: an unbound token, refused once `DPoP` is required.
    Bearer,
    /// `Authorization: DPoP`, with a proof alongside.
    Dpop,
}

/// An access token as presented, with the proof if there was one.
///
/// The token is a borrowed `&str`, not a `secrecy` type: it is borrowed from a request header
/// the caller can neither own nor zeroize, so a wrapper would add an allocation and no
/// protection. `Debug` redacts it instead.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Credentials<'a> {
    /// The scheme it came under.
    pub scheme: Scheme,
    /// The token.
    pub token: &'a str,
    /// The `DPoP` proof.
    pub proof: Option<&'a str>,
}

impl std::fmt::Debug for Credentials<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("scheme", &self.scheme)
            .field("token", &"<redacted>")
            .field("proof", &self.proof.map(|_| "<redacted>"))
            .finish()
    }
}

/// Credential headers that cannot be read unambiguously.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// `Authorization` or `DPoP` appears more than once: which one counts would be a guess.
    Repeated,
    /// Not valid header text, an unknown scheme, or a token that is not `token68`.
    Malformed,
    /// `Authorization: DPoP` without exactly one proof.
    MissingProof,
}

/// The access token a request presents, or `None` when it presents none.
///
/// The scheme is matched case-insensitively (RFC 9110 §11.1).
///
/// # Errors
/// [`HeaderError`] when the headers are repeated, malformed, or a `DPoP` token lacks its proof.
pub fn credentials(headers: &HeaderMap) -> Result<Option<Credentials<'_>>, HeaderError> {
    let Some(authorization) = single(headers, AUTHORIZATION.as_str())? else {
        return Ok(None);
    };
    let (scheme, token) = authorization
        .split_once(' ')
        .ok_or(HeaderError::Malformed)?;
    let token = token.trim();
    if !is_token68(token) {
        return Err(HeaderError::Malformed);
    }
    let scheme = if scheme.eq_ignore_ascii_case("bearer") {
        Scheme::Bearer
    } else if scheme.eq_ignore_ascii_case("dpop") {
        Scheme::Dpop
    } else {
        return Err(HeaderError::Malformed);
    };
    let proof = dpop_proof(headers)?;
    if scheme == Scheme::Dpop && proof.is_none() {
        return Err(HeaderError::MissingProof);
    }
    Ok(Some(Credentials {
        scheme,
        token,
        proof,
    }))
}

/// The `DPoP` proof header, which sign-in and refresh carry without a token.
///
/// # Errors
/// [`HeaderError::Repeated`] for more than one, [`HeaderError::Malformed`] for non-text.
pub fn dpop_proof(headers: &HeaderMap) -> Result<Option<&str>, HeaderError> {
    single(headers, DPOP)
}

/// Whether `token` is `token68` (RFC 9110 §11.2), the credential syntax of both schemes
/// (RFC 6750 §2.1, RFC 9449 §7.1): base64url and base64 characters, then optional `=` padding.
fn is_token68(token: &str) -> bool {
    let body = token.trim_end_matches('=');
    !body.is_empty()
        && body.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, HeaderError> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(HeaderError::Repeated);
    }
    first.to_str().map(Some).map_err(|_| HeaderError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                http::HeaderName::from_bytes(name.as_bytes()).expect("name"),
                HeaderValue::from_str(value).expect("value"),
            );
        }
        map
    }

    #[test]
    fn a_dpop_token_comes_with_its_proof_and_a_bearer_token_alone() {
        let h = headers(&[("authorization", "DPoP tok"), ("dpop", "proof")]);
        assert_eq!(
            credentials(&h),
            Ok(Some(Credentials {
                scheme: Scheme::Dpop,
                token: "tok",
                proof: Some("proof")
            }))
        );
        let h = headers(&[("authorization", "bearer tok")]);
        assert_eq!(
            credentials(&h),
            Ok(Some(Credentials {
                scheme: Scheme::Bearer,
                token: "tok",
                proof: None
            }))
        );
        assert_eq!(credentials(&HeaderMap::new()), Ok(None));
    }

    #[test]
    fn debug_output_never_contains_the_token_or_proof() {
        let h = headers(&[
            ("authorization", "DPoP secret.token"),
            ("dpop", "secret-proof"),
        ]);
        let shown = format!("{:?}", credentials(&h));
        assert!(!shown.contains("secret"));
    }

    /// Found by the `credentials` fuzz oracle: a tab inside the token was accepted.
    #[test]
    fn a_token_outside_token68_is_malformed() {
        for value in [
            "Bearer a\tb",
            "Bearer a,b",
            "Bearer =abc",
            "Bearer a=b",
            "Bearer \"t\"",
        ] {
            let h = headers(&[("authorization", value)]);
            assert_eq!(credentials(&h), Err(HeaderError::Malformed), "{value}");
        }
        let padded = headers(&[("authorization", "Bearer dG9rZW4=")]);
        assert_eq!(
            credentials(&padded).map(|c| c.map(|c| c.token)),
            Ok(Some("dG9rZW4="))
        );
    }

    #[test]
    fn ambiguous_or_incomplete_credentials_are_refused() {
        let repeated = headers(&[
            ("authorization", "DPoP a"),
            ("authorization", "DPoP b"),
            ("dpop", "p"),
        ]);
        assert_eq!(credentials(&repeated), Err(HeaderError::Repeated));
        let two_proofs = headers(&[("authorization", "DPoP a"), ("dpop", "p"), ("dpop", "q")]);
        assert_eq!(credentials(&two_proofs), Err(HeaderError::Repeated));
        let no_proof = headers(&[("authorization", "DPoP a")]);
        assert_eq!(credentials(&no_proof), Err(HeaderError::MissingProof));
        for bad in ["Basic dXNlcjpwdw==", "DPoP", "DPoP ", "Bearer a b"] {
            assert_eq!(
                credentials(&headers(&[("authorization", bad), ("dpop", "p")])),
                Err(HeaderError::Malformed),
                "{bad}"
            );
        }
    }
}
