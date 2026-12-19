mod access;
mod grpc;
mod oauth;

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use subtle::ConstantTimeEq;

use crate::error::AppError;

pub use access::{
    AuthorizedCaller, JwtActionEval, JwtEvalResult, SpaceAccess, authorize_space_action,
    evaluate_jwt_inspection,
};
pub use grpc::{metadata_str, verify_admin, verify_authzen_grpc_space, verify_space_access};
pub use oauth::{OAuthClaims, OAuthValidator};

pub const AUTHORIZATION_HEADER: &str = "authorization";
pub const SPACE_ID_HEADER: &str = "x-space-id";

/// Platform admin Basic Auth credentials (`[auth.admin]`).
#[derive(Clone)]
pub struct AdminCredentials {
    username: Arc<str>,
    password: Arc<str>,
}

impl fmt::Debug for AdminCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminCredentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl AdminCredentials {
    pub fn new(username: impl Into<Arc<str>>, password: impl Into<Arc<str>>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }

    /// Constant-time verification of a Base64-encoded RFC 7617 Basic Auth payload
    /// (`base64("username:password")`).
    pub fn verify_basic_payload(&self, base64_payload: &str) -> bool {
        let Ok(decoded) = BASE64_STANDARD.decode(base64_payload.trim()) else {
            return false;
        };
        let Ok(decoded_str) = std::str::from_utf8(&decoded) else {
            return false;
        };
        let Some((user, pass)) = decoded_str.split_once(':') else {
            return false;
        };
        if user.is_empty() || pass.is_empty() {
            return false;
        }
        let user_ok = user.as_bytes().ct_eq(self.username.as_bytes());
        let pass_ok = pass.as_bytes().ct_eq(self.password.as_bytes());
        bool::from(user_ok & pass_ok)
    }
}

/// Parsed `Authorization` header scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationHeader<'a> {
    Basic(&'a str),
    Bearer(&'a str),
    Unsupported,
}

/// Parses an HTTP / gRPC `Authorization` header value (`Basic <b64>` or `Bearer <jwt>`).
pub fn parse_authorization_header(value: &str) -> AuthorizationHeader<'_> {
    let value = value.trim();
    if let Some((scheme, rest)) = value.split_at_checked(6)
        && scheme.eq_ignore_ascii_case("basic ")
    {
        let payload = rest.trim();
        return if payload.is_empty() {
            AuthorizationHeader::Unsupported
        } else {
            AuthorizationHeader::Basic(payload)
        };
    }
    if let Some((scheme, rest)) = value.split_at_checked(7)
        && scheme.eq_ignore_ascii_case("bearer ")
    {
        let token = rest.trim();
        return if token.is_empty() {
            AuthorizationHeader::Unsupported
        } else {
            AuthorizationHeader::Bearer(token)
        };
    }
    AuthorizationHeader::Unsupported
}

/// Identity resolved from an `Authorization` header.
#[derive(Debug, Clone)]
pub enum AuthenticatedCaller {
    /// Authenticated via configured admin Basic Auth credentials.
    Admin,
    /// Authenticated via a validated OAuth 2.0 / OIDC JWT.
    OAuth(Box<OAuthClaims>),
}

/// Authenticates an `Authorization` header using either Admin Basic Auth or OAuth JWT.
pub async fn authenticate_authorization_header(
    header_value: Option<&str>,
    admin: &AdminCredentials,
    oauth: &OAuthValidator,
) -> Result<AuthenticatedCaller, AppError> {
    let Some(raw) = header_value else {
        return Err(AppError::unauthenticated(
            "Missing 'authorization' header (expected Basic or Bearer)",
        ));
    };

    match parse_authorization_header(raw) {
        AuthorizationHeader::Basic(payload) => {
            if admin.verify_basic_payload(payload) {
                Ok(AuthenticatedCaller::Admin)
            } else {
                Err(AppError::unauthenticated(
                    "Invalid admin Basic Auth credentials",
                ))
            }
        }
        AuthorizationHeader::Bearer(token) => {
            let claims = oauth.validate_jwt(token).await?;
            Ok(AuthenticatedCaller::OAuth(Box::new(claims)))
        }
        AuthorizationHeader::Unsupported => Err(AppError::unauthenticated(
            "Unsupported authorization scheme; expected 'Basic' or 'Bearer'",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_authorization_header_handles_schemes_case_and_whitespace() {
        assert_eq!(
            parse_authorization_header("Basic dXNlcjpwYXNz"),
            AuthorizationHeader::Basic("dXNlcjpwYXNz")
        );
        assert_eq!(
            parse_authorization_header("  basic  dXNlcjpwYXNz  "),
            AuthorizationHeader::Basic("dXNlcjpwYXNz")
        );
        assert_eq!(
            parse_authorization_header("Bearer jwt.token.here"),
            AuthorizationHeader::Bearer("jwt.token.here")
        );
        assert_eq!(
            parse_authorization_header("BEARER  jwt.token.here "),
            AuthorizationHeader::Bearer("jwt.token.here")
        );
        assert_eq!(
            parse_authorization_header("Basic   "),
            AuthorizationHeader::Unsupported
        );
        assert_eq!(
            parse_authorization_header("Bearer "),
            AuthorizationHeader::Unsupported
        );
        assert_eq!(
            parse_authorization_header("raw-token"),
            AuthorizationHeader::Unsupported
        );
        assert_eq!(
            parse_authorization_header("Digest abc"),
            AuthorizationHeader::Unsupported
        );
    }

    #[test]
    fn admin_credentials_verify_basic_payload_handles_valid_and_invalid_inputs() {
        let creds = AdminCredentials::new("admin", "s3cr3t:with:colons");
        let valid = BASE64_STANDARD.encode("admin:s3cr3t:with:colons");
        assert!(creds.verify_basic_payload(&valid));

        let wrong_user = BASE64_STANDARD.encode("other:s3cr3t:with:colons");
        assert!(!creds.verify_basic_payload(&wrong_user));

        let wrong_pass = BASE64_STANDARD.encode("admin:wrong");
        assert!(!creds.verify_basic_payload(&wrong_pass));

        let missing_colon = BASE64_STANDARD.encode("admin");
        assert!(!creds.verify_basic_payload(&missing_colon));

        let empty_pass = BASE64_STANDARD.encode("admin:");
        assert!(!creds.verify_basic_payload(&empty_pass));

        assert!(!creds.verify_basic_payload("!!!not-base64!!!"));
    }

    #[test]
    fn admin_credentials_debug_redacts_password() {
        let creds = AdminCredentials::new("admin", "top-secret-pw");
        let dbg = format!("{creds:?}");
        assert!(dbg.contains("admin"));
        assert!(!dbg.contains("top-secret-pw"));
    }
}
