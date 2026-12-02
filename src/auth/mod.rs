mod grpc;
mod oauth;

use subtle::ConstantTimeEq;

pub use grpc::{metadata_str, verify_admin, verify_space_access};
pub use oauth::{OAuthClaims, OAuthValidator};

pub const ADMIN_TOKEN_HEADER: &str = "x-admin-token";
pub const SPACE_TOKEN_HEADER: &str = "x-space-token";
pub const SPACE_ID_HEADER: &str = "x-space-id";
pub const AUTHORIZATION_HEADER: &str = "authorization";

/// Prefix of native RRM space API tokens (`rrm_sp_<space_id>_<uuid>`).
pub const NATIVE_TOKEN_PREFIX: &str = "rrm_sp_";

/// Strips an optional (case-insensitive) `Bearer ` scheme prefix and surrounding whitespace.
pub fn extract_bearer_or_raw(value: &str) -> &str {
    let value = value.trim();
    match value.split_at_checked(7) {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("bearer ") => rest.trim(),
        _ => value,
    }
}

/// Returns the first non-empty bearer/raw token found under `headers`, in order.
///
/// `lookup` abstracts over tonic `MetadataMap` and axum `HeaderMap`.
pub fn first_token<'a>(
    lookup: impl Fn(&str) -> Option<&'a str>,
    headers: &[&str],
) -> Option<&'a str> {
    headers
        .iter()
        .find_map(|name| lookup(name))
        .map(extract_bearer_or_raw)
}

/// Compares two secrets in constant time (with respect to their contents).
/// Empty candidates never match.
pub fn tokens_match(candidate: &str, expected: &str) -> bool {
    !candidate.is_empty() && bool::from(candidate.as_bytes().ct_eq(expected.as_bytes()))
}

/// Extracts `space_id` from a native RRM API token (`rrm_sp_<space_id>_<uuid>`).
pub fn extract_space_id_from_native_token(token: &str) -> Option<&str> {
    let rest = token.strip_prefix(NATIVE_TOKEN_PREFIX)?;
    let (space_id, _) = rest.rsplit_once('_')?;
    (!space_id.is_empty()).then_some(space_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_bearer_or_raw_handles_scheme_case_and_whitespace() {
        assert_eq!(extract_bearer_or_raw("Bearer abc"), "abc");
        assert_eq!(extract_bearer_or_raw("bearer abc"), "abc");
        assert_eq!(extract_bearer_or_raw("BEARER  abc "), "abc");
        assert_eq!(extract_bearer_or_raw(" raw-token "), "raw-token");
        assert_eq!(extract_bearer_or_raw("short"), "short");
    }

    #[test]
    fn extract_space_id_from_native_token_parses_underscored_ids() {
        assert_eq!(
            extract_space_id_from_native_token("rrm_sp_billing_0123abcd"),
            Some("billing")
        );
        assert_eq!(
            extract_space_id_from_native_token("rrm_sp_my_space_0123abcd"),
            Some("my_space")
        );
        assert_eq!(extract_space_id_from_native_token("rrm_sp__0123abcd"), None);
        assert_eq!(
            extract_space_id_from_native_token("rrm_sp_nounderscore"),
            None
        );
        assert_eq!(extract_space_id_from_native_token("other_token"), None);
    }

    #[test]
    fn tokens_match_rejects_empty_and_mismatched_tokens() {
        assert!(tokens_match("secret", "secret"));
        assert!(!tokens_match("secret", "secreT"));
        assert!(!tokens_match("secret", "secret-longer"));
        assert!(!tokens_match("", ""));
    }
}
