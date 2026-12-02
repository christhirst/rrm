use tonic::metadata::MetadataMap;

use crate::error::AppError;
use crate::models::SpaceRecord;
use crate::store::Store;

use super::{
    ADMIN_TOKEN_HEADER, AUTHORIZATION_HEADER, SPACE_TOKEN_HEADER, first_token, tokens_match,
};

/// Returns an ASCII metadata value as `&str`, if present and valid.
pub fn metadata_str<'a>(metadata: &'a MetadataMap, key: &str) -> Option<&'a str> {
    metadata.get(key).and_then(|v| v.to_str().ok())
}

/// Verifies that the caller supplied a valid RRM Platform Admin token via
/// `x-admin-token` (or `authorization: Bearer <admin_token>`).
pub fn verify_admin(metadata: &MetadataMap, expected_admin_token: &str) -> Result<(), AppError> {
    let candidate = first_token(
        |k| metadata_str(metadata, k),
        &[ADMIN_TOKEN_HEADER, AUTHORIZATION_HEADER],
    );

    match candidate {
        Some(token) if tokens_match(token, expected_admin_token) => Ok(()),
        Some(_) => Err(AppError::permission_denied("Invalid admin token")),
        None => Err(AppError::unauthenticated(
            "Missing 'x-admin-token' metadata header",
        )),
    }
}

/// Verifies that the requested space exists and that the caller supplied a valid
/// space API token (`x-space-token` or `authorization: Bearer <space_token>`) for
/// that space, or the platform `x-admin-token`.
pub async fn verify_space_access(
    metadata: &MetadataMap,
    store: &Store,
    expected_admin_token: &str,
    space_id: &str,
) -> Result<SpaceRecord, AppError> {
    if space_id.trim().is_empty() {
        return Err(AppError::invalid("space_id cannot be empty"));
    }

    let space = store.get_space(space_id).await?;

    // Check if authenticated as platform admin via x-admin-token
    if first_token(|k| metadata_str(metadata, k), &[ADMIN_TOKEN_HEADER])
        .is_some_and(|token| tokens_match(token, expected_admin_token))
    {
        return Ok(space);
    }

    // Check x-space-token or authorization header
    let candidate = first_token(
        |k| metadata_str(metadata, k),
        &[SPACE_TOKEN_HEADER, AUTHORIZATION_HEADER],
    );

    match candidate {
        Some(token) if tokens_match(token, &space.api_token) => Ok(space),
        Some(_) => Err(AppError::permission_denied(format!(
            "Invalid token for space '{space_id}'"
        ))),
        None => Err(AppError::unauthenticated(
            "Missing 'x-space-token' or 'authorization' metadata header",
        )),
    }
}
