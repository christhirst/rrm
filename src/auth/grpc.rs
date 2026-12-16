use tonic::metadata::MetadataMap;

use crate::error::AppError;
use crate::models::SpaceRecord;
use crate::store::Store;

use super::{
    AUTHORIZATION_HEADER, AdminCredentials, AuthenticatedCaller, OAuthValidator, SPACE_ID_HEADER,
    authenticate_authorization_header,
};

/// Returns an ASCII metadata value as `&str`, if present and valid.
pub fn metadata_str<'a>(metadata: &'a MetadataMap, key: &str) -> Option<&'a str> {
    metadata.get(key).and_then(|v| v.to_str().ok())
}

/// Verifies that the caller is an RRM Platform Admin via either:
/// - `authorization: Basic <base64(admin_username:admin_password)>`, OR
/// - `authorization: Bearer <oauth_jwt>` containing the configured `auth.oauth.admin_role`.
pub async fn verify_admin(
    metadata: &MetadataMap,
    admin: &AdminCredentials,
    oauth: &OAuthValidator,
) -> Result<(), AppError> {
    match authenticate_authorization_header(
        metadata_str(metadata, AUTHORIZATION_HEADER),
        admin,
        oauth,
    )
    .await?
    {
        AuthenticatedCaller::Admin => Ok(()),
        AuthenticatedCaller::OAuth(claims) => {
            if oauth.is_admin(&claims) {
                Ok(())
            } else {
                Err(AppError::permission_denied(
                    "OAuth token lacks required admin role",
                ))
            }
        }
    }
}

/// Verifies that the caller is authenticated (Admin Basic Auth or OAuth JWT),
/// is authorized to access `space_id` (admin role, `groups` membership, or `space_claim`),
/// and that the space exists in `SurrealDB`.
pub async fn verify_space_access(
    metadata: &MetadataMap,
    store: &Store,
    admin: &AdminCredentials,
    oauth: &OAuthValidator,
    space_id: &str,
) -> Result<SpaceRecord, AppError> {
    if space_id.trim().is_empty() {
        return Err(AppError::invalid("space_id cannot be empty"));
    }

    // Authenticate and authorize BEFORE hitting SurrealDB so unauthenticated
    // callers cannot enumerate existing spaces.
    let caller = authenticate_authorization_header(
        metadata_str(metadata, AUTHORIZATION_HEADER),
        admin,
        oauth,
    )
    .await?;

    if let AuthenticatedCaller::OAuth(claims) = caller
        && !oauth.can_access_space(&claims, space_id)
    {
        return Err(AppError::permission_denied(format!(
            "OAuth token is not authorized for space '{space_id}'"
        )));
    }

    store.get_space(space_id).await
}

/// Authenticates an `AuthZEN` gRPC caller (Admin Basic Auth or OAuth JWT),
/// resolves the target `space_id` (request field, `x-space-id` metadata, or unambiguous
/// single space from JWT claims), authorizes access, and confirms the space exists.
pub async fn verify_authzen_grpc_space(
    metadata: &MetadataMap,
    store: &Store,
    admin: &AdminCredentials,
    oauth: &OAuthValidator,
    req_space_id: &str,
) -> Result<String, AppError> {
    let caller = authenticate_authorization_header(
        metadata_str(metadata, AUTHORIZATION_HEADER),
        admin,
        oauth,
    )
    .await?;

    let explicit_space = (!req_space_id.trim().is_empty())
        .then_some(req_space_id.trim())
        .or_else(|| {
            metadata_str(metadata, SPACE_ID_HEADER)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });

    let space_id = match caller {
        AuthenticatedCaller::Admin => explicit_space
            .ok_or_else(|| {
                AppError::invalid("space_id is required in request or 'x-space-id' metadata")
            })?
            .to_string(),
        AuthenticatedCaller::OAuth(claims) => {
            let sid = explicit_space
                .map(str::to_owned)
                .or_else(|| oauth.infer_single_space(&claims))
                .ok_or_else(|| {
                    AppError::invalid(
                        "space_id is required in request, 'x-space-id' metadata, or unambiguously in token claims",
                    )
                })?;

            if !oauth.can_access_space(&claims, &sid) {
                return Err(AppError::permission_denied(format!(
                    "OAuth token is not authorized for space '{sid}'"
                )));
            }
            sid
        }
    };

    store.get_space(&space_id).await?;
    Ok(space_id)
}
