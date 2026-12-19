use tonic::metadata::MetadataMap;

use crate::cedar::NsAction;
use crate::error::AppError;
use crate::store::Store;

use super::{
    AUTHORIZATION_HEADER, AdminCredentials, AuthenticatedCaller, OAuthValidator, SPACE_ID_HEADER,
    SpaceAccess, authenticate_authorization_header, authorize_space_action,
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

/// Verifies that the caller is authenticated (Admin Basic Auth or OAuth JWT) and
/// permitted to perform `action` on `space_id` (Platform Admin bypass, or `ns-policy` permit).
pub async fn verify_space_access(
    metadata: &MetadataMap,
    store: &Store,
    admin: &AdminCredentials,
    oauth: &OAuthValidator,
    space_id: &str,
    action: NsAction,
) -> Result<SpaceAccess, AppError> {
    if space_id.trim().is_empty() {
        return Err(AppError::invalid("space_id cannot be empty"));
    }

    // Authenticate BEFORE hitting SurrealDB so unauthenticated callers cannot enumerate spaces.
    let caller = authenticate_authorization_header(
        metadata_str(metadata, AUTHORIZATION_HEADER),
        admin,
        oauth,
    )
    .await?;

    authorize_space_action(caller, store, oauth, space_id, action).await
}

/// Authenticates an `AuthZEN` gRPC caller (Admin Basic Auth or OAuth JWT),
/// resolves the target `space_id` (request field, `x-space-id` metadata, or unambiguous
/// single space from JWT claims), and authorizes `NsAction::Authorize` via Platform Admin
/// bypass or the space's `ns-policy`.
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

    let space_id = match &caller {
        AuthenticatedCaller::Admin => explicit_space
            .ok_or_else(|| {
                AppError::invalid("space_id is required in request or 'x-space-id' metadata")
            })?
            .to_string(),
        AuthenticatedCaller::OAuth(claims) => explicit_space
            .map(str::to_owned)
            .or_else(|| oauth.infer_single_space(claims))
            .ok_or_else(|| {
                AppError::invalid(
                    "space_id is required in request, 'x-space-id' metadata, or unambiguously in token claims",
                )
            })?,
    };

    authorize_space_action(caller, store, oauth, &space_id, NsAction::Authorize).await?;
    Ok(space_id)
}
