use axum::http::HeaderMap;

use crate::auth::{
    AUTHORIZATION_HEADER, AuthenticatedCaller, SPACE_ID_HEADER, authenticate_authorization_header,
};
use crate::error::AppError;

use super::HttpAppState;

// ============================================================================
// Authentication & Space Resolution Helpers
// ============================================================================

pub(super) async fn authenticate_and_resolve_space(
    state: &HttpAppState,
    headers: &HeaderMap,
    path_space_id: Option<&str>,
    payload_space_id: Option<&str>,
) -> Result<String, AppError> {
    let auth_header = headers
        .get(AUTHORIZATION_HEADER)
        .and_then(|v| v.to_str().ok());

    let caller =
        authenticate_authorization_header(auth_header, &state.admin, &state.oauth_validator)
            .await?;

    let explicit_space = path_space_id
        .or(payload_space_id)
        .or_else(|| headers.get(SPACE_ID_HEADER).and_then(|v| v.to_str().ok()))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let space_id = match caller {
        AuthenticatedCaller::Admin => explicit_space
            .ok_or_else(|| {
                AppError::invalid(
                    "Admin authenticated, but no space_id provided in path, header, or payload",
                )
            })?
            .to_string(),
        AuthenticatedCaller::OAuth(claims) => {
            let sid = explicit_space
                .map(str::to_owned)
                .or_else(|| state.oauth_validator.infer_single_space(&claims))
                .ok_or_else(|| {
                    AppError::invalid(
                        "Valid OAuth JWT, but no space_id identified in claims, path, payload, or header",
                    )
                })?;

            if !state.oauth_validator.can_access_space(&claims, &sid) {
                return Err(AppError::permission_denied(format!(
                    "OAuth token is not authorized for space '{sid}'"
                )));
            }
            sid
        }
    };

    state.store.get_space(&space_id).await?;
    Ok(space_id)
}
