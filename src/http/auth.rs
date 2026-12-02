use axum::http::HeaderMap;

use crate::auth::{
    ADMIN_TOKEN_HEADER, AUTHORIZATION_HEADER, SPACE_ID_HEADER, SPACE_TOKEN_HEADER,
    extract_space_id_from_native_token, first_token, tokens_match,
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
    let token = first_token(
        |k| headers.get(k).and_then(|v| v.to_str().ok()),
        &[AUTHORIZATION_HEADER, SPACE_TOKEN_HEADER, ADMIN_TOKEN_HEADER],
    );

    let Some(raw_token) = token else {
        return Err(AppError::unauthenticated(
            "Missing Authorization header or space token",
        ));
    };

    if raw_token.is_empty() {
        return Err(AppError::unauthenticated("Token cannot be empty"));
    }

    // 1. Check Platform Admin Token
    if tokens_match(raw_token, &state.admin_token) {
        let space_id = path_space_id
            .or(payload_space_id)
            .or_else(|| headers.get(SPACE_ID_HEADER).and_then(|v| v.to_str().ok()));

        let Some(sid) = space_id else {
            return Err(AppError::invalid(
                "Admin authenticated, but no space_id provided in path, header, or payload",
            ));
        };

        state.store.get_space(sid).await?;
        return Ok(sid.to_string());
    }

    // 2. Check Native RRM Space API Token (`rrm_sp_<space_id>_...`)
    if let Some(inferred_space_id) = extract_space_id_from_native_token(raw_token) {
        let target_space = path_space_id
            .or(payload_space_id)
            .unwrap_or(inferred_space_id);

        let space = state.store.get_space(target_space).await?;
        if tokens_match(raw_token, &space.api_token) {
            return Ok(target_space.to_string());
        }
        return Err(AppError::permission_denied(format!(
            "Invalid API token for space '{target_space}'"
        )));
    }

    // 3. Check Optional OAuth 2.0 / OIDC JWT Token (if enabled)
    if state.oauth_validator.is_enabled() {
        let claims = state.oauth_validator.validate_jwt(raw_token).await?;
        let target_space = path_space_id
            .or(payload_space_id)
            .or(claims.space_id.as_deref())
            .or_else(|| headers.get(SPACE_ID_HEADER).and_then(|v| v.to_str().ok()));

        let Some(sid) = target_space else {
            return Err(AppError::invalid(
                "Valid OAuth JWT, but no space_id identified in claims, path, or header",
            ));
        };

        state.store.get_space(sid).await?;
        return Ok(sid.to_string());
    }

    Err(AppError::unauthenticated(
        "Invalid or unrecognized authorization token",
    ))
}
