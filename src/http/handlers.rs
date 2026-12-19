use std::collections::HashSet;
use std::sync::Arc;

use axum::{
    Json,
    body::Bytes,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde::Deserialize;

use crate::auth::{AUTHORIZATION_HEADER, JwtEvalResult, evaluate_jwt_inspection};
use crate::authzen::{
    AuthzenBatchRequest, AuthzenBatchResponse, AuthzenDiscovery, AuthzenEvaluationRequest,
    AuthzenEvaluationResponse, evaluate_authzen, evaluate_authzen_batch,
};
use crate::cedar::validate_and_parse_policy;
use crate::error::AppError;
use crate::models::{PolicyKind, StoredPolicy};

use super::HttpAppState;
use super::auth::authenticate_and_resolve_space;

// ============================================================================
// Discovery Handlers
// ============================================================================

fn make_discovery(base: &str, space_id: Option<&str>) -> AuthzenDiscovery {
    match space_id {
        Some(sid) => AuthzenDiscovery {
            policy_decision_point: format!("{base}/spaces/{sid}"),
            access_evaluation_endpoint: format!("{base}/spaces/{sid}/access/v1/evaluation"),
            access_evaluations_endpoint: format!("{base}/spaces/{sid}/access/v1/evaluations"),
        },
        None => AuthzenDiscovery {
            policy_decision_point: base.to_string(),
            access_evaluation_endpoint: format!("{base}/access/v1/evaluation"),
            access_evaluations_endpoint: format!("{base}/access/v1/evaluations"),
        },
    }
}

pub(super) async fn get_global_discovery(
    State(state): State<Arc<HttpAppState>>,
    headers: HeaderMap,
) -> Json<AuthzenDiscovery> {
    let base = resolve_base_url(&headers, &state.default_base_url);
    Json(make_discovery(&base, None))
}

pub(super) async fn get_space_discovery(
    State(state): State<Arc<HttpAppState>>,
    Path(space_id): Path<String>,
    headers: HeaderMap,
) -> Json<AuthzenDiscovery> {
    let base = resolve_base_url(&headers, &state.default_base_url);
    Json(make_discovery(&base, Some(&space_id)))
}

// ============================================================================
// Evaluation Handlers
// ============================================================================

async fn handle_single_evaluation(
    state: &HttpAppState,
    headers: &HeaderMap,
    path_space_id: Option<&str>,
    req: AuthzenEvaluationRequest,
) -> Result<Json<AuthzenEvaluationResponse>, AppError> {
    let space_id =
        authenticate_and_resolve_space(state, headers, path_space_id, req.space_id.as_deref())
            .await?;

    let outcome = evaluate_authzen(
        &state.store,
        &space_id,
        &req.subject,
        &req.action,
        &req.resource,
        req.context.as_ref(),
    )
    .await?;

    Ok(Json(outcome))
}

pub(super) async fn post_single_evaluation(
    State(state): State<Arc<HttpAppState>>,
    headers: HeaderMap,
    Json(req): Json<AuthzenEvaluationRequest>,
) -> Result<Json<AuthzenEvaluationResponse>, AppError> {
    handle_single_evaluation(&state, &headers, None, req).await
}

pub(super) async fn post_space_single_evaluation(
    State(state): State<Arc<HttpAppState>>,
    Path(space_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<AuthzenEvaluationRequest>,
) -> Result<Json<AuthzenEvaluationResponse>, AppError> {
    handle_single_evaluation(&state, &headers, Some(&space_id), req).await
}

async fn handle_batch_evaluations(
    state: &HttpAppState,
    headers: &HeaderMap,
    path_space_id: Option<&str>,
    req: AuthzenBatchRequest,
) -> Result<Json<AuthzenBatchResponse>, AppError> {
    let space_id =
        authenticate_and_resolve_space(state, headers, path_space_id, req.space_id.as_deref())
            .await?;

    let outcome = evaluate_authzen_batch(&state.store, &space_id, &req).await?;

    Ok(Json(outcome))
}

pub(super) async fn post_batch_evaluations(
    State(state): State<Arc<HttpAppState>>,
    headers: HeaderMap,
    Json(req): Json<AuthzenBatchRequest>,
) -> Result<Json<AuthzenBatchResponse>, AppError> {
    handle_batch_evaluations(&state, &headers, None, req).await
}

pub(super) async fn post_space_batch_evaluations(
    State(state): State<Arc<HttpAppState>>,
    Path(space_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<AuthzenBatchRequest>,
) -> Result<Json<AuthzenBatchResponse>, AppError> {
    handle_batch_evaluations(&state, &headers, Some(&space_id), req).await
}

// ============================================================================
// JWT Evaluation Handlers
// ============================================================================

#[derive(Debug, Default, Deserialize)]
pub(super) struct JwtEvalQuery {
    space_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct HttpPolicyInput {
    policy_id: String,
    #[serde(default)]
    description: String,
    cedar_text: String,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct JwtEvalHttpRequest {
    #[serde(default)]
    jwt: Option<String>,
    #[serde(default)]
    space_id: Option<String>,
    #[serde(default)]
    ns_policies: Vec<HttpPolicyInput>,
}

pub(super) async fn get_jwt_eval(
    State(state): State<Arc<HttpAppState>>,
    headers: HeaderMap,
    Query(query): Query<JwtEvalQuery>,
) -> Result<Json<JwtEvalResult>, AppError> {
    let auth_header = headers
        .get(AUTHORIZATION_HEADER)
        .and_then(|v| v.to_str().ok());

    let result = evaluate_jwt_inspection(
        auth_header,
        None,
        query.space_id.as_deref(),
        None,
        &state.store,
        &state.admin,
        &state.oauth_validator,
    )
    .await?;

    Ok(Json(result))
}

pub(super) async fn post_jwt_eval(
    State(state): State<Arc<HttpAppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<JwtEvalResult>, AppError> {
    let req: JwtEvalHttpRequest = if body.iter().all(u8::is_ascii_whitespace) {
        JwtEvalHttpRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| AppError::invalid(format!("Invalid JSON body: {e}")))?
    };

    let auth_header = headers
        .get(AUTHORIZATION_HEADER)
        .and_then(|v| v.to_str().ok());

    let draft_policies = if req.ns_policies.is_empty() {
        None
    } else {
        let sid = req
            .space_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("example");
        let mut seen = HashSet::with_capacity(req.ns_policies.len());
        let mut parsed = Vec::with_capacity(req.ns_policies.len());
        for item in &req.ns_policies {
            let _ = validate_and_parse_policy(&item.policy_id, &item.cedar_text)?;
            if !seen.insert(item.policy_id.as_str()) {
                return Err(AppError::invalid(format!(
                    "Duplicate policy_id '{}' in ns_policies",
                    item.policy_id
                )));
            }
            parsed.push(StoredPolicy {
                space_id: sid.to_string(),
                kind: PolicyKind::Namespace.as_str().to_string(),
                policy_id: item.policy_id.clone(),
                description: item.description.clone(),
                cedar_text: item.cedar_text.clone(),
                updated_at: String::new(),
            });
        }
        Some(parsed)
    };

    let result = evaluate_jwt_inspection(
        auth_header,
        req.jwt.as_deref(),
        req.space_id.as_deref(),
        draft_policies.as_deref(),
        &state.store,
        &state.admin,
        &state.oauth_validator,
    )
    .await?;

    Ok(Json(result))
}

fn resolve_base_url(headers: &HeaderMap, default_base: &str) -> String {
    if let Some(host) = headers.get("host").and_then(|v| v.to_str().ok()) {
        let scheme = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("http");
        format!("{scheme}://{host}")
    } else {
        default_base.to_string()
    }
}
