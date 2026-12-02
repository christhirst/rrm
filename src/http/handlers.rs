use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};

use crate::authzen::{
    AuthzenBatchRequest, AuthzenBatchResponse, AuthzenDiscovery, AuthzenEvaluationRequest,
    AuthzenEvaluationResponse, evaluate_authzen, evaluate_authzen_batch,
};
use crate::error::AppError;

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
