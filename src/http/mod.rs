mod auth;
mod handlers;

use std::sync::Arc;

use axum::{
    Router,
    routing::{get, post},
};

use crate::auth::{AdminCredentials, OAuthValidator};
use crate::store::Store;

#[derive(Clone)]
pub struct HttpAppState {
    pub store: Store,
    pub admin: AdminCredentials,
    pub oauth_validator: OAuthValidator,
    pub default_base_url: String,
}

pub fn create_http_router(state: HttpAppState) -> Router {
    Router::new()
        // Discovery endpoints (OpenID RFC 8615 & AuthZEN metadata)
        .route(
            "/.well-known/authzen-configuration",
            get(handlers::get_global_discovery),
        )
        .route(
            "/spaces/{space_id}/.well-known/authzen-configuration",
            get(handlers::get_space_discovery),
        )
        // Single Access Evaluation
        .route(
            "/access/v1/evaluation",
            post(handlers::post_single_evaluation),
        )
        .route(
            "/spaces/{space_id}/access/v1/evaluation",
            post(handlers::post_space_single_evaluation),
        )
        // Batch Access Evaluations
        .route(
            "/access/v1/evaluations",
            post(handlers::post_batch_evaluations),
        )
        .route(
            "/spaces/{space_id}/access/v1/evaluations",
            post(handlers::post_space_batch_evaluations),
        )
        // JWT Inspection & Namespace Policy Evaluation
        .route(
            "/auth/jwt/eval",
            get(handlers::get_jwt_eval).post(handlers::post_jwt_eval),
        )
        .with_state(Arc::new(state))
}
