use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::json;
use tokio::net::TcpListener;
use tonic::transport::{Channel, Server};

use rrm::auth::{AdminCredentials, OAuthValidator};
use rrm::authzen_pb::{
    AccessEvaluationBatchRequest, EvaluationItem, EvaluationRequest,
    authorization_service_client::AuthorizationServiceClient,
    authorization_service_server::AuthorizationServiceServer,
};
use rrm::config::{OAuthConfig, SurrealDbConfig};
use rrm::grpc::{AuthzenGrpcService, json_to_prost_struct};
use rrm::http::{HttpAppState, create_http_router};
use rrm::models::PolicyKind;
use rrm::store::{PolicyUpsert, Store};

const TEST_ADMIN_USER: &str = "admin";
const TEST_ADMIN_PASS: &str = "test-admin-secret-pass";
const TEST_JWT_SECRET: &str = "my-super-secret-jwt-key-for-testing-12345";

#[allow(dead_code)]
struct TestContext {
    http_base_url: String,
    grpc_channel: Channel,
    store: Store,
    space_id: String,
}

fn admin_basic_header() -> String {
    let encoded = BASE64_STANDARD.encode(format!("{TEST_ADMIN_USER}:{TEST_ADMIN_PASS}"));
    format!("Basic {encoded}")
}

fn mint_jwt(claims: &serde_json::Value) -> String {
    encode(
        &Header::default(),
        claims,
        &EncodingKey::from_secret(TEST_JWT_SECRET.as_bytes()),
    )
    .expect("jwt encode should succeed")
}

fn test_oauth_config() -> OAuthConfig {
    OAuthConfig {
        enabled: true,
        issuer: Some("https://idp.example.com".to_string()),
        audience: Some("rrm-service".to_string()),
        secret_or_public_key: Some(TEST_JWT_SECRET.to_string()),
        ..OAuthConfig::default()
    }
}

async fn setup_test_server(oauth_config: OAuthConfig) -> TestContext {
    let store = Store::connect(&SurrealDbConfig {
        endpoint: "memory".to_string(),
        namespace: "test_authzen_ns".to_string(),
        database: "test_authzen_db".to_string(),
        username: None,
        password: None,
    })
    .await
    .expect("in-memory surrealdb should connect");

    // 1. Create a space with initial ns-policy granting the test group and M2M client Authorize access
    let space_id = "test-space".to_string();
    let ns_policies = [
        PolicyUpsert {
            policy_id: "ns-group-access",
            description: "Permit test-space group",
            cedar_text: r#"permit(principal in Group::"test-space", action, resource);"#,
        },
        PolicyUpsert {
            policy_id: "ns-m2m-authorize",
            description: "Permit m2m-client Authorize",
            cedar_text: r#"permit(principal == User::"m2m-client", action == Action::"Authorize", resource);"#,
        },
    ];
    store
        .create_space(
            &space_id,
            "Test Space",
            "Space for AuthZEN testing",
            &ns_policies,
            &[],
        )
        .await
        .expect("space creation should succeed");

    // 2. Add sample Cedar policies for ABAC and RBAC:
    // Policy 1: permit User to read Document if resource.classification != "top-secret"
    store
        .upsert_policy(
            &space_id,
            PolicyKind::App,
            "policy-read-docs",
            "Permit read on Document unless top-secret",
            r#"permit(
                principal is User,
                action == Action::"read",
                resource is Document
            ) when {
                resource.classification != "top-secret"
            };"#,
        )
        .await
        .expect("policy creation should succeed");

    // Policy 2: permit User to delete Document if subject.role == "admin"
    store
        .upsert_policy(
            &space_id,
            PolicyKind::App,
            "policy-delete-admin",
            "Permit delete only for admin role",
            r#"permit(
                principal is User,
                action == Action::"delete",
                resource is Document
            ) when {
                principal.role == "admin"
            };"#,
        )
        .await
        .expect("policy creation should succeed");

    let admin = AdminCredentials::new(TEST_ADMIN_USER, TEST_ADMIN_PASS);
    let oauth_validator = OAuthValidator::new(oauth_config);

    // 3. Start HTTP Server on ephemeral port
    let http_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind http ephemeral port");
    let http_addr = http_listener.local_addr().expect("http local addr");
    let http_base_url = format!("http://{http_addr}");

    let http_state = HttpAppState {
        store: store.clone(),
        admin: admin.clone(),
        oauth_validator: oauth_validator.clone(),
        default_base_url: http_base_url.clone(),
    };
    let http_router = create_http_router(http_state);

    tokio::spawn(async move {
        axum::serve(http_listener, http_router)
            .await
            .expect("axum serve failed");
    });

    // 4. Start gRPC Server on ephemeral port
    let grpc_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind grpc ephemeral port");
    let grpc_addr = grpc_listener.local_addr().expect("grpc local addr");

    let authzen_grpc = AuthzenGrpcService::new(store.clone(), admin, oauth_validator);
    tokio::spawn(async move {
        Server::builder()
            .add_service(AuthorizationServiceServer::new(authzen_grpc))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(
                grpc_listener,
            ))
            .await
            .expect("grpc serve failed");
    });

    let grpc_channel = Channel::from_shared(format!("http://{grpc_addr}"))
        .expect("valid uri")
        .connect_lazy();

    TestContext {
        http_base_url,
        grpc_channel,
        store,
        space_id,
    }
}

#[tokio::test]
async fn test_authzen_discovery_endpoint() {
    let ctx = setup_test_server(OAuthConfig::default()).await;
    let client = reqwest::Client::new();

    // 1. Global discovery
    let resp = client
        .get(format!(
            "{}/.well-known/authzen-configuration",
            ctx.http_base_url
        ))
        .send()
        .await
        .expect("discovery request should succeed");

    let status = resp.status();
    let text = resp.text().await.expect("text");
    assert_eq!(status, StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&text).expect("json body");
    assert!(body["policy_decision_point"].is_string());
    assert_eq!(
        body["access_evaluation_endpoint"],
        format!("{}/access/v1/evaluation", ctx.http_base_url)
    );
    assert_eq!(
        body["access_evaluations_endpoint"],
        format!("{}/access/v1/evaluations", ctx.http_base_url)
    );

    // 2. Space-scoped discovery
    let space_resp = client
        .get(format!(
            "{}/spaces/{}/.well-known/authzen-configuration",
            ctx.http_base_url, ctx.space_id
        ))
        .send()
        .await
        .expect("space discovery request should succeed");

    assert_eq!(space_resp.status(), StatusCode::OK);
    let space_body: serde_json::Value = space_resp.json().await.expect("json body");
    assert_eq!(
        space_body["policy_decision_point"],
        format!("{}/spaces/{}", ctx.http_base_url, ctx.space_id)
    );
    assert_eq!(
        space_body["access_evaluation_endpoint"],
        format!(
            "{}/spaces/{}/access/v1/evaluation",
            ctx.http_base_url, ctx.space_id
        )
    );
}

#[tokio::test]
async fn test_authzen_single_evaluation_permit_and_deny() {
    let ctx = setup_test_server(OAuthConfig::default()).await;
    let client = reqwest::Client::new();
    let eval_url = format!(
        "{}/spaces/{}/access/v1/evaluation",
        ctx.http_base_url, ctx.space_id
    );

    // 1. Allowed request (read standard document) via Admin Basic Auth
    let permit_payload = json!({
        "subject": {
            "type": "User",
            "id": "alice"
        },
        "action": {
            "name": "read"
        },
        "resource": {
            "type": "Document",
            "id": "doc-public",
            "properties": {
                "classification": "public"
            }
        }
    });

    let resp = client
        .post(&eval_url)
        .header("Authorization", admin_basic_header())
        .json(&permit_payload)
        .send()
        .await
        .expect("evaluation request should succeed");

    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value = resp.json().await.expect("json body");
    assert_eq!(body["decision"], true, "Should allow public read");
    assert!(body["context"].is_object());

    // 2. Denied request: read top-secret document (policy condition fails)
    let deny_payload = json!({
        "subject": {
            "type": "User",
            "id": "alice"
        },
        "action": {
            "name": "read"
        },
        "resource": {
            "type": "Document",
            "id": "doc-secret",
            "properties": {
                "classification": "top-secret"
            }
        }
    });

    let deny_resp = client
        .post(&eval_url)
        .header("Authorization", admin_basic_header())
        .json(&deny_payload)
        .send()
        .await
        .expect("deny evaluation request should succeed");

    // Per AuthZEN spec: Authorization denial MUST return HTTP 200 with decision = false
    assert_eq!(deny_resp.status(), StatusCode::OK);
    let deny_body: serde_json::Value = deny_resp.json().await.expect("json body");
    assert_eq!(deny_body["decision"], false, "Should deny top-secret read");

    // 3. Dynamic Subject Properties (ABAC): delete with role == "admin" vs "viewer"
    let admin_delete_payload = json!({
        "subject": {
            "type": "User",
            "id": "bob",
            "properties": {
                "role": "admin"
            }
        },
        "action": {
            "name": "delete"
        },
        "resource": {
            "type": "Document",
            "id": "doc-101"
        }
    });

    let admin_resp = client
        .post(&eval_url)
        .header("Authorization", admin_basic_header())
        .json(&admin_delete_payload)
        .send()
        .await
        .expect("admin delete request should succeed");

    assert_eq!(admin_resp.status(), StatusCode::OK);
    let admin_body: serde_json::Value = admin_resp.json().await.expect("json body");
    assert_eq!(
        admin_body["decision"], true,
        "Admin role should be permitted to delete"
    );

    let viewer_delete_payload = json!({
        "subject": {
            "type": "User",
            "id": "charlie",
            "properties": {
                "role": "viewer"
            }
        },
        "action": {
            "name": "delete"
        },
        "resource": {
            "type": "Document",
            "id": "doc-101"
        }
    });

    let viewer_resp = client
        .post(&eval_url)
        .header("Authorization", admin_basic_header())
        .json(&viewer_delete_payload)
        .send()
        .await
        .expect("viewer delete request should succeed");

    assert_eq!(viewer_resp.status(), StatusCode::OK);
    let viewer_body: serde_json::Value = viewer_resp.json().await.expect("json body");
    assert_eq!(
        viewer_body["decision"], false,
        "Viewer role must be denied delete"
    );
}

#[tokio::test]
async fn test_authzen_batch_evaluations() {
    let ctx = setup_test_server(OAuthConfig::default()).await;
    let client = reqwest::Client::new();

    let batch_payload = json!({
        "space_id": ctx.space_id,
        "subject": {
            "type": "User",
            "id": "alice"
        },
        "resource": {
            "type": "Document"
        },
        "evaluations": [
            {
                "id": "eval-read-public",
                "action": { "name": "read" },
                "resource": {
                    "type": "Document",
                    "id": "doc-1",
                    "properties": { "classification": "public" }
                }
            },
            {
                "id": "eval-read-secret",
                "action": { "name": "read" },
                "resource": {
                    "type": "Document",
                    "id": "doc-2",
                    "properties": { "classification": "top-secret" }
                }
            },
            {
                "id": "eval-delete-nonadmin",
                "action": { "name": "delete" },
                "resource": { "type": "Document", "id": "doc-3" }
            }
        ]
    });

    let resp = client
        .post(format!("{}/access/v1/evaluations", ctx.http_base_url))
        .header("Authorization", admin_basic_header())
        .json(&batch_payload)
        .send()
        .await
        .expect("batch request should succeed");

    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value = resp.json().await.expect("json body");

    let evals = body["evaluations"].as_array().expect("evaluations array");
    assert_eq!(evals.len(), 3);

    assert_eq!(evals[0]["id"], "eval-read-public");
    assert_eq!(evals[0]["decision"], true);

    assert_eq!(evals[1]["id"], "eval-read-secret");
    assert_eq!(evals[1]["decision"], false);

    assert_eq!(evals[2]["id"], "eval-delete-nonadmin");
    assert_eq!(evals[2]["decision"], false);
}

#[tokio::test]
async fn test_authzen_authentication_unauthorized() {
    let ctx = setup_test_server(OAuthConfig::default()).await;
    let client = reqwest::Client::new();

    let payload = json!({
        "space_id": ctx.space_id,
        "subject": { "type": "User", "id": "alice" },
        "action": { "name": "read" },
        "resource": { "type": "Document", "id": "doc-1" }
    });

    // 1. Missing Authorization header
    let resp = client
        .post(format!("{}/access/v1/evaluation", ctx.http_base_url))
        .json(&payload)
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Bearer token when OAuth is disabled
    let resp_bearer = client
        .post(format!("{}/access/v1/evaluation", ctx.http_base_url))
        .header("Authorization", "Bearer invalid-token-xyz")
        .json(&payload)
        .send()
        .await
        .expect("send");
    assert_eq!(resp_bearer.status(), StatusCode::UNAUTHORIZED);

    // 3. Wrong Basic Auth password
    let bad_basic = BASE64_STANDARD.encode(format!("{TEST_ADMIN_USER}:wrong-pass"));
    let resp_bad_basic = client
        .post(format!("{}/access/v1/evaluation", ctx.http_base_url))
        .header("Authorization", format!("Basic {bad_basic}"))
        .json(&payload)
        .send()
        .await
        .expect("send");
    assert_eq!(resp_bad_basic.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_authzen_oauth_jwt_authentication_and_group_isolation() {
    let ctx = setup_test_server(test_oauth_config()).await;
    let client = reqwest::Client::new();

    let group_jwt = mint_jwt(&json!({
        "sub": "oauth-user-123",
        "iss": "https://idp.example.com",
        "aud": "rrm-service",
        "exp": 2_000_000_000u64,
        "groups": [ctx.space_id]
    }));
    let other_group_jwt = mint_jwt(&json!({
        "sub": "other-user",
        "iss": "https://idp.example.com",
        "aud": "rrm-service",
        "exp": 2_000_000_000u64,
        "groups": ["other-space"]
    }));
    let space_claim_jwt = mint_jwt(&json!({
        "sub": "m2m-client",
        "iss": "https://idp.example.com",
        "aud": "rrm-service",
        "exp": 2_000_000_000u64,
        "space_id": ctx.space_id
    }));

    let payload = json!({
        "subject": { "type": "User", "id": "alice" },
        "action": { "name": "read" },
        "resource": {
            "type": "Document",
            "id": "doc-public",
            "properties": { "classification": "public" }
        }
    });

    // 1. OAuth JWT with single group infers space_id on /access/v1/evaluation
    let resp = client
        .post(format!("{}/access/v1/evaluation", ctx.http_base_url))
        .header("Authorization", format!("Bearer {group_jwt}"))
        .json(&payload)
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value = resp.json().await.expect("json body");
    assert_eq!(body["decision"], true);

    // 2. OAuth JWT with space_claim also succeeds
    let m2m_resp = client
        .post(format!("{}/access/v1/evaluation", ctx.http_base_url))
        .header("Authorization", format!("Bearer {space_claim_jwt}"))
        .json(&payload)
        .send()
        .await
        .expect("send");
    assert_eq!(m2m_resp.status(), StatusCode::OK);

    // 3. Cross-space OAuth JWT is rejected with 403 FORBIDDEN
    let forbidden_resp = client
        .post(format!(
            "{}/spaces/{}/access/v1/evaluation",
            ctx.http_base_url, ctx.space_id
        ))
        .header("Authorization", format!("Bearer {other_group_jwt}"))
        .json(&payload)
        .send()
        .await
        .expect("send");
    assert_eq!(forbidden_resp.status(), StatusCode::FORBIDDEN);

    // 4. Admin Basic Auth still works alongside OAuth
    let basic_resp = client
        .post(format!(
            "{}/spaces/{}/access/v1/evaluation",
            ctx.http_base_url, ctx.space_id
        ))
        .header("Authorization", admin_basic_header())
        .json(&payload)
        .send()
        .await
        .expect("send");
    assert_eq!(basic_resp.status(), StatusCode::OK);
    let basic_body: serde_json::Value = basic_resp.json().await.expect("json body");
    assert_eq!(basic_body["decision"], true);
}

#[tokio::test]
async fn test_authzen_grpc_service_with_basic_auth() {
    let ctx = setup_test_server(OAuthConfig::default()).await;
    let mut grpc_client = AuthorizationServiceClient::new(ctx.grpc_channel);

    // 1. Single evaluation over gRPC with Admin Basic Auth
    let mut req = tonic::Request::new(EvaluationRequest {
        space_id: ctx.space_id.clone(),
        subject: Some(rrm::authzen_pb::Subject {
            r#type: "User".to_string(),
            id: "alice".to_string(),
            properties: None,
        }),
        action: Some(rrm::authzen_pb::Action {
            name: "read".to_string(),
            properties: None,
        }),
        resource: Some(rrm::authzen_pb::Resource {
            r#type: "Document".to_string(),
            id: "doc-1".to_string(),
            properties: Some(json_to_prost_struct(&json!({
                "classification": "public"
            }))),
        }),
        context: None,
    });
    req.metadata_mut()
        .insert("authorization", admin_basic_header().parse().unwrap());

    let resp = grpc_client
        .access_evaluation(req)
        .await
        .expect("grpc evaluation should succeed");
    assert!(resp.into_inner().decision);

    // 2. Batch evaluation over gRPC with Admin Basic Auth
    let mut batch_req = tonic::Request::new(AccessEvaluationBatchRequest {
        space_id: ctx.space_id.clone(),
        subject: Some(rrm::authzen_pb::Subject {
            r#type: "User".to_string(),
            id: "alice".to_string(),
            properties: None,
        }),
        action: None,
        resource: Some(rrm::authzen_pb::Resource {
            r#type: "Document".to_string(),
            id: "default-doc".to_string(),
            properties: None,
        }),
        context: None,
        evaluations: vec![
            EvaluationItem {
                id: "item-1".to_string(),
                subject: None,
                action: Some(rrm::authzen_pb::Action {
                    name: "read".to_string(),
                    properties: None,
                }),
                resource: Some(rrm::authzen_pb::Resource {
                    r#type: "Document".to_string(),
                    id: "doc-1".to_string(),
                    properties: Some(json_to_prost_struct(&json!({
                        "classification": "public"
                    }))),
                }),
                context: None,
            },
            EvaluationItem {
                id: "item-2".to_string(),
                subject: None,
                action: Some(rrm::authzen_pb::Action {
                    name: "read".to_string(),
                    properties: None,
                }),
                resource: Some(rrm::authzen_pb::Resource {
                    r#type: "Document".to_string(),
                    id: "doc-2".to_string(),
                    properties: Some(json_to_prost_struct(&json!({
                        "classification": "top-secret"
                    }))),
                }),
                context: None,
            },
        ],
    });
    batch_req
        .metadata_mut()
        .insert("authorization", admin_basic_header().parse().unwrap());

    let batch_val = grpc_client
        .access_evaluation_batch(batch_req)
        .await
        .expect("grpc batch evaluation should succeed")
        .into_inner();
    assert_eq!(batch_val.evaluations.len(), 2);
    assert_eq!(batch_val.evaluations[0].id, "item-1");
    assert!(batch_val.evaluations[0].decision);
    assert_eq!(batch_val.evaluations[1].id, "item-2");
    assert!(!batch_val.evaluations[1].decision);
}

#[tokio::test]
async fn test_authzen_grpc_oauth_groups_authorization() {
    let ctx = setup_test_server(test_oauth_config()).await;
    let mut grpc_client = AuthorizationServiceClient::new(ctx.grpc_channel);

    let single_group_jwt = mint_jwt(&json!({
        "sub": "svc",
        "iss": "https://idp.example.com",
        "aud": "rrm-service",
        "exp": 2_000_000_000u64,
        "groups": [ctx.space_id]
    }));
    let multi_group_jwt = mint_jwt(&json!({
        "sub": "multi",
        "iss": "https://idp.example.com",
        "aud": "rrm-service",
        "exp": 2_000_000_000u64,
        "groups": [ctx.space_id, "other-space"]
    }));
    let wrong_group_jwt = mint_jwt(&json!({
        "sub": "other",
        "iss": "https://idp.example.com",
        "aud": "rrm-service",
        "exp": 2_000_000_000u64,
        "groups": ["other-space"]
    }));

    let make_req = |space_id: String, jwt: &str| {
        let mut req = tonic::Request::new(EvaluationRequest {
            space_id,
            subject: Some(rrm::authzen_pb::Subject {
                r#type: "User".to_string(),
                id: "alice".to_string(),
                properties: None,
            }),
            action: Some(rrm::authzen_pb::Action {
                name: "read".to_string(),
                properties: None,
            }),
            resource: Some(rrm::authzen_pb::Resource {
                r#type: "Document".to_string(),
                id: "doc-1".to_string(),
                properties: Some(json_to_prost_struct(&json!({
                    "classification": "public"
                }))),
            }),
            context: None,
        });
        req.metadata_mut()
            .insert("authorization", format!("Bearer {jwt}").parse().unwrap());
        req
    };

    // 1. Single-group JWT infers space_id when omitted
    let inferred = grpc_client
        .access_evaluation(make_req(String::new(), &single_group_jwt))
        .await
        .expect("single-group JWT should infer space_id")
        .into_inner();
    assert!(inferred.decision);

    // 2. Multi-group JWT without explicit space_id is rejected as ambiguous
    let ambig_err = grpc_client
        .access_evaluation(make_req(String::new(), &multi_group_jwt))
        .await
        .expect_err("multi-group JWT must provide explicit space_id");
    assert_eq!(ambig_err.code(), tonic::Code::InvalidArgument);

    // 3. Multi-group JWT with explicit space_id succeeds
    let explicit = grpc_client
        .access_evaluation(make_req(ctx.space_id.clone(), &multi_group_jwt))
        .await
        .expect("multi-group JWT with explicit space_id should succeed")
        .into_inner();
    assert!(explicit.decision);

    // 4. Wrong-group JWT is rejected with PermissionDenied
    let denied = grpc_client
        .access_evaluation(make_req(ctx.space_id.clone(), &wrong_group_jwt))
        .await
        .expect_err("wrong-group JWT must be denied");
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);
}

#[tokio::test]
async fn test_http_jwt_eval_endpoint() {
    let ctx = setup_test_server(test_oauth_config()).await;
    let client = reqwest::Client::new();

    let jwt = mint_jwt(&json!({
        "sub": "alice",
        "iss": "https://idp.example.com",
        "aud": "rrm-service",
        "exp": 2_000_000_000u64,
        "groups": [ctx.space_id],
        "department": "platform",
        "ratio": 1.5
    }));
    let outsider_jwt = mint_jwt(&json!({
        "sub": "eve",
        "iss": "https://idp.example.com",
        "aud": "rrm-service",
        "exp": 2_000_000_000u64,
        "groups": ["other"]
    }));
    let admin_jwt = mint_jwt(&json!({
        "sub": "root-admin",
        "iss": "https://idp.example.com",
        "aud": "rrm-service",
        "exp": 2_000_000_000u64,
        "roles": ["rrm-admin"]
    }));

    // 1. GET /auth/jwt/eval auto-parses Authorization: Bearer <jwt>
    let resp = client
        .get(format!("{}/auth/jwt/eval", ctx.http_base_url))
        .header("Authorization", format!("Bearer {jwt}"))
        .send()
        .await
        .expect("GET /auth/jwt/eval");
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(body["caller_type"], "oauth");
    assert_eq!(body["is_admin"], false);
    assert_eq!(body["principal"]["entity_id"], "alice");
    assert_eq!(body["attributes"]["department"], "platform");
    assert_eq!(body["inferred_space_id"], ctx.space_id);
    assert_eq!(body["available_actions"].as_array().unwrap().len(), 7);
    assert_eq!(body["skipped_claims"][0]["claim"], "ratio");

    // 2. GET /auth/jwt/eval?space_id=... evaluates live space ns-policies
    let live_resp = client
        .get(format!(
            "{}/auth/jwt/eval?space_id={}",
            ctx.http_base_url, ctx.space_id
        ))
        .header("Authorization", format!("Bearer {jwt}"))
        .send()
        .await
        .expect("GET live eval");
    assert_eq!(live_resp.status(), StatusCode::OK);
    let live_body: serde_json::Value = live_resp.json().await.expect("json");
    assert!(
        live_body["action_evaluations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["allowed"] == true)
    );

    // 3. Outsider querying missing space gets all false (no enumeration)
    let missing_resp = client
        .get(format!(
            "{}/auth/jwt/eval?space_id=does-not-exist",
            ctx.http_base_url
        ))
        .header("Authorization", format!("Bearer {outsider_jwt}"))
        .send()
        .await
        .expect("GET missing space eval");
    assert_eq!(missing_resp.status(), StatusCode::OK);
    let missing_body: serde_json::Value = missing_resp.json().await.expect("json");
    assert!(
        missing_body["action_evaluations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["allowed"] == false)
    );

    // 4. POST /auth/jwt/eval with empty body auto-parses header
    let empty_post = client
        .post(format!("{}/auth/jwt/eval", ctx.http_base_url))
        .header("Authorization", format!("Bearer {admin_jwt}"))
        .send()
        .await
        .expect("POST empty body");
    assert_eq!(empty_post.status(), StatusCode::OK);
    let admin_body: serde_json::Value = empty_post.json().await.expect("json");
    assert_eq!(admin_body["is_admin"], true);

    // 5. POST /auth/jwt/eval with explicit jwt + draft ns_policies dry-run
    let dry_resp = client
        .post(format!("{}/auth/jwt/eval", ctx.http_base_url))
        .header("Authorization", admin_basic_header())
        .json(&json!({
            "jwt": jwt,
            "space_id": "sandbox",
            "ns_policies": [
                {
                    "policy_id": "dept-read",
                    "cedar_text": "permit(principal, action == Action::\"ReadEntities\", resource) when { principal.department == \"platform\" };"
                }
            ]
        }))
        .send()
        .await
        .expect("POST dry-run");
    assert_eq!(dry_resp.status(), StatusCode::OK);
    let dry_body: serde_json::Value = dry_resp.json().await.expect("json");
    let evals = dry_body["action_evaluations"].as_array().unwrap();
    let read_entities = evals
        .iter()
        .find(|e| e["action"] == "ReadEntities")
        .unwrap();
    assert_eq!(read_entities["allowed"], true);
    assert_eq!(read_entities["determining_policies"], json!(["dept-read"]));
    let write_ns = evals
        .iter()
        .find(|e| e["action"] == "WriteNsPolicy")
        .unwrap();
    assert_eq!(write_ns["allowed"], false);

    // 6. Basic Auth admin self-inspection
    let basic_resp = client
        .get(format!("{}/auth/jwt/eval", ctx.http_base_url))
        .header("Authorization", admin_basic_header())
        .send()
        .await
        .expect("GET basic admin");
    assert_eq!(basic_resp.status(), StatusCode::OK);
    let basic_body: serde_json::Value = basic_resp.json().await.expect("json");
    assert_eq!(basic_body["caller_type"], "admin_basic");
    assert_eq!(basic_body["is_admin"], true);
}
