use std::net::SocketAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::json;
use tokio::net::TcpListener;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::Request;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Server};
use tonic_reflection::pb::{v1 as reflect_v1, v1alpha as reflect_v1alpha};

use rrm::auth::{AdminCredentials, OAuthValidator};
use rrm::authzen_pb::authorization_service_server::AuthorizationServiceServer as AuthzenAuthorizationServiceServer;
use rrm::config::{OAuthConfig, SurrealDbConfig};
use rrm::grpc::{AuthzenGrpcService, RrmService};
use rrm::pb::{
    AuthDecision, AuthorizeRequest, CedarEntityRecord, CreateSpaceRequest, DeletePolicyRequest,
    DeleteSpaceRequest, DeleteUserRequest, EntityUidMsg, EvaluateJwtRequest, GetPolicyRequest,
    GetUserRequest, ListEntitiesRequest, ListPoliciesRequest, ListSpacesRequest, ListUsersRequest,
    PolicyInput, PolicyKind, UploadPolicySetRequest, UpsertEntityRequest, UpsertPolicyRequest,
    UpsertUserRequest, admin_service_client::AdminServiceClient,
    admin_service_server::AdminServiceServer,
    authorization_service_client::AuthorizationServiceClient,
    authorization_service_server::AuthorizationServiceServer,
    entity_service_client::EntityServiceClient, entity_service_server::EntityServiceServer,
    policy_service_client::PolicyServiceClient, policy_service_server::PolicyServiceServer,
};
use rrm::store::Store;

const TEST_ADMIN_USER: &str = "admin";
const TEST_ADMIN_PASS: &str = "super-secret-admin-pass";
const TEST_JWT_SECRET: &str = "integration-test-jwt-secret-key-12345";

async fn start_test_server(oauth_config: OAuthConfig) -> (SocketAddr, Channel) {
    let store = Store::connect(&SurrealDbConfig {
        endpoint: "memory".to_string(),
        namespace: "test_rrm".to_string(),
        database: "test_authz".to_string(),
        username: None,
        password: None,
    })
    .await
    .expect("in-memory SurrealDB should connect");

    let admin = AdminCredentials::new(TEST_ADMIN_USER, TEST_ADMIN_PASS);
    let oauth = OAuthValidator::new(oauth_config);

    let service = RrmService::new(store.clone(), admin.clone(), oauth.clone());
    let authzen_service = AuthzenGrpcService::new(store, admin, oauth);

    let reflection_v1 = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(rrm::FILE_DESCRIPTOR_SET)
        .build_v1()
        .expect("v1 reflection service should build");
    let reflection_v1alpha = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(rrm::FILE_DESCRIPTOR_SET)
        .build_v1alpha()
        .expect("v1alpha reflection service should build");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("should bind ephemeral port");
    let addr = listener.local_addr().expect("should have local addr");

    tokio::spawn(async move {
        Server::builder()
            .add_service(reflection_v1)
            .add_service(reflection_v1alpha)
            .add_service(AdminServiceServer::new(service.clone()))
            .add_service(PolicyServiceServer::new(service.clone()))
            .add_service(EntityServiceServer::new(service.clone()))
            .add_service(AuthorizationServiceServer::new(service))
            .add_service(AuthzenAuthorizationServiceServer::new(authzen_service))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .expect("gRPC test server failed");
    });

    let endpoint = format!("http://{addr}");
    let channel = Channel::from_shared(endpoint)
        .expect("valid endpoint")
        .connect()
        .await
        .expect("client should connect to test gRPC server");

    (addr, channel)
}

fn with_basic_auth<T>(msg: T, username: &str, password: &str) -> Request<T> {
    let encoded = BASE64_STANDARD.encode(format!("{username}:{password}"));
    let mut req = Request::new(msg);
    req.metadata_mut().insert(
        "authorization",
        MetadataValue::try_from(format!("Basic {encoded}")).expect("valid header"),
    );
    req
}

fn with_admin_basic<T>(msg: T) -> Request<T> {
    with_basic_auth(msg, TEST_ADMIN_USER, TEST_ADMIN_PASS)
}

fn with_bearer<T>(msg: T, token: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut().insert(
        "authorization",
        MetadataValue::try_from(format!("Bearer {token}")).expect("valid header"),
    );
    req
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
        audience: Some("rrm-grpc".to_string()),
        secret_or_public_key: Some(TEST_JWT_SECRET.to_string()),
        ..OAuthConfig::default()
    }
}

#[tokio::test]
async fn grpc_reflection_v1_and_v1alpha_work_without_authentication() {
    let (_addr, channel) = start_test_server(OAuthConfig::default()).await;

    let expected_services = [
        "rrm.v1.AdminService",
        "rrm.v1.PolicyService",
        "rrm.v1.EntityService",
        "rrm.v1.AuthorizationService",
        "authzen.authorization.v1.AuthorizationService",
    ];

    // 1. Reflection v1: ListServices without any auth metadata
    let mut v1_client =
        reflect_v1::server_reflection_client::ServerReflectionClient::new(channel.clone());
    let list_req = reflect_v1::ServerReflectionRequest {
        host: String::new(),
        message_request: Some(
            reflect_v1::server_reflection_request::MessageRequest::ListServices(String::new()),
        ),
    };
    let mut v1_stream = v1_client
        .server_reflection_info(Request::new(tokio_stream::once(list_req)))
        .await
        .expect("v1 reflection stream should succeed without auth")
        .into_inner();
    let v1_resp = v1_stream
        .next()
        .await
        .expect("v1 response present")
        .expect("v1 response ok");
    let Some(reflect_v1::server_reflection_response::MessageResponse::ListServicesResponse(
        v1_services,
    )) = v1_resp.message_response
    else {
        panic!("expected v1 ListServicesResponse");
    };
    let v1_names: Vec<&str> = v1_services
        .service
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    for expected in expected_services {
        assert!(
            v1_names.contains(&expected),
            "v1 reflection missing {expected}; got {v1_names:?}"
        );
    }

    // 2. Reflection v1: FileContainingSymbol for both RRM and AuthZEN (incl. imported Struct)
    for symbol in [
        "rrm.v1.AdminService",
        "authzen.authorization.v1.AuthorizationService",
        "google.protobuf.Struct",
    ] {
        let sym_req = reflect_v1::ServerReflectionRequest {
            host: String::new(),
            message_request: Some(
                reflect_v1::server_reflection_request::MessageRequest::FileContainingSymbol(
                    symbol.to_string(),
                ),
            ),
        };
        let mut stream = v1_client
            .server_reflection_info(Request::new(tokio_stream::once(sym_req)))
            .await
            .expect("symbol reflection should succeed")
            .into_inner();
        let resp = stream
            .next()
            .await
            .expect("symbol response present")
            .expect("symbol response ok");
        assert!(
            matches!(
                resp.message_response,
                Some(
                    reflect_v1::server_reflection_response::MessageResponse::FileDescriptorResponse(
                        _
                    )
                )
            ),
            "expected FileDescriptorResponse for {symbol}"
        );
    }

    // 3. Reflection v1alpha: ListServices without any auth metadata
    let mut v1alpha_client =
        reflect_v1alpha::server_reflection_client::ServerReflectionClient::new(channel);
    let alpha_req = reflect_v1alpha::ServerReflectionRequest {
        host: String::new(),
        message_request: Some(
            reflect_v1alpha::server_reflection_request::MessageRequest::ListServices(String::new()),
        ),
    };
    let mut alpha_stream = v1alpha_client
        .server_reflection_info(Request::new(tokio_stream::once(alpha_req)))
        .await
        .expect("v1alpha reflection stream should succeed without auth")
        .into_inner();
    let alpha_resp = alpha_stream
        .next()
        .await
        .expect("v1alpha response present")
        .expect("v1alpha response ok");
    let Some(reflect_v1alpha::server_reflection_response::MessageResponse::ListServicesResponse(
        alpha_services,
    )) = alpha_resp.message_response
    else {
        panic!("expected v1alpha ListServicesResponse");
    };
    let alpha_names: Vec<&str> = alpha_services
        .service
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    for expected in expected_services {
        assert!(
            alpha_names.contains(&expected),
            "v1alpha reflection missing {expected}; got {alpha_names:?}"
        );
    }
}

fn ns_group_policy(group: &str) -> Vec<PolicyInput> {
    vec![PolicyInput {
        policy_id: "ns-group-admin".to_string(),
        description: format!("Permit group '{group}' on namespace"),
        cedar_text: format!(r#"permit(principal in Group::"{group}", action, resource);"#),
    }]
}

#[tokio::test]
async fn full_multi_tenant_cedar_and_surrealdb_grpc_workflow() {
    let (_addr, channel) = start_test_server(test_oauth_config()).await;

    let mut admin_client = AdminServiceClient::new(channel.clone());
    let mut policy_client = PolicyServiceClient::new(channel.clone());
    let mut entity_client = EntityServiceClient::new(channel.clone());
    let mut authz_client = AuthorizationServiceClient::new(channel);

    let orders_jwt = mint_jwt(&json!({
        "sub": "orders-owner",
        "iss": "https://idp.example.com",
        "aud": "rrm-grpc",
        "exp": 2_000_000_000u64,
        "groups": ["orders-app"]
    }));
    let hr_jwt = mint_jwt(&json!({
        "sub": "hr-owner",
        "iss": "https://idp.example.com",
        "aud": "rrm-grpc",
        "exp": 2_000_000_000u64,
        "groups": ["hr-app"]
    }));
    let oauth_admin_jwt = mint_jwt(&json!({
        "sub": "platform-admin",
        "iss": "https://idp.example.com",
        "aud": "rrm-grpc",
        "exp": 2_000_000_000u64,
        "roles": ["rrm-admin"]
    }));

    // 1. Unauthenticated and invalid Admin calls must be rejected
    let unauth_err = admin_client
        .create_space(Request::new(CreateSpaceRequest {
            space_id: "orders-app".to_string(),
            name: "Orders Service".to_string(),
            description: "Order management app".to_string(),
            ns_policies: ns_group_policy("orders-app"),
            app_policies: vec![],
        }))
        .await
        .expect_err("unauthenticated create_space should fail");
    assert_eq!(unauth_err.code(), tonic::Code::Unauthenticated);

    let bad_basic_err = admin_client
        .list_spaces(with_basic_auth(
            ListSpacesRequest {},
            TEST_ADMIN_USER,
            "wrong-password",
        ))
        .await
        .expect_err("wrong basic auth password should fail");
    assert_eq!(bad_basic_err.code(), tonic::Code::Unauthenticated);

    // Non-admin OAuth JWT cannot invoke AdminService
    let non_admin_oauth_err = admin_client
        .list_spaces(with_bearer(ListSpacesRequest {}, &orders_jwt))
        .await
        .expect_err("non-admin OAuth token must be denied on AdminService");
    assert_eq!(non_admin_oauth_err.code(), tonic::Code::PermissionDenied);

    // 2. Admin Basic Auth creates `orders-app`, OAuth admin creates `hr-app`
    let orders_space_resp = admin_client
        .create_space(with_admin_basic(CreateSpaceRequest {
            space_id: "orders-app".to_string(),
            name: "Orders Service".to_string(),
            description: "Order management app".to_string(),
            ns_policies: ns_group_policy("orders-app"),
            app_policies: vec![],
        }))
        .await
        .expect("admin Basic Auth should create orders-app space")
        .into_inner();
    assert_eq!(
        orders_space_resp.space.expect("space").space_id,
        "orders-app"
    );

    let hr_space_resp = admin_client
        .create_space(with_bearer(
            CreateSpaceRequest {
                space_id: "hr-app".to_string(),
                name: "HR Service".to_string(),
                description: "Human resources app".to_string(),
                ns_policies: ns_group_policy("hr-app"),
                app_policies: vec![],
            },
            &oauth_admin_jwt,
        ))
        .await
        .expect("OAuth admin should create hr-app space")
        .into_inner();
    assert_eq!(hr_space_resp.space.expect("space").space_id, "hr-app");

    let listed_spaces = admin_client
        .list_spaces(with_admin_basic(ListSpacesRequest {}))
        .await
        .expect("list_spaces should succeed")
        .into_inner()
        .spaces;
    assert_eq!(listed_spaces.len(), 2);

    // Unauthenticated request to a non-existent space must return Unauthenticated (no space enumeration)
    let enum_err = policy_client
        .list_policies(Request::new(ListPoliciesRequest {
            space_id: "does-not-exist".to_string(),
            kind: PolicyKind::App as i32,
        }))
        .await
        .expect_err("unauthenticated request should fail before store lookup");
    assert_eq!(enum_err.code(), tonic::Code::Unauthenticated);

    // 3. Cross-space isolation check: `hr-app` group JWT cannot upload policies to `orders-app`
    let cross_tenant_err = policy_client
        .upsert_policy(with_bearer(
            UpsertPolicyRequest {
                space_id: "orders-app".to_string(),
                policy_id: "unauthorized-policy".to_string(),
                description: "Should fail".to_string(),
                cedar_text: "permit(principal, action, resource);".to_string(),
                kind: PolicyKind::App as i32,
            },
            &hr_jwt,
        ))
        .await
        .expect_err("cross-tenant group JWT must be rejected");
    assert_eq!(cross_tenant_err.code(), tonic::Code::PermissionDenied);

    // 4. App Owner uploads invalid Cedar syntax -> rejected with INVALID_ARGUMENT
    let syntax_err = policy_client
        .upsert_policy(with_bearer(
            UpsertPolicyRequest {
                space_id: "orders-app".to_string(),
                policy_id: "broken-policy".to_string(),
                description: "Broken Cedar syntax".to_string(),
                cedar_text: "permit(principal == , action, resource);".to_string(),
                kind: PolicyKind::App as i32,
            },
            &orders_jwt,
        ))
        .await
        .expect_err("invalid Cedar syntax must be rejected");
    assert_eq!(syntax_err.code(), tonic::Code::InvalidArgument);

    // 5. App Owner (via `groups: ["orders-app"]` JWT) uploads Cedar policies for `orders-app`
    let uploaded = policy_client
        .upload_policy_set(with_bearer(
            UploadPolicySetRequest {
                space_id: "orders-app".to_string(),
                replace_existing: true,
                kind: PolicyKind::App as i32,
                policies: vec![
                    PolicyInput {
                        policy_id: "managers-approve-dept-orders".to_string(),
                        description: "Managers can approve orders in their department up to limit"
                            .to_string(),
                        cedar_text: r#"
                            permit(
                                principal in Role::"manager",
                                action == Action::"approve",
                                resource is Order
                            ) when {
                                principal.department == resource.department &&
                                resource.amount <= principal.approval_limit
                            };
                        "#
                        .to_string(),
                    },
                    PolicyInput {
                        policy_id: "owners-view-own-orders".to_string(),
                        description: "Users can view orders they created".to_string(),
                        cedar_text: r#"
                            permit(
                                principal,
                                action == Action::"view",
                                resource is Order
                            ) when {
                                resource.owner == principal
                            };
                        "#
                        .to_string(),
                    },
                    PolicyInput {
                        policy_id: "forbid-frozen-orders".to_string(),
                        description: "No one can approve frozen orders".to_string(),
                        cedar_text: r#"
                            forbid(
                                principal,
                                action == Action::"approve",
                                resource is Order
                            ) when {
                                resource.frozen == true
                            };
                        "#
                        .to_string(),
                    },
                ],
            },
            &orders_jwt,
        ))
        .await
        .expect("upload_policy_set should succeed")
        .into_inner();
    assert_eq!(uploaded.policies.len(), 3);

    let policies_list = policy_client
        .list_policies(with_bearer(
            ListPoliciesRequest {
                space_id: "orders-app".to_string(),
                kind: PolicyKind::App as i32,
            },
            &orders_jwt,
        ))
        .await
        .expect("list_policies should succeed")
        .into_inner()
        .policies;
    assert_eq!(policies_list.len(), 3);

    let single_policy = policy_client
        .get_policy(with_bearer(
            GetPolicyRequest {
                space_id: "orders-app".to_string(),
                policy_id: "owners-view-own-orders".to_string(),
                kind: PolicyKind::App as i32,
            },
            &orders_jwt,
        ))
        .await
        .expect("get_policy should succeed")
        .into_inner()
        .policy
        .expect("policy present");
    assert_eq!(single_policy.policy_id, "owners-view-own-orders");

    // 6. Put Users in SurrealDB via gRPC `EntityService::UpsertUser`
    entity_client
        .upsert_user(with_bearer(
            UpsertUserRequest {
                space_id: "orders-app".to_string(),
                user_id: "alice".to_string(),
                email: "alice@acme.example".to_string(),
                roles: vec!["manager".to_string()],
                groups: vec!["procurement".to_string()],
                attributes_json: r#"{"department": "logistics", "approval_limit": 5000}"#
                    .to_string(),
            },
            &orders_jwt,
        ))
        .await
        .expect("upsert_user alice should succeed");

    entity_client
        .upsert_user(with_bearer(
            UpsertUserRequest {
                space_id: "orders-app".to_string(),
                user_id: "bob".to_string(),
                email: "bob@acme.example".to_string(),
                roles: vec!["buyer".to_string()],
                groups: vec!["procurement".to_string()],
                attributes_json: r#"{"department": "logistics", "approval_limit": 0}"#.to_string(),
            },
            &orders_jwt,
        ))
        .await
        .expect("upsert_user bob should succeed");

    let fetched_alice = entity_client
        .get_user(with_bearer(
            GetUserRequest {
                space_id: "orders-app".to_string(),
                user_id: "alice".to_string(),
            },
            &orders_jwt,
        ))
        .await
        .expect("get_user alice should succeed")
        .into_inner()
        .user
        .expect("alice record");
    assert_eq!(fetched_alice.email, "alice@acme.example");
    assert_eq!(fetched_alice.roles, vec!["manager".to_string()]);

    let users_in_space = entity_client
        .list_users(with_bearer(
            ListUsersRequest {
                space_id: "orders-app".to_string(),
            },
            &orders_jwt,
        ))
        .await
        .expect("list_users should succeed")
        .into_inner()
        .users;
    assert_eq!(users_in_space.len(), 2);

    // 7. Put Order entities in SurrealDB via gRPC `EntityService::UpsertEntity`
    entity_client
        .upsert_entity(with_bearer(
            UpsertEntityRequest {
                space_id: "orders-app".to_string(),
                uid: Some(EntityUidMsg {
                    entity_type: "Order".to_string(),
                    entity_id: "ord-100".to_string(),
                }),
                parents: vec![],
                attributes_json: r#"{
                    "department": "logistics",
                    "amount": 1200,
                    "frozen": false,
                    "owner": {"__entity": {"type": "User", "id": "bob"}}
                }"#
                .to_string(),
            },
            &orders_jwt,
        ))
        .await
        .expect("upsert_entity ord-100 should succeed");

    entity_client
        .upsert_entity(with_bearer(
            UpsertEntityRequest {
                space_id: "orders-app".to_string(),
                uid: Some(EntityUidMsg {
                    entity_type: "Order".to_string(),
                    entity_id: "ord-frozen".to_string(),
                }),
                parents: vec![],
                attributes_json: r#"{
                    "department": "logistics",
                    "amount": 500,
                    "frozen": true,
                    "owner": {"__entity": {"type": "User", "id": "bob"}}
                }"#
                .to_string(),
            },
            &orders_jwt,
        ))
        .await
        .expect("upsert_entity ord-frozen should succeed");

    let stored_orders = entity_client
        .list_entities(with_bearer(
            ListEntitiesRequest {
                space_id: "orders-app".to_string(),
                entity_type: "Order".to_string(),
            },
            &orders_jwt,
        ))
        .await
        .expect("list_entities should succeed")
        .into_inner()
        .entities;
    assert_eq!(stored_orders.len(), 2);

    // 8. Evaluate Authorization Requests against Cedar Policies + SurrealDB Entity Store

    // Case A: Manager Alice approves ord-100 -> ALLOW
    let eval_alice_approve = authz_client
        .authorize(with_bearer(
            AuthorizeRequest {
                space_id: "orders-app".to_string(),
                principal: Some(EntityUidMsg {
                    entity_type: "User".to_string(),
                    entity_id: "alice".to_string(),
                }),
                action: Some(EntityUidMsg {
                    entity_type: "Action".to_string(),
                    entity_id: "approve".to_string(),
                }),
                resource: Some(EntityUidMsg {
                    entity_type: "Order".to_string(),
                    entity_id: "ord-100".to_string(),
                }),
                context_json: "{}".to_string(),
                additional_entities: vec![],
            },
            &orders_jwt,
        ))
        .await
        .expect("authorize alice approve ord-100 should succeed")
        .into_inner();
    assert!(eval_alice_approve.allowed);
    assert_eq!(eval_alice_approve.decision, AuthDecision::Allow as i32);
    assert_eq!(
        eval_alice_approve.determining_policies,
        vec!["managers-approve-dept-orders".to_string()]
    );

    // Case B: Buyer Bob tries to approve ord-100 -> DENY
    let eval_bob_approve = authz_client
        .authorize(with_bearer(
            AuthorizeRequest {
                space_id: "orders-app".to_string(),
                principal: Some(EntityUidMsg {
                    entity_type: "User".to_string(),
                    entity_id: "bob".to_string(),
                }),
                action: Some(EntityUidMsg {
                    entity_type: "Action".to_string(),
                    entity_id: "approve".to_string(),
                }),
                resource: Some(EntityUidMsg {
                    entity_type: "Order".to_string(),
                    entity_id: "ord-100".to_string(),
                }),
                context_json: "{}".to_string(),
                additional_entities: vec![],
            },
            &orders_jwt,
        ))
        .await
        .expect("authorize bob approve ord-100 should succeed")
        .into_inner();
    assert!(!eval_bob_approve.allowed);
    assert_eq!(eval_bob_approve.decision, AuthDecision::Deny as i32);

    // Case C: Buyer Bob views ord-100 -> ALLOW
    let eval_bob_view = authz_client
        .authorize(with_bearer(
            AuthorizeRequest {
                space_id: "orders-app".to_string(),
                principal: Some(EntityUidMsg {
                    entity_type: "User".to_string(),
                    entity_id: "bob".to_string(),
                }),
                action: Some(EntityUidMsg {
                    entity_type: "Action".to_string(),
                    entity_id: "view".to_string(),
                }),
                resource: Some(EntityUidMsg {
                    entity_type: "Order".to_string(),
                    entity_id: "ord-100".to_string(),
                }),
                context_json: "{}".to_string(),
                additional_entities: vec![],
            },
            &orders_jwt,
        ))
        .await
        .expect("authorize bob view ord-100 should succeed")
        .into_inner();
    assert!(eval_bob_view.allowed);
    assert_eq!(
        eval_bob_view.determining_policies,
        vec!["owners-view-own-orders".to_string()]
    );

    // Case D: Manager Alice tries to approve ord-frozen -> DENY due to forbid policy
    let eval_alice_frozen = authz_client
        .authorize(with_bearer(
            AuthorizeRequest {
                space_id: "orders-app".to_string(),
                principal: Some(EntityUidMsg {
                    entity_type: "User".to_string(),
                    entity_id: "alice".to_string(),
                }),
                action: Some(EntityUidMsg {
                    entity_type: "Action".to_string(),
                    entity_id: "approve".to_string(),
                }),
                resource: Some(EntityUidMsg {
                    entity_type: "Order".to_string(),
                    entity_id: "ord-frozen".to_string(),
                }),
                context_json: "{}".to_string(),
                additional_entities: vec![],
            },
            &orders_jwt,
        ))
        .await
        .expect("authorize alice approve ord-frozen should succeed")
        .into_inner();
    assert!(!eval_alice_frozen.allowed);
    assert_eq!(
        eval_alice_frozen.determining_policies,
        vec!["forbid-frozen-orders".to_string()]
    );

    // Case E: Transient additional_entities passed at evaluation time (using Admin Basic Auth)
    let eval_over_limit = authz_client
        .authorize(with_admin_basic(AuthorizeRequest {
            space_id: "orders-app".to_string(),
            principal: Some(EntityUidMsg {
                entity_type: "User".to_string(),
                entity_id: "alice".to_string(),
            }),
            action: Some(EntityUidMsg {
                entity_type: "Action".to_string(),
                entity_id: "approve".to_string(),
            }),
            resource: Some(EntityUidMsg {
                entity_type: "Order".to_string(),
                entity_id: "ord-999".to_string(),
            }),
            context_json: "{}".to_string(),
            additional_entities: vec![CedarEntityRecord {
                space_id: "orders-app".to_string(),
                uid: Some(EntityUidMsg {
                    entity_type: "Order".to_string(),
                    entity_id: "ord-999".to_string(),
                }),
                parents: vec![],
                attributes_json: r#"{
                    "department": "logistics",
                    "amount": 9500,
                    "frozen": false
                }"#
                .to_string(),
                updated_at: String::new(),
            }],
        }))
        .await
        .expect("authorize alice approve ord-999 should succeed")
        .into_inner();
    assert!(!eval_over_limit.allowed);

    // 9. Test Delete operations for Policy, User, and Space
    let del_policy = policy_client
        .delete_policy(with_bearer(
            DeletePolicyRequest {
                space_id: "orders-app".to_string(),
                policy_id: "owners-view-own-orders".to_string(),
                kind: PolicyKind::App as i32,
            },
            &orders_jwt,
        ))
        .await
        .expect("delete_policy should succeed")
        .into_inner();
    assert!(del_policy.deleted);

    let del_user = entity_client
        .delete_user(with_bearer(
            DeleteUserRequest {
                space_id: "orders-app".to_string(),
                user_id: "bob".to_string(),
            },
            &orders_jwt,
        ))
        .await
        .expect("delete_user should succeed")
        .into_inner();
    assert!(del_user.deleted);

    let del_space = admin_client
        .delete_space(with_admin_basic(DeleteSpaceRequest {
            space_id: "hr-app".to_string(),
        }))
        .await
        .expect("delete_space should succeed")
        .into_inner();
    assert!(del_space.deleted);
}

#[tokio::test]
async fn oauth_group_prefix_enforced_and_disabled_oauth_allows_only_basic_auth() {
    // 1. Server with space_group_prefix = "/rrm/"
    let mut prefixed_oauth = test_oauth_config();
    prefixed_oauth.space_group_prefix = "/rrm/".to_string();
    let (_addr1, channel1) = start_test_server(prefixed_oauth).await;

    let mut admin_client = AdminServiceClient::new(channel1.clone());
    let mut policy_client = PolicyServiceClient::new(channel1);

    admin_client
        .create_space(with_admin_basic(CreateSpaceRequest {
            space_id: "orders-app".to_string(),
            name: "Orders".to_string(),
            description: String::new(),
            ns_policies: ns_group_policy("/rrm/orders-app"),
            app_policies: vec![],
        }))
        .await
        .expect("create_space");

    let prefixed_jwt = mint_jwt(&json!({
        "sub": "svc",
        "iss": "https://idp.example.com",
        "aud": "rrm-grpc",
        "exp": 2_000_000_000u64,
        "groups": ["/rrm/orders-app"]
    }));
    let unprefixed_jwt = mint_jwt(&json!({
        "sub": "svc",
        "iss": "https://idp.example.com",
        "aud": "rrm-grpc",
        "exp": 2_000_000_000u64,
        "groups": ["orders-app"]
    }));

    policy_client
        .list_policies(with_bearer(
            ListPoliciesRequest {
                space_id: "orders-app".to_string(),
                kind: PolicyKind::App as i32,
            },
            &prefixed_jwt,
        ))
        .await
        .expect("prefixed group should match ns-policy");

    let err = policy_client
        .list_policies(with_bearer(
            ListPoliciesRequest {
                space_id: "orders-app".to_string(),
                kind: PolicyKind::App as i32,
            },
            &unprefixed_jwt,
        ))
        .await
        .expect_err("unprefixed group must not match raw Group::\"/rrm/orders-app\"");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    // 2. Server with OAuth disabled -> Bearer rejected, Admin Basic Auth succeeds
    let (_addr2, channel2) = start_test_server(OAuthConfig::default()).await;
    let mut admin2 = AdminServiceClient::new(channel2.clone());
    let mut policy2 = PolicyServiceClient::new(channel2);

    admin2
        .create_space(with_admin_basic(CreateSpaceRequest {
            space_id: "local-space".to_string(),
            name: "Local".to_string(),
            description: String::new(),
            ns_policies: ns_group_policy("local-space"),
            app_policies: vec![],
        }))
        .await
        .expect("admin Basic Auth works without OAuth");

    let bearer_err = policy2
        .list_policies(with_bearer(
            ListPoliciesRequest {
                space_id: "local-space".to_string(),
                kind: PolicyKind::App as i32,
            },
            &prefixed_jwt,
        ))
        .await
        .expect_err("Bearer JWT must fail when OAuth is disabled");
    assert_eq!(bearer_err.code(), tonic::Code::Unauthenticated);

    policy2
        .list_policies(with_admin_basic(ListPoliciesRequest {
            space_id: "local-space".to_string(),
            kind: PolicyKind::App as i32,
        }))
        .await
        .expect("Admin Basic Auth works on space services when OAuth is disabled");
}

#[tokio::test]
async fn ns_policy_governance_and_jwt_eval_end_to_end() {
    let (_addr, channel) = start_test_server(test_oauth_config()).await;
    let mut admin_client = AdminServiceClient::new(channel.clone());
    let mut policy_client = PolicyServiceClient::new(channel.clone());
    let mut entity_client = EntityServiceClient::new(channel.clone());
    let mut authz_client = AuthorizationServiceClient::new(channel);

    let oauth_admin_jwt = mint_jwt(&json!({
        "sub": "platform-admin",
        "iss": "https://idp.example.com",
        "aud": "rrm-grpc",
        "exp": 2_000_000_000u64,
        "roles": ["rrm-admin"]
    }));
    let app_admin_jwt = mint_jwt(&json!({
        "sub": "alice",
        "iss": "https://idp.example.com",
        "aud": "rrm-grpc",
        "exp": 2_000_000_000u64,
        "groups": ["orders-admins"],
        "score": 4.2,
        "nullable": null
    }));
    let pep_jwt = mint_jwt(&json!({
        "sub": "orders-gateway",
        "iss": "https://idp.example.com",
        "aud": "rrm-grpc",
        "exp": 2_000_000_000u64,
        "roles": ["orders-pep"]
    }));
    let auditor_jwt = mint_jwt(&json!({
        "sub": "carol",
        "iss": "https://idp.example.com",
        "aud": "rrm-grpc",
        "exp": 2_000_000_000u64,
        "department": "auditing"
    }));
    let outsider_jwt = mint_jwt(&json!({
        "sub": "outsider",
        "iss": "https://idp.example.com",
        "aud": "rrm-grpc",
        "exp": 2_000_000_000u64,
        "groups": ["other-team"]
    }));

    // 1. Non-admin CreateSpace -> PermissionDenied; Admin CreateSpace without ns_policies -> InvalidArgument
    let non_admin_create = admin_client
        .create_space(with_bearer(
            CreateSpaceRequest {
                space_id: "orders-app".to_string(),
                name: "Orders".to_string(),
                description: String::new(),
                ns_policies: ns_group_policy("orders-admins"),
                app_policies: vec![],
            },
            &app_admin_jwt,
        ))
        .await
        .expect_err("non-admin must not create spaces");
    assert_eq!(non_admin_create.code(), tonic::Code::PermissionDenied);

    let missing_ns = admin_client
        .create_space(with_admin_basic(CreateSpaceRequest {
            space_id: "orders-app".to_string(),
            name: "Orders".to_string(),
            description: String::new(),
            ns_policies: vec![],
            app_policies: vec![],
        }))
        .await
        .expect_err("create_space without ns_policies must fail");
    assert_eq!(missing_ns.code(), tonic::Code::InvalidArgument);

    // 2. Admin creates orders-app with ns_policies + initial app_policy (using identical id "shared-id")
    let created = admin_client
        .create_space(with_admin_basic(CreateSpaceRequest {
            space_id: "orders-app".to_string(),
            name: "Orders".to_string(),
            description: "Orders service".to_string(),
            ns_policies: vec![
                PolicyInput {
                    policy_id: "shared-id".to_string(),
                    description: "App admins manage everything".to_string(),
                    cedar_text: r#"permit(principal in Group::"orders-admins", action, resource);"#
                        .to_string(),
                },
                PolicyInput {
                    policy_id: "pep-authorize".to_string(),
                    description: "PEP calls Authorize only".to_string(),
                    cedar_text: r#"permit(principal in Role::"orders-pep", action == Action::"Authorize", resource);"#
                        .to_string(),
                },
                PolicyInput {
                    policy_id: "auditor-read-app".to_string(),
                    description: "Auditors read app policies via custom JWT claim".to_string(),
                    cedar_text: r#"permit(principal, action == Action::"ReadAppPolicy", resource) when { principal.department == "auditing" };"#
                        .to_string(),
                },
            ],
            app_policies: vec![PolicyInput {
                policy_id: "shared-id".to_string(),
                description: "Allow read on Order".to_string(),
                cedar_text: r#"permit(principal, action == Action::"read", resource is Order);"#
                    .to_string(),
            }],
        }))
        .await
        .expect("admin create_space should succeed")
        .into_inner();
    assert_eq!(created.ns_policies.len(), 3);
    assert_eq!(created.app_policies.len(), 1);

    // 3. PolicyKind::Unspecified is rejected with InvalidArgument
    let unspecified_err = policy_client
        .list_policies(with_bearer(
            ListPoliciesRequest {
                space_id: "orders-app".to_string(),
                kind: PolicyKind::Unspecified as i32,
            },
            &app_admin_jwt,
        ))
        .await
        .expect_err("unspecified policy kind must fail");
    assert_eq!(unspecified_err.code(), tonic::Code::InvalidArgument);

    // 4. App-admin manages app policies, ns policies, entities, and calls Authorize
    policy_client
        .upsert_policy(with_bearer(
            UpsertPolicyRequest {
                space_id: "orders-app".to_string(),
                policy_id: "extra-app-rule".to_string(),
                description: "Extra".to_string(),
                cedar_text: r#"permit(principal, action == Action::"view", resource is Order);"#
                    .to_string(),
                kind: PolicyKind::App as i32,
            },
            &app_admin_jwt,
        ))
        .await
        .expect("app-admin can add APP policy");

    entity_client
        .upsert_user(with_bearer(
            UpsertUserRequest {
                space_id: "orders-app".to_string(),
                user_id: "u1".to_string(),
                email: "u1@example.com".to_string(),
                roles: vec![],
                groups: vec![],
                attributes_json: "{}".to_string(),
            },
            &app_admin_jwt,
        ))
        .await
        .expect("app-admin can upsert user");

    let admin_denied = admin_client
        .delete_space(with_bearer(
            DeleteSpaceRequest {
                space_id: "orders-app".to_string(),
            },
            &app_admin_jwt,
        ))
        .await
        .expect_err("app-admin cannot call AdminService");
    assert_eq!(admin_denied.code(), tonic::Code::PermissionDenied);

    // 5. PEP JWT: Authorize works (and only APP policies appear in determining_policies); others denied
    let pep_authz = authz_client
        .authorize(with_bearer(
            AuthorizeRequest {
                space_id: "orders-app".to_string(),
                principal: Some(EntityUidMsg {
                    entity_type: "User".to_string(),
                    entity_id: "u1".to_string(),
                }),
                action: Some(EntityUidMsg {
                    entity_type: "Action".to_string(),
                    entity_id: "read".to_string(),
                }),
                resource: Some(EntityUidMsg {
                    entity_type: "Order".to_string(),
                    entity_id: "ord-1".to_string(),
                }),
                context_json: "{}".to_string(),
                additional_entities: vec![],
            },
            &pep_jwt,
        ))
        .await
        .expect("PEP should be allowed to call Authorize")
        .into_inner();
    assert!(pep_authz.allowed);
    assert_eq!(
        pep_authz.determining_policies,
        vec!["shared-id".to_string()]
    );

    for res in [
        policy_client
            .upsert_policy(with_bearer(
                UpsertPolicyRequest {
                    space_id: "orders-app".to_string(),
                    policy_id: "x".to_string(),
                    description: String::new(),
                    cedar_text: "permit(principal, action, resource);".to_string(),
                    kind: PolicyKind::App as i32,
                },
                &pep_jwt,
            ))
            .await
            .map(|_| ()),
        policy_client
            .list_policies(with_bearer(
                ListPoliciesRequest {
                    space_id: "orders-app".to_string(),
                    kind: PolicyKind::Namespace as i32,
                },
                &pep_jwt,
            ))
            .await
            .map(|_| ()),
        entity_client
            .upsert_user(with_bearer(
                UpsertUserRequest {
                    space_id: "orders-app".to_string(),
                    user_id: "u2".to_string(),
                    email: String::new(),
                    roles: vec![],
                    groups: vec![],
                    attributes_json: "{}".to_string(),
                },
                &pep_jwt,
            ))
            .await
            .map(|_| ()),
    ] {
        assert_eq!(res.unwrap_err().code(), tonic::Code::PermissionDenied);
    }

    // 6. Auditor JWT (matched by auto-parsed custom claim `principal.department == "auditing"`)
    let audit_list = policy_client
        .list_policies(with_bearer(
            ListPoliciesRequest {
                space_id: "orders-app".to_string(),
                kind: PolicyKind::App as i32,
            },
            &auditor_jwt,
        ))
        .await
        .expect("auditor can read APP policies")
        .into_inner()
        .policies;
    assert_eq!(audit_list.len(), 2);

    let audit_write = policy_client
        .upsert_policy(with_bearer(
            UpsertPolicyRequest {
                space_id: "orders-app".to_string(),
                policy_id: "hack".to_string(),
                description: String::new(),
                cedar_text: "permit(principal, action, resource);".to_string(),
                kind: PolicyKind::App as i32,
            },
            &auditor_jwt,
        ))
        .await
        .expect_err("auditor must not write APP policies");
    assert_eq!(audit_write.code(), tonic::Code::PermissionDenied);

    // 7. Outsider JWT gets PermissionDenied for both existing and non-existent space (no enumeration)
    for target in ["orders-app", "no-such-space"] {
        let err = policy_client
            .list_policies(with_bearer(
                ListPoliciesRequest {
                    space_id: target.to_string(),
                    kind: PolicyKind::App as i32,
                },
                &outsider_jwt,
            ))
            .await
            .expect_err("outsider must be denied");
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    // 8. Self-lockout protection for non-admin vs unrestricted Platform Admin (Basic + OAuth admin_role)
    let lockout_replace = policy_client
        .upload_policy_set(with_bearer(
            UploadPolicySetRequest {
                space_id: "orders-app".to_string(),
                replace_existing: true,
                kind: PolicyKind::Namespace as i32,
                policies: vec![PolicyInput {
                    policy_id: "nobody".to_string(),
                    description: "Locks out caller".to_string(),
                    cedar_text: r#"permit(principal in Group::"someone-else", action, resource);"#
                        .to_string(),
                }],
            },
            &app_admin_jwt,
        ))
        .await
        .expect_err("non-admin self-lockout via upload_policy_set must fail");
    assert_eq!(lockout_replace.code(), tonic::Code::FailedPrecondition);

    let lockout_delete = policy_client
        .delete_policy(with_bearer(
            DeletePolicyRequest {
                space_id: "orders-app".to_string(),
                policy_id: "shared-id".to_string(),
                kind: PolicyKind::Namespace as i32,
            },
            &app_admin_jwt,
        ))
        .await
        .expect_err("non-admin self-lockout via delete_policy must fail");
    assert_eq!(lockout_delete.code(), tonic::Code::FailedPrecondition);

    // Configured OAuth rrm-admin bypasses ns-policy and lockout checks (even clearing all ns-policies)
    policy_client
        .upload_policy_set(with_bearer(
            UploadPolicySetRequest {
                space_id: "orders-app".to_string(),
                replace_existing: true,
                kind: PolicyKind::Namespace as i32,
                policies: vec![],
            },
            &oauth_admin_jwt,
        ))
        .await
        .expect("OAuth rrm-admin bypasses lockout check");

    let denied_after_clear = policy_client
        .list_policies(with_bearer(
            ListPoliciesRequest {
                space_id: "orders-app".to_string(),
                kind: PolicyKind::App as i32,
            },
            &app_admin_jwt,
        ))
        .await
        .expect_err("app-admin denied after admin clears ns-policies");
    assert_eq!(denied_after_clear.code(), tonic::Code::PermissionDenied);

    // Platform Basic Auth admin restores ns-policies
    policy_client
        .upload_policy_set(with_admin_basic(UploadPolicySetRequest {
            space_id: "orders-app".to_string(),
            replace_existing: true,
            kind: PolicyKind::Namespace as i32,
            policies: vec![PolicyInput {
                policy_id: "restored-admin".to_string(),
                description: "Restored".to_string(),
                cedar_text: r#"permit(principal in Group::"orders-admins", action, resource);"#
                    .to_string(),
            }],
        }))
        .await
        .expect("Basic Auth admin can always restore ns-policies");

    // 9. gRPC EvaluateJwt: auto-parse Bearer header, skipped claims, live space eval, outsider redaction, dry-run
    let self_eval = authz_client
        .evaluate_jwt(with_bearer(
            EvaluateJwtRequest {
                space_id: "orders-app".to_string(),
                jwt: String::new(),
                ns_policies: vec![],
            },
            &app_admin_jwt,
        ))
        .await
        .expect("EvaluateJwt should succeed for app-admin")
        .into_inner();
    assert_eq!(self_eval.caller_type, "oauth");
    assert!(!self_eval.is_admin);
    assert_eq!(self_eval.principal.unwrap().entity_id, "alice");
    assert_eq!(self_eval.available_actions.len(), 7);
    assert!(self_eval.action_evaluations.iter().all(|a| a.allowed));
    assert!(
        self_eval
            .action_evaluations
            .iter()
            .all(|a| a.determining_policies == vec!["restored-admin".to_string()])
    );
    let skipped_names: Vec<_> = self_eval
        .skipped_claims
        .iter()
        .map(|s| s.claim.as_str())
        .collect();
    assert!(skipped_names.contains(&"score"));
    assert!(skipped_names.contains(&"nullable"));

    let outsider_eval = authz_client
        .evaluate_jwt(with_bearer(
            EvaluateJwtRequest {
                space_id: "orders-app".to_string(),
                jwt: String::new(),
                ns_policies: vec![],
            },
            &outsider_jwt,
        ))
        .await
        .expect("EvaluateJwt should succeed for outsider")
        .into_inner();
    assert!(outsider_eval.action_evaluations.iter().all(|a| !a.allowed));
    assert!(
        outsider_eval
            .action_evaluations
            .iter()
            .all(|a| a.determining_policies.is_empty())
    );

    let dry_run = authz_client
        .evaluate_jwt(with_admin_basic(EvaluateJwtRequest {
            space_id: "draft-space".to_string(),
            jwt: auditor_jwt,
            ns_policies: vec![PolicyInput {
                policy_id: "draft-audit".to_string(),
                description: "Draft".to_string(),
                cedar_text: r#"permit(principal, action == Action::"ReadAppPolicy", resource) when { principal.department == "auditing" };"#
                    .to_string(),
            }],
        }))
        .await
        .expect("EvaluateJwt dry-run should succeed")
        .into_inner();
    assert_eq!(dry_run.principal.unwrap().entity_id, "carol");
    let read_app = dry_run
        .action_evaluations
        .iter()
        .find(|a| a.action == "ReadAppPolicy")
        .unwrap();
    assert!(read_app.allowed);
    assert_eq!(
        read_app.determining_policies,
        vec!["draft-audit".to_string()]
    );
    let write_app = dry_run
        .action_evaluations
        .iter()
        .find(|a| a.action == "WriteAppPolicy")
        .unwrap();
    assert!(!write_app.allowed);
}
