use std::net::SocketAddr;

use tokio::sync::watch;
use tonic::transport::Server;
use tracing::info;
use tracing_subscriber::EnvFilter;

use rrm::auth::{AdminCredentials, OAuthValidator};
use rrm::authzen_pb::authorization_service_server::AuthorizationServiceServer as AuthzenAuthorizationServiceServer;
use rrm::config::{AppConfig, DEFAULT_ADMIN_PASSWORD};
use rrm::grpc::{AuthzenGrpcService, RrmService};
use rrm::http::{HttpAppState, create_http_router};
use rrm::pb::{
    admin_service_server::AdminServiceServer,
    authorization_service_server::AuthorizationServiceServer,
    entity_service_server::EntityServiceServer, policy_service_server::PolicyServiceServer,
};
use rrm::store::Store;

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => {
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    info!("Shutdown signal received, stopping servers");
}

async fn wait_for_shutdown(mut rx: watch::Receiver<bool>) {
    let _ = rx.wait_for(|&signaled| signaled).await;
}

/// Thread stack size (10 MiB) required by `SurrealDB` v4 when running the embedded engine.
const TOKIO_THREAD_STACK_SIZE: usize = 10 * 1024 * 1024;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(TOKIO_THREAD_STACK_SIZE)
        .build()?
        .block_on(run())
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = AppConfig::load()?;

    if cfg.auth.admin.username.trim().is_empty() || cfg.auth.admin.username.contains(':') {
        tracing::error!(
            "Invalid admin username. Configure a non-empty auth.admin.username without ':' (e.g. via RRM_AUTH__ADMIN__USERNAME)."
        );
        return Err(
            "Refusing to start with invalid admin username. Please configure auth.admin.username."
                .into(),
        );
    }

    if cfg.auth.admin.password.trim().is_empty()
        || cfg.auth.admin.password == DEFAULT_ADMIN_PASSWORD
    {
        tracing::error!(
            "Insecure default or empty admin password detected. You must set a custom auth.admin.password (e.g. via RRM_AUTH__ADMIN__PASSWORD environment variable or config/local.toml)."
        );
        return Err(
            "Refusing to start with insecure default or empty admin password. Please configure auth.admin.password."
                .into(),
        );
    }

    let grpc_addr: SocketAddr = cfg.server.listen_addr.parse()?;
    let http_addr: SocketAddr = cfg.server.http_listen_addr.parse()?;

    info!(
        endpoint = %cfg.surrealdb.endpoint,
        namespace = %cfg.surrealdb.namespace,
        database = %cfg.surrealdb.database,
        "Connecting to SurrealDB"
    );
    let store = Store::connect(&cfg.surrealdb).await?;

    let admin = AdminCredentials::new(cfg.auth.admin.username, cfg.auth.admin.password);
    let oauth_validator = OAuthValidator::new(cfg.auth.oauth);

    let service = RrmService::new(store.clone(), admin.clone(), oauth_validator.clone());
    let authzen_service =
        AuthzenGrpcService::new(store.clone(), admin.clone(), oauth_validator.clone());

    let reflection_v1 = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(rrm::FILE_DESCRIPTOR_SET)
        .build_v1()?;
    let reflection_v1alpha = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(rrm::FILE_DESCRIPTOR_SET)
        .build_v1alpha()?;

    info!(%grpc_addr, "Starting RRM Cedar Policy & SurrealDB gRPC Server (with unauthenticated reflection)");
    info!(%http_addr, "Starting RRM AuthZEN HTTP REST Server");

    let (shutdown_tx, grpc_shutdown_rx) = watch::channel(false);
    let http_shutdown_rx = shutdown_tx.subscribe();

    let signal_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = signal_tx.send(true);
    });

    let grpc_server = Server::builder()
        .add_service(reflection_v1)
        .add_service(reflection_v1alpha)
        .add_service(AdminServiceServer::new(service.clone()))
        .add_service(PolicyServiceServer::new(service.clone()))
        .add_service(EntityServiceServer::new(service.clone()))
        .add_service(AuthorizationServiceServer::new(service))
        .add_service(AuthzenAuthorizationServiceServer::new(authzen_service))
        .serve_with_shutdown(grpc_addr, wait_for_shutdown(grpc_shutdown_rx));

    let http_app_state = HttpAppState {
        store: store.clone(),
        admin,
        oauth_validator,
        default_base_url: format!("http://{http_addr}"),
    };
    let http_router = create_http_router(http_app_state);

    let http_listener = tokio::net::TcpListener::bind(http_addr).await?;
    let http_server = axum::serve(http_listener, http_router)
        .with_graceful_shutdown(wait_for_shutdown(http_shutdown_rx));

    let grpc_tx = shutdown_tx.clone();
    let grpc_task = async move {
        let res = grpc_server.await;
        let _ = grpc_tx.send(true);
        res
    };

    let http_tx = shutdown_tx;
    let http_task = async move {
        let res = http_server.await;
        let _ = http_tx.send(true);
        res
    };

    let (grpc_res, http_res) = tokio::join!(grpc_task, http_task);

    if let Err(e) = &grpc_res {
        tracing::error!(error = %e, "gRPC server error");
    }
    if let Err(e) = &http_res {
        tracing::error!(error = %e, "HTTP server error");
    }

    if let Err(e) = store.shutdown().await {
        tracing::warn!(error = %e, "Failed to shut down SurrealDB cleanly");
    }

    grpc_res?;
    http_res?;

    Ok(())
}
