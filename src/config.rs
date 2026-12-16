use std::fmt;
use std::path::Path;

use config::{Config, ConfigError, Environment, File};
use serde::{Deserialize, Serialize};

pub const DEFAULT_ADMIN_USERNAME: &str = "admin";
pub const DEFAULT_ADMIN_PASSWORD: &str = "change-me";
pub const DEFAULT_OAUTH_ROLES_CLAIM: &str = "roles";
pub const DEFAULT_OAUTH_ADMIN_ROLE: &str = "rrm-admin";
pub const DEFAULT_OAUTH_GROUPS_CLAIM: &str = "groups";
pub const DEFAULT_OAUTH_SPACE_CLAIM: &str = "space_id";

/// Top-level application configuration loaded from `config/default.toml`,
/// optional `config/local.toml`, and `RRM_` environment variables.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub auth: AuthConfig,
    pub surrealdb: SurrealDbConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerConfig {
    pub listen_addr: String,
    #[serde(default = "default_http_listen_addr")]
    pub http_listen_addr: String,
}

fn default_http_listen_addr() -> String {
    "0.0.0.0:8080".to_string()
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct AuthConfig {
    #[serde(default)]
    pub admin: AdminConfig,
    #[serde(default)]
    pub oauth: OAuthConfig,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct AdminConfig {
    #[serde(default = "default_admin_username")]
    pub username: String,
    #[serde(default = "default_admin_password")]
    pub password: String,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            username: default_admin_username(),
            password: default_admin_password(),
        }
    }
}

impl fmt::Debug for AdminConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminConfig")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

fn default_admin_username() -> String {
    DEFAULT_ADMIN_USERNAME.to_string()
}

fn default_admin_password() -> String {
    DEFAULT_ADMIN_PASSWORD.to_string()
}

#[derive(Clone, Deserialize, Serialize)]
pub struct OAuthConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub jwks_url: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    /// JWT claim holding role names (supports dot-separated paths like `realm_access.roles`).
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
    /// Role name inside `roles_claim` that grants platform admin privileges across all services.
    #[serde(default = "default_admin_role")]
    pub admin_role: String,
    /// JWT claim holding the list of groups/spaces a token is permitted to govern.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// Optional prefix required on entries in `groups_claim` (e.g. `"/rrm/"` or `"rrm-space:"`).
    #[serde(default)]
    pub space_group_prefix: String,
    /// Optional single-space JWT claim (fallback for single-tenant M2M tokens).
    #[serde(default = "default_space_claim")]
    pub space_claim: String,
    /// Optional PEM public key or secret string for offline / self-contained JWT validation.
    #[serde(default)]
    pub secret_or_public_key: Option<String>,
}

impl Default for OAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer: None,
            jwks_url: None,
            audience: None,
            roles_claim: default_roles_claim(),
            admin_role: default_admin_role(),
            groups_claim: default_groups_claim(),
            space_group_prefix: String::new(),
            space_claim: default_space_claim(),
            secret_or_public_key: None,
        }
    }
}

impl fmt::Debug for OAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthConfig")
            .field("enabled", &self.enabled)
            .field("issuer", &self.issuer)
            .field("jwks_url", &self.jwks_url)
            .field("audience", &self.audience)
            .field("roles_claim", &self.roles_claim)
            .field("admin_role", &self.admin_role)
            .field("groups_claim", &self.groups_claim)
            .field("space_group_prefix", &self.space_group_prefix)
            .field("space_claim", &self.space_claim)
            .field(
                "secret_or_public_key",
                &self.secret_or_public_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

fn default_roles_claim() -> String {
    DEFAULT_OAUTH_ROLES_CLAIM.to_string()
}

fn default_admin_role() -> String {
    DEFAULT_OAUTH_ADMIN_ROLE.to_string()
}

fn default_groups_claim() -> String {
    DEFAULT_OAUTH_GROUPS_CLAIM.to_string()
}

fn default_space_claim() -> String {
    DEFAULT_OAUTH_SPACE_CLAIM.to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SurrealDbConfig {
    pub endpoint: String,
    pub namespace: String,
    pub database: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig {
                listen_addr: "0.0.0.0:50051".to_string(),
                http_listen_addr: "0.0.0.0:8080".to_string(),
            },
            auth: AuthConfig::default(),
            surrealdb: SurrealDbConfig {
                endpoint: "memory".to_string(),
                namespace: "rrm".to_string(),
                database: "authz".to_string(),
                username: None,
                password: None,
            },
        }
    }
}

impl AppConfig {
    /// Loads configuration from `config/default.toml`, `config/local.toml`,
    /// optional `RRM_CONFIG_PATH`, and `RRM_` environment variables (using `__` separator).
    pub fn load() -> Result<Self, ConfigError> {
        Self::load_from_dir(Path::new("config"))
    }

    /// Loads configuration from a specified directory and `RRM_` environment variables.
    pub fn load_from_dir(config_dir: &Path) -> Result<Self, ConfigError> {
        let default_file = config_dir.join("default");
        let local_file = config_dir.join("local");

        let mut builder = Config::builder()
            .set_default("server.listen_addr", "0.0.0.0:50051")?
            .set_default("server.http_listen_addr", "0.0.0.0:8080")?
            .set_default("auth.admin.username", DEFAULT_ADMIN_USERNAME)?
            .set_default("auth.admin.password", DEFAULT_ADMIN_PASSWORD)?
            .set_default("auth.oauth.enabled", false)?
            .set_default("auth.oauth.roles_claim", DEFAULT_OAUTH_ROLES_CLAIM)?
            .set_default("auth.oauth.admin_role", DEFAULT_OAUTH_ADMIN_ROLE)?
            .set_default("auth.oauth.groups_claim", DEFAULT_OAUTH_GROUPS_CLAIM)?
            .set_default("auth.oauth.space_group_prefix", "")?
            .set_default("auth.oauth.space_claim", DEFAULT_OAUTH_SPACE_CLAIM)?
            .set_default("surrealdb.endpoint", "memory")?
            .set_default("surrealdb.namespace", "rrm")?
            .set_default("surrealdb.database", "authz")?
            .add_source(File::from(default_file).required(false))
            .add_source(File::from(local_file).required(false));

        if let Ok(custom_path) = std::env::var("RRM_CONFIG_PATH") {
            builder = builder.add_source(File::with_name(&custom_path).required(true));
        }

        builder = builder.add_source(
            Environment::with_prefix("RRM")
                .prefix_separator("_")
                .separator("__")
                .try_parsing(true),
        );

        builder.build()?.try_deserialize()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_default_config_from_config_folder_should_succeed() {
        let cfg = AppConfig::load().expect("should load default.toml");
        assert_eq!(cfg.server.listen_addr, "0.0.0.0:50051");
        assert_eq!(cfg.server.http_listen_addr, "0.0.0.0:8080");
        assert_eq!(cfg.auth.admin.username, DEFAULT_ADMIN_USERNAME);
        assert_eq!(cfg.auth.admin.password, DEFAULT_ADMIN_PASSWORD);
        assert!(!cfg.auth.oauth.enabled);
        assert_eq!(cfg.auth.oauth.roles_claim, DEFAULT_OAUTH_ROLES_CLAIM);
        assert_eq!(cfg.auth.oauth.admin_role, DEFAULT_OAUTH_ADMIN_ROLE);
        assert_eq!(cfg.auth.oauth.groups_claim, DEFAULT_OAUTH_GROUPS_CLAIM);
        assert_eq!(cfg.auth.oauth.space_group_prefix, "");
        assert_eq!(cfg.auth.oauth.space_claim, DEFAULT_OAUTH_SPACE_CLAIM);
        assert_eq!(cfg.surrealdb.endpoint, "memory");
        assert_eq!(cfg.surrealdb.namespace, "rrm");
        assert_eq!(cfg.surrealdb.database, "authz");
    }

    #[test]
    fn admin_and_oauth_debug_redacts_secrets() {
        let admin = AdminConfig {
            username: "admin".to_string(),
            password: "super-secret-password".to_string(),
        };
        let admin_dbg = format!("{admin:?}");
        assert!(admin_dbg.contains("admin"));
        assert!(!admin_dbg.contains("super-secret-password"));

        let oauth = OAuthConfig {
            secret_or_public_key: Some("my-hmac-secret".to_string()),
            ..OAuthConfig::default()
        };
        let oauth_dbg = format!("{oauth:?}");
        assert!(!oauth_dbg.contains("my-hmac-secret"));
    }

    #[test]
    fn env_source_overrides_admin_and_oauth_settings() {
        let env_map = std::collections::HashMap::from([
            (
                "RRM_AUTH__ADMIN__USERNAME".to_string(),
                "docker-admin".to_string(),
            ),
            (
                "RRM_AUTH__ADMIN__PASSWORD".to_string(),
                "docker-secret-pass".to_string(),
            ),
            ("RRM_AUTH__OAUTH__ENABLED".to_string(), "true".to_string()),
            (
                "RRM_AUTH__OAUTH__ADMIN_ROLE".to_string(),
                "platform-admin".to_string(),
            ),
            (
                "RRM_AUTH__OAUTH__SPACE_GROUP_PREFIX".to_string(),
                "/rrm/".to_string(),
            ),
        ]);

        let cfg: AppConfig = Config::builder()
            .set_default("server.listen_addr", "0.0.0.0:50051")
            .unwrap()
            .set_default("server.http_listen_addr", "0.0.0.0:8080")
            .unwrap()
            .set_default("surrealdb.endpoint", "memory")
            .unwrap()
            .set_default("surrealdb.namespace", "rrm")
            .unwrap()
            .set_default("surrealdb.database", "authz")
            .unwrap()
            .add_source(
                Environment::with_prefix("RRM")
                    .prefix_separator("_")
                    .separator("__")
                    .try_parsing(true)
                    .source(Some(env_map)),
            )
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();

        assert_eq!(cfg.auth.admin.username, "docker-admin");
        assert_eq!(cfg.auth.admin.password, "docker-secret-pass");
        assert!(cfg.auth.oauth.enabled);
        assert_eq!(cfg.auth.oauth.admin_role, "platform-admin");
        assert_eq!(cfg.auth.oauth.space_group_prefix, "/rrm/");
    }
}
