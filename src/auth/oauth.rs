use std::fmt;
use std::sync::Arc;

use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation, decode, decode_header};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::RwLock;

use crate::cedar::{GovernancePrincipal, project_jwt_claims};
use crate::config::OAuthConfig;
use crate::error::AppError;

const HMAC_ALGORITHMS: &[Algorithm] = &[Algorithm::HS256, Algorithm::HS384, Algorithm::HS512];
const RSA_ALGORITHMS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
];
const EC_ALGORITHMS: &[Algorithm] = &[Algorithm::ES256, Algorithm::ES384];
const ED_ALGORITHMS: &[Algorithm] = &[Algorithm::EdDSA];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClaims {
    pub sub: Option<String>,
    pub iss: Option<String>,
    pub aud: Option<Value>,
    pub exp: Option<u64>,
    pub space_id: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub raw_claims: serde_json::Map<String, Value>,
}

#[derive(Clone)]
pub struct OAuthValidator {
    config: Arc<OAuthConfig>,
    jwks_cache: Arc<RwLock<Option<JwkSet>>>,
    http_client: reqwest::Client,
}

impl fmt::Debug for OAuthValidator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthValidator")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl OAuthValidator {
    pub fn new(config: OAuthConfig) -> Self {
        Self {
            config: Arc::new(config),
            jwks_cache: Arc::new(RwLock::new(None)),
            http_client: reqwest::Client::new(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Returns `true` if the validated JWT holds the configured platform `admin_role`.
    pub fn is_admin(&self, claims: &OAuthClaims) -> bool {
        let admin_role = self.config.admin_role.trim();
        !admin_role.is_empty() && claims.roles.iter().any(|r| r == admin_role)
    }

    /// Extracts a space ID from a single group entry according to `space_group_prefix`.
    pub fn extract_group_space<'a>(&self, group: &'a str) -> Option<&'a str> {
        let prefix = self.config.space_group_prefix.as_str();
        let space = if prefix.is_empty() {
            group
        } else {
            group.strip_prefix(prefix)?
        };
        (!space.is_empty()).then_some(space)
    }

    /// Projects a validated JWT into a Cedar governance principal, if it carries a non-empty `sub`.
    pub fn governance_principal(&self, claims: &OAuthClaims) -> Option<GovernancePrincipal> {
        project_jwt_claims(claims).into_governance_principal()
    }

    /// Infers an unambiguous single `space_id` from JWT claims when the request omits it.
    /// Returns `None` if zero or multiple distinct spaces are present.
    ///
    /// Note: this only resolves which space is targeted; authorization is always decided by
    /// the space's `ns-policy` (or platform `admin_role`).
    pub fn infer_single_space(&self, claims: &OAuthClaims) -> Option<String> {
        if let Some(space_id) = claims.space_id.as_deref().filter(|s| !s.trim().is_empty()) {
            return Some(space_id.to_string());
        }
        let mut matched = claims
            .groups
            .iter()
            .filter_map(|g| self.extract_group_space(g));
        let first = matched.next()?;
        if matched.all(|s| s == first) {
            Some(first.to_string())
        } else {
            None
        }
    }

    /// Validates an incoming JWT token against the configured OAuth / IdP settings.
    ///
    /// The accepted signature algorithms are derived from the configured key type,
    /// never from the (untrusted) token header alone.
    pub async fn validate_jwt(&self, token: &str) -> Result<OAuthClaims, AppError> {
        if !self.config.enabled {
            return Err(AppError::unauthenticated(
                "OAuth/IdP authentication is disabled",
            ));
        }

        let header = decode_header(token)
            .map_err(|e| AppError::unauthenticated(format!("Invalid JWT header: {e}")))?;

        let (decoding_key, allowed_algorithms) = self.resolve_decoding_key(&header).await?;
        if !allowed_algorithms.contains(&header.alg) {
            return Err(AppError::unauthenticated(format!(
                "JWT algorithm {:?} is not allowed for the configured key",
                header.alg
            )));
        }

        let mut validation = Validation::new(header.alg);
        validation.algorithms = allowed_algorithms.to_vec();
        if let Some(iss) = non_empty_trimmed(self.config.issuer.as_deref()) {
            validation.set_issuer(&[iss]);
        }
        if let Some(aud) = non_empty_trimmed(self.config.audience.as_deref()) {
            validation.set_audience(&[aud]);
        } else {
            validation.validate_aud = false;
        }

        let claims = decode::<Value>(token, &decoding_key, &validation)
            .map_err(|e| AppError::unauthenticated(format!("JWT validation failed: {e}")))?
            .claims;

        // Always read roles, groups, and space_id strictly from the configured claim paths.
        let configured_roles =
            extract_string_list(json_claim_at(&claims, &self.config.roles_claim));
        let configured_groups =
            extract_string_list(json_claim_at(&claims, &self.config.groups_claim));
        let configured_space_id = json_claim_at(&claims, &self.config.space_claim)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let raw_claims = claims
            .as_object()
            .cloned()
            .ok_or_else(|| AppError::unauthenticated("JWT claims payload must be a JSON object"))?;

        let sub = raw_claims
            .get("sub")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let iss = raw_claims
            .get("iss")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let aud = raw_claims.get("aud").cloned();
        let exp = raw_claims.get("exp").and_then(Value::as_u64);

        Ok(OAuthClaims {
            sub,
            iss,
            aud,
            exp,
            space_id: configured_space_id,
            groups: configured_groups,
            roles: configured_roles,
            raw_claims,
        })
    }

    async fn resolve_decoding_key(
        &self,
        header: &Header,
    ) -> Result<(DecodingKey, &'static [Algorithm]), AppError> {
        // 1. Static secret or public key
        if let Some(key_str) = non_empty_trimmed(self.config.secret_or_public_key.as_deref()) {
            return static_decoding_key(key_str);
        }

        // 2. Remote JWKS
        let Some(jwks_url) = non_empty_trimmed(self.config.jwks_url.as_deref()) else {
            return Err(AppError::internal(
                "Neither jwks_url nor secret_or_public_key is configured for OAuth validation",
            ));
        };

        let kid = header.kid.as_deref().ok_or_else(|| {
            AppError::unauthenticated("JWT missing 'kid' in header for JWKS lookup")
        })?;

        if let Some(jwks) = self.jwks_cache.read().await.as_ref()
            && let Some(jwk) = jwks.find(kid)
        {
            return jwk_decoding_key(jwk);
        }

        // Cache miss: fetch a fresh JWKS (handles key rotation).
        let jwks: JwkSet = self
            .http_client
            .get(jwks_url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| AppError::internal(format!("Failed to fetch JWKS from {jwks_url}: {e}")))?
            .json()
            .await
            .map_err(|e| AppError::internal(format!("Failed to parse JWKS: {e}")))?;

        let key = jwks
            .find(kid)
            .ok_or_else(|| AppError::unauthenticated(format!("Key '{kid}' not found in JWKS")))
            .and_then(jwk_decoding_key)?;

        *self.jwks_cache.write().await = Some(jwks);
        Ok(key)
    }
}

fn non_empty_trimmed(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

/// Resolves a claim by direct key first, falling back to dot-separated object traversal
/// (e.g. `realm_access.roles` for Keycloak tokens).
fn json_claim_at<'a>(claims: &'a Value, path: &str) -> Option<&'a Value> {
    let path = path.trim();
    if path.is_empty() {
        return None;
    }
    if let Some(direct) = claims.get(path) {
        return Some(direct);
    }
    let mut current = claims;
    for segment in path.split('.') {
        current = current.get(segment)?;
    }
    Some(current)
}

fn extract_string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn static_decoding_key(key: &str) -> Result<(DecodingKey, &'static [Algorithm]), AppError> {
    if !key.starts_with("-----BEGIN") {
        return Ok((DecodingKey::from_secret(key.as_bytes()), HMAC_ALGORITHMS));
    }
    let pem = key.as_bytes();
    DecodingKey::from_rsa_pem(pem)
        .map(|k| (k, RSA_ALGORITHMS))
        .or_else(|_| DecodingKey::from_ed_pem(pem).map(|k| (k, ED_ALGORITHMS)))
        .or_else(|_| DecodingKey::from_ec_pem(pem).map(|k| (k, EC_ALGORITHMS)))
        .map_err(|e| AppError::internal(format!("Invalid static PEM key: {e}")))
}

fn jwk_decoding_key(jwk: &Jwk) -> Result<(DecodingKey, &'static [Algorithm]), AppError> {
    let algorithms = match &jwk.algorithm {
        AlgorithmParameters::RSA(_) => RSA_ALGORITHMS,
        AlgorithmParameters::EllipticCurve(_) => EC_ALGORITHMS,
        AlgorithmParameters::OctetKeyPair(_) => ED_ALGORITHMS,
        AlgorithmParameters::OctetKey(_) => HMAC_ALGORITHMS,
    };
    let key = DecodingKey::from_jwk(jwk)
        .map_err(|e| AppError::internal(format!("Failed to parse JWK: {e}")))?;
    Ok((key, algorithms))
}

#[cfg(test)]
mod tests {
    use jsonwebtoken::{EncodingKey, encode};
    use serde_json::json;

    use super::*;

    fn validator_with_secret(secret: &str) -> OAuthValidator {
        OAuthValidator::new(OAuthConfig {
            enabled: true,
            issuer: Some(String::new()),
            audience: Some(String::new()),
            secret_or_public_key: Some(secret.to_string()),
            ..OAuthConfig::default()
        })
    }

    #[tokio::test]
    async fn validate_jwt_extracts_groups_roles_and_enforces_exact_space_matching() {
        let secret = "unit-test-hmac-secret";
        let validator = validator_with_secret(secret);

        let token = encode(
            &Header::default(),
            &json!({
                "sub": "alice",
                "exp": 2_000_000_000u64,
                "groups": ["orders-app", "billing-app"],
                "roles": ["operator"]
            }),
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .expect("jwt encode");

        let claims = validator.validate_jwt(&token).await.expect("valid jwt");
        assert!(!validator.is_admin(&claims));
        assert_eq!(claims.groups, vec!["orders-app", "billing-app"]);
        assert_eq!(claims.roles, vec!["operator"]);
        assert_eq!(validator.infer_single_space(&claims), None);
        assert!(validator.governance_principal(&claims).is_some());
    }

    #[tokio::test]
    async fn validate_jwt_preserves_raw_claims_and_handles_non_array_unconfigured_roles() {
        let secret = "unit-test-hmac-secret-raw";
        let validator = OAuthValidator::new(OAuthConfig {
            enabled: true,
            roles_claim: "realm_access.roles".to_string(),
            secret_or_public_key: Some(secret.to_string()),
            ..OAuthConfig::default()
        });

        let token = encode(
            &Header::default(),
            &json!({
                "sub": "carol",
                "exp": 2_000_000_000u64,
                "roles": "not-an-array",
                "department": "auditing",
                "realm_access": { "roles": ["reader"] }
            }),
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .expect("jwt encode");

        let claims = validator.validate_jwt(&token).await.expect("valid jwt");
        assert_eq!(claims.roles, vec!["reader"]);
        assert_eq!(
            claims.raw_claims.get("department").and_then(Value::as_str),
            Some("auditing")
        );
    }

    #[tokio::test]
    async fn validate_jwt_supports_group_prefix_nested_roles_and_single_space_inference() {
        let secret = "unit-test-hmac-secret-2";
        let validator = OAuthValidator::new(OAuthConfig {
            enabled: true,
            roles_claim: "realm_access.roles".to_string(),
            admin_role: "rrm-admin".to_string(),
            groups_claim: "groups".to_string(),
            space_group_prefix: "/rrm/".to_string(),
            secret_or_public_key: Some(secret.to_string()),
            ..OAuthConfig::default()
        });

        let space_token = encode(
            &Header::default(),
            &json!({
                "sub": "bob",
                "exp": 2_000_000_000u64,
                "groups": ["everyone", "/rrm/orders-app"],
                "roles": ["rrm-admin"]
            }),
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .expect("jwt encode");

        let claims = validator
            .validate_jwt(&space_token)
            .await
            .expect("valid jwt");
        // Untrusted top-level "roles" is ignored because roles_claim is "realm_access.roles".
        assert!(!validator.is_admin(&claims));
        assert_eq!(
            validator.infer_single_space(&claims),
            Some("orders-app".to_string())
        );

        let admin_token = encode(
            &Header::default(),
            &json!({
                "sub": "root-user",
                "exp": 2_000_000_000u64,
                "realm_access": { "roles": ["rrm-admin"] }
            }),
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .expect("jwt encode");

        let admin_claims = validator
            .validate_jwt(&admin_token)
            .await
            .expect("valid admin jwt");
        assert!(validator.is_admin(&admin_claims));
    }
}
