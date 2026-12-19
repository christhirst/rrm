use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::cedar::{
    GovernancePrincipal, NsAction, SkippedClaim, evaluate_ns_action, ns_policy_permits,
    project_jwt_claims,
};
use crate::error::AppError;
use crate::models::{EntityRef, PolicyKind, SpaceRecord, StoredPolicy};
use crate::store::Store;

use super::{
    AdminCredentials, AuthenticatedCaller, OAuthValidator, authenticate_authorization_header,
};

/// Caller identity after platform-admin vs. namespace-governed classification.
#[derive(Debug, Clone)]
pub enum AuthorizedCaller {
    /// Configured `[auth.admin]` Basic Auth OR OAuth JWT holding `auth.oauth.admin_role`.
    /// Always bypasses `ns-policy` evaluation and self-lockout checks.
    Admin,
    /// Non-admin OAuth JWT caller projected into a Cedar governance principal.
    Principal(Box<GovernancePrincipal>),
}

/// Authorized access context for a single space-scoped request.
#[derive(Debug, Clone)]
pub struct SpaceAccess {
    pub space: SpaceRecord,
    pub caller: AuthorizedCaller,
}

/// Single namespace action decision returned by the JWT eval endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtActionEval {
    pub action: String,
    pub allowed: bool,
    pub determining_policies: Vec<String>,
    pub errors: Vec<String>,
}

/// Inspection and optional evaluation output returned by both HTTP and gRPC JWT eval endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtEvalResult {
    pub caller_type: String,
    pub is_admin: bool,
    pub principal: Option<EntityRef>,
    pub parents: Vec<EntityRef>,
    pub attributes: Map<String, Value>,
    pub skipped_claims: Vec<SkippedClaim>,
    pub inferred_space_id: Option<String>,
    pub available_actions: Vec<String>,
    pub action_evaluations: Vec<JwtActionEval>,
    pub warnings: Vec<String>,
}

/// Single authorization gate shared by all space-scoped gRPC and HTTP endpoints.
pub async fn authorize_space_action(
    caller: AuthenticatedCaller,
    store: &Store,
    oauth: &OAuthValidator,
    space_id: &str,
    action: NsAction,
) -> Result<SpaceAccess, AppError> {
    match caller {
        AuthenticatedCaller::Admin => {
            let space = store.get_space(space_id).await?;
            Ok(SpaceAccess {
                space,
                caller: AuthorizedCaller::Admin,
            })
        }
        AuthenticatedCaller::OAuth(claims) if oauth.is_admin(&claims) => {
            let space = store.get_space(space_id).await?;
            Ok(SpaceAccess {
                space,
                caller: AuthorizedCaller::Admin,
            })
        }
        AuthenticatedCaller::OAuth(claims) => {
            let principal = oauth.governance_principal(&claims).ok_or_else(|| {
                AppError::permission_denied("OAuth token is missing required 'sub' claim")
            })?;

            // Map NotFound to PermissionDenied so non-admins cannot enumerate spaces.
            let space = store.get_space(space_id).await.map_err(|e| match e {
                AppError::NotFound(_) => {
                    AppError::permission_denied(format!("Not authorized for space '{space_id}'"))
                }
                other => other,
            })?;

            let ns_policies = store.list_policies(space_id, PolicyKind::Namespace).await?;
            if !ns_policy_permits(&ns_policies, &principal, &space, action)? {
                return Err(AppError::permission_denied(format!(
                    "Namespace policy does not permit '{}' on space '{space_id}'",
                    action.as_str()
                )));
            }

            Ok(SpaceAccess {
                space,
                caller: AuthorizedCaller::Principal(Box::new(principal)),
            })
        }
    }
}

/// Validates a caller's credentials (or explicit `jwt`), automatically projects all
/// Cedar-compatible JWT claims using the exact runtime projection function, and optionally
/// evaluates all 7 `NsAction`s against a live space's `ns-policy` or draft `ns_policies`.
pub async fn evaluate_jwt_inspection(
    auth_header: Option<&str>,
    explicit_jwt: Option<&str>,
    space_id: Option<&str>,
    draft_ns_policies: Option<&[StoredPolicy]>,
    store: &Store,
    admin: &AdminCredentials,
    oauth: &OAuthValidator,
) -> Result<JwtEvalResult, AppError> {
    let caller = match explicit_jwt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_jwt) => {
            let claims = oauth.validate_jwt(raw_jwt).await?;
            AuthenticatedCaller::OAuth(Box::new(claims))
        }
        None => authenticate_authorization_header(auth_header, admin, oauth).await?,
    };

    let available_actions: Vec<String> = NsAction::ALL
        .iter()
        .map(|a| a.as_str().to_string())
        .collect();

    let (
        caller_type,
        is_admin,
        principal_ref,
        parents,
        attributes,
        skipped_claims,
        inferred_space_id,
        warnings,
        gov_principal,
    ) = match caller {
        AuthenticatedCaller::Admin => (
            "admin_basic".to_string(),
            true,
            None,
            Vec::new(),
            Map::new(),
            Vec::new(),
            None,
            Vec::new(),
            None,
        ),
        AuthenticatedCaller::OAuth(claims) => {
            let is_admin = oauth.is_admin(&claims);
            let inferred = oauth.infer_single_space(&claims);
            let projected = project_jwt_claims(&claims);
            let principal_ref = projected.principal.clone();
            let parents = projected.parents.clone();
            let attributes = projected.json_attrs.clone();
            let skipped = projected.skipped_claims.clone();
            let warnings = projected.warnings.clone();
            let gov_principal = projected.into_governance_principal();
            (
                "oauth".to_string(),
                is_admin,
                principal_ref,
                parents,
                attributes,
                skipped,
                inferred,
                warnings,
                gov_principal,
            )
        }
    };

    let target_space_id = space_id.map(str::trim).filter(|s| !s.is_empty());
    let draft_slice = draft_ns_policies.filter(|p| !p.is_empty());

    let action_evaluations = if let Some(draft_policies) = draft_slice {
        let sid = target_space_id.unwrap_or("example");
        let synthetic_space = SpaceRecord {
            space_id: sid.to_string(),
            name: sid.to_string(),
            description: String::new(),
            created_at: String::new(),
        };
        if let Some(principal) = &gov_principal {
            eval_all_actions(draft_policies, principal, &synthetic_space, true)?
        } else if is_admin {
            admin_bypass_evaluations()
        } else {
            denied_evaluations_with_error("Missing required 'sub' claim")
        }
    } else if let Some(sid) = target_space_id {
        if is_admin {
            store.get_space(sid).await?;
            admin_bypass_evaluations()
        } else if let Some(principal) = &gov_principal {
            match store.get_space(sid).await {
                Ok(space) => {
                    let ns_policies = store.list_policies(sid, PolicyKind::Namespace).await?;
                    let mut evals = eval_all_actions(&ns_policies, principal, &space, true)?;
                    let can_read_ns = evals
                        .iter()
                        .any(|e| e.action == NsAction::ReadNsPolicy.as_str() && e.allowed);
                    if !can_read_ns {
                        for entry in &mut evals {
                            entry.determining_policies.clear();
                            entry.errors.clear();
                        }
                    }
                    evals
                }
                Err(AppError::NotFound(_)) => denied_evaluations(),
                Err(other) => return Err(other),
            }
        } else {
            denied_evaluations()
        }
    } else {
        Vec::new()
    };

    Ok(JwtEvalResult {
        caller_type,
        is_admin,
        principal: principal_ref,
        parents,
        attributes,
        skipped_claims,
        inferred_space_id,
        available_actions,
        action_evaluations,
        warnings,
    })
}

fn eval_all_actions(
    ns_policies: &[StoredPolicy],
    principal: &GovernancePrincipal,
    space: &SpaceRecord,
    include_diagnostics: bool,
) -> Result<Vec<JwtActionEval>, AppError> {
    let mut results = Vec::with_capacity(NsAction::ALL.len());
    for action in NsAction::ALL {
        let outcome = evaluate_ns_action(ns_policies, principal, space, action)?;
        results.push(JwtActionEval {
            action: action.as_str().to_string(),
            allowed: outcome.allowed,
            determining_policies: if include_diagnostics {
                outcome.determining_policies
            } else {
                Vec::new()
            },
            errors: if include_diagnostics {
                outcome.errors
            } else {
                Vec::new()
            },
        });
    }
    Ok(results)
}

fn admin_bypass_evaluations() -> Vec<JwtActionEval> {
    NsAction::ALL
        .iter()
        .map(|a| JwtActionEval {
            action: a.as_str().to_string(),
            allowed: true,
            determining_policies: vec!["platform-admin".to_string()],
            errors: Vec::new(),
        })
        .collect()
}

fn denied_evaluations() -> Vec<JwtActionEval> {
    NsAction::ALL
        .iter()
        .map(|a| JwtActionEval {
            action: a.as_str().to_string(),
            allowed: false,
            determining_policies: Vec::new(),
            errors: Vec::new(),
        })
        .collect()
}

fn denied_evaluations_with_error(err: &str) -> Vec<JwtActionEval> {
    NsAction::ALL
        .iter()
        .map(|a| JwtActionEval {
            action: a.as_str().to_string(),
            allowed: false,
            determining_policies: Vec::new(),
            errors: vec![err.to_string()],
        })
        .collect()
}
