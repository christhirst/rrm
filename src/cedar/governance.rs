use std::collections::{HashMap, HashSet};

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityUid, Request, RestrictedExpression,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::auth::OAuthClaims;
use crate::error::AppError;
use crate::models::{EntityRef, PolicyKind, SpaceRecord, StoredPolicy};

use super::EvaluationOutcome;
use super::expr::parse_entity_uid;
use super::policy::build_policy_set;

/// Actions governed by a space's `ns-policy` (`PolicyKind::Namespace`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NsAction {
    ReadAppPolicy,
    WriteAppPolicy,
    ReadNsPolicy,
    WriteNsPolicy,
    ReadEntities,
    WriteEntities,
    Authorize,
}

impl NsAction {
    pub const ALL: [Self; 7] = [
        Self::ReadAppPolicy,
        Self::WriteAppPolicy,
        Self::ReadNsPolicy,
        Self::WriteNsPolicy,
        Self::ReadEntities,
        Self::WriteEntities,
        Self::Authorize,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadAppPolicy => "ReadAppPolicy",
            Self::WriteAppPolicy => "WriteAppPolicy",
            Self::ReadNsPolicy => "ReadNsPolicy",
            Self::WriteNsPolicy => "WriteNsPolicy",
            Self::ReadEntities => "ReadEntities",
            Self::WriteEntities => "WriteEntities",
            Self::Authorize => "Authorize",
        }
    }

    pub const fn read_policy(kind: PolicyKind) -> Self {
        match kind {
            PolicyKind::App => Self::ReadAppPolicy,
            PolicyKind::Namespace => Self::ReadNsPolicy,
        }
    }

    pub const fn write_policy(kind: PolicyKind) -> Self {
        match kind {
            PolicyKind::App => Self::WriteAppPolicy,
            PolicyKind::Namespace => Self::WriteNsPolicy,
        }
    }
}

/// A JWT claim that could not be projected into a Cedar attribute value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedClaim {
    pub claim: String,
    pub reason: String,
}

/// Result of automatically projecting a validated JWT into Cedar governance data.
#[derive(Debug, Clone)]
pub struct ProjectedJwtClaims {
    pub principal: Option<EntityRef>,
    pub parents: Vec<EntityRef>,
    pub cedar_attrs: HashMap<String, RestrictedExpression>,
    pub json_attrs: Map<String, Value>,
    pub skipped_claims: Vec<SkippedClaim>,
    pub warnings: Vec<String>,
}

/// A validated non-admin JWT caller ready for `ns-policy` evaluation.
#[derive(Debug, Clone)]
pub struct GovernancePrincipal {
    pub sub: String,
    pub parents: Vec<EntityRef>,
    pub cedar_attrs: HashMap<String, RestrictedExpression>,
    pub json_attrs: Map<String, Value>,
    pub skipped_claims: Vec<SkippedClaim>,
}

impl ProjectedJwtClaims {
    pub fn into_governance_principal(self) -> Option<GovernancePrincipal> {
        let principal = self.principal?;
        Some(GovernancePrincipal {
            sub: principal.entity_id,
            parents: self.parents,
            cedar_attrs: self.cedar_attrs,
            json_attrs: self.json_attrs,
            skipped_claims: self.skipped_claims,
        })
    }
}

/// Automatically projects a validated JWT's claims into a Cedar governance principal,
/// parent entity list (`Group::"..."` and `Role::"..."`), and Cedar attributes.
///
/// Security invariants:
/// - `__entity`, `__ip`, `__decimal`, and `__datetime` escape objects are NEVER interpreted;
///   all JSON objects become plain Cedar records.
/// - `sub`, `roles`, and `groups` attributes are authoritatively overwritten from the
///   validated `OAuthClaims` fields (extracted according to configured claim paths).
/// - Unsupported values (`null`, floats, out-of-range integers) are skipped and recorded.
pub fn project_jwt_claims(claims: &OAuthClaims) -> ProjectedJwtClaims {
    let mut cedar_attrs = HashMap::new();
    let mut json_attrs = Map::new();
    let mut skipped_claims = Vec::new();
    let mut warnings = Vec::new();

    let mut keys: Vec<&String> = claims.raw_claims.keys().collect();
    keys.sort();

    for key in keys {
        // Authoritative values are inserted below from configured claim paths.
        if key == "roles" || key == "groups" || key == "sub" {
            continue;
        }
        let value = &claims.raw_claims[key];
        if let Some((json_val, cedar_expr)) = jwt_value_to_cedar(key, value, &mut skipped_claims) {
            json_attrs.insert(key.clone(), json_val);
            cedar_attrs.insert(key.clone(), cedar_expr);
        }
    }

    // Authoritative `roles` and `groups` attributes from configured claim paths.
    for (attr_name, list) in [("roles", &claims.roles), ("groups", &claims.groups)] {
        let json_list: Vec<Value> = list.iter().cloned().map(Value::String).collect();
        let cedar_set = RestrictedExpression::new_set(
            list.iter().cloned().map(RestrictedExpression::new_string),
        );
        json_attrs.insert(attr_name.to_string(), Value::Array(json_list));
        cedar_attrs.insert(attr_name.to_string(), cedar_set);
    }

    let principal = if let Some(sub) = claims
        .sub
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        json_attrs.insert("sub".to_string(), Value::String(sub.to_string()));
        cedar_attrs.insert(
            "sub".to_string(),
            RestrictedExpression::new_string(sub.to_string()),
        );
        Some(EntityRef {
            entity_type: "User".to_string(),
            entity_id: sub.to_string(),
        })
    } else {
        warnings.push(
            "JWT is missing a non-empty 'sub' claim; non-admin namespace authorization requires 'sub'"
                .to_string(),
        );
        None
    };

    let mut seen_parents = HashSet::new();
    let mut parents = Vec::new();
    for (entity_type, values) in [("Group", &claims.groups), ("Role", &claims.roles)] {
        for raw in values {
            if raw.trim().is_empty() {
                continue;
            }
            let parent = EntityRef {
                entity_type: entity_type.to_string(),
                entity_id: raw.clone(),
            };
            if seen_parents.insert(parent.clone()) {
                parents.push(parent);
            }
        }
    }

    ProjectedJwtClaims {
        principal,
        parents,
        cedar_attrs,
        json_attrs,
        skipped_claims,
        warnings,
    }
}

fn jwt_value_to_cedar(
    path: &str,
    value: &Value,
    skipped: &mut Vec<SkippedClaim>,
) -> Option<(Value, RestrictedExpression)> {
    match value {
        Value::Bool(b) => Some((Value::Bool(*b), RestrictedExpression::new_bool(*b))),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some((Value::Number(i.into()), RestrictedExpression::new_long(i)))
            } else {
                skipped.push(SkippedClaim {
                    claim: path.to_string(),
                    reason: format!("number '{n}' is not a 64-bit signed integer"),
                });
                None
            }
        }
        Value::String(s) => Some((
            Value::String(s.clone()),
            RestrictedExpression::new_string(s.clone()),
        )),
        Value::Array(items) => {
            let mut json_items = Vec::with_capacity(items.len());
            let mut cedar_items = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let item_path = format!("{path}[{idx}]");
                if let Some((jv, ce)) = jwt_value_to_cedar(&item_path, item, skipped) {
                    json_items.push(jv);
                    cedar_items.push(ce);
                }
            }
            Some((
                Value::Array(json_items),
                RestrictedExpression::new_set(cedar_items),
            ))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();

            let mut json_map = Map::new();
            let mut cedar_fields = Vec::with_capacity(keys.len());
            for k in keys {
                let child_path = format!("{path}.{k}");
                if let Some((jv, ce)) = jwt_value_to_cedar(&child_path, &map[k], skipped) {
                    json_map.insert(k.clone(), jv);
                    cedar_fields.push((k.clone(), ce));
                }
            }
            match RestrictedExpression::new_record(cedar_fields) {
                Ok(record_expr) => Some((Value::Object(json_map), record_expr)),
                Err(e) => {
                    skipped.push(SkippedClaim {
                        claim: path.to_string(),
                        reason: format!("failed to construct Cedar record: {e}"),
                    });
                    None
                }
            }
        }
        Value::Null => {
            skipped.push(SkippedClaim {
                claim: path.to_string(),
                reason: "null values are not supported in Cedar".to_string(),
            });
            None
        }
    }
}

/// Evaluates a single namespace governance action against the space's `ns-policy` set.
///
/// The evaluation uses a dedicated entity graph containing only `User::"<sub>"`, its
/// `Group::"..."` / `Role::"..."` parents, and `Namespace::"<space_id>"`. App users and
/// app entities are never included.
pub fn evaluate_ns_action(
    ns_policies: &[StoredPolicy],
    principal: &GovernancePrincipal,
    space: &SpaceRecord,
    action: NsAction,
) -> Result<EvaluationOutcome, AppError> {
    let policy_set = build_policy_set(ns_policies)?;
    let principal_uid = parse_entity_uid("User", &principal.sub)?;
    let action_uid = parse_entity_uid("Action", action.as_str())?;
    let resource_uid = parse_entity_uid("Namespace", &space.space_id)?;

    let parent_uids: HashSet<EntityUid> = principal
        .parents
        .iter()
        .map(EntityRef::to_uid)
        .collect::<Result<_, _>>()?;

    let mut entity_map: HashMap<EntityUid, Entity> = HashMap::new();
    for parent_uid in &parent_uids {
        entity_map
            .entry(parent_uid.clone())
            .or_insert_with(|| Entity::with_uid(parent_uid.clone()));
    }

    let principal_entity = Entity::new(
        principal_uid.clone(),
        principal.cedar_attrs.clone(),
        parent_uids,
    )
    .map_err(|e| AppError::CedarPolicy(format!("Failed to build caller entity: {e}")))?;
    entity_map.insert(principal_uid.clone(), principal_entity);

    let resource_attrs = HashMap::from([
        (
            "name".to_string(),
            RestrictedExpression::new_string(space.name.clone()),
        ),
        (
            "description".to_string(),
            RestrictedExpression::new_string(space.description.clone()),
        ),
    ]);
    let resource_entity = Entity::new(resource_uid.clone(), resource_attrs, HashSet::new())
        .map_err(|e| AppError::CedarPolicy(format!("Failed to build namespace entity: {e}")))?;
    entity_map.insert(resource_uid.clone(), resource_entity);

    let entities = Entities::from_entities(entity_map.into_values(), None).map_err(|e| {
        AppError::CedarPolicy(format!("Failed to build governance entity graph: {e}"))
    })?;

    let request = Request::new(
        principal_uid,
        action_uid,
        resource_uid,
        Context::empty(),
        None,
    )
    .map_err(|e| AppError::invalid(format!("Failed to build governance Cedar request: {e}")))?;

    let response = Authorizer::new().is_authorized(&request, &policy_set, &entities);
    let decision = response.decision();
    Ok(EvaluationOutcome {
        allowed: decision == Decision::Allow,
        decision,
        determining_policies: response
            .diagnostics()
            .reason()
            .map(ToString::to_string)
            .collect(),
        errors: response
            .diagnostics()
            .errors()
            .map(ToString::to_string)
            .collect(),
    })
}

/// Returns `true` if `ns_policies` permit `principal` to execute `action` on `space`.
pub fn ns_policy_permits(
    ns_policies: &[StoredPolicy],
    principal: &GovernancePrincipal,
    space: &SpaceRecord,
    action: NsAction,
) -> Result<bool, AppError> {
    Ok(evaluate_ns_action(ns_policies, principal, space, action)?.allowed)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn test_space(id: &str) -> SpaceRecord {
        SpaceRecord {
            space_id: id.to_string(),
            name: "Orders".to_string(),
            description: "Orders service".to_string(),
            created_at: "1".to_string(),
        }
    }

    fn ns_policy(id: &str, cedar_text: &str) -> StoredPolicy {
        StoredPolicy {
            space_id: "orders".to_string(),
            kind: PolicyKind::Namespace.as_str().to_string(),
            policy_id: id.to_string(),
            description: String::new(),
            cedar_text: cedar_text.to_string(),
            updated_at: "1".to_string(),
        }
    }

    fn claims_from(
        sub: Option<&str>,
        groups: Vec<&str>,
        roles: Vec<&str>,
        raw: &Value,
    ) -> OAuthClaims {
        let raw_claims = raw.as_object().cloned().unwrap_or_default();
        OAuthClaims {
            sub: sub.map(str::to_owned),
            iss: raw_claims
                .get("iss")
                .and_then(Value::as_str)
                .map(str::to_owned),
            aud: raw_claims.get("aud").cloned(),
            exp: raw_claims.get("exp").and_then(Value::as_u64),
            space_id: raw_claims
                .get("space_id")
                .and_then(Value::as_str)
                .map(str::to_owned),
            groups: groups.into_iter().map(str::to_owned).collect(),
            roles: roles.into_iter().map(str::to_owned).collect(),
            raw_claims,
        }
    }

    #[test]
    fn group_role_sub_and_custom_claims_evaluate_correctly() {
        let claims = claims_from(
            Some("alice"),
            vec!["orders-admins"],
            vec!["pep-client"],
            &json!({
                "sub": "alice",
                "iss": "https://idp.example.com",
                "department": "finance",
                "level": 5,
                "active": true,
                "tags": ["eu", "prod"],
                "org": { "tier": "enterprise" }
            }),
        );
        let principal = project_jwt_claims(&claims)
            .into_governance_principal()
            .expect("principal");
        let space = test_space("orders");

        let policies = vec![
            ns_policy(
                "group-admin",
                r#"permit(principal in Group::"orders-admins", action, resource == Namespace::"orders");"#,
            ),
            ns_policy(
                "role-pep",
                r#"permit(principal in Role::"pep-client", action == Action::"Authorize", resource);"#,
            ),
            ns_policy(
                "org-tier",
                r#"permit(principal, action == Action::"ReadAppPolicy", resource) when { principal.org.tier == "enterprise" && principal.level >= 5 && principal.active && principal.tags.contains("eu") };"#,
            ),
        ];

        assert!(
            ns_policy_permits(&policies, &principal, &space, NsAction::WriteAppPolicy).unwrap()
        );

        let pep_only = vec![policies[1].clone()];
        assert!(ns_policy_permits(&pep_only, &principal, &space, NsAction::Authorize).unwrap());
        assert!(
            !ns_policy_permits(&pep_only, &principal, &space, NsAction::WriteAppPolicy).unwrap()
        );

        let attr_only = vec![policies[2].clone()];
        assert!(
            ns_policy_permits(&attr_only, &principal, &space, NsAction::ReadAppPolicy).unwrap()
        );
        assert!(
            !ns_policy_permits(&attr_only, &principal, &space, NsAction::WriteAppPolicy).unwrap()
        );

        let wrong_space = test_space("billing");
        assert!(
            !ns_policy_permits(
                std::slice::from_ref(&policies[0]),
                &principal,
                &wrong_space,
                NsAction::ReadAppPolicy
            )
            .unwrap()
        );

        assert!(!ns_policy_permits(&[], &principal, &space, NsAction::Authorize).unwrap());
    }

    #[test]
    fn forbid_overrides_permit_and_sub_match_works() {
        let claims = claims_from(
            Some("bob"),
            vec!["orders-admins"],
            vec![],
            &json!({ "sub": "bob", "suspended": true }),
        );
        let principal = project_jwt_claims(&claims)
            .into_governance_principal()
            .unwrap();
        let space = test_space("orders");
        let policies = vec![
            ns_policy(
                "permit-bob",
                r#"permit(principal == User::"bob", action, resource);"#,
            ),
            ns_policy(
                "forbid-suspended",
                "forbid(principal, action, resource) when { principal.suspended == true };",
            ),
        ];
        assert!(
            !ns_policy_permits(&policies, &principal, &space, NsAction::WriteNsPolicy).unwrap()
        );
    }

    #[test]
    fn untrusted_raw_roles_groups_are_overridden_and_unsupported_claims_skipped() {
        let claims = claims_from(
            Some("eve"),
            vec!["safe-group"],
            vec!["viewer"],
            &json!({
                "sub": "eve",
                "roles": ["rrm-admin"],
                "groups": ["super-admins"],
                "score": 2.5,
                "nothing": null,
                "nested": { "bad": null, "ok": "yes" }
            }),
        );
        let projected = project_jwt_claims(&claims);
        assert_eq!(projected.json_attrs["roles"], json!(["viewer"]));
        assert_eq!(projected.json_attrs["groups"], json!(["safe-group"]));
        assert_eq!(projected.json_attrs["nested"], json!({ "ok": "yes" }));

        let skipped_keys: Vec<_> = projected
            .skipped_claims
            .iter()
            .map(|s| s.claim.as_str())
            .collect();
        assert!(skipped_keys.contains(&"score"));
        assert!(skipped_keys.contains(&"nothing"));
        assert!(skipped_keys.contains(&"nested.bad"));
    }

    #[test]
    fn entity_escape_object_in_jwt_is_not_forged_as_entity_ref() {
        let claims = claims_from(
            Some("mallory"),
            vec![],
            vec![],
            &json!({
                "sub": "mallory",
                "spoof": { "__entity": { "type": "User", "id": "admin" } }
            }),
        );
        let principal = project_jwt_claims(&claims)
            .into_governance_principal()
            .unwrap();
        let space = test_space("orders");
        let policies = vec![ns_policy(
            "only-admin-spoof",
            r#"permit(principal, action, resource) when { principal.spoof == User::"admin" };"#,
        )];
        assert!(!ns_policy_permits(&policies, &principal, &space, NsAction::Authorize).unwrap());
    }

    #[test]
    fn missing_sub_emits_warning_and_returns_no_principal() {
        let claims = claims_from(None, vec!["g"], vec![], &json!({ "iss": "idp" }));
        let projected = project_jwt_claims(&claims);
        assert!(projected.principal.is_none());
        assert!(!projected.warnings.is_empty());
        assert!(projected.into_governance_principal().is_none());
    }
}
