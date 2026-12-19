mod entities;
mod expr;
mod governance;
mod policy;

use cedar_policy::{Authorizer, Decision, PolicySet, Request};

use crate::error::AppError;
use crate::models::{EntityRef, SpaceSnapshot, StoredEntity, StoredPolicy, StoredUser};

use entities::EntityGraph;

pub use entities::build_entities;
pub use expr::{
    build_context, json_value_to_restricted_expr, parse_attributes_json, parse_entity_uid,
};
pub use governance::{
    GovernancePrincipal, NsAction, ProjectedJwtClaims, SkippedClaim, evaluate_ns_action,
    ns_policy_permits, project_jwt_claims,
};
pub use policy::{build_policy_set, validate_and_parse_policy};

#[derive(Debug, Clone)]
pub struct EvaluationInput<'a> {
    pub principal: &'a EntityRef,
    pub action: &'a EntityRef,
    pub resource: &'a EntityRef,
    pub context_json: &'a str,
    pub policies: &'a [StoredPolicy],
    pub users: &'a [StoredUser],
    pub stored_entities: &'a [StoredEntity],
    pub additional_entities: &'a [StoredEntity],
}

/// A single authorization request against an already prepared space.
#[derive(Debug, Clone, Copy)]
pub struct AuthorizationQuery<'a> {
    pub principal: &'a EntityRef,
    pub action: &'a EntityRef,
    pub resource: &'a EntityRef,
    pub context_json: &'a str,
    /// Transient request-time entities (override stored entities with the same uid).
    pub additional_entities: &'a [StoredEntity],
}

#[derive(Debug, Clone)]
pub struct EvaluationOutcome {
    pub allowed: bool,
    pub decision: Decision,
    pub determining_policies: Vec<String>,
    pub errors: Vec<String>,
}

/// A space's policies and persisted entities, parsed once and reusable across
/// many authorization requests (e.g. `AuthZEN` batch evaluations).
#[derive(Debug, Clone)]
pub struct PreparedSpace {
    policy_set: PolicySet,
    stored: EntityGraph,
    users: EntityGraph,
}

impl PreparedSpace {
    pub fn new(
        policies: &[StoredPolicy],
        users: &[StoredUser],
        stored_entities: &[StoredEntity],
    ) -> Result<Self, AppError> {
        let mut stored = EntityGraph::default();
        for item in stored_entities {
            stored.add_stored(item)?;
        }
        let mut user_graph = EntityGraph::default();
        for user in users {
            user_graph.add_user(user)?;
        }
        Ok(Self {
            policy_set: build_policy_set(policies)?,
            stored,
            users: user_graph,
        })
    }

    pub fn from_snapshot(snapshot: &SpaceSnapshot) -> Result<Self, AppError> {
        Self::new(&snapshot.policies, &snapshot.users, &snapshot.entities)
    }

    /// Evaluates a single request against this space.
    pub fn evaluate(&self, query: &AuthorizationQuery<'_>) -> Result<EvaluationOutcome, AppError> {
        let request = Request::new(
            query.principal.to_uid()?,
            query.action.to_uid()?,
            query.resource.to_uid()?,
            build_context(query.context_json)?,
            None,
        )
        .map_err(|e| AppError::invalid(format!("Failed to construct Cedar request: {e}")))?;

        // Same precedence as `build_entities`: users > additional > stored.
        let mut graph = self.stored.clone();
        for item in query.additional_entities {
            graph.add_stored(item)?;
        }
        graph.entities.extend(
            self.users
                .entities
                .iter()
                .map(|(uid, e)| (uid.clone(), e.clone())),
        );
        graph
            .referenced_parents
            .extend(self.users.referenced_parents.iter().cloned());
        let entities = graph.into_entities()?;

        let response = Authorizer::new().is_authorized(&request, &self.policy_set, &entities);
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
}

/// Evaluates an authorization request against the space's policies and entities.
pub fn evaluate_authorization(input: &EvaluationInput<'_>) -> Result<EvaluationOutcome, AppError> {
    PreparedSpace::new(input.policies, input.users, input.stored_entities)?.evaluate(
        &AuthorizationQuery {
            principal: input.principal,
            action: input.action,
            resource: input.resource,
            context_json: input.context_json,
            additional_entities: input.additional_entities,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_rbac_and_abac_with_user_and_resource_should_allow_and_deny_appropriately() {
        let policies = vec![
            StoredPolicy {
                space_id: "billing".to_string(),
                kind: "app".to_string(),
                policy_id: "allow-editors-same-dept".to_string(),
                description: "Editors in the same department can edit documents".to_string(),
                cedar_text: r#"
                    permit(
                        principal in Role::"editor",
                        action == Action::"edit",
                        resource is Document
                    ) when {
                        principal.department == resource.department
                    };
                "#
                .to_string(),
                updated_at: "1".to_string(),
            },
            StoredPolicy {
                space_id: "billing".to_string(),
                kind: "app".to_string(),
                policy_id: "forbid-archived".to_string(),
                description: "Cannot edit archived documents".to_string(),
                cedar_text: r#"
                    forbid(
                        principal,
                        action == Action::"edit",
                        resource is Document
                    ) when {
                        resource.archived == true
                    };
                "#
                .to_string(),
                updated_at: "1".to_string(),
            },
        ];

        let users = vec![StoredUser {
            space_id: "billing".to_string(),
            user_id: "alice".to_string(),
            email: "alice@example.com".to_string(),
            roles: vec!["editor".to_string()],
            groups: vec!["engineering".to_string()],
            attributes_json: r#"{"department": "finance", "clearance": 5}"#.to_string(),
            updated_at: "1".to_string(),
        }];

        let entities = vec![
            StoredEntity {
                space_id: "billing".to_string(),
                entity_type: "Document".to_string(),
                entity_id: "report-q1".to_string(),
                parents: vec![],
                attributes_json: r#"{"department": "finance", "archived": false}"#.to_string(),
                updated_at: "1".to_string(),
            },
            StoredEntity {
                space_id: "billing".to_string(),
                entity_type: "Document".to_string(),
                entity_id: "report-archived".to_string(),
                parents: vec![],
                attributes_json: r#"{"department": "finance", "archived": true}"#.to_string(),
                updated_at: "1".to_string(),
            },
        ];

        let outcome_allow = evaluate_authorization(&EvaluationInput {
            principal: &EntityRef {
                entity_type: "User".to_string(),
                entity_id: "alice".to_string(),
            },
            action: &EntityRef {
                entity_type: "Action".to_string(),
                entity_id: "edit".to_string(),
            },
            resource: &EntityRef {
                entity_type: "Document".to_string(),
                entity_id: "report-q1".to_string(),
            },
            context_json: "{}",
            policies: &policies,
            users: &users,
            stored_entities: &entities,
            additional_entities: &[],
        })
        .expect("evaluation should succeed");

        assert!(outcome_allow.allowed);
        assert_eq!(
            outcome_allow.determining_policies,
            vec!["allow-editors-same-dept".to_string()]
        );

        let outcome_deny = evaluate_authorization(&EvaluationInput {
            principal: &EntityRef {
                entity_type: "User".to_string(),
                entity_id: "alice".to_string(),
            },
            action: &EntityRef {
                entity_type: "Action".to_string(),
                entity_id: "edit".to_string(),
            },
            resource: &EntityRef {
                entity_type: "Document".to_string(),
                entity_id: "report-archived".to_string(),
            },
            context_json: "{}",
            policies: &policies,
            users: &users,
            stored_entities: &entities,
            additional_entities: &[],
        })
        .expect("evaluation should succeed");

        assert!(!outcome_deny.allowed);
        assert_eq!(
            outcome_deny.determining_policies,
            vec!["forbid-archived".to_string()]
        );
    }
}
