use std::collections::HashSet;

use cedar_policy::Decision;
use tonic::{Request, Response, Status};

use crate::auth::{AUTHORIZATION_HEADER, evaluate_jwt_inspection, metadata_str};
use crate::cedar::{EvaluationInput, evaluate_authorization, validate_and_parse_policy};
use crate::error::AppError;
use crate::models::{PolicyKind, StoredEntity, StoredPolicy};
use crate::pb::{
    ActionEvaluation, AuthDecision, AuthorizeRequest, AuthorizeResponse, EvaluateJwtRequest,
    EvaluateJwtResponse, SkippedClaim as PbSkippedClaim,
    authorization_service_server::AuthorizationService,
};

use super::RrmService;

#[tonic::async_trait]
impl AuthorizationService for RrmService {
    async fn authorize(
        &self,
        request: Request<AuthorizeRequest>,
    ) -> Result<Response<AuthorizeResponse>, Status> {
        let (req, _access) = self.space_request(request).await?;

        let principal = Self::extract_uid_msg(req.principal, "principal")?;
        let action = Self::extract_uid_msg(req.action, "action")?;
        let resource = Self::extract_uid_msg(req.resource, "resource")?;

        let mut additional_entities = Vec::with_capacity(req.additional_entities.len());
        for item in req.additional_entities {
            let uid = Self::extract_uid_msg(item.uid, "additional_entities.uid")?;
            let parents = item
                .parents
                .into_iter()
                .map(|p| Self::extract_uid_msg(Some(p), "additional_entities.parents"))
                .collect::<Result<Vec<_>, AppError>>()?;
            additional_entities.push(StoredEntity {
                space_id: req.space_id.clone(),
                entity_type: uid.entity_type,
                entity_id: uid.entity_id,
                parents,
                attributes_json: item.attributes_json,
                updated_at: String::new(),
            });
        }

        let snapshot = self.store.load_space_snapshot(&req.space_id).await?;

        let outcome = evaluate_authorization(&EvaluationInput {
            principal: &principal,
            action: &action,
            resource: &resource,
            context_json: &req.context_json,
            policies: &snapshot.policies,
            users: &snapshot.users,
            stored_entities: &snapshot.entities,
            additional_entities: &additional_entities,
        })?;

        let decision = match outcome.decision {
            Decision::Allow => AuthDecision::Allow as i32,
            Decision::Deny => AuthDecision::Deny as i32,
        };

        Ok(Response::new(AuthorizeResponse {
            allowed: outcome.allowed,
            decision,
            determining_policies: outcome.determining_policies,
            errors: outcome.errors,
        }))
    }

    async fn evaluate_jwt(
        &self,
        request: Request<EvaluateJwtRequest>,
    ) -> Result<Response<EvaluateJwtResponse>, Status> {
        let (meta, _, req) = request.into_parts();

        let target_space = (!req.space_id.trim().is_empty()).then_some(req.space_id.trim());
        let explicit_jwt = (!req.jwt.trim().is_empty()).then_some(req.jwt.trim());

        let draft_policies = if req.ns_policies.is_empty() {
            None
        } else {
            let mut seen = HashSet::with_capacity(req.ns_policies.len());
            let mut parsed = Vec::with_capacity(req.ns_policies.len());
            for item in &req.ns_policies {
                let _ = validate_and_parse_policy(&item.policy_id, &item.cedar_text)?;
                if !seen.insert(item.policy_id.as_str()) {
                    return Err(AppError::invalid(format!(
                        "Duplicate policy_id '{}' in ns_policies",
                        item.policy_id
                    ))
                    .into());
                }
                parsed.push(StoredPolicy {
                    space_id: target_space.unwrap_or("example").to_string(),
                    kind: PolicyKind::Namespace.as_str().to_string(),
                    policy_id: item.policy_id.clone(),
                    description: item.description.clone(),
                    cedar_text: item.cedar_text.clone(),
                    updated_at: String::new(),
                });
            }
            Some(parsed)
        };

        let result = evaluate_jwt_inspection(
            metadata_str(&meta, AUTHORIZATION_HEADER),
            explicit_jwt,
            target_space,
            draft_policies.as_deref(),
            &self.store,
            &self.admin,
            &self.oauth,
        )
        .await?;

        let attributes_json = serde_json::to_string(&result.attributes)
            .map_err(|e| AppError::internal(format!("Failed to serialize attributes: {e}")))?;

        Ok(Response::new(EvaluateJwtResponse {
            caller_type: result.caller_type,
            is_admin: result.is_admin,
            principal: result.principal.map(Into::into),
            parents: result.parents.into_iter().map(Into::into).collect(),
            attributes_json,
            skipped_claims: result
                .skipped_claims
                .into_iter()
                .map(|s| PbSkippedClaim {
                    claim: s.claim,
                    reason: s.reason,
                })
                .collect(),
            inferred_space_id: result.inferred_space_id.unwrap_or_default(),
            available_actions: result.available_actions,
            action_evaluations: result
                .action_evaluations
                .into_iter()
                .map(|e| ActionEvaluation {
                    action: e.action,
                    allowed: e.allowed,
                    determining_policies: e.determining_policies,
                    errors: e.errors,
                })
                .collect(),
            warnings: result.warnings,
        }))
    }
}
