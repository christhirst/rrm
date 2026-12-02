use cedar_policy::Decision;
use tonic::{Request, Response, Status};

use crate::cedar::{EvaluationInput, evaluate_authorization};
use crate::error::AppError;
use crate::models::StoredEntity;
use crate::pb::{
    AuthDecision, AuthorizeRequest, AuthorizeResponse,
    authorization_service_server::AuthorizationService,
};

use super::RrmService;

#[tonic::async_trait]
impl AuthorizationService for RrmService {
    async fn authorize(
        &self,
        request: Request<AuthorizeRequest>,
    ) -> Result<Response<AuthorizeResponse>, Status> {
        let req = self.space_request(request).await?;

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
}
