use tonic::{Request, Response, Status};

use crate::cedar::validate_and_parse_policy;
use crate::pb::{
    DeletePolicyRequest, DeletePolicyResponse, GetPolicyRequest, GetPolicyResponse,
    ListPoliciesRequest, ListPoliciesResponse, UploadPolicySetRequest, UploadPolicySetResponse,
    UpsertPolicyRequest, UpsertPolicyResponse, policy_service_server::PolicyService,
};
use crate::store::PolicyUpsert;

use super::RrmService;

#[tonic::async_trait]
impl PolicyService for RrmService {
    async fn upsert_policy(
        &self,
        request: Request<UpsertPolicyRequest>,
    ) -> Result<Response<UpsertPolicyResponse>, Status> {
        let req = self.space_request(request).await?;

        // Validate Cedar policy syntax before saving
        let _ = validate_and_parse_policy(&req.policy_id, &req.cedar_text)?;

        let saved = self
            .store
            .upsert_policy(
                &req.space_id,
                &req.policy_id,
                &req.description,
                &req.cedar_text,
            )
            .await?;

        Ok(Response::new(UpsertPolicyResponse {
            policy: Some(saved.into()),
        }))
    }

    async fn upload_policy_set(
        &self,
        request: Request<UploadPolicySetRequest>,
    ) -> Result<Response<UploadPolicySetResponse>, Status> {
        let req = self.space_request(request).await?;

        // Validate all policies first before modifying the store
        for item in &req.policies {
            let _ = validate_and_parse_policy(&item.policy_id, &item.cedar_text)?;
        }

        let inputs: Vec<PolicyUpsert<'_>> = req
            .policies
            .iter()
            .map(|item| PolicyUpsert {
                policy_id: &item.policy_id,
                description: &item.description,
                cedar_text: &item.cedar_text,
            })
            .collect();

        let saved = self
            .store
            .upload_policy_set(&req.space_id, &inputs, req.replace_existing)
            .await?;

        Ok(Response::new(UploadPolicySetResponse {
            policies: saved.into_iter().map(Into::into).collect(),
        }))
    }

    async fn get_policy(
        &self,
        request: Request<GetPolicyRequest>,
    ) -> Result<Response<GetPolicyResponse>, Status> {
        let req = self.space_request(request).await?;
        let policy = self.store.get_policy(&req.space_id, &req.policy_id).await?;
        Ok(Response::new(GetPolicyResponse {
            policy: Some(policy.into()),
        }))
    }

    async fn list_policies(
        &self,
        request: Request<ListPoliciesRequest>,
    ) -> Result<Response<ListPoliciesResponse>, Status> {
        let req = self.space_request(request).await?;
        let policies = self.store.list_policies(&req.space_id).await?;
        Ok(Response::new(ListPoliciesResponse {
            policies: policies.into_iter().map(Into::into).collect(),
        }))
    }

    async fn delete_policy(
        &self,
        request: Request<DeletePolicyRequest>,
    ) -> Result<Response<DeletePolicyResponse>, Status> {
        let req = self.space_request(request).await?;
        let deleted = self
            .store
            .delete_policy(&req.space_id, &req.policy_id)
            .await?;
        Ok(Response::new(DeletePolicyResponse { deleted }))
    }
}
