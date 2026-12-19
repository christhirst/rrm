use std::collections::HashSet;

use tonic::{Request, Response, Status};

use crate::cedar::validate_and_parse_policy;
use crate::error::AppError;
use crate::pb::{
    CreateSpaceRequest, CreateSpaceResponse, DeleteSpaceRequest, DeleteSpaceResponse,
    GetSpaceRequest, GetSpaceResponse, ListSpacesRequest, ListSpacesResponse, PolicyInput,
    admin_service_server::AdminService,
};
use crate::store::PolicyUpsert;

use super::RrmService;

fn validate_policy_inputs<'a>(
    policies: &'a [PolicyInput],
    label: &str,
) -> Result<Vec<PolicyUpsert<'a>>, AppError> {
    let mut seen = HashSet::with_capacity(policies.len());
    let mut out = Vec::with_capacity(policies.len());
    for item in policies {
        let _ = validate_and_parse_policy(&item.policy_id, &item.cedar_text)?;
        if !seen.insert(item.policy_id.as_str()) {
            return Err(AppError::invalid(format!(
                "Duplicate policy_id '{}' in {label}",
                item.policy_id
            )));
        }
        out.push(PolicyUpsert {
            policy_id: &item.policy_id,
            description: &item.description,
            cedar_text: &item.cedar_text,
        });
    }
    Ok(out)
}

#[tonic::async_trait]
impl AdminService for RrmService {
    async fn create_space(
        &self,
        request: Request<CreateSpaceRequest>,
    ) -> Result<Response<CreateSpaceResponse>, Status> {
        let req = self.admin_request(request).await?;
        if req.ns_policies.is_empty() {
            return Err(AppError::invalid(
                "At least one ns_policy is required when creating a space",
            )
            .into());
        }

        let ns_inputs = validate_policy_inputs(&req.ns_policies, "ns_policies")?;
        let app_inputs = validate_policy_inputs(&req.app_policies, "app_policies")?;

        let created = self
            .store
            .create_space(
                &req.space_id,
                &req.name,
                &req.description,
                &ns_inputs,
                &app_inputs,
            )
            .await?;

        Ok(Response::new(CreateSpaceResponse {
            space: Some(created.space.into()),
            ns_policies: created.ns_policies.into_iter().map(Into::into).collect(),
            app_policies: created.app_policies.into_iter().map(Into::into).collect(),
        }))
    }

    async fn get_space(
        &self,
        request: Request<GetSpaceRequest>,
    ) -> Result<Response<GetSpaceResponse>, Status> {
        let req = self.admin_request(request).await?;
        let space = self.store.get_space(&req.space_id).await?;
        Ok(Response::new(GetSpaceResponse {
            space: Some(space.into()),
        }))
    }

    async fn list_spaces(
        &self,
        request: Request<ListSpacesRequest>,
    ) -> Result<Response<ListSpacesResponse>, Status> {
        self.admin_request(request).await?;
        let spaces = self.store.list_spaces().await?;
        Ok(Response::new(ListSpacesResponse {
            spaces: spaces.into_iter().map(Into::into).collect(),
        }))
    }

    async fn delete_space(
        &self,
        request: Request<DeleteSpaceRequest>,
    ) -> Result<Response<DeleteSpaceResponse>, Status> {
        let req = self.admin_request(request).await?;
        let deleted = self.store.delete_space(&req.space_id).await?;
        Ok(Response::new(DeleteSpaceResponse { deleted }))
    }
}
