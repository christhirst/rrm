use std::collections::HashSet;

use tonic::{Request, Response, Status};

use crate::auth::{AuthorizedCaller, SpaceAccess};
use crate::cedar::{NsAction, ns_policy_permits, validate_and_parse_policy};
use crate::error::AppError;
use crate::models::{PolicyKind, StoredPolicy};
use crate::pb::{
    DeletePolicyRequest, DeletePolicyResponse, GetPolicyRequest, GetPolicyResponse,
    ListPoliciesRequest, ListPoliciesResponse, UploadPolicySetRequest, UploadPolicySetResponse,
    UpsertPolicyRequest, UpsertPolicyResponse, policy_service_server::PolicyService,
};
use crate::store::PolicyUpsert;

use super::RrmService;
use super::convert::parse_policy_kind;

fn ensure_no_self_lockout(
    access: &SpaceAccess,
    kind: PolicyKind,
    resulting_ns_policies: &[StoredPolicy],
) -> Result<(), AppError> {
    if kind != PolicyKind::Namespace {
        return Ok(());
    }
    let AuthorizedCaller::Principal(principal) = &access.caller else {
        // Platform Admin always bypasses ns-policy and self-lockout protection.
        return Ok(());
    };
    if !ns_policy_permits(
        resulting_ns_policies,
        principal,
        &access.space,
        NsAction::WriteNsPolicy,
    )? {
        return Err(AppError::failed_precondition(
            "This change would revoke your own WriteNsPolicy permission on this space",
        ));
    }
    Ok(())
}

fn candidate_ns_policy(
    space_id: &str,
    policy_id: &str,
    description: &str,
    cedar_text: &str,
) -> StoredPolicy {
    StoredPolicy {
        space_id: space_id.to_string(),
        kind: PolicyKind::Namespace.as_str().to_string(),
        policy_id: policy_id.to_string(),
        description: description.to_string(),
        cedar_text: cedar_text.to_string(),
        updated_at: String::new(),
    }
}

#[tonic::async_trait]
impl PolicyService for RrmService {
    async fn upsert_policy(
        &self,
        request: Request<UpsertPolicyRequest>,
    ) -> Result<Response<UpsertPolicyResponse>, Status> {
        let (req, access) = self.space_request(request).await?;
        let kind = parse_policy_kind(req.kind)?;

        // Validate Cedar policy syntax before saving
        let _ = validate_and_parse_policy(&req.policy_id, &req.cedar_text)?;

        if kind == PolicyKind::Namespace && matches!(access.caller, AuthorizedCaller::Principal(_))
        {
            let mut resulting = self
                .store
                .list_policies(&req.space_id, PolicyKind::Namespace)
                .await?;
            let candidate = candidate_ns_policy(
                &req.space_id,
                &req.policy_id,
                &req.description,
                &req.cedar_text,
            );
            if let Some(existing) = resulting.iter_mut().find(|p| p.policy_id == req.policy_id) {
                *existing = candidate;
            } else {
                resulting.push(candidate);
            }
            ensure_no_self_lockout(&access, kind, &resulting)?;
        }

        let saved = self
            .store
            .upsert_policy(
                &req.space_id,
                kind,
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
        let (req, access) = self.space_request(request).await?;
        let kind = parse_policy_kind(req.kind)?;

        // Validate all policies and reject duplicate policy_ids before modifying the store
        let mut seen = HashSet::with_capacity(req.policies.len());
        for item in &req.policies {
            let _ = validate_and_parse_policy(&item.policy_id, &item.cedar_text)?;
            if !seen.insert(item.policy_id.as_str()) {
                return Err(AppError::invalid(format!(
                    "Duplicate policy_id '{}' in upload_policy_set request",
                    item.policy_id
                ))
                .into());
            }
        }

        if kind == PolicyKind::Namespace && matches!(access.caller, AuthorizedCaller::Principal(_))
        {
            let candidates: Vec<StoredPolicy> = req
                .policies
                .iter()
                .map(|item| {
                    candidate_ns_policy(
                        &req.space_id,
                        &item.policy_id,
                        &item.description,
                        &item.cedar_text,
                    )
                })
                .collect();
            let resulting = if req.replace_existing {
                candidates
            } else {
                let mut existing = self
                    .store
                    .list_policies(&req.space_id, PolicyKind::Namespace)
                    .await?;
                for candidate in candidates {
                    if let Some(slot) = existing
                        .iter_mut()
                        .find(|p| p.policy_id == candidate.policy_id)
                    {
                        *slot = candidate;
                    } else {
                        existing.push(candidate);
                    }
                }
                existing
            };
            ensure_no_self_lockout(&access, kind, &resulting)?;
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
            .upload_policy_set(&req.space_id, kind, &inputs, req.replace_existing)
            .await?;

        Ok(Response::new(UploadPolicySetResponse {
            policies: saved.into_iter().map(Into::into).collect(),
        }))
    }

    async fn get_policy(
        &self,
        request: Request<GetPolicyRequest>,
    ) -> Result<Response<GetPolicyResponse>, Status> {
        let (req, _access) = self.space_request(request).await?;
        let kind = parse_policy_kind(req.kind)?;
        let policy = self
            .store
            .get_policy(&req.space_id, kind, &req.policy_id)
            .await?;
        Ok(Response::new(GetPolicyResponse {
            policy: Some(policy.into()),
        }))
    }

    async fn list_policies(
        &self,
        request: Request<ListPoliciesRequest>,
    ) -> Result<Response<ListPoliciesResponse>, Status> {
        let (req, _access) = self.space_request(request).await?;
        let kind = parse_policy_kind(req.kind)?;
        let policies = self.store.list_policies(&req.space_id, kind).await?;
        Ok(Response::new(ListPoliciesResponse {
            policies: policies.into_iter().map(Into::into).collect(),
        }))
    }

    async fn delete_policy(
        &self,
        request: Request<DeletePolicyRequest>,
    ) -> Result<Response<DeletePolicyResponse>, Status> {
        let (req, access) = self.space_request(request).await?;
        let kind = parse_policy_kind(req.kind)?;

        if kind == PolicyKind::Namespace && matches!(access.caller, AuthorizedCaller::Principal(_))
        {
            let existing = self
                .store
                .list_policies(&req.space_id, PolicyKind::Namespace)
                .await?;
            let resulting: Vec<StoredPolicy> = existing
                .into_iter()
                .filter(|p| p.policy_id != req.policy_id)
                .collect();
            ensure_no_self_lockout(&access, kind, &resulting)?;
        }

        let deleted = self
            .store
            .delete_policy(&req.space_id, kind, &req.policy_id)
            .await?;
        Ok(Response::new(DeletePolicyResponse { deleted }))
    }
}
