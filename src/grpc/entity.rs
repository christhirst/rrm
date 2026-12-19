use tonic::{Request, Response, Status};

use crate::cedar::{parse_attributes_json, parse_entity_uid};
use crate::error::AppError;
use crate::pb::{
    DeleteEntityRequest, DeleteEntityResponse, DeleteUserRequest, DeleteUserResponse,
    GetEntityRequest, GetEntityResponse, GetUserRequest, GetUserResponse, ListEntitiesRequest,
    ListEntitiesResponse, ListUsersRequest, ListUsersResponse, UpsertEntityRequest,
    UpsertEntityResponse, UpsertUserRequest, UpsertUserResponse,
    entity_service_server::EntityService,
};

use super::RrmService;

#[tonic::async_trait]
impl EntityService for RrmService {
    async fn upsert_user(
        &self,
        request: Request<UpsertUserRequest>,
    ) -> Result<Response<UpsertUserResponse>, Status> {
        let (req, _access) = self.space_request(request).await?;

        // Validate user_id and attributes JSON for Cedar compatibility
        let _ = parse_entity_uid("User", &req.user_id)?;
        let _ = parse_attributes_json(&req.attributes_json)?;
        for role in &req.roles {
            let _ = parse_entity_uid("Role", role)?;
        }
        for group in &req.groups {
            let _ = parse_entity_uid("Group", group)?;
        }

        let user = self
            .store
            .upsert_user(
                &req.space_id,
                &req.user_id,
                &req.email,
                req.roles,
                req.groups,
                &req.attributes_json,
            )
            .await?;

        Ok(Response::new(UpsertUserResponse {
            user: Some(user.into()),
        }))
    }

    async fn get_user(
        &self,
        request: Request<GetUserRequest>,
    ) -> Result<Response<GetUserResponse>, Status> {
        let (req, _access) = self.space_request(request).await?;
        let user = self.store.get_user(&req.space_id, &req.user_id).await?;
        Ok(Response::new(GetUserResponse {
            user: Some(user.into()),
        }))
    }

    async fn list_users(
        &self,
        request: Request<ListUsersRequest>,
    ) -> Result<Response<ListUsersResponse>, Status> {
        let (req, _access) = self.space_request(request).await?;
        let users = self.store.list_users(&req.space_id).await?;
        Ok(Response::new(ListUsersResponse {
            users: users.into_iter().map(Into::into).collect(),
        }))
    }

    async fn delete_user(
        &self,
        request: Request<DeleteUserRequest>,
    ) -> Result<Response<DeleteUserResponse>, Status> {
        let (req, _access) = self.space_request(request).await?;
        let deleted = self.store.delete_user(&req.space_id, &req.user_id).await?;
        Ok(Response::new(DeleteUserResponse { deleted }))
    }

    async fn upsert_entity(
        &self,
        request: Request<UpsertEntityRequest>,
    ) -> Result<Response<UpsertEntityResponse>, Status> {
        let (req, _access) = self.space_request(request).await?;

        let uid = Self::extract_uid_msg(req.uid, "uid")?;
        let _ = parse_attributes_json(&req.attributes_json)?;

        let parents = req
            .parents
            .into_iter()
            .map(|p| Self::extract_uid_msg(Some(p), "parents"))
            .collect::<Result<Vec<_>, AppError>>()?;

        let entity = self
            .store
            .upsert_entity(
                &req.space_id,
                &uid.entity_type,
                &uid.entity_id,
                parents,
                &req.attributes_json,
            )
            .await?;

        Ok(Response::new(UpsertEntityResponse {
            entity: Some(entity.into()),
        }))
    }

    async fn get_entity(
        &self,
        request: Request<GetEntityRequest>,
    ) -> Result<Response<GetEntityResponse>, Status> {
        let (req, _access) = self.space_request(request).await?;
        let uid = Self::extract_uid_msg(req.uid, "uid")?;
        let entity = self
            .store
            .get_entity(&req.space_id, &uid.entity_type, &uid.entity_id)
            .await?;

        Ok(Response::new(GetEntityResponse {
            entity: Some(entity.into()),
        }))
    }

    async fn list_entities(
        &self,
        request: Request<ListEntitiesRequest>,
    ) -> Result<Response<ListEntitiesResponse>, Status> {
        let (req, _access) = self.space_request(request).await?;
        let filter = if req.entity_type.trim().is_empty() {
            None
        } else {
            Some(req.entity_type.as_str())
        };
        let entities = self.store.list_entities(&req.space_id, filter).await?;

        Ok(Response::new(ListEntitiesResponse {
            entities: entities.into_iter().map(Into::into).collect(),
        }))
    }

    async fn delete_entity(
        &self,
        request: Request<DeleteEntityRequest>,
    ) -> Result<Response<DeleteEntityResponse>, Status> {
        let (req, _access) = self.space_request(request).await?;
        let uid = Self::extract_uid_msg(req.uid, "uid")?;
        let deleted = self
            .store
            .delete_entity(&req.space_id, &uid.entity_type, &uid.entity_id)
            .await?;

        Ok(Response::new(DeleteEntityResponse { deleted }))
    }
}
