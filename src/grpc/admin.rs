use tonic::{Request, Response, Status};

use crate::pb::{
    CreateSpaceRequest, CreateSpaceResponse, DeleteSpaceRequest, DeleteSpaceResponse,
    GetSpaceRequest, GetSpaceResponse, ListSpacesRequest, ListSpacesResponse,
    admin_service_server::AdminService,
};

use super::RrmService;

#[tonic::async_trait]
impl AdminService for RrmService {
    async fn create_space(
        &self,
        request: Request<CreateSpaceRequest>,
    ) -> Result<Response<CreateSpaceResponse>, Status> {
        let req = self.admin_request(request)?;
        let created = self
            .store
            .create_space(&req.space_id, &req.name, &req.description)
            .await?;
        let api_token = created.api_token.clone();

        Ok(Response::new(CreateSpaceResponse {
            space: Some(created.into()),
            api_token,
        }))
    }

    async fn get_space(
        &self,
        request: Request<GetSpaceRequest>,
    ) -> Result<Response<GetSpaceResponse>, Status> {
        let req = self.admin_request(request)?;
        let space = self.store.get_space(&req.space_id).await?;
        Ok(Response::new(GetSpaceResponse {
            space: Some(space.into()),
        }))
    }

    async fn list_spaces(
        &self,
        request: Request<ListSpacesRequest>,
    ) -> Result<Response<ListSpacesResponse>, Status> {
        self.admin_request(request)?;
        let spaces = self.store.list_spaces().await?;
        Ok(Response::new(ListSpacesResponse {
            spaces: spaces.into_iter().map(Into::into).collect(),
        }))
    }

    async fn delete_space(
        &self,
        request: Request<DeleteSpaceRequest>,
    ) -> Result<Response<DeleteSpaceResponse>, Status> {
        let req = self.admin_request(request)?;
        let deleted = self.store.delete_space(&req.space_id).await?;
        Ok(Response::new(DeleteSpaceResponse { deleted }))
    }
}
