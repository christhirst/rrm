mod admin;
mod authorization;
mod authzen;
mod convert;
mod entity;
mod policy;
mod prost_json;

use std::sync::Arc;

use tonic::{Request, Status};

use crate::auth::{verify_admin, verify_space_access};
use crate::cedar::parse_entity_uid;
use crate::error::AppError;
use crate::models::EntityRef;
use crate::pb::EntityUidMsg;
use crate::store::Store;

use convert::HasSpaceId;

pub use authzen::AuthzenGrpcService;
pub use prost_json::{
    json_to_prost_struct, json_to_prost_value, prost_struct_to_json, prost_value_to_json,
};

#[derive(Debug, Clone)]
pub struct RrmService {
    store: Store,
    admin_token: Arc<str>,
}

impl RrmService {
    pub fn new(store: Store, admin_token: impl Into<Arc<str>>) -> Self {
        Self {
            store,
            admin_token: admin_token.into(),
        }
    }

    fn admin_request<T>(&self, req: Request<T>) -> Result<T, Status> {
        let (meta, _, msg) = req.into_parts();
        verify_admin(&meta, &self.admin_token)?;
        Ok(msg)
    }

    async fn space_request<T: HasSpaceId>(&self, req: Request<T>) -> Result<T, Status> {
        let (meta, _, msg) = req.into_parts();
        verify_space_access(&meta, &self.store, &self.admin_token, msg.space_id()).await?;
        Ok(msg)
    }

    fn extract_uid_msg(uid: Option<EntityUidMsg>, field_name: &str) -> Result<EntityRef, AppError> {
        let uid = uid.ok_or_else(|| AppError::invalid(format!("Missing '{field_name}' field")))?;
        // Validate against Cedar's EntityUid rules
        let _ = parse_entity_uid(&uid.entity_type, &uid.entity_id)?;
        Ok(EntityRef {
            entity_type: uid.entity_type,
            entity_id: uid.entity_id,
        })
    }
}
