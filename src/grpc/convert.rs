use crate::cedar::NsAction;
use crate::error::AppError;
use crate::models::{EntityRef, PolicyKind, SpaceRecord, StoredEntity, StoredPolicy, StoredUser};
use crate::pb::{
    AuthorizeRequest, CedarEntityRecord, DeleteEntityRequest, DeletePolicyRequest,
    DeleteUserRequest, EntityUidMsg, GetEntityRequest, GetPolicyRequest, GetUserRequest,
    ListEntitiesRequest, ListPoliciesRequest, ListUsersRequest, PolicyKind as PbPolicyKind,
    PolicyRecord, Space, UploadPolicySetRequest, UpsertEntityRequest, UpsertPolicyRequest,
    UpsertUserRequest, UserRecord,
};

pub(super) fn parse_policy_kind(raw: i32) -> Result<PolicyKind, AppError> {
    match PbPolicyKind::try_from(raw) {
        Ok(PbPolicyKind::App) => Ok(PolicyKind::App),
        Ok(PbPolicyKind::Namespace) => Ok(PolicyKind::Namespace),
        Ok(PbPolicyKind::Unspecified) | Err(_) => Err(AppError::invalid(
            "policy kind must be POLICY_KIND_APP or POLICY_KIND_NAMESPACE",
        )),
    }
}

pub(super) fn policy_kind_to_pb(kind: &str) -> i32 {
    match PolicyKind::from_db_str(kind) {
        Some(PolicyKind::App) => PbPolicyKind::App as i32,
        Some(PolicyKind::Namespace) => PbPolicyKind::Namespace as i32,
        None => PbPolicyKind::Unspecified as i32,
    }
}

pub(super) trait SpaceScoped {
    fn space_id(&self) -> &str;
    fn required_action(&self) -> Result<NsAction, AppError>;
}

macro_rules! impl_space_scoped {
    ($($t:ty => $action:expr),* $(,)?) => {
        $(
            impl SpaceScoped for $t {
                fn space_id(&self) -> &str {
                    &self.space_id
                }

                fn required_action(&self) -> Result<NsAction, AppError> {
                    Ok($action)
                }
            }
        )*
    };
}

impl_space_scoped!(
    UpsertUserRequest => NsAction::WriteEntities,
    GetUserRequest => NsAction::ReadEntities,
    ListUsersRequest => NsAction::ReadEntities,
    DeleteUserRequest => NsAction::WriteEntities,
    UpsertEntityRequest => NsAction::WriteEntities,
    GetEntityRequest => NsAction::ReadEntities,
    ListEntitiesRequest => NsAction::ReadEntities,
    DeleteEntityRequest => NsAction::WriteEntities,
    AuthorizeRequest => NsAction::Authorize,
);

impl SpaceScoped for UpsertPolicyRequest {
    fn space_id(&self) -> &str {
        &self.space_id
    }

    fn required_action(&self) -> Result<NsAction, AppError> {
        Ok(NsAction::write_policy(parse_policy_kind(self.kind)?))
    }
}

impl SpaceScoped for UploadPolicySetRequest {
    fn space_id(&self) -> &str {
        &self.space_id
    }

    fn required_action(&self) -> Result<NsAction, AppError> {
        Ok(NsAction::write_policy(parse_policy_kind(self.kind)?))
    }
}

impl SpaceScoped for GetPolicyRequest {
    fn space_id(&self) -> &str {
        &self.space_id
    }

    fn required_action(&self) -> Result<NsAction, AppError> {
        Ok(NsAction::read_policy(parse_policy_kind(self.kind)?))
    }
}

impl SpaceScoped for ListPoliciesRequest {
    fn space_id(&self) -> &str {
        &self.space_id
    }

    fn required_action(&self) -> Result<NsAction, AppError> {
        Ok(NsAction::read_policy(parse_policy_kind(self.kind)?))
    }
}

impl SpaceScoped for DeletePolicyRequest {
    fn space_id(&self) -> &str {
        &self.space_id
    }

    fn required_action(&self) -> Result<NsAction, AppError> {
        Ok(NsAction::write_policy(parse_policy_kind(self.kind)?))
    }
}

impl From<SpaceRecord> for Space {
    fn from(record: SpaceRecord) -> Self {
        Self {
            space_id: record.space_id,
            name: record.name,
            description: record.description,
            created_at: record.created_at,
        }
    }
}

impl From<StoredPolicy> for PolicyRecord {
    fn from(record: StoredPolicy) -> Self {
        let kind = policy_kind_to_pb(&record.kind);
        Self {
            space_id: record.space_id,
            policy_id: record.policy_id,
            description: record.description,
            cedar_text: record.cedar_text,
            updated_at: record.updated_at,
            kind,
        }
    }
}

impl From<StoredUser> for UserRecord {
    fn from(record: StoredUser) -> Self {
        Self {
            space_id: record.space_id,
            user_id: record.user_id,
            email: record.email,
            roles: record.roles,
            groups: record.groups,
            attributes_json: record.attributes_json,
            updated_at: record.updated_at,
        }
    }
}

impl From<EntityRef> for EntityUidMsg {
    fn from(r: EntityRef) -> Self {
        Self {
            entity_type: r.entity_type,
            entity_id: r.entity_id,
        }
    }
}

impl From<StoredEntity> for CedarEntityRecord {
    fn from(record: StoredEntity) -> Self {
        Self {
            space_id: record.space_id,
            uid: Some(EntityUidMsg {
                entity_type: record.entity_type,
                entity_id: record.entity_id,
            }),
            parents: record.parents.into_iter().map(Into::into).collect(),
            attributes_json: record.attributes_json,
            updated_at: record.updated_at,
        }
    }
}
