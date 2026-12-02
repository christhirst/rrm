use crate::models::{EntityRef, SpaceRecord, StoredEntity, StoredPolicy, StoredUser};
use crate::pb::{
    AuthorizeRequest, CedarEntityRecord, DeleteEntityRequest, DeletePolicyRequest,
    DeleteUserRequest, EntityUidMsg, GetEntityRequest, GetPolicyRequest, GetUserRequest,
    ListEntitiesRequest, ListPoliciesRequest, ListUsersRequest, PolicyRecord, Space,
    UploadPolicySetRequest, UpsertEntityRequest, UpsertPolicyRequest, UpsertUserRequest,
    UserRecord,
};

pub(super) trait HasSpaceId {
    fn space_id(&self) -> &str;
}

macro_rules! impl_has_space_id {
    ($($t:ty),* $(,)?) => {
        $(
            impl HasSpaceId for $t {
                fn space_id(&self) -> &str {
                    &self.space_id
                }
            }
        )*
    };
}

impl_has_space_id!(
    UpsertPolicyRequest,
    UploadPolicySetRequest,
    GetPolicyRequest,
    ListPoliciesRequest,
    DeletePolicyRequest,
    UpsertUserRequest,
    GetUserRequest,
    ListUsersRequest,
    DeleteUserRequest,
    UpsertEntityRequest,
    GetEntityRequest,
    ListEntitiesRequest,
    DeleteEntityRequest,
    AuthorizeRequest,
);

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
        Self {
            space_id: record.space_id,
            policy_id: record.policy_id,
            description: record.description,
            cedar_text: record.cedar_text,
            updated_at: record.updated_at,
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
