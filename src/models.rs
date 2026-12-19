use serde::{Deserialize, Serialize};
use surrealdb::types::SurrealValue;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, SurrealValue)]
pub struct EntityRef {
    pub entity_type: String,
    pub entity_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, SurrealValue)]
pub struct SpaceRecord {
    pub space_id: String,
    pub name: String,
    pub description: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyKind {
    App,
    Namespace,
}

impl PolicyKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Namespace => "namespace",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "app" => Some(Self::App),
            "namespace" => Some(Self::Namespace),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, SurrealValue)]
pub struct StoredPolicy {
    pub space_id: String,
    pub kind: String,
    pub policy_id: String,
    pub description: String,
    pub cedar_text: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, SurrealValue)]
pub struct StoredUser {
    pub space_id: String,
    pub user_id: String,
    pub email: String,
    pub roles: Vec<String>,
    pub groups: Vec<String>,
    pub attributes_json: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, SurrealValue)]
pub struct StoredEntity {
    pub space_id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub parents: Vec<EntityRef>,
    pub attributes_json: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct SpaceSnapshot {
    pub policies: Vec<StoredPolicy>,
    pub users: Vec<StoredUser>,
    pub entities: Vec<StoredEntity>,
}
