mod entities;
mod policies;
mod spaces;
mod users;

use std::time::{SystemTime, UNIX_EPOCH};

use surrealdb::Surreal;
use surrealdb::engine::any::{Any, connect};
use surrealdb::opt::auth::Root;
use surrealdb::types::{Array, RecordId, SurrealValue};

use crate::config::SurrealDbConfig;
use crate::error::AppError;
use crate::models::SpaceSnapshot;

pub use policies::PolicyUpsert;
pub use spaces::validate_space_id;

pub(super) const SPACES: &str = "spaces";
pub(super) const POLICIES: &str = "policies";
pub(super) const USERS: &str = "users";
pub(super) const ENTITIES: &str = "entities";

const SCHEMA_DDL: &str = "\
    DEFINE TABLE IF NOT EXISTS spaces; \
    DEFINE TABLE IF NOT EXISTS policies; \
    DEFINE TABLE IF NOT EXISTS users; \
    DEFINE TABLE IF NOT EXISTS entities; \
    DEFINE INDEX IF NOT EXISTS policies_space ON policies FIELDS space_id; \
    DEFINE INDEX IF NOT EXISTS users_space ON users FIELDS space_id; \
    DEFINE INDEX IF NOT EXISTS entities_space ON entities FIELDS space_id, entity_type;";

#[derive(Debug, Clone)]
pub struct Store {
    pub(super) db: Surreal<Any>,
}

pub(super) fn require_non_empty(field: &str, value: &str) -> Result<(), AppError> {
    if value.trim().is_empty() {
        Err(AppError::invalid(format!("{field} cannot be empty")))
    } else {
        Ok(())
    }
}

/// Empty attribute strings are stored as an empty JSON object.
pub(super) fn normalize_attrs(attributes_json: &str) -> String {
    if attributes_json.trim().is_empty() {
        "{}".to_string()
    } else {
        attributes_json.to_string()
    }
}

pub(super) fn now_timestamp() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .to_string()
}

/// Builds a composite record id (`table:[part, ...]`). Array keys are unambiguous,
/// unlike string concatenation with a separator that may appear in the parts
/// (e.g. namespaced Cedar entity types like `App::Document`).
pub(super) fn record_id(table: &str, parts: &[&str]) -> RecordId {
    let key: Array = parts.iter().map(|p| (*p).to_owned()).collect();
    RecordId::new(table, key)
}

impl Store {
    /// Connects to `SurrealDB` (embedded `memory` / `surrealkv://`, or remote
    /// `ws://` / `http://` / `grpc://`) and selects the configured namespace and database.
    pub async fn connect(cfg: &SurrealDbConfig) -> Result<Self, AppError> {
        let db = connect(&cfg.endpoint).await?;

        if let (Some(username), Some(password)) = (&cfg.username, &cfg.password)
            && !username.is_empty()
        {
            db.signin(Root {
                username: username.clone(),
                password: password.clone(),
            })
            .await?;
        }

        db.use_ns(&cfg.namespace).use_db(&cfg.database).await?;

        if let Ok(version) = db.version().await {
            tracing::info!(%version, "Connected to SurrealDB");
        }

        db.query(SCHEMA_DDL).await?.check()?;

        Ok(Self { db })
    }

    /// Checks whether the underlying `SurrealDB` connection/engine is healthy.
    pub async fn health(&self) -> Result<(), AppError> {
        self.db.health().await?;
        Ok(())
    }

    /// Gracefully shuts down the `SurrealDB` connection (flushing embedded storage
    /// and detaching remote sessions).
    pub async fn shutdown(&self) -> Result<(), AppError> {
        self.db.shutdown().await?;
        Ok(())
    }

    /// Loads all policies, users, and generic entities for a space in a single
    /// `SurrealDB` query roundtrip.
    pub async fn load_space_snapshot(&self, space_id: &str) -> Result<SpaceSnapshot, AppError> {
        require_non_empty("space_id", space_id)?;

        let mut res = self
            .db
            .query("SELECT * FROM policies WHERE space_id = $space_id ORDER BY policy_id")
            .query("SELECT * FROM users WHERE space_id = $space_id ORDER BY user_id")
            .query(
                "SELECT * FROM entities WHERE space_id = $space_id ORDER BY entity_type, entity_id",
            )
            .bind(("space_id", space_id.to_owned()))
            .await?
            .check()?;

        Ok(SpaceSnapshot {
            policies: res.take(0)?,
            users: res.take(1)?,
            entities: res.take(2)?,
        })
    }

    /// Upserts `record` under `id`, returning the stored version.
    pub(super) async fn put<T>(&self, id: RecordId, record: T) -> Result<T, AppError>
    where
        T: SurrealValue,
    {
        let saved: Option<T> = self.db.upsert(id).content(record).await?;
        saved.ok_or_else(|| AppError::internal("SurrealDB upsert returned no record"))
    }

    /// Deletes the record at `id`, returning whether it existed.
    pub(super) async fn remove<T>(&self, id: RecordId) -> Result<bool, AppError>
    where
        T: SurrealValue,
    {
        let deleted: Option<T> = self.db.delete(id).await?;
        Ok(deleted.is_some())
    }

    /// Runs a single `SELECT` scoped to a space and returns its rows.
    pub(super) async fn select_in_space<T>(
        &self,
        sql: &str,
        space_id: &str,
    ) -> Result<Vec<T>, AppError>
    where
        T: SurrealValue,
    {
        let rows: Vec<T> = self
            .db
            .query(sql)
            .bind(("space_id", space_id.to_owned()))
            .await?
            .check()?
            .take(0)?;
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use uuid::Uuid;

    use super::*;

    async fn memory_store() -> Store {
        Store::connect(&SurrealDbConfig {
            endpoint: "memory".to_string(),
            namespace: "store_test".to_string(),
            database: "store_test".to_string(),
            username: None,
            password: None,
        })
        .await
        .expect("in-memory surrealdb should connect")
    }

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn validate_space_id_accepts_safe_ids_and_rejects_others() {
        assert!(validate_space_id("billing").is_ok());
        assert!(validate_space_id("team_a-1").is_ok());
        assert!(validate_space_id("").is_err());
        assert!(validate_space_id("a::b").is_err());
        assert!(validate_space_id("has space").is_err());
        assert!(validate_space_id(&"x".repeat(129)).is_err());
    }

    #[tokio::test]
    async fn entity_keys_with_separators_do_not_collide() {
        let store = memory_store().await;
        store
            .upsert_entity("s", "A", "B::C", vec![], r#"{"n": 1}"#)
            .await
            .unwrap();
        store
            .upsert_entity("s", "A::B", "C", vec![], r#"{"n": 2}"#)
            .await
            .unwrap();

        let first = store.get_entity("s", "A", "B::C").await.unwrap();
        let second = store.get_entity("s", "A::B", "C").await.unwrap();
        assert_eq!(first.attributes_json, r#"{"n": 1}"#);
        assert_eq!(second.attributes_json, r#"{"n": 2}"#);
        assert_eq!(store.list_entities("s", None).await.unwrap().len(), 2);
        assert_eq!(store.list_entities("s", Some("A")).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn list_queries_are_scoped_to_space_and_sorted() {
        let store = memory_store().await;
        for (space, id) in [("s1", "b"), ("s1", "a"), ("s2", "c")] {
            store
                .upsert_policy(space, id, "", "permit(principal, action, resource);")
                .await
                .unwrap();
            store
                .upsert_user(space, id, "", vec![], vec![], "")
                .await
                .unwrap();
        }

        let policies = store.list_policies("s1").await.unwrap();
        let ids: Vec<_> = policies.iter().map(|p| p.policy_id.as_str()).collect();
        assert_eq!(ids, ["a", "b"]);

        let users = store.list_users("s2").await.unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].attributes_json, "{}");

        assert!(store.delete_policy("s1", "a").await.unwrap());
        assert!(!store.delete_policy("s1", "a").await.unwrap());
    }

    #[tokio::test]
    async fn create_space_duplicate_returns_already_exists() {
        let store = memory_store().await;
        let created = store
            .create_space("dup-space", "Dup Space", "first")
            .await
            .unwrap();
        assert_eq!(created.space_id, "dup-space");

        let err = store
            .create_space("dup-space", "Dup Space", "second")
            .await
            .unwrap_err();
        assert!(
            matches!(err, AppError::AlreadyExists(_)),
            "expected AlreadyExists, got {err:?}"
        );
    }

    #[tokio::test]
    async fn delete_space_cascades_atomically() {
        let store = memory_store().await;
        store.create_space("s1", "Space 1", "").await.unwrap();
        store.create_space("s2", "Space 2", "").await.unwrap();

        for space in ["s1", "s2"] {
            store
                .upsert_policy(space, "p1", "", "permit(principal, action, resource);")
                .await
                .unwrap();
            store
                .upsert_user(space, "u1", "", vec![], vec![], "")
                .await
                .unwrap();
            store
                .upsert_entity(space, "Doc", "d1", vec![], "{}")
                .await
                .unwrap();
        }

        assert!(store.delete_space("s1").await.unwrap());
        assert!(!store.delete_space("s1").await.unwrap());
        assert!(store.list_policies("s1").await.unwrap().is_empty());
        assert!(store.list_users("s1").await.unwrap().is_empty());
        assert!(store.list_entities("s1", None).await.unwrap().is_empty());

        // Sibling space remains untouched.
        assert!(store.get_space("s2").await.is_ok());
        assert_eq!(store.list_policies("s2").await.unwrap().len(), 1);
        assert_eq!(store.list_users("s2").await.unwrap().len(), 1);
        assert_eq!(store.list_entities("s2", None).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn upload_policy_set_replaces_and_merges_atomically() {
        let store = memory_store().await;
        store.create_space("s1", "Space 1", "").await.unwrap();

        let initial = store
            .upload_policy_set(
                "s1",
                &[
                    PolicyUpsert {
                        policy_id: "p1",
                        description: "first",
                        cedar_text: "permit(principal, action, resource);",
                    },
                    PolicyUpsert {
                        policy_id: "p2",
                        description: "second",
                        cedar_text: "permit(principal, action, resource);",
                    },
                ],
                false,
            )
            .await
            .unwrap();
        assert_eq!(initial.len(), 2);

        // Verify composite RecordId lookup matches type::record('policies', [$space_id, $policy_id]).
        let fetched = store.get_policy("s1", "p1").await.unwrap();
        assert_eq!(fetched.description, "first");

        // Merge update without replace_existing keeps p1 and adds p3.
        store
            .upload_policy_set(
                "s1",
                &[PolicyUpsert {
                    policy_id: "p3",
                    description: "third",
                    cedar_text: "permit(principal, action, resource);",
                }],
                false,
            )
            .await
            .unwrap();
        let merged: Vec<_> = store
            .list_policies("s1")
            .await
            .unwrap()
            .into_iter()
            .map(|p| p.policy_id)
            .collect();
        assert_eq!(merged, ["p1", "p2", "p3"]);

        // Replace existing swaps all policies for p4 only.
        store
            .upload_policy_set(
                "s1",
                &[PolicyUpsert {
                    policy_id: "p4",
                    description: "fourth",
                    cedar_text: "permit(principal, action, resource);",
                }],
                true,
            )
            .await
            .unwrap();
        let replaced: Vec<_> = store
            .list_policies("s1")
            .await
            .unwrap()
            .into_iter()
            .map(|p| p.policy_id)
            .collect();
        assert_eq!(replaced, ["p4"]);

        // Empty replacement clears the space's policies.
        let cleared = store.upload_policy_set("s1", &[], true).await.unwrap();
        assert!(cleared.is_empty());
        assert!(store.list_policies("s1").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn load_space_snapshot_returns_sorted_space_data() {
        let store = memory_store().await;
        store
            .upsert_policy("s1", "p-b", "", "permit(principal, action, resource);")
            .await
            .unwrap();
        store
            .upsert_policy("s1", "p-a", "", "permit(principal, action, resource);")
            .await
            .unwrap();
        store
            .upsert_policy("s2", "p-other", "", "permit(principal, action, resource);")
            .await
            .unwrap();

        store
            .upsert_user("s1", "bob", "", vec![], vec![], "")
            .await
            .unwrap();
        store
            .upsert_user("s1", "alice", "", vec![], vec![], "")
            .await
            .unwrap();

        store
            .upsert_entity("s1", "Folder", "f1", vec![], "{}")
            .await
            .unwrap();
        store
            .upsert_entity("s1", "Doc", "d1", vec![], "{}")
            .await
            .unwrap();

        let snap = store.load_space_snapshot("s1").await.unwrap();
        let policy_ids: Vec<_> = snap.policies.iter().map(|p| p.policy_id.as_str()).collect();
        let user_ids: Vec<_> = snap.users.iter().map(|u| u.user_id.as_str()).collect();
        let entity_types: Vec<_> = snap
            .entities
            .iter()
            .map(|e| e.entity_type.as_str())
            .collect();

        assert_eq!(policy_ids, ["p-a", "p-b"]);
        assert_eq!(user_ids, ["alice", "bob"]);
        assert_eq!(entity_types, ["Doc", "Folder"]);
    }

    #[tokio::test]
    async fn surrealkv_persists_across_shutdown_and_reopen() {
        let dir = std::env::temp_dir().join(format!("rrm-surrealkv-test-{}", Uuid::new_v4()));
        let _guard = TempDirGuard(dir.clone());

        let cfg = SurrealDbConfig {
            endpoint: format!("surrealkv://{}", dir.display()),
            namespace: "rrm_kv_test".to_string(),
            database: "authz".to_string(),
            username: None,
            password: None,
        };

        {
            let store = Store::connect(&cfg).await.unwrap();
            store.health().await.unwrap();
            store
                .create_space("persisted", "Persisted Space", "saved on disk")
                .await
                .unwrap();
            store
                .upsert_policy(
                    "persisted",
                    "allow-all",
                    "persist check",
                    "permit(principal, action, resource);",
                )
                .await
                .unwrap();
            store.shutdown().await.unwrap();
        }

        let reopened = Store::connect(&cfg).await.unwrap();
        reopened.health().await.unwrap();
        let space = reopened.get_space("persisted").await.unwrap();
        let policy = reopened.get_policy("persisted", "allow-all").await.unwrap();
        assert_eq!(space.name, "Persisted Space");
        assert_eq!(policy.description, "persist check");
        reopened.shutdown().await.unwrap();
    }
}
