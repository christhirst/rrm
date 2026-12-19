use surrealdb::types::RecordId;

use crate::error::AppError;
use crate::models::{PolicyKind, SpaceRecord, StoredPolicy};

use super::{PolicyUpsert, SPACES, Store, now_timestamp, require_non_empty};

/// Maximum accepted length of a `space_id`.
const MAX_SPACE_ID_LEN: usize = 128;

#[derive(Debug, Clone)]
pub struct CreatedSpace {
    pub space: SpaceRecord,
    pub ns_policies: Vec<StoredPolicy>,
    pub app_policies: Vec<StoredPolicy>,
}

/// Validates that a `space_id` is non-empty, reasonably short and consists only of
/// ASCII alphanumerics, `-` and `_`.
pub fn validate_space_id(space_id: &str) -> Result<(), AppError> {
    if space_id.is_empty() {
        return Err(AppError::invalid("space_id cannot be empty"));
    }
    if space_id.len() > MAX_SPACE_ID_LEN {
        return Err(AppError::invalid(format!(
            "space_id must be at most {MAX_SPACE_ID_LEN} characters"
        )));
    }
    if !space_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AppError::invalid(
            "space_id may only contain ASCII letters, digits, '-' and '_'",
        ));
    }
    Ok(())
}

fn build_policy_records(
    space_id: &str,
    kind: PolicyKind,
    policies: &[PolicyUpsert<'_>],
    updated_at: &str,
) -> Result<Vec<StoredPolicy>, AppError> {
    let mut records = Vec::with_capacity(policies.len());
    for item in policies {
        require_non_empty("policy_id", item.policy_id)?;
        records.push(StoredPolicy {
            space_id: space_id.to_string(),
            kind: kind.as_str().to_string(),
            policy_id: item.policy_id.to_string(),
            description: item.description.to_string(),
            cedar_text: item.cedar_text.to_string(),
            updated_at: updated_at.to_string(),
        });
    }
    Ok(records)
}

impl Store {
    pub async fn create_space(
        &self,
        space_id: &str,
        name: &str,
        description: &str,
        ns_policies: &[PolicyUpsert<'_>],
        app_policies: &[PolicyUpsert<'_>],
    ) -> Result<CreatedSpace, AppError> {
        validate_space_id(space_id)?;
        if ns_policies.is_empty() {
            return Err(AppError::invalid(
                "At least one ns_policy is required when creating a space",
            ));
        }

        let now = now_timestamp();
        let ns_records = build_policy_records(space_id, PolicyKind::Namespace, ns_policies, &now)?;
        let app_records = build_policy_records(space_id, PolicyKind::App, app_policies, &now)?;

        let record = SpaceRecord {
            space_id: space_id.to_string(),
            name: if name.trim().is_empty() {
                space_id.to_string()
            } else {
                name.to_string()
            },
            description: description.to_string(),
            created_at: now,
        };

        let created: Option<SpaceRecord> = match self
            .db
            .create(RecordId::new(SPACES, space_id))
            .content(record)
            .await
        {
            Ok(created) => created,
            Err(err) if err.is_already_exists() => {
                return Err(AppError::AlreadyExists(format!(
                    "Space '{space_id}' already exists"
                )));
            }
            Err(err) => return Err(err.into()),
        };

        let space = created
            .ok_or_else(|| AppError::internal("SurrealDB create returned no space record"))?;

        let mut all_policies = Vec::with_capacity(ns_records.len() + app_records.len());
        all_policies.extend(ns_records.iter().cloned());
        all_policies.extend(app_records.iter().cloned());

        let insert_res = self
            .db
            .query(
                "BEGIN TRANSACTION; \
                 FOR $item IN $items { \
                     CREATE type::record('policies', [$space_id, $item.kind, $item.policy_id]) CONTENT $item RETURN NONE; \
                 }; \
                 COMMIT TRANSACTION;",
            )
            .bind(("space_id", space_id.to_owned()))
            .bind(("items", all_policies))
            .await;

        let err = match insert_res {
            Ok(resp) => resp.check().err(),
            Err(err) => Some(err),
        };

        if let Some(err) = err {
            let _ = self.delete_space(space_id).await;
            return Err(err.into());
        }

        Ok(CreatedSpace {
            space,
            ns_policies: ns_records,
            app_policies: app_records,
        })
    }

    pub async fn get_space(&self, space_id: &str) -> Result<SpaceRecord, AppError> {
        let space: Option<SpaceRecord> = self.db.select(RecordId::new(SPACES, space_id)).await?;
        space.ok_or_else(|| AppError::not_found(format!("Space '{space_id}' not found")))
    }

    pub async fn list_spaces(&self) -> Result<Vec<SpaceRecord>, AppError> {
        let spaces: Vec<SpaceRecord> = self
            .db
            .query("SELECT * FROM spaces ORDER BY space_id")
            .await?
            .check()?
            .take(0)?;
        Ok(spaces)
    }

    pub async fn delete_space(&self, space_id: &str) -> Result<bool, AppError> {
        let mut res = self
            .db
            .query(
                "BEGIN TRANSACTION; \
                 DELETE $space_record RETURN BEFORE; \
                 DELETE policies WHERE space_id = $space_id RETURN NONE; \
                 DELETE users WHERE space_id = $space_id RETURN NONE; \
                 DELETE entities WHERE space_id = $space_id RETURN NONE; \
                 COMMIT TRANSACTION;",
            )
            .bind(("space_record", RecordId::new(SPACES, space_id)))
            .bind(("space_id", space_id.to_owned()))
            .await?
            .check()?;

        // In SurrealDB 4, `BEGIN TRANSACTION` occupies slot 0, so `DELETE $space_record` is slot 1.
        let deleted: Vec<SpaceRecord> = res.take(1)?;
        Ok(!deleted.is_empty())
    }
}
