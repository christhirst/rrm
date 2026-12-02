use crate::error::AppError;
use crate::models::StoredPolicy;

use super::{POLICIES, Store, now_timestamp, record_id, require_non_empty};

#[derive(Debug, Clone, Copy)]
pub struct PolicyUpsert<'a> {
    pub policy_id: &'a str,
    pub description: &'a str,
    pub cedar_text: &'a str,
}

impl Store {
    pub async fn upsert_policy(
        &self,
        space_id: &str,
        policy_id: &str,
        description: &str,
        cedar_text: &str,
    ) -> Result<StoredPolicy, AppError> {
        require_non_empty("policy_id", policy_id)?;

        let record = StoredPolicy {
            space_id: space_id.to_string(),
            policy_id: policy_id.to_string(),
            description: description.to_string(),
            cedar_text: cedar_text.to_string(),
            updated_at: now_timestamp(),
        };
        self.put(record_id(POLICIES, &[space_id, policy_id]), record)
            .await
    }

    /// Atomically upserts a batch of policies for a space inside a single `SurrealDB`
    /// transaction, optionally replacing all existing policies in that space.
    pub async fn upload_policy_set(
        &self,
        space_id: &str,
        policies: &[PolicyUpsert<'_>],
        replace_existing: bool,
    ) -> Result<Vec<StoredPolicy>, AppError> {
        require_non_empty("space_id", space_id)?;

        let now = now_timestamp();
        let mut records = Vec::with_capacity(policies.len());
        for item in policies {
            require_non_empty("policy_id", item.policy_id)?;
            records.push(StoredPolicy {
                space_id: space_id.to_string(),
                policy_id: item.policy_id.to_string(),
                description: item.description.to_string(),
                cedar_text: item.cedar_text.to_string(),
                updated_at: now.clone(),
            });
        }

        if records.is_empty() && !replace_existing {
            return Ok(records);
        }

        let sql = match (replace_existing, records.is_empty()) {
            (true, true) => {
                "BEGIN TRANSACTION; \
                 DELETE policies WHERE space_id = $space_id RETURN NONE; \
                 COMMIT TRANSACTION;"
            }
            (true, false) => {
                "BEGIN TRANSACTION; \
                 DELETE policies WHERE space_id = $space_id RETURN NONE; \
                 FOR $item IN $items { \
                     UPSERT type::record('policies', [$space_id, $item.policy_id]) CONTENT $item RETURN NONE; \
                 }; \
                 COMMIT TRANSACTION;"
            }
            (false, false) => {
                "BEGIN TRANSACTION; \
                 FOR $item IN $items { \
                     UPSERT type::record('policies', [$space_id, $item.policy_id]) CONTENT $item RETURN NONE; \
                 }; \
                 COMMIT TRANSACTION;"
            }
            (false, true) => unreachable!("early return handled above"),
        };

        self.db
            .query(sql)
            .bind(("space_id", space_id.to_owned()))
            .bind(("items", records.clone()))
            .await?
            .check()?;

        Ok(records)
    }

    pub async fn clear_space_policies(&self, space_id: &str) -> Result<(), AppError> {
        self.db
            .query("DELETE policies WHERE space_id = $space_id")
            .bind(("space_id", space_id.to_string()))
            .await?
            .check()?;
        Ok(())
    }

    pub async fn get_policy(
        &self,
        space_id: &str,
        policy_id: &str,
    ) -> Result<StoredPolicy, AppError> {
        let policy: Option<StoredPolicy> = self
            .db
            .select(record_id(POLICIES, &[space_id, policy_id]))
            .await?;
        policy.ok_or_else(|| {
            AppError::not_found(format!(
                "Policy '{policy_id}' not found in space '{space_id}'"
            ))
        })
    }

    pub async fn list_policies(&self, space_id: &str) -> Result<Vec<StoredPolicy>, AppError> {
        self.select_in_space(
            "SELECT * FROM policies WHERE space_id = $space_id ORDER BY policy_id",
            space_id,
        )
        .await
    }

    pub async fn delete_policy(&self, space_id: &str, policy_id: &str) -> Result<bool, AppError> {
        self.remove::<StoredPolicy>(record_id(POLICIES, &[space_id, policy_id]))
            .await
    }
}
