use surrealdb::types::RecordId;
use uuid::Uuid;

use crate::auth::NATIVE_TOKEN_PREFIX;
use crate::error::AppError;
use crate::models::SpaceRecord;

use super::{SPACES, Store, now_timestamp};

/// Maximum accepted length of a `space_id`.
const MAX_SPACE_ID_LEN: usize = 128;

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

impl Store {
    pub async fn create_space(
        &self,
        space_id: &str,
        name: &str,
        description: &str,
    ) -> Result<SpaceRecord, AppError> {
        validate_space_id(space_id)?;

        let record = SpaceRecord {
            space_id: space_id.to_string(),
            name: if name.trim().is_empty() {
                space_id.to_string()
            } else {
                name.to_string()
            },
            description: description.to_string(),
            api_token: format!(
                "{NATIVE_TOKEN_PREFIX}{space_id}_{}",
                Uuid::new_v4().simple()
            ),
            created_at: now_timestamp(),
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

        created.ok_or_else(|| AppError::internal("SurrealDB create returned no space record"))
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
