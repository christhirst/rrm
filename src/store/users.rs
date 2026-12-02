use crate::error::AppError;
use crate::models::StoredUser;

use super::{Store, USERS, normalize_attrs, now_timestamp, record_id, require_non_empty};

impl Store {
    pub async fn upsert_user(
        &self,
        space_id: &str,
        user_id: &str,
        email: &str,
        roles: Vec<String>,
        groups: Vec<String>,
        attributes_json: &str,
    ) -> Result<StoredUser, AppError> {
        require_non_empty("user_id", user_id)?;

        let record = StoredUser {
            space_id: space_id.to_string(),
            user_id: user_id.to_string(),
            email: email.to_string(),
            roles,
            groups,
            attributes_json: normalize_attrs(attributes_json),
            updated_at: now_timestamp(),
        };
        self.put(record_id(USERS, &[space_id, user_id]), record)
            .await
    }

    pub async fn get_user(&self, space_id: &str, user_id: &str) -> Result<StoredUser, AppError> {
        let user: Option<StoredUser> = self
            .db
            .select(record_id(USERS, &[space_id, user_id]))
            .await?;
        user.ok_or_else(|| {
            AppError::not_found(format!("User '{user_id}' not found in space '{space_id}'"))
        })
    }

    pub async fn list_users(&self, space_id: &str) -> Result<Vec<StoredUser>, AppError> {
        self.select_in_space(
            "SELECT * FROM users WHERE space_id = $space_id ORDER BY user_id",
            space_id,
        )
        .await
    }

    pub async fn delete_user(&self, space_id: &str, user_id: &str) -> Result<bool, AppError> {
        self.remove::<StoredUser>(record_id(USERS, &[space_id, user_id]))
            .await
    }
}
