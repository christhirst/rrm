use crate::error::AppError;
use crate::models::{EntityRef, StoredEntity};

use super::{ENTITIES, Store, normalize_attrs, now_timestamp, record_id};

impl Store {
    pub async fn upsert_entity(
        &self,
        space_id: &str,
        entity_type: &str,
        entity_id: &str,
        parents: Vec<EntityRef>,
        attributes_json: &str,
    ) -> Result<StoredEntity, AppError> {
        if entity_type.trim().is_empty() || entity_id.trim().is_empty() {
            return Err(AppError::invalid(
                "entity_type and entity_id cannot be empty",
            ));
        }

        let record = StoredEntity {
            space_id: space_id.to_string(),
            entity_type: entity_type.to_string(),
            entity_id: entity_id.to_string(),
            parents,
            attributes_json: normalize_attrs(attributes_json),
            updated_at: now_timestamp(),
        };
        self.put(
            record_id(ENTITIES, &[space_id, entity_type, entity_id]),
            record,
        )
        .await
    }

    pub async fn get_entity(
        &self,
        space_id: &str,
        entity_type: &str,
        entity_id: &str,
    ) -> Result<StoredEntity, AppError> {
        let entity: Option<StoredEntity> = self
            .db
            .select(record_id(ENTITIES, &[space_id, entity_type, entity_id]))
            .await?;
        entity.ok_or_else(|| {
            AppError::not_found(format!(
                "Entity '{entity_type}::\"{entity_id}\"' not found in space '{space_id}'"
            ))
        })
    }

    /// Lists entities of a space, optionally restricted to a single entity type
    /// (a blank filter is treated as no filter).
    pub async fn list_entities(
        &self,
        space_id: &str,
        entity_type_filter: Option<&str>,
    ) -> Result<Vec<StoredEntity>, AppError> {
        match entity_type_filter.map(str::trim).filter(|t| !t.is_empty()) {
            None => {
                self.select_in_space(
                    "SELECT * FROM entities WHERE space_id = $space_id \
                     ORDER BY entity_type, entity_id",
                    space_id,
                )
                .await
            }
            Some(entity_type) => {
                let rows: Vec<StoredEntity> = self
                    .db
                    .query(
                        "SELECT * FROM entities \
                         WHERE space_id = $space_id AND entity_type = $entity_type \
                         ORDER BY entity_id",
                    )
                    .bind(("space_id", space_id.to_owned()))
                    .bind(("entity_type", entity_type.to_owned()))
                    .await?
                    .check()?
                    .take(0)?;
                Ok(rows)
            }
        }
    }

    pub async fn delete_entity(
        &self,
        space_id: &str,
        entity_type: &str,
        entity_id: &str,
    ) -> Result<bool, AppError> {
        self.remove::<StoredEntity>(record_id(ENTITIES, &[space_id, entity_type, entity_id]))
            .await
    }
}
