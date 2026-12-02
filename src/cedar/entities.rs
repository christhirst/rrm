use std::collections::{HashMap, HashSet};

use cedar_policy::{Entities, Entity, EntityUid, RestrictedExpression};

use crate::error::AppError;
use crate::models::{EntityRef, StoredEntity, StoredUser};

use super::expr::{parse_attributes_json, parse_entity_uid};

/// Accumulates Cedar entities keyed by uid and remembers every referenced parent
/// so that missing parents can be materialized as attribute-less entities.
#[derive(Debug, Clone, Default)]
pub(super) struct EntityGraph {
    pub(super) entities: HashMap<EntityUid, Entity>,
    pub(super) referenced_parents: HashSet<EntityUid>,
}

impl EntityGraph {
    fn insert(&mut self, entity: Entity) {
        self.entities.insert(entity.uid(), entity);
    }

    pub(super) fn add_stored(&mut self, item: &StoredEntity) -> Result<(), AppError> {
        let uid = parse_entity_uid(&item.entity_type, &item.entity_id)?;
        let attrs = parse_attributes_json(&item.attributes_json)?;
        let parents = item
            .parents
            .iter()
            .map(EntityRef::to_uid)
            .collect::<Result<HashSet<_>, _>>()?;
        self.referenced_parents.extend(parents.iter().cloned());

        let entity = Entity::new(uid.clone(), attrs, parents).map_err(|e| {
            AppError::CedarPolicy(format!("Failed to construct entity '{uid}': {e}"))
        })?;
        self.insert(entity);
        Ok(())
    }

    /// Projects a `StoredUser` into a `User::"<user_id>"` entity whose parents are
    /// its `Role::"…"` and `Group::"…"` memberships.
    pub(super) fn add_user(&mut self, user: &StoredUser) -> Result<(), AppError> {
        let uid = parse_entity_uid("User", &user.user_id)?;
        let mut attrs = parse_attributes_json(&user.attributes_json)?;
        if !user.email.is_empty() {
            attrs
                .entry("email".to_string())
                .or_insert_with(|| RestrictedExpression::new_string(user.email.clone()));
        }
        for (name, values) in [("roles", &user.roles), ("groups", &user.groups)] {
            attrs.entry(name.to_string()).or_insert_with(|| {
                RestrictedExpression::new_set(
                    values.iter().cloned().map(RestrictedExpression::new_string),
                )
            });
        }

        let memberships = [("Role", &user.roles), ("Group", &user.groups)];
        let parents = memberships
            .iter()
            .flat_map(|(ty, ids)| ids.iter().map(move |id| (*ty, id)))
            .filter(|(_, id)| !id.trim().is_empty())
            .map(|(ty, id)| parse_entity_uid(ty, id))
            .collect::<Result<HashSet<_>, _>>()?;
        self.referenced_parents.extend(parents.iter().cloned());

        let entity = Entity::new(uid.clone(), attrs, parents).map_err(|e| {
            AppError::CedarPolicy(format!("Failed to construct user entity '{uid}': {e}"))
        })?;
        self.insert(entity);
        Ok(())
    }

    pub(super) fn into_entities(mut self) -> Result<Entities, AppError> {
        // Ensure any parent EntityUid referenced by a User or Entity exists in the graph
        for parent_uid in self.referenced_parents {
            self.entities
                .entry(parent_uid.clone())
                .or_insert_with(|| Entity::with_uid(parent_uid));
        }
        Entities::from_entities(self.entities.into_values(), None)
            .map_err(|e| AppError::CedarPolicy(format!("Failed to build Cedar entity graph: {e}")))
    }
}

/// Combines `SurrealDB` `StoredUser` records, `StoredEntity` records, and transient
/// request-time entities into a Cedar `Entities` graph.
///
/// Precedence on uid conflicts: users > additional entities > stored entities.
pub fn build_entities(
    users: &[StoredUser],
    stored_entities: &[StoredEntity],
    additional_entities: &[StoredEntity],
) -> Result<Entities, AppError> {
    let mut graph = EntityGraph::default();
    for item in stored_entities.iter().chain(additional_entities) {
        graph.add_stored(item)?;
    }
    for user in users {
        graph.add_user(user)?;
    }
    graph.into_entities()
}
