use std::collections::HashMap;
use std::str::FromStr;

use cedar_policy::{Context, EntityId, EntityTypeName, EntityUid, RestrictedExpression};
use serde_json::Value;

use crate::error::AppError;
use crate::models::EntityRef;

impl EntityRef {
    /// Parses this reference into a Cedar `EntityUid`.
    pub fn to_uid(&self) -> Result<EntityUid, AppError> {
        parse_entity_uid(&self.entity_type, &self.entity_id)
    }
}

/// Parses an `EntityUid` from `entity_type` (e.g. `"User"`, `"App::Document"`)
/// and `entity_id` (e.g. `"alice"`).
pub fn parse_entity_uid(entity_type: &str, entity_id: &str) -> Result<EntityUid, AppError> {
    if entity_type.trim().is_empty() {
        return Err(AppError::invalid("entity_type cannot be empty"));
    }
    let type_name = EntityTypeName::from_str(entity_type.trim()).map_err(|e| {
        AppError::invalid(format!("Invalid Cedar entity type '{entity_type}': {e}"))
    })?;
    let id = EntityId::from_str(entity_id)
        .map_err(|e| AppError::invalid(format!("Invalid Cedar entity id '{entity_id}': {e}")))?;
    Ok(EntityUid::from_type_name_and_id(type_name, id))
}

/// Converts a `serde_json::Value` into a Cedar `RestrictedExpression`.
///
/// Supported JSON representations:
/// - `bool` -> `RestrictedExpression::new_bool`
/// - `i64` -> `RestrictedExpression::new_long`
/// - `string` -> `RestrictedExpression::new_string`
/// - `array` -> `RestrictedExpression::new_set`
/// - `{"__entity": {"type": "User", "id": "alice"}}` -> `RestrictedExpression::new_entity_uid`
/// - `{"__ip": "10.0.0.1"}` -> `RestrictedExpression::new_ip`
/// - `{"__decimal": "12.34"}` -> `RestrictedExpression::new_decimal`
/// - `{"__datetime": "2026-01-01T00:00:00Z"}` -> `RestrictedExpression::new_datetime`
/// - general JSON `object` -> `RestrictedExpression::new_record`
pub fn json_value_to_restricted_expr(value: &Value) -> Result<RestrictedExpression, AppError> {
    match value {
        Value::Bool(b) => Ok(RestrictedExpression::new_bool(*b)),
        Value::Number(n) => n.as_i64().map(RestrictedExpression::new_long).ok_or_else(|| {
            AppError::invalid(format!(
                "Cedar integer attributes require 64-bit signed integers; got '{n}' (use {{\"__decimal\": \"{n}\"}} for decimals)"
            ))
        }),
        Value::String(s) => Ok(RestrictedExpression::new_string(s.clone())),
        Value::Array(items) => items
            .iter()
            .map(json_value_to_restricted_expr)
            .collect::<Result<Vec<_>, _>>()
            .map(RestrictedExpression::new_set),
        Value::Object(map) => {
            if let Some(expr) = extension_value_to_restricted_expr(map)? {
                return Ok(expr);
            }
            let fields = map
                .iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| Ok((k.clone(), json_value_to_restricted_expr(v)?)))
                .collect::<Result<Vec<_>, AppError>>()?;
            RestrictedExpression::new_record(fields)
                .map_err(|e| AppError::invalid(format!("Failed to construct Cedar record: {e}")))
        }
        Value::Null => Err(AppError::invalid(
            "Cedar attributes cannot be top-level null",
        )),
    }
}

/// Recognizes the single-key escape objects (`__entity`, `__ip`, `__decimal`,
/// `__datetime`). Returns `Ok(None)` for ordinary records.
fn extension_value_to_restricted_expr(
    map: &serde_json::Map<String, Value>,
) -> Result<Option<RestrictedExpression>, AppError> {
    let mut entries = map.iter();
    let (Some((key, value)), None) = (entries.next(), entries.next()) else {
        return Ok(None);
    };
    let expr = match (key.as_str(), value) {
        ("__entity", Value::Object(entity_obj)) => {
            match (entity_obj.get("type"), entity_obj.get("id")) {
                (Some(Value::String(t)), Some(Value::String(id))) => {
                    RestrictedExpression::new_entity_uid(parse_entity_uid(t, id)?)
                }
                _ => return Ok(None),
            }
        }
        ("__ip", Value::String(s)) => RestrictedExpression::new_ip(s),
        ("__decimal", Value::String(s)) => RestrictedExpression::new_decimal(s),
        ("__datetime", Value::String(s)) => RestrictedExpression::new_datetime(s),
        _ => return Ok(None),
    };
    Ok(Some(expr))
}

/// Parses a JSON object string into a map of Cedar `RestrictedExpression`s.
pub fn parse_attributes_json(
    attributes_json: &str,
) -> Result<HashMap<String, RestrictedExpression>, AppError> {
    let trimmed = attributes_json.trim();
    if trimmed.is_empty() {
        return Ok(HashMap::new());
    }

    let parsed: Value = serde_json::from_str(trimmed)
        .map_err(|e| AppError::invalid(format!("Invalid JSON in attributes/context: {e}")))?;

    let Value::Object(map) = parsed else {
        return Err(AppError::invalid(
            "Attributes and context JSON must be a JSON object",
        ));
    };

    map.into_iter()
        .filter(|(_, v)| !v.is_null())
        .map(|(k, v)| Ok((k, json_value_to_restricted_expr(&v)?)))
        .collect()
}

/// Builds a Cedar `Context` from an optional JSON object string.
pub fn build_context(context_json: &str) -> Result<Context, AppError> {
    let attrs = parse_attributes_json(context_json)?;
    if attrs.is_empty() {
        return Ok(Context::empty());
    }
    Context::from_pairs(attrs).map_err(|e| AppError::invalid(format!("Invalid Cedar context: {e}")))
}
