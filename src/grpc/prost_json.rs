use prost_types::value::Kind;
use serde_json::Value;

// ============================================================================
// Prost Struct <-> JSON Converters
// ============================================================================

pub fn prost_struct_to_json(s: &prost_types::Struct) -> Value {
    Value::Object(
        s.fields
            .iter()
            .map(|(k, v)| (k.clone(), prost_value_to_json(v)))
            .collect(),
    )
}

pub fn prost_value_to_json(v: &prost_types::Value) -> Value {
    match &v.kind {
        Some(Kind::NullValue(_)) | None => Value::Null,
        // Non-finite numbers (NaN / ±inf) are not representable in JSON.
        Some(Kind::NumberValue(n)) => {
            serde_json::Number::from_f64(*n).map_or(Value::Null, Value::Number)
        }
        Some(Kind::StringValue(s)) => Value::String(s.clone()),
        Some(Kind::BoolValue(b)) => Value::Bool(*b),
        Some(Kind::StructValue(s)) => prost_struct_to_json(s),
        Some(Kind::ListValue(l)) => {
            Value::Array(l.values.iter().map(prost_value_to_json).collect())
        }
    }
}

/// Converts a JSON value into a protobuf `Struct`. Non-object values yield an empty struct.
pub fn json_to_prost_struct(val: &Value) -> prost_types::Struct {
    let fields = match val {
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| (k.clone(), json_to_prost_value(v)))
            .collect(),
        _ => std::collections::BTreeMap::new(),
    };
    prost_types::Struct { fields }
}

pub fn json_to_prost_value(val: &Value) -> prost_types::Value {
    let kind = match val {
        Value::Null => Kind::NullValue(0),
        Value::Bool(b) => Kind::BoolValue(*b),
        Value::Number(n) => Kind::NumberValue(n.as_f64().unwrap_or(0.0)),
        Value::String(s) => Kind::StringValue(s.clone()),
        Value::Array(arr) => Kind::ListValue(prost_types::ListValue {
            values: arr.iter().map(json_to_prost_value).collect(),
        }),
        Value::Object(_) => Kind::StructValue(json_to_prost_struct(val)),
    };
    prost_types::Value { kind: Some(kind) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_and_prost_struct_round_trip() {
        let original = json!({
            "s": "x", "b": true, "n": 1.5, "null": null,
            "list": [1.0, "two"], "nested": {"k": "v"}
        });
        assert_eq!(
            prost_struct_to_json(&json_to_prost_struct(&original)),
            original
        );
    }
}
