use cedar_policy::{Policy, PolicyId, PolicySet};

use crate::error::AppError;
use crate::models::StoredPolicy;

/// Validates and parses a single Cedar policy with a given `policy_id`.
pub fn validate_and_parse_policy(policy_id: &str, cedar_text: &str) -> Result<Policy, AppError> {
    if policy_id.trim().is_empty() {
        return Err(AppError::invalid("policy_id cannot be empty"));
    }
    if cedar_text.trim().is_empty() {
        return Err(AppError::invalid("cedar_text cannot be empty"));
    }
    Policy::parse(Some(PolicyId::new(policy_id)), cedar_text)
        .map_err(|e| AppError::CedarPolicy(format!("Invalid Cedar policy '{policy_id}': {e}")))
}

/// Builds a `PolicySet` from the stored policies of a space.
pub fn build_policy_set(policies: &[StoredPolicy]) -> Result<PolicySet, AppError> {
    let mut policy_set = PolicySet::new();
    for stored in policies {
        let policy = validate_and_parse_policy(&stored.policy_id, &stored.cedar_text)?;
        policy_set.add(policy).map_err(|e| {
            AppError::CedarPolicy(format!(
                "Failed to add policy '{}' to PolicySet: {e}",
                stored.policy_id
            ))
        })?;
    }
    Ok(policy_set)
}
