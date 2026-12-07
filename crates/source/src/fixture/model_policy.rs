use crate::*;
use super::authority::refused;

impl Api4F39A6AEF0BF for ProducerV1 {
    fn validate_fixture_model(policy: &Selection, request: &Request, at: &Timestamp) -> Outcome<Decision> {
        if policy.withdrawn || policy.expires_at.is_expired_at(at)
            || policy.digest.sha256 != request.configuration.sha256
            || !request.grant.as_ref().is_some_and(|grant| grant.same_identity(&policy.grant))
        {
            return refused("EXECUTION_MODEL_POLICY_INELIGIBLE");
        }
        Ok(Decision::Allow)
    }
}
