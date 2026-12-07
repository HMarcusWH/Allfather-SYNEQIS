use crate::*;
use super::authority::refused;

impl ApiEA856A610F67 for ProducerV1 {
    fn validate_fixture_prompt(selected: &Selection, approved: &Selection, request: &Request, at: &Timestamp) -> Outcome<Decision> {
        if selected.withdrawn || approved.withdrawn || selected.expires_at.is_expired_at(at)
            || approved.expires_at.is_expired_at(at) || !selected.identity.same_identity(&approved.identity)
            || !selected.grant.same_identity(&approved.grant) || selected.digest.sha256 != approved.digest.sha256
            || !request.grant.as_ref().is_some_and(|grant| grant.same_identity(&approved.grant))
        {
            return refused("EXECUTION_PROMPT_BINDING_INELIGIBLE");
        }
        Ok(Decision::Allow)
    }
}
