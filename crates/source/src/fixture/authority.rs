use crate::scope::same_scope;
use crate::*;

pub(crate) fn refused(code: &str) -> Outcome<Decision> {
    Ok(Decision::Refuse(Id::try_from_text(code)?))
}

impl ApiB15199B5D72E for ProducerV1 {
    fn check_owner_decision(owner: &OwnerDecision, grant: &Grant) -> Outcome<Decision> {
        if !same_scope(&owner.scope, &grant.scope) || owner.purpose.as_str() != grant.purpose.as_str()
            || owner.definition.sha256 != grant.definition.sha256
            || std::mem::discriminant(&owner.definition.profile) != std::mem::discriminant(&grant.definition.profile)
            || !matches!(owner.decision, OwnerDecisionKind::Approve)
        {
            return refused("EXECUTION_OWNER_DECISION_INELIGIBLE");
        }
        Ok(Decision::Allow)
    }
}
