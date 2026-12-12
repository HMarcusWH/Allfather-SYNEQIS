use crate::scope::same_scope;
use crate::*;

pub(crate) fn refused(code: &str) -> Outcome<Decision> {
    Ok(Decision::Refuse(Id::try_from_text(code)?))
}

impl ApiB15199B5D72E for ProducerV1 {
    fn check_owner_decision(owner: &OwnerDecision, grant: &Grant) -> Outcome<Decision> {
        let exact = ScopeEligibility { tenant_wide_kinds: Vec::new() };
        if ProducerV1::validate_scoped_ref(&grant.scope, &grant.identity, RecordKind::GrantDefinition, &exact).is_err()
            || ProducerV1::validate_scoped_ref(&grant.scope, &owner.identity, RecordKind::OwnerDecision, &exact).is_err()
            || !same_scope(&owner.scope, &grant.scope) || owner.purpose.as_str() != grant.purpose.as_str()
            || owner.definition.sha256 != grant.definition.sha256
            || std::mem::discriminant(&owner.definition.profile) != std::mem::discriminant(&grant.definition.profile)
            || !matches!(owner.decision, OwnerDecisionKind::Approve)
        {
            return refused("EXECUTION_OWNER_DECISION_INELIGIBLE");
        }
        Ok(Decision::Allow)
    }
}
