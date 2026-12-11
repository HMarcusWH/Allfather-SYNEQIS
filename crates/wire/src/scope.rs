use std::mem::discriminant;

use crate::{Api3E1FD070AF9A, RecordKind, Scope, ScopeEligibility, WireV1};

impl Api3E1FD070AF9A for WireV1 {
    fn compatible(left: &Scope, right: &Scope, kind: RecordKind, eligibility: &ScopeEligibility) -> bool {
        if left.source_system.as_str() != right.source_system.as_str()
            || left.tenant.as_str() != right.tenant.as_str()
        {
            return false;
        }
        match &right.workspace {
            Some(workspace) => left
                .workspace
                .as_ref()
                .is_some_and(|requested| requested.as_str() == workspace.as_str()),
            None => eligibility
                .tenant_wide_kinds
                .iter()
                .any(|eligible| discriminant(eligible) == discriminant(&kind)),
        }
    }
}
