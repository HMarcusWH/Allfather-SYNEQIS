//! Current scoped operator checks for reading exact retained proposal and evidence bytes.
use super::{LocalAuthority, SessionSecret};
use syneqis_kernel::{NativeRef, ProductScope, ProposalId, RawDigest};
use syneqis_proposals::inspect::{read, Target};
pub use syneqis_proposals::inspect::{Inspection, ReadOutcome};
use syneqis_wire::Outcome;

impl LocalAuthority {
    pub fn inspect_proposal(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        proposal: &ProposalId,
        pin: &RawDigest,
    ) -> Outcome<Inspection> {
        self.inspect_decision(secret, scope, Target::Proposal(proposal), pin)
    }
    pub fn inspect_evidence(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        reference: &NativeRef,
        pin: &RawDigest,
    ) -> Outcome<Inspection> {
        self.inspect_decision(secret, scope, Target::Evidence(reference), pin)
    }
    fn inspect_decision(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        target: Target<'_>,
        pin: &RawDigest,
    ) -> Outcome<Inspection> {
        self.with_evaluation(secret, scope, target.permission(), |db, evaluation| {
            let refusal = (!evaluation.may_request()).then_some(evaluation.reason.as_str());
            read(db, scope, evaluation.position, target, pin, refusal)
        })
    }
}
