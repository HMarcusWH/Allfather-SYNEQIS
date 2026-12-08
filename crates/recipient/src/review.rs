use std::collections::BTreeSet;

use crate::error::fault;
use crate::inbox::transact;
use crate::mapping::status_name;
use crate::receipt_binding::{as_text, digest_from, field, limits, optional_text, read, same_digest};
use crate::{Api05BE1D8E7184, Api5CE92036E095, ApiEEC0991EE138, HandoffPacket, PredicateDraft, RecipientStore, RecipientV1, ReviewActor, ReviewDraft};
use syneqis_wire::*;

pub(crate) fn authorize(actor: &ReviewActor, subject: &NativeRef, reviewer: &str) -> Outcome<()> {
    let subject_value = read(subject)?;
    if actor.reviewer.as_str() != "reviewer-local" || reviewer != actor.reviewer.as_str()
        || !actor.basis.same_identity(subject)
        || actor.scope.source_system.as_str() != as_text(field(&subject_value, "source_system")?)?
        || actor.scope.tenant.as_str() != as_text(field(&subject_value, "tenant")?)?
        || actor.scope.workspace.as_ref().map(Id::as_str) != optional_text(field(&subject_value, "workspace")?)?
        || actor.scope.audience.as_ref().map(Id::as_str) != Some("review-lab")
    {
        return Err(fault(FaultCode::Scope));
    }
    Ok(())
}

pub(crate) fn checked_copy(review: &Review) -> Outcome<Review> {
    Review::try_from_wire(review.canonical_wire_bytes(), &limits())
}

impl Api05BE1D8E7184 for RecipientV1 {
    fn prepare_local_review(packet: &HandoffPacket, bindings: &[Binding], receipt: &Receipt, at: &Timestamp) -> Outcome<ReviewDraft> {
        let digest = WireV1::digest_checked_wire(receipt);
        if !same_digest(&packet.receipt, &digest) {
            return Err(fault(FaultCode::Identity));
        }
        let receipt_value = read(receipt)?;
        let present = crate::receipt_binding::ref_set(field(field(&receipt_value, "coverage")?, "present")?)?;
        if !present.contains(packet.key.canonical_wire_bytes()) {
            return Err(fault(FaultCode::Scope));
        }
        let mut seen = BTreeSet::new();
        let mut findings = Vec::with_capacity(bindings.len());
        for binding in bindings {
            let draft = Self::evaluate_binding(binding, &packet.key, receipt, at)?;
            if !seen.insert(draft.binding.as_str().to_owned()) {
                return Err(fault(FaultCode::Duplicate));
            }
            findings.push(draft);
        }
        Ok(ReviewDraft {
            packet: HandoffPacket {
                key: NativeRef::try_from_wire(packet.key.canonical_wire_bytes(), &limits())?,
                receipt: digest,
                local_reference: RelativeMemberPath::try_from_text(packet.local_reference.as_str())?,
            },
            findings,
        })
    }
}

impl ApiEEC0991EE138 for RecipientV1 {
    fn append_disposition(store: &mut dyn RecipientStore, actor: &ReviewActor, draft: &PredicateDraft, review: &Review) -> Outcome<Review> {
        store.require_review_profile()?;
        let value = read(review)?;
        authorize(actor, &draft.subject, as_text(field(&value, "reviewer_id")?)?)?;
        if as_text(field(&value, "binding_id")?)? != draft.binding.as_str()
            || !same_digest(&digest_from(field(&value, "receipt_digest")?)?, &draft.receipt)
            || as_text(field(&value, "evidence_status")?)? != status_name(&draft.status)
            || !matches!(field(&value, "native_assessment_id")?, Value::Null)
        {
            return Err(fault(FaultCode::Identity));
        }
        if !matches!(field(&value, "predecessor")?, Value::Null) {
            return Err(fault(FaultCode::InvalidTransition));
        }
        transact(store, |tx| {
            let original = tx.find_intent(&draft.subject)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
            if !original.key.same_identity(&draft.subject) || !same_digest(&original.receipt_digest, &draft.receipt) {
                return Err(fault(FaultCode::Identity));
            }
            tx.append_bound_disposition(&draft.subject, review)?;
            checked_copy(review)
        })
    }
}
