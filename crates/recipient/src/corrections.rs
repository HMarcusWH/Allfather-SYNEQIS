use crate::error::fault;
use crate::inbox::transact;
use crate::receipt_binding::{as_text, digest_from, field, optional_text, read, same_digest};
use crate::review::{authorize, checked_copy};
use crate::{ApiCC5415D2F39C, RecipientStore, RecipientTx, RecipientV1, ReviewActor};
use syneqis_wire::*;

fn require_prior(tx: &mut dyn RecipientTx, actor: &ReviewActor, id: &Id, prior: &Review) -> Outcome<()> {
    let stored = tx.find_bound_review(&actor.basis, id)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
    if stored.canonical_wire_bytes() != prior.canonical_wire_bytes() {
        return Err(fault(FaultCode::Identity));
    }
    Ok(())
}

fn same_event(left: &VersionEvent, right: &VersionEvent) -> bool {
    left.identity.same_identity(&right.identity) && left.basis.same_identity(&right.basis)
        && left.sequence == right.sequence
        && std::mem::discriminant(&left.status) == std::mem::discriminant(&right.status)
}

impl ApiCC5415D2F39C for RecipientV1 {
    fn append_correction(store: &mut dyn RecipientStore, actor: &ReviewActor, prior: &Review, successor: &Review) -> Outcome<Review> {
        store.require_review_profile()?;
        let prior_value = read(prior)?;
        let next = read(successor)?;
        let prior_id = Id::try_from_text(as_text(field(&prior_value, "review_id")?)?)?;
        authorize(actor, &actor.basis, as_text(field(&next, "reviewer_id")?)?)?;
        transact(store, |tx| {
            require_prior(tx, actor, &prior_id, prior)?;
            if let Some(existing) = tx.find_successor(&actor.basis, &prior_id)? {
                return if existing.canonical_wire_bytes() == successor.canonical_wire_bytes() {
                    Ok(existing)
                } else {
                    Err(fault(FaultCode::Conflict))
                };
            }
            if tx.find_withdrawal(&actor.basis, &prior_id)?.is_some()
                || optional_text(field(&next, "predecessor")?)? != Some(prior_id.as_str())
                || as_text(field(&next, "review_id")?)? == prior_id.as_str()
                || as_text(field(&next, "review_time")?)? <= as_text(field(&prior_value, "review_time")?)?
            {
                return Err(fault(FaultCode::InvalidTransition));
            }
            if as_text(field(&next, "binding_id")?)? != as_text(field(&prior_value, "binding_id")?)?
                || !same_digest(&digest_from(field(&next, "receipt_digest")?)?, &digest_from(field(&prior_value, "receipt_digest")?)?)
                || !matches!(field(&next, "native_assessment_id")?, Value::Null)
            {
                return Err(fault(FaultCode::Identity));
            }
            tx.append_bound_disposition(&actor.basis, successor)?;
            checked_copy(successor)
        })
    }

    fn withdraw_reliance(store: &mut dyn RecipientStore, actor: &ReviewActor, prior: &Review, event: &VersionEvent) -> Outcome<()> {
        store.require_review_profile()?;
        let prior_value = read(prior)?;
        let prior_id = Id::try_from_text(as_text(field(&prior_value, "review_id")?)?)?;
        authorize(actor, &event.identity, as_text(field(&prior_value, "reviewer_id")?)?)?;
        if !event.basis.same_identity(&actor.basis) {
            return Err(fault(FaultCode::Scope));
        }
        transact(store, |tx| {
            require_prior(tx, actor, &prior_id, prior)?;
            if let Some(existing) = tx.find_withdrawal(&actor.basis, &prior_id)? {
                return if same_event(&existing, event) { Ok(()) } else { Err(fault(FaultCode::Conflict)) };
            }
            if tx.find_successor(&actor.basis, &prior_id)?.is_some()
                || !matches!(event.status, Reliance::Withdrawn) || event.sequence != 1
            {
                return Err(fault(FaultCode::InvalidTransition));
            }
            match tx.append_withdrawal(&actor.basis, &prior_id, event)? {
                SameKey::Created(()) | SameKey::Existing(()) => Ok(()),
                SameKey::Conflict => Err(fault(FaultCode::Conflict)),
            }
        })
    }
}
