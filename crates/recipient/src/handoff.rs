use crate::error::fault;
use crate::inbox::{same_intent, transact};
use crate::receipt_binding::{as_text, digest_from, field, limits, optional_text, read, same_digest};
use crate::{Api01143DAF75B1, HandoffPacket, IntakeState, Intent, Reconciliation, RecipientStore, RecipientTx, RecipientV1};
use syneqis_wire::*;

fn find(tx: &mut dyn RecipientTx, intent: &Intent) -> Outcome<Intent> {
    let stored = tx.find_intent(&intent.key)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
    if !same_intent(intent, &stored) {
        return Err(fault(FaultCode::Identity));
    }
    Ok(stored)
}

fn check_ack(intent: &Intent, ack: &Ack) -> Outcome<()> {
    let value = read(ack)?;
    if as_text(field(&value, "intake_key")?)? != intent.id.as_str()
        || !same_digest(&digest_from(field(&value, "bundle_digest")?)?, &intent.inputs.bundle)
        || !same_digest(&digest_from(field(&value, "receipt_digest")?)?, &intent.receipt_digest)
        || as_text(field(&value, "state")?)? != "ACKNOWLEDGED"
        || optional_text(field(&value, "native_record_id")?)?.is_none_or(str::is_empty)
        || as_text(field(&value, "observed_time")?)? < intent.inputs.at.as_str()
    {
        return Err(fault(FaultCode::Identity));
    }
    if !matches!(intent.state, IntakeState::Received) {
        return Err(fault(FaultCode::MissingPrerequisite));
    }
    Ok(())
}

fn record(tx: &mut dyn RecipientTx, stored: &Intent, ack: &Ack) -> Outcome<Ack> {
    check_ack(stored, ack)?;
    if let Some(previous) = tx.find_ack(stored)? {
        if previous.canonical_wire_bytes() == ack.canonical_wire_bytes() {
            return Ok(previous);
        }
        return Err(fault(FaultCode::Conflict));
    }
    tx.append_ack(stored, ack)
}

impl Api01143DAF75B1 for RecipientV1 {
    fn prepare(intent: &Intent, attachment: &RelativeMemberPath) -> Outcome<HandoffPacket> {
        if !matches!(intent.receipt_digest.profile, DigestProfile::Wire) {
            return Err(fault(FaultCode::Identity));
        }
        Ok(HandoffPacket {
            key: NativeRef::try_from_wire(intent.key.canonical_wire_bytes(), &limits())?,
            receipt: Digest { profile: DigestProfile::Wire, sha256: intent.receipt_digest.sha256 },
            local_reference: RelativeMemberPath::try_from_text(attachment.as_str())?,
        })
    }

    fn record_ack(store: &mut dyn RecipientStore, intent: &Intent, ack: &Ack) -> Outcome<Ack> {
        transact(store, |tx| { let stored = find(tx, intent)?; record(tx, &stored, ack) })
    }

    fn reconcile(store: &mut dyn RecipientStore, intent: &Intent, observation: &Reconciliation) -> Outcome<IntakeState> {
        transact(store, |tx| {
            let stored = find(tx, intent)?;
            if let Reconciliation::Confirmed(ack) = observation {
                record(tx, &stored, ack)?;
                return Ok(IntakeState::Acknowledged);
            }
            if let Some(ack) = tx.find_ack(&stored)? {
                check_ack(&stored, &ack)?;
                Ok(IntakeState::Acknowledged)
            } else {
                Ok(IntakeState::Pending)
            }
        })
    }
}
