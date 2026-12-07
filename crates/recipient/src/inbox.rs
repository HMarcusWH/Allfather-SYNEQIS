use crate::error::fault;
use crate::receipt_binding::{field, hexadecimal, limits, read, receipt_state, ref_set, same_digest, same_optional, verify_coverage};
use crate::{Api16E0A1C8ADD9, Api79AE0833C1C6, Intent, Prerequisites, RecipientStore, RecipientTx, RecipientV1};
use syneqis_wire::*;

pub(crate) fn same_intent(left: &Intent, right: &Intent) -> bool {
    left.id.as_str() == right.id.as_str() && left.key.same_identity(&right.key)
        && same_digest(&left.envelope_digest, &right.envelope_digest)
        && same_digest(&left.receipt_digest, &right.receipt_digest)
        && same_digest(&left.inputs.bundle, &right.inputs.bundle)
        && same_digest(&left.inputs.expected, &right.inputs.expected)
        && same_digest(&left.inputs.policy, &right.inputs.policy)
        && same_optional(left.inputs.trust.as_ref(), right.inputs.trust.as_ref())
        && left.inputs.verifier.as_str() == right.inputs.verifier.as_str()
        && left.inputs.at.as_str() == right.inputs.at.as_str()
        && std::mem::discriminant(&left.state) == std::mem::discriminant(&right.state)
}

pub(crate) fn transact<T>(store: &mut dyn RecipientStore, operation: impl FnOnce(&mut dyn RecipientTx) -> Outcome<T>) -> Outcome<T> {
    let mut tx = store.begin()?;
    match operation(tx.as_mut()) {
        Ok(value) => { tx.commit()?; Ok(value) }
        Err(error) => { let _ = tx.rollback(); Err(error) }
    }
}

impl Api16E0A1C8ADD9 for RecipientV1 {
    fn intake(
        store: &mut dyn RecipientStore, subject: &NativeRef, package: &FrozenPackage,
        receipt: &Receipt, prerequisites: &Prerequisites,
    ) -> Outcome<SameKey<Intent>> {
        let inputs = Self::bind_receipt(package, receipt, prerequisites)?;
        let value = read(receipt)?;
        let present = ref_set(field(field(&value, "coverage")?, "present")?)?;
        let mut matching = package.members().iter().filter(|member| member.identity().same_identity(subject));
        let member = matching.next().ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        if !present.contains(subject.canonical_wire_bytes()) {
            return Err(fault(FaultCode::MissingPrerequisite));
        }
        if matching.next().is_some() {
            return Err(fault(FaultCode::Identity));
        }
        verify_coverage(package, &value)?;
        let subject_digest = WireV1::digest_checked_wire(subject);
        let intent = Intent {
            id: Id::try_from_text(&format!("intent-{}", hexadecimal(&subject_digest.sha256)))?,
            key: NativeRef::try_from_wire(subject.canonical_wire_bytes(), &limits())?,
            envelope_digest: WireV1::digest_checked_wire(member.envelope()),
            receipt_digest: WireV1::digest_checked_wire(receipt), inputs,
            state: receipt_state(&value)?,
        };
        transact(store, |tx| tx.append_intent(&intent))
    }
}
