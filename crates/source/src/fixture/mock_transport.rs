use crate::error::fault;
use crate::owned_records::limits;
use crate::*;

pub(crate) fn copy_dispatch(dispatch: &ScopedNativeId) -> Outcome<ScopedNativeId> {
    Ok(ScopedNativeId { source_system: Id::try_from_text(dispatch.source_system.as_str())?,
        tenant: Id::try_from_text(dispatch.tenant.as_str())?,
        workspace: dispatch.workspace.as_ref().map(|value| Id::try_from_text(value.as_str())).transpose()?,
        native_id: Id::try_from_text(dispatch.native_id.as_str())?,
    })
}

impl Api6A8D63B22B10 for ProducerV1 {
    fn observe_mock(store: &mut dyn SourceStore, claim: &Claim, spent: &Reservation, observer: &Id) -> Outcome<MockObservation> {
        if claim.dispatch.source_system.as_str() != spent.dispatch.source_system.as_str()
            || claim.dispatch.tenant.as_str() != spent.dispatch.tenant.as_str()
            || claim.dispatch.workspace.as_ref().map(Id::as_str) != spent.dispatch.workspace.as_ref().map(Id::as_str)
            || claim.dispatch.native_id.as_str() != spent.dispatch.native_id.as_str() || spent.units != 1
            || spent.position <= claim.position
        {
            return Err(fault(FaultCode::Identity));
        }
        store.invoke_local_mock(&claim.dispatch, &spent.attempt, &claim.digest)?;
        Ok(MockObservation { attempt: NativeRef::try_from_wire(spent.attempt.canonical_wire_bytes(), &limits())?,
            dispatch: copy_dispatch(&claim.dispatch)?, observer: Id::try_from_text(observer.as_str())?, count: 1 })
    }
}
