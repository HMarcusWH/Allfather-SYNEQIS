use crate::error::fault;
use crate::owned_records::{field, from_native, hex, limits, object, string, text, to_native};
use crate::scope::{parse, reference};
use crate::*;

pub(crate) fn copy_dispatch(dispatch: &ScopedNativeId) -> Outcome<ScopedNativeId> {
    Ok(ScopedNativeId { source_system: Id::try_from_text(dispatch.source_system.as_str())?,
        tenant: Id::try_from_text(dispatch.tenant.as_str())?,
        workspace: dispatch.workspace.as_ref().map(|value| Id::try_from_text(value.as_str())).transpose()?,
        native_id: Id::try_from_text(dispatch.native_id.as_str())?,
    })
}

pub(crate) fn same_dispatch(a: &ScopedNativeId, b: &ScopedNativeId) -> bool {
    a.source_system.as_str() == b.source_system.as_str()
        && a.tenant.as_str() == b.tenant.as_str()
        && a.workspace.as_ref().map(Id::as_str) == b.workspace.as_ref().map(Id::as_str)
        && a.native_id.as_str() == b.native_id.as_str()
}

pub(crate) fn same_claim(a: &Claim, b: &Claim) -> bool {
    a.identity.same_identity(&b.identity) && a.request.same_identity(&b.request)
        && same_dispatch(&a.dispatch, &b.dispatch) && a.position == b.position
        && matches!(a.digest.profile, DigestProfile::NativeCanonical)
        && matches!(b.digest.profile, DigestProfile::NativeCanonical) && a.digest.sha256 == b.digest.sha256
}

pub(crate) fn same_reservation(a: &Reservation, b: &Reservation) -> bool {
    a.attempt.same_identity(&b.attempt) && a.grant.same_identity(&b.grant)
        && same_dispatch(&a.dispatch, &b.dispatch) && a.position == b.position && a.units == b.units
}

impl Api6A8D63B22B10 for ProducerV1 {
    fn observe_mock(store: &mut dyn SourceStore, claim: &Claim, spent: &Reservation, observer: &Id) -> Outcome<MockObservation> {
        let key = copy_dispatch(&claim.dispatch)?;
        let scope = Scope { source_system: key.source_system, tenant: key.tenant, workspace: key.workspace, audience: None };
        if !same_dispatch(&claim.dispatch, &spent.dispatch) || spent.units != 1 || spent.position <= claim.position {
            return Err(fault(FaultCode::Identity));
        }
        let snapshot = ProducerV1::open_snapshot(store, &scope)?;
        let prior = ProducerV1::inspect_prior_attempt(&snapshot, &spent.attempt)?;
        if !prior.claim.as_ref().is_some_and(|stored| same_claim(stored, claim))
            || !prior.reservation.as_ref().is_some_and(|stored| same_reservation(stored, spent)) {
            return Err(fault(FaultCode::Identity));
        }
        if prior.observed.is_some() { return Err(fault(FaultCode::InvalidTransition)); }
        let reservation = store.inspect(&spent.attempt)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        let stored = from_native(&reservation.fields)?;
        let case = string(field(field(&stored, "envelope")?, "case_id")?)?;
        let attempt = parse(&spent.attempt)?;
        let data = object([
            ("payload", object([("dispatch_ref", text(claim.dispatch.native_id.as_str())), ("attempt_ref", parse(&spent.attempt)?),
                ("observer_ref", text(observer.as_str())), ("observed_count", Value::Integer(1))])),
            ("links", Value::Array(vec![parse(&spent.attempt)?])), ("case_id", text(case)),
            ("request_digest", text(&hex(&claim.digest))), ("parent", text(string(field(&attempt, "native_id")?)?)),
            ("dispatch", text(claim.dispatch.native_id.as_str())), ("units", Value::Integer(0)),
            ("stage", text("MOCK")), ("outcome", Value::Null), ("reason", Value::Null),
        ]);
        let row = NativeRow { identity: reference(&scope, RecordKind::MockObservation, "MO-1")?, kind: RecordKind::MockObservation,
            sequence: 0, observed_at: reservation.observed_at, fields: to_native(data) };
        store.invoke_local_mock(&claim.dispatch, &spent.attempt, &claim.digest)?;
        let mut tx = store.begin()?;
        tx.append(&row)?;
        tx.commit()?;
        Ok(MockObservation { attempt: NativeRef::try_from_wire(spent.attempt.canonical_wire_bytes(), &limits())?,
            dispatch: copy_dispatch(&claim.dispatch)?, observer: Id::try_from_text(observer.as_str())?, count: 1 })
    }
}
