use crate::error::fault;
use crate::owned_records::{digest_from, field, limits, number, optional, string};
use crate::scope::parse;
use crate::*;

fn text<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    string(field(value, name).ok()?).ok()
}

fn count(value: &Value, name: &str) -> Option<u64> {
    u64::try_from(number(field(value, name).ok()?).ok()?).ok()
}

fn checked_ref(value: &Value) -> Option<NativeRef> {
    let encoded = WireV1::canonical_wire(value, &limits()).ok()?;
    NativeRef::try_from_wire(&encoded, &limits()).ok()
}

fn linked_refs(record: &Value) -> impl Iterator<Item = NativeRef> + '_ {
    let refs = match field(record, "links") {
        Ok(Value::Array(refs)) => refs.as_slice(),
        _ => &[],
    };
    refs.iter().filter_map(checked_ref)
}

fn scoped_key(identity: &Value, id: &str) -> Option<ScopedNativeId> {
    Some(ScopedNativeId {
        source_system: Id::try_from_text(text(identity, "source_system")?).ok()?,
        tenant: Id::try_from_text(text(identity, "tenant")?).ok()?,
        workspace: optional(field(identity, "workspace").ok()?).ok()?
            .map(Id::try_from_text)
            .transpose()
            .ok()?,
        native_id: Id::try_from_text(id).ok()?,
    })
}

fn payload_kind<'a>(row: &'a Value, kind: &str) -> Option<&'a Value> {
    (text(row, "record_kind")? == kind).then_some(field(row, "payload").ok()?)
}

fn source_ref(row: &Value) -> Option<NativeRef> {
    checked_ref(field(row, "source_ref").ok()?)
}

fn exact_scope(left: &Value, right: &Value) -> bool {
    ["source_system", "tenant", "workspace"].iter().all(|field| text(left, field) == text(right, field))
}

fn matches_ref(value: &Value, key: &NativeRef) -> bool {
    WireV1::canonical_wire(value, &limits())
        .is_ok_and(|bytes| bytes == key.canonical_wire_bytes())
}

fn single<T>(rows: impl Iterator<Item = T>) -> Outcome<Option<T>> {
    let mut rows = rows;
    let first = rows.next();
    if rows.next().is_some() {
        return Err(fault(FaultCode::Identity));
    }
    Ok(first)
}

fn claim_row(row: &Value, expected_dispatch: &str) -> Option<Claim> {
    let payload = payload_kind(row, "DISPATCH_CLAIM")?;
    if text(payload, "dispatch_ref")? != expected_dispatch {
        return None;
    }
    let identity = source_ref(row)?;
    if !matches_ref(field(payload, "claim_ref").ok()?, &identity) {
        return None;
    }
    let request = linked_refs(row).find(|reference| {
        parse(reference).is_ok_and(|value| {
            text(&value, "kind") == Some("REQUEST")
                && field(row, "source_ref").is_ok_and(|claim| exact_scope(claim, &value))
        })
    })?;
    let digest = field(payload, "request_digest").ok()?;
    if text(digest, "profile")? != "b02-native-v1" {
        return None;
    }
    Some(Claim {
        identity,
        dispatch: scoped_key(field(row, "source_ref").ok()?, expected_dispatch)?,
        request,
        digest: digest_from(text(digest, "hex")?).ok()?,
        position: count(payload, "commit_position")?,
    })
}

pub(crate) fn reservation_row(row: &Value, attempt: &NativeRef) -> Option<Reservation> {
    let payload = payload_kind(row, "ATTEMPT_RESERVATION")?;
    if !matches_ref(field(payload, "attempt_ref").ok()?, attempt)
        || !matches_ref(field(row, "source_ref").ok()?, attempt)
    {
        return None;
    }
    Some(Reservation {
        attempt: source_ref(row)?,
        grant: checked_ref(field(payload, "grant_ref").ok()?)?,
        dispatch: scoped_key(field(row, "source_ref").ok()?, text(payload, "dispatch_ref")?)?,
        position: count(payload, "commit_position")?,
        units: count(payload, "spent_units")?,
    })
}

fn observation_row(row: &Value, attempt: &NativeRef, dispatch: &str) -> Option<(NativeRef, MockObservation)> {
    let payload = payload_kind(row, "MOCK_OBSERVATION")?;
    if text(payload, "dispatch_ref")? != dispatch
        || !matches_ref(field(payload, "attempt_ref").ok()?, attempt)
    {
        return None;
    }
    Some((source_ref(row)?, MockObservation {
        attempt: checked_ref(field(payload, "attempt_ref").ok()?)?,
        dispatch: scoped_key(field(row, "source_ref").ok()?, dispatch)?,
        observer: Id::try_from_text(text(payload, "observer_ref")?).ok()?,
        count: count(payload, "observed_count")?,
    }))
}

fn outcome_for(
    row: &Value,
    request: &NativeRef,
    attempt: &NativeRef,
    observation: Option<&NativeRef>,
    reconciled: Option<&NativeRef>,
) -> Option<Completion> {
    let payload = payload_kind(row, "OUTCOME")?;
    if !matches_ref(field(payload, "request_ref").ok()?, request) {
        return None;
    }
    let linked = linked_refs(row).any(|link| {
        link.same_identity(attempt) || observation.is_some_and(|id| id.same_identity(&link))
    });
    let row_id = source_ref(row)?;
    if !linked && !reconciled.is_some_and(|id| id.same_identity(&row_id)) {
        return None;
    }
    match text(payload, "outcome_status")? {
        "ACCEPTED" => Some(Completion::Accepted),
        "REFUSED" => Some(Completion::Refused),
        "FAILED" => Some(Completion::Failed),
        "UNKNOWN" => Some(Completion::Unknown),
        _ => None,
    }
}

fn reconciliation_basis(row: &Value, attempt: &NativeRef) -> Option<NativeRef> {
    let payload = payload_kind(row, "RECONCILIATION")?;
    if text(payload, "observed_status")? != "OBSERVED"
        || !matches_ref(field(payload, "attempt_ref").ok()?, attempt)
    {
        return None;
    }
    checked_ref(field(payload, "basis_ref").ok()?)
}

impl ApiAD7602269143 for ProducerV1 {
    fn inspect_prior_attempt(snapshot: &Snapshot, attempt: &NativeRef) -> Outcome<Observation> {
        let snapshot = parse(snapshot)?;
        let identity = parse(attempt)?;
        let scope = field(&snapshot, "scope")?;
        if text(&identity, "kind") != Some("ATTEMPT_RESERVATION") {
            return Err(fault(FaultCode::Identity));
        }
        if text(&identity, "source_system") != text(scope, "source_system")
            || text(&identity, "tenant") != text(scope, "tenant")
            || optional(field(&identity, "workspace")?)? != optional(field(scope, "workspace")?)?
        {
            return Err(fault(FaultCode::Scope));
        }
        let Value::Array(records) = field(&snapshot, "records")? else {
            return Err(fault(FaultCode::Shape));
        };
        let rows = records.iter().filter(|row| {
            field(row, "source_ref").is_ok_and(|reference| exact_scope(reference, &identity))
        });
        let reservation = single(rows.clone().filter_map(|row| reservation_row(row, attempt)))?;
        let Some(reservation) = reservation else {
            return Ok(Observation { claim: None, reservation: None, observed: None, completion: Completion::Unknown });
        };
        let dispatch = reservation.dispatch.native_id.as_str();
        let claim = single(rows.clone().filter_map(|row| claim_row(row, dispatch)))?;
        let observed = single(rows.clone().filter_map(|row| observation_row(row, attempt, dispatch)))?;
        let basis = single(rows.clone().filter_map(|row| reconciliation_basis(row, attempt)))?;
        let completion = if let Some(claim) = &claim {
            single(rows.filter_map(|row| {
                outcome_for(row, &claim.request, attempt, observed.as_ref().map(|(id, _)| id), basis.as_ref())
            }))?.unwrap_or(Completion::Unknown)
        } else {
            Completion::Unknown
        };
        Ok(Observation { claim, reservation: Some(reservation), observed: observed.map(|(_, item)| item), completion })
    }
}
