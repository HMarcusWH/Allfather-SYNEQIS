use super::authority::refused;
use crate::error::fault;
use crate::owned_records::{field, from_native, hex, limits, object, string, text, to_native};
use crate::scope::{parse, reference, same_scope};
use crate::*;

pub(crate) fn recorded_case(store: &dyn SourceStore, request: &Request) -> Outcome<String> {
    let persisted = store.inspect(&request.identity)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
    let data = from_native(&persisted.fields)?;
    Ok(string(field(field(&data, "envelope")?, "case_id")?)?.to_owned())
}

pub(crate) fn decision(store: &dyn SourceStore, request: &Request, context: &FixtureContext) -> Outcome<Decision> {
    let Some(grant) = &context.grant else { return refused("EXECUTION_GRANT_NOT_FOUND") };
    if !same_scope(&request.scope, &grant.scope) || !same_scope(&context.scope, &grant.scope) {
        return refused("EXECUTION_GRANT_NOT_FOUND");
    }
    let Some(stored) = store.inspect(&grant.identity)? else { return refused("EXECUTION_GRANT_NOT_FOUND"); };
    if !matches!(stored.kind, RecordKind::GrantDefinition) || !stored.identity.same_identity(&grant.identity) {
        return Err(fault(FaultCode::Identity));
    }
    ProducerV1::validate_scoped_ref(&request.scope, &request.identity, RecordKind::Request,
        &ScopeEligibility { tenant_wide_kinds: Vec::new() })?;
    if super::grants::persisted_revocation(&stored) {
        return refused(super::grants::REVOKED_REASON);
    }
    let Some(owner) = &context.independent_decision else { return refused("EXECUTION_OWNER_DECISION_INELIGIBLE") };
    if !matches!(ProducerV1::check_owner_decision(owner, grant)?, Decision::Allow) {
        return refused("EXECUTION_OWNER_DECISION_INELIGIBLE");
    }
    let (state, basis) = super::grants::status_and_basis(grant, &context.history, &context.at.at)?;
    match state {
        GrantStatus::Revoked => return refused(super::grants::REVOKED_REASON),
        GrantStatus::Suspended => return refused("EXECUTION_GRANT_SUSPENDED"),
        GrantStatus::Expired => return refused("EXECUTION_GRANT_EXPIRED"),
        GrantStatus::NotYetValid => return refused("EXECUTION_GRANT_NOT_YET_VALID"),
        GrantStatus::Proposed => return refused("EXECUTION_GRANT_PROPOSED"),
        GrantStatus::Active if !basis.is_some_and(|id| id.same_identity(&owner.identity)) =>
            return refused("EXECUTION_OWNER_DECISION_INELIGIBLE"),
        GrantStatus::Active => (),
    }
    if grant.purpose.as_str() != request.purpose.as_str() || grant.principal.as_str() != request.principal.as_str()
        || !matches!(grant.configuration.profile, DigestProfile::NativeCanonical)
        || !matches!(request.configuration.profile, DigestProfile::NativeCanonical)
        || !matches!(request.request_digest.profile, DigestProfile::NativeCanonical)
        || grant.configuration.sha256 != request.configuration.sha256
        || !request.grant.as_ref().is_some_and(|id| id.same_identity(&grant.identity))
        || !context.bound_request_digest.as_ref().is_some_and(|digest| matches!(digest.profile, DigestProfile::NativeCanonical)
            && digest.sha256 == request.request_digest.sha256)
        || context.prior_spent_units >= grant.attempt_cap
    {
        return refused("EXECUTION_GRANT_BINDING_MISMATCH");
    }
    Ok(Decision::Allow)
}

impl Api12B3E6760B11 for ProducerV1 {
    fn check_fixture(store: &mut dyn SourceStore, request: &Request, context: &FixtureContext, checkpoint: &Id) -> Outcome<Admission> {
        let choice = decision(store, request, context)?;
        let observation = reference(&request.scope, RecordKind::Checkpoint, checkpoint.as_str())?;
        let (decision, reason) = match &choice {
            Decision::Allow => ("ALLOW", "EXECUTION_ADMITTED"),
            Decision::Refuse(reason) => ("REFUSE", reason.as_str()),
        };
        let request_id_value = parse(&request.identity)?;
        let request_id = string(field(&request_id_value, "native_id")?)?;
        let data = object([
            ("payload", object([("request_ref", parse(&request.identity)?), ("checkpoint_id", text(checkpoint.as_str())),
                ("decision", text(decision)), ("reason_code", text(reason)), ("clock", text(context.at.at.as_str()))])),
            ("links", Value::Array(vec![parse(&request.identity)?])), ("case_id", text(&recorded_case(store, request)?)),
            ("request_digest", text(&hex(&request.request_digest))), ("parent", text(request_id)), ("dispatch", Value::Null),
            ("units", Value::Integer(0)), ("stage", text("SCOPE_CHECK")), ("outcome", Value::Null), ("reason", Value::Null),
        ]);
        let row = NativeRow { identity: NativeRef::try_from_wire(observation.canonical_wire_bytes(), &limits())?,
            kind: RecordKind::Checkpoint, sequence: 0, observed_at: Timestamp::try_from_text(context.at.at.as_str())?, fields: to_native(data) };
        let mut tx = store.begin()?;
        tx.append(&row)?;
        tx.commit()?;
        Ok(Admission { request: NativeRef::try_from_wire(request.identity.canonical_wire_bytes(), &limits())?,
            binding: Digest { profile: DigestProfile::NativeCanonical, sha256: request.request_digest.sha256 },
            checkpoint: Id::try_from_text(checkpoint.as_str())?, decision: choice, observation })
    }
}
