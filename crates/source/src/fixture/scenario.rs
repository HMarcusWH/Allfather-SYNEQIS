use super::request::native_digest;
use crate::error::fault;
use crate::owned_records::{digest_value, field, from_native, hex, number, object, string, text, to_native};
use crate::scope::{copy_scope, parse, reference, same_scope};
use crate::*;

const CATALOGUE: &str = "431d9af1c75e6fb7a05ff4608a2db0fc83abd3ceaa98f0c164bae4b61e01d12d";
pub(crate) const ALLOW: &str = "EXECUTION_ADMITTED";
const NO_GRANT: &str = "EXECUTION_GRANT_NOT_FOUND";
const BINDING: &str = "EXECUTION_GRANT_BINDING_MISMATCH";

pub(crate) struct Seed {
    pub(crate) case_id: String,
    pub(crate) scope: Scope,
    pub(crate) request: Request,
    pub(crate) grant_id: String,
    pub(crate) bound_request_digest: Digest,
    pub(crate) binding_principal: String,
    pub(crate) valid_from: Timestamp,
    pub(crate) valid_until: Timestamp,
    pub(crate) at: Timestamp,
    pub(crate) attempt_cap: u64,
}

fn get<'a>(value: &'a Value, key: &str) -> Outcome<&'a str> { string(field(value, key)?) }

impl Seed {
    pub(crate) fn load(stimulus: &SourceStimulus) -> Outcome<Self> {
        let scenario = stimulus.scenario_id.as_str();
        let variant = stimulus.variant_id.as_str();
        if !matches!((scenario, variant), ("P1:T01", "allowed") | ("P1:T04", "foreign-workspace"))
            || !matches!(stimulus.source_catalogue_digest.profile, DigestProfile::Raw)
            || hex(&stimulus.source_catalogue_digest) != CATALOGUE
            || !matches!(stimulus.actions.as_slice(), [SourceStep::Check, SourceStep::Claim, SourceStep::Reserve, SourceStep::Mock, SourceStep::Accept])
        {
            return Err(fault(FaultCode::Unsupported));
        }
        let facts = from_native(&stimulus.initial_facts)?;
        let scope_value = field(&facts, "scope")?;
        let seed_workspace = get(scope_value, "workspace")?;
        let seed_tenant = get(scope_value, "tenant")?;
        let source = get(scope_value, "source_system")?;
        let audience = get(scope_value, "audience")?;
        let scope = |tenant, workspace| -> Outcome<Scope> {
            Ok(Scope { source_system: Id::try_from_text(source)?, tenant: Id::try_from_text(tenant)?,
                workspace: Some(Id::try_from_text(workspace)?), audience: Some(Id::try_from_text(audience)?) })
        };
        let seed_scope = scope(seed_tenant, seed_workspace)?;
        let incoming = field(&facts, "incoming_request")?;
        let bound = field(&facts, "grant_bound_request")?;
        let request_scope = scope(get(incoming, "tenant")?, get(incoming, "workspace")?)?;
        let grant_id = get(&facts, "grant_id")?;
        let request_id = get(incoming, "request_id")?;
        if source != "fixture-source" || audience != "review-lab" || seed_workspace != "lab-a"
            || request_id != "RQ-017" || grant_id != "G-1" || get(&facts, "owner_decision")? != "OD-1"
            || get(&facts, "grant_status")? != "ADMITTED" || get(&facts, "transport")? != "LOCAL_MOCK"
            || get(bound, "workspace")? != seed_workspace || get(bound, "tenant")? != seed_tenant
            || checked_schedule(field(&facts, "default_schedule")?).is_none()
            || number(field(&facts, "prior_spend")?)? != 0
        {
            return Err(fault(FaultCode::Scope));
        }
        let valid_from = Timestamp::try_from_text(get(&facts, "valid_from")?)?;
        let valid_until = Timestamp::try_from_text(get(&facts, "valid_until")?)?;
        let at = Timestamp::try_from_text(get(&facts, "clock")?)?;
        if valid_from.as_str() >= valid_until.as_str() { return Err(fault(FaultCode::Shape)); }
        let attempt_cap = u64::try_from(number(field(&facts, "attempt_cap")?)?).map_err(|_| fault(FaultCode::OutOfRange))?;
        let grant = if same_scope(&seed_scope, &request_scope) { Some(reference(&seed_scope, RecordKind::GrantDefinition, grant_id)?) } else { None };
        Ok(Self {
            case_id: format!("{}-{}", &scenario[3..], variant),
            scope: seed_scope,
            request: Request {
                identity: reference(&request_scope, RecordKind::Request, request_id)?,
                scope: request_scope,
                operation: Id::try_from_text(get(incoming, "operation")?)?,
                grant,
                principal: Id::try_from_text(get(incoming, "principal")?)?,
                purpose: Id::try_from_text(get(incoming, "operation")?)?,
                configuration: native_digest(&text(get(incoming, "configuration")?))?,
                request_digest: native_digest(incoming)?,
            },
            grant_id: grant_id.to_owned(),
            bound_request_digest: native_digest(bound)?, binding_principal: get(bound, "principal")?.to_owned(),
            valid_from, valid_until, at, attempt_cap,
        })
    }

    pub(crate) fn grant(&self) -> Outcome<Grant> {
        Ok(Grant {
            identity: reference(&self.scope, RecordKind::GrantDefinition, &self.grant_id)?,
            scope: copy_scope(&self.scope)?, purpose: Id::try_from_text(self.request.purpose.as_str())?,
            principal: Id::try_from_text(&self.binding_principal)?,
            configuration: Digest { profile: DigestProfile::NativeCanonical, sha256: self.request.configuration.sha256 },
            definition: Digest { profile: DigestProfile::NativeCanonical, sha256: self.bound_request_digest.sha256 },
            valid_from: Timestamp::try_from_text(self.valid_from.as_str())?,
            valid_until: Timestamp::try_from_text(self.valid_until.as_str())?,
            attempt_cap: self.attempt_cap,
        })
    }
}

fn checked_schedule(value: &Value) -> Option<()> {
    let Value::Array(values) = value else { return None };
    let expected = ["CHECK", "CLAIM", "RESERVE", "MOCK", "ACCEPT"];
    (values.len() == expected.len() && values.iter().zip(expected).all(|(value, step)| string(value).ok() == Some(step))).then_some(())
}

pub(crate) struct Event<'a> {
    pub(crate) kind: RecordKind,
    pub(crate) id: &'a str,
    pub(crate) parent: Option<(&'a str, &'a NativeRef)>,
    pub(crate) dispatch: Option<&'a str>,
    pub(crate) units: i64,
    pub(crate) stage: &'a str,
    pub(crate) outcome: Option<&'a str>,
    pub(crate) reason: Option<&'a str>,
    pub(crate) payload: Value,
}

impl Seed {
    pub(crate) fn row(&self, event: Event<'_>) -> Outcome<NativeRow> {
        let optional = |value: Option<&str>| value.map_or(Value::Null, text);
        let links = event.parent.map(|(_, parent)| parse(parent)).transpose()?.into_iter().collect();
        let identity = reference(&self.request.scope, duplicate_kind(&event.kind), event.id)?;
        let data = object([
            ("payload", event.payload), ("links", Value::Array(links)),
            ("case_id", text(&self.case_id)), ("request_digest", text(&hex(&self.request.request_digest))),
            ("parent", optional(event.parent.map(|(id, _)| id))), ("dispatch", optional(event.dispatch)),
            ("units", Value::Integer(event.units)), ("stage", text(event.stage)),
            ("outcome", optional(event.outcome)), ("reason", optional(event.reason)),
        ]);
        Ok(NativeRow { identity, kind: event.kind, sequence: 0,
            observed_at: Timestamp::try_from_text(self.at.as_str())?, fields: to_native(data) })
    }
}

fn duplicate_kind(kind: &RecordKind) -> RecordKind {
    match kind {
        RecordKind::Request => RecordKind::Request, RecordKind::Checkpoint => RecordKind::Checkpoint,
        RecordKind::DispatchClaim => RecordKind::DispatchClaim, RecordKind::AttemptReservation => RecordKind::AttemptReservation,
        RecordKind::MockObservation => RecordKind::MockObservation, RecordKind::Outcome => RecordKind::Outcome,
        _ => unreachable!("only fixture event kinds are constructed here"),
    }
}

fn append(store: &mut dyn SourceStore, row: &NativeRow) -> Outcome<()> {
    let mut tx = store.begin()?;
    tx.append(row)?;
    tx.commit()
}

fn current(store: &dyn SourceStore, seed: &Seed) -> Outcome<Option<&'static str>> {
    if !same_scope(&seed.scope, &seed.request.scope) { return Ok(Some(NO_GRANT)); }
    let lookup = reference(&seed.request.scope, RecordKind::GrantDefinition, &seed.grant_id)?;
    let Some(row) = store.inspect(&lookup)? else { return Ok(Some(NO_GRANT)) };
    let facts = from_native(&row.fields)?;
    let digest = hex(&seed.request.request_digest);
    if !row.identity.same_identity(&lookup)
        || string(field(&facts, "principal")?)? != seed.request.principal.as_str()
        || string(field(&facts, "bound_digest")?)? != digest
        || digest != hex(&seed.bound_request_digest)
        || string(field(&facts, "valid_from")?)? != seed.valid_from.as_str()
        || string(field(&facts, "valid_until")?)? != seed.valid_until.as_str()
        || u64::try_from(number(field(&facts, "attempt_cap")?)?).ok() != Some(seed.attempt_cap)
    {
        return Ok(Some(BINDING));
    }
    if super::grants::persisted_revocation(&row) {
        return Ok(Some(super::grants::REVOKED_REASON));
    }
    if string(field(&facts, "grant_state")?)? != "ADMITTED"
        || seed.at.as_str() < string(field(&facts, "valid_from")?)?
        || seed.at.as_str() >= string(field(&facts, "valid_until")?)?
    {
        return Ok(Some(BINDING));
    }
    Ok(None)
}

fn outcome(seed: &Seed, parent: (&str, &NativeRef), dispatch: Option<&str>, stage: &str, status: &str, reason: &str) -> Outcome<NativeRow> {
    seed.row(Event { kind: RecordKind::Outcome, id: "OUT-1", parent: Some(parent), dispatch,
        units: 0, stage, outcome: Some(status), reason: Some(reason),
        payload: object([("request_ref", parse(&seed.request.identity)?), ("outcome_status", text(status)), ("reason_code", text(reason))]),
    })
}

pub(crate) fn run(spec: &CaseSpec, stimulus: &SourceStimulus, store: &mut dyn SourceStore) -> Outcome<Snapshot> {
    let seed = Seed::load(stimulus)?;
    let case = parse(spec)?;
    let fixture_input = field(&case, "fixture_input")?;
    if string(field(&case, "case_id")?)? != seed.case_id
        || string(field(&case, "parent_test_id")?)? != stimulus.scenario_id.as_str()
        || string(field(fixture_input, "scenario_id")?)? != stimulus.scenario_id.as_str()
        || string(field(fixture_input, "variant_id")?)? != stimulus.variant_id.as_str()
        || string(field(&case, "fixture_clock")?)? != seed.at.as_str()
    {
        return Err(fault(FaultCode::Identity));
    }
    store.prepare_fixture(stimulus)?;
    if let Some(prior) = store.inspect(&seed.request.identity)? {
        let prior = from_native(&prior.fields)?;
        if string(field(&prior, "request_digest")?)? != hex(&seed.request.request_digest) {
            return Err(fault(FaultCode::Conflict));
        }
        if store.inspect(&reference(&seed.request.scope, RecordKind::Outcome, "OUT-1")?)?.is_none() {
            return Err(fault(FaultCode::InvalidTransition));
        }
        return ProducerV1::open_snapshot(store, &seed.request.scope);
    }
    let request = &seed.request.identity;
    append(store, &seed.row(Event { kind: RecordKind::Request, id: "RQ-017", parent: None,
        dispatch: None, units: 0, stage: "REQUEST", outcome: None, reason: None,
        payload: object([("request_ref", parse(request)?), ("operation_id", text(seed.request.operation.as_str())),
            ("request_digest", digest_value(&seed.request.request_digest, "b02-native-v1")),
            ("configuration_digest", digest_value(&seed.request.configuration, "b02-native-v1"))]),
    })?)?;
    let refusal = current(store, &seed)?;
    let reason = refusal.unwrap_or(ALLOW);
    let checkpoint = seed.row(Event { kind: RecordKind::Checkpoint, id: "CK-1", parent: Some(("RQ-017", request)),
        dispatch: None, units: 0, stage: "SCOPE_CHECK", outcome: None, reason: None,
        payload: object([("request_ref", parse(request)?), ("checkpoint_id", text("CK-1")),
            ("decision", text(if refusal.is_some() { "REFUSE" } else { "ALLOW" })), ("reason_code", text(reason)), ("clock", text(seed.at.as_str()))]),
    })?;
    append(store, &checkpoint)?;
    if let Some(reason) = refusal {
        append(store, &outcome(&seed, ("CK-1", &checkpoint.identity), None, "SCOPE_CHECK", "REFUSED", reason)?)?;
        return ProducerV1::open_snapshot(store, &seed.request.scope);
    }
    let admission = Admission { request: reference(&seed.request.scope, RecordKind::Request, "RQ-017")?,
        binding: Digest { profile: DigestProfile::NativeCanonical, sha256: seed.request.request_digest.sha256 },
        checkpoint: Id::try_from_text("CK-1")?, decision: Decision::Allow, observation: checkpoint.identity };
    let scope = copy_scope(&seed.request.scope)?;
    let dispatch = ScopedNativeId { source_system: scope.source_system, tenant: scope.tenant,
        workspace: scope.workspace, native_id: Id::try_from_text("D-1")? };
    let claim = match ProducerV1::claim_dispatch(store, &admission, &dispatch, &seed.request.request_digest)? {
        SameKey::Created(claim) => claim,
        SameKey::Existing(_) | SameKey::Conflict => return Err(fault(FaultCode::Conflict)),
    };
    let attempt = reference(&seed.request.scope, RecordKind::AttemptReservation, "AT-1")?;
    let clock = ProducerV1::at(&seed.at)?;
    let reservation = match ProducerV1::reserve_attempt(store, &seed.grant()?, &claim, &attempt, &clock)? {
        SameKey::Created(reservation) => reservation,
        SameKey::Existing(_) | SameKey::Conflict => return Err(fault(FaultCode::Conflict)),
    };
    if let Some(reason) = current(store, &seed)? {
        append(store, &outcome(&seed, ("AT-1", &reservation.attempt), Some("D-1"), "MOCK", "REFUSED", reason)?)?;
        return ProducerV1::open_snapshot(store, &seed.request.scope);
    }
    ProducerV1::observe_mock(store, &claim, &reservation, &Id::try_from_text("fixture-observer")?)?;
    // The local callback is independent. A revocation while it was running
    // leaves its reservation and observation intact but prevents acceptance.
    let (status, reason) = match current(store, &seed)? {
        Some(reason) => ("REFUSED", reason),
        None => ("ACCEPTED", ALLOW),
    };
    let observation = reference(&seed.request.scope, RecordKind::MockObservation, "MO-1")?;
    append(store, &outcome(&seed, ("MO-1", &observation), Some("D-1"), "ACCEPT", status, reason)?)?;
    ProducerV1::open_snapshot(store, &seed.request.scope)
}

impl Api054C71EC811C for ProducerV1 {
    fn run_case(spec: &CaseSpec, stimulus: &SourceStimulus, store: &mut dyn SourceStore) -> Outcome<Snapshot> { run(spec, stimulus, store) }
}
