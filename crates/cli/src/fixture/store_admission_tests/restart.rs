use super::*;
use std::cell::Cell;
use std::rc::Rc;
use syneqis_source::{
    Api60DAA188013D, Api8DCBE76DC2EE, Clock, Completion, FixtureContext, Grant, GrantEvent,
    LifeState, OwnerDecision, OwnerDecisionKind, Request, SourceStore, Stop,
};
use syneqis_wire::{ApiFBD8261435E0, NativeValue, Scope, Timestamp};

struct InterruptedCallback(Rc<Cell<u32>>);

impl LocalCallback for InterruptedCallback {
    fn entered(&self, _: &ScopedNativeId, _: &NativeRef, _: &Digest) -> Outcome<()> {
        self.0.set(self.0.get() + 1);
        Err(fault(FaultCode::Io))
    }
}

fn scope() -> Outcome<Scope> {
    Ok(Scope {
        source_system: Id::try_from_text("fixture-source")?,
        tenant: Id::try_from_text("tenant-a")?,
        workspace: Some(Id::try_from_text("lab-a")?),
        audience: Some(Id::try_from_text("review-lab")?),
    })
}

fn reference(kind: &str, id: &str) -> Outcome<NativeRef> {
    let bytes = format!(r#"{{"source_system":"fixture-source","tenant":"tenant-a","workspace":"lab-a","kind":"{kind}","native_id":"{id}","version":"1"}}"#);
    NativeRef::try_from_wire(bytes.as_bytes(), &limits())
}

fn attempt_inputs(facts: &NativeValue) -> Outcome<(Request, FixtureContext)> {
    let NativeValue::Object(facts) = facts else { return Err(fault(FaultCode::Shape)) };
    let incoming = facts["incoming_request"].as_ref().expect("public T01 request");
    let bound = || B02Php::canonical_digest(incoming);
    let configuration = || B02Php::canonical_digest(&NativeValue::Text("cfg-a".into()));
    let grant = || reference("GRANT_DEFINITION", "G-1");
    let owner = || reference("OWNER_DECISION", "OD-1");
    let purpose = || Id::try_from_text("read-fixture");
    let principal = || Id::try_from_text("OP-1");
    let time = Timestamp::try_from_text;
    let request = Request {
        identity: reference("REQUEST", "RQ-017")?, scope: scope()?, operation: purpose()?,
        grant: Some(grant()?), principal: principal()?, purpose: purpose()?,
        configuration: configuration()?, request_digest: bound()?,
    };
    let context = FixtureContext {
        scope: scope()?,
        grant: Some(Grant {
            identity: grant()?, scope: scope()?, purpose: purpose()?, principal: principal()?,
            configuration: configuration()?, definition: bound()?,
            valid_from: time("2030-01-02T09:00:00.000Z")?,
            valid_until: time("2030-01-02T10:00:00.000Z")?, attempt_cap: 1,
        }),
        history: vec![GrantEvent {
            grant: grant()?, position: 1, state: LifeState::Admitted,
            at: time("2030-01-02T09:00:00.000Z")?, basis: owner()?,
        }],
        independent_decision: Some(OwnerDecision {
            identity: owner()?, scope: scope()?, purpose: purpose()?,
            definition: bound()?, decision: OwnerDecisionKind::Approve,
        }),
        bound_request_digest: Some(bound()?), prior_spent_units: 0,
        at: Clock { at: time("2030-01-02T09:30:00.000Z")?, tick: 0 },
    };
    Ok((request, context))
}

fn exercise_restart() -> Outcome<()> {
    let db = Database::new("uncertain-reservation");
    let entries = Rc::new(Cell::new(0));
    let open = || FixtureStore::open(
        Box::new(SourceSession::open(&db.path())?),
        Box::new(InterruptedCallback(Rc::clone(&entries))),
        "test",
    );
    let case = CaseSpec::try_from_wire(T01_CASE.as_bytes(), &limits())?;
    let stimulus = SourceStimulus {
        scenario_id: Id::try_from_text("P1:T01")?, variant_id: Id::try_from_text("allowed")?,
        source_catalogue_digest: Digest { profile: DigestProfile::Raw, sha256: CATALOGUE_DIGEST },
        initial_facts: B02Php::decode_native_json(T01_FACTS.as_bytes())?,
        actions: vec![SourceStep::Check, SourceStep::Claim, SourceStep::Reserve, SourceStep::Mock, SourceStep::Accept],
    };
    let (request, context) = attempt_inputs(&stimulus.initial_facts)?;
    let mut original = open()?;
    let interrupted = ProducerV1::run_case(&case, &stimulus, &mut original);
    assert!(matches!(interrupted, Err(e) if matches!(e.code, FaultCode::Io)));
    drop(original);
    let read_rows = || db.connection().execute(
        "SELECT record_kind,position,envelope FROM fixture_rows ORDER BY position", &[],
    );
    let prefix = read_rows()?;
    assert_eq!(prefix.len(), 4);
    assert_eq!(prefix[3][0], SqlValue::Text("ATTEMPT_RESERVATION".into()));

    // The unattended case runner has no evidence that the original producer stopped.
    let mut unattended = open()?;
    let retry = ProducerV1::run_case(&case, &stimulus, &mut unattended);
    assert!(matches!(retry, Err(e) if matches!(e.code, FaultCode::InvalidTransition)));
    drop(unattended);
    assert_eq!(read_rows()?, prefix);

    // The original owner has been closed. Reopen for each explicit recovery.
    let mut recorded = None;
    for _ in 0..2 {
        let mut reopened = open()?;
        reopened.prepare_fixture(&stimulus)?;
        let prior = ProducerV1::run_fixture_attempt(&mut reopened, &request, &context, Stop::None)?;
        assert!(matches!(prior.completion, Completion::Unknown));
        assert!(prior.claim.is_some() && prior.reservation.is_some() && prior.observed.is_none());
        let outcome = ProducerV1::record_outcome(&mut reopened, &request, &prior)?;
        let bytes = outcome.canonical_wire_bytes().to_vec();
        if let Some(expected) = recorded.replace(bytes.clone()) {
            assert_eq!(expected, bytes);
        }
    }
    let restored = read_rows()?;
    assert_eq!(restored.len(), prefix.len() + 1);
    assert_eq!(restored[..prefix.len()], prefix);
    assert_eq!(restored.last().unwrap()[2], SqlValue::Blob(recorded.unwrap()));
    let outcomes = db.connection().execute(
        "SELECT outcome,reason,parent FROM fixture_rows WHERE record_kind='OUTCOME'", &[],
    )?;
    assert_eq!(outcomes, vec![vec![
        SqlValue::Text("UNKNOWN".into()), SqlValue::Text("EXECUTION_RESULT_UNKNOWN".into()),
        SqlValue::Text("AT-1".into()),
    ]]);
    assert_eq!(entries.get(), 1);
    Ok(())
}

#[test]
fn interrupted_reservation_reopens_with_one_immutable_unknown_outcome() {
    if let Err(error) = exercise_restart() {
        panic!("unexpected producer fault {:?}", std::mem::discriminant(&error.code));
    }
}
