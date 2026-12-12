//! Synthetic source admissions and immutable local evidence snapshots.
#![forbid(unsafe_code)]

use syneqis_wire::*;

mod error;
mod evidence_record;
mod fixture;
mod gateway_record;
mod human_review;
mod owned_records;
mod reconciliation;
mod reliance;
mod review;
mod scope;
mod simulator_store;
mod snapshot;

pub use snapshot::{StreamBatch, StreamLink, VectorAnchor};
pub use simulator_store::{FixtureStore,T04_ORIGINAL_CUT_PIN,T04_CORRECTED_CUT_PIN};

pub struct ProducerV1;

pub use syneqis_storage::SqlValue;
pub trait SqlSession {
    fn migrate(&self, script: &str) -> Outcome<()>;
    fn statement(&self, sql: &str, bound: &[SqlValue]) -> Outcome<Vec<Vec<SqlValue>>>;
}
pub trait LocalCallback {
    fn entered(&self, dispatch: &ScopedNativeId, attempt: &NativeRef, request: &Digest) -> Outcome<()>;
}

pub struct Grant { pub identity: NativeRef, pub scope: Scope, pub purpose: Id, pub principal: Id, pub configuration: Digest, pub definition: Digest, pub valid_from: Timestamp, pub valid_until: Timestamp, pub attempt_cap: u64 }
pub struct OwnerDecision { pub identity: NativeRef, pub scope: Scope, pub purpose: Id, pub definition: Digest, pub decision: OwnerDecisionKind }
pub enum OwnerDecisionKind { Approve, Reject, Defer }
pub enum LifeState { Proposed, Admitted, Suspended, Revoked }
pub struct GrantEvent { pub grant: NativeRef, pub position: u64, pub state: LifeState, pub at: Timestamp, pub basis: NativeRef }
pub enum GrantStatus { Proposed, Active, Suspended, Revoked, NotYetValid, Expired }
pub struct Request { pub identity: NativeRef, pub scope: Scope, pub operation: Id, pub grant: Option<NativeRef>, pub principal: Id, pub purpose: Id, pub configuration: Digest, pub request_digest: Digest }
pub struct RequestInput { pub identity: NativeRef, pub scope: Scope, pub operation: Id, pub grant: Option<NativeRef>, pub principal: Id, pub purpose: Id, pub configuration: Digest, pub raw_body: Vec<u8>, pub native_provenance: NativeValue }
pub struct Selection { pub identity: NativeRef, pub digest: Digest, pub grant: NativeRef, pub expires_at: Timestamp, pub withdrawn: bool }
pub struct Admission { pub request: NativeRef, pub binding: Digest, pub checkpoint: Id, pub decision: Decision, pub observation: NativeRef }
pub enum Decision { Allow, Refuse(Id) }
pub struct Claim { pub identity: NativeRef, pub dispatch: ScopedNativeId, pub request: NativeRef, pub digest: Digest, pub position: u64 }
pub struct Reservation { pub attempt: NativeRef, pub grant: NativeRef, pub dispatch: ScopedNativeId, pub position: u64, pub units: u64 }
pub struct MockObservation { pub attempt: NativeRef, pub dispatch: ScopedNativeId, pub observer: Id, pub count: u64 }
pub enum Completion { Accepted, Failed, Unknown, Refused }
pub struct Observation { pub claim: Option<Claim>, pub reservation: Option<Reservation>, pub observed: Option<MockObservation>, pub completion: Completion }
pub struct Clock { pub at: Timestamp, pub tick: u64 }
pub enum Stop { None, AfterClaim, AfterSpend, DuringMock, AfterReturn }
pub struct FixtureContext {
    pub scope: Scope,
    pub grant: Option<Grant>,
    pub history: Vec<GrantEvent>,
    pub independent_decision: Option<OwnerDecision>,
    pub bound_request_digest: Option<Digest>,
    pub prior_spent_units: u64,
    pub at: Clock,
}
/// Inert producer-side stimulus, identified by the two CaseSpec.fixture_input keys.
pub struct SourceStimulus {
    pub scenario_id: Id, pub variant_id: Id, pub source_catalogue_digest: Digest,
    pub initial_facts: NativeValue, pub actions: Vec<SourceStep>,
}
/// Only source-side fixture scheduling actions. The evaluator owns its separate replay actions.
pub enum SourceStep {
    Check, Claim, Reserve, Mock, Accept, Revoke, CheckBeforeReserve, CheckBeforeMock,
    CheckBeforeAccept, CheckNewRequest, RunFirst, RepeatSameDispatch, BarrierBeforeClaim,
    CommitDistinctClaims, BarrierBeforeReserve, ReleaseBoth, Join, Interrupt, InterruptBeforeTransport,
    LoseObserver, Reopen, Reconcile, ReadScopedSource, CheckJoin, CheckExportBoundary,
    ReadSuccessors, ReadCurrentReliance, ReadOriginal, RecordCandidate, WithdrawPrompt, CheckRelease,
}
pub struct NativeRow { pub identity: NativeRef, pub kind: RecordKind, pub sequence: u64, pub observed_at: Timestamp, pub fields: NativeValue }
pub enum StreamStatus { Present, EmptyVerified, Missing, Withheld }
pub struct Cut { pub scope: Scope, pub stream: Id, pub low: Option<Id>, pub high: Option<Id>, pub count: u64, pub status: StreamStatus }

// Local store resources are implementation-bound, opaque capabilities. Distinct types prohibit
// passing a source write transaction to a verifier or recipient method.
pub trait SourceStore {
    fn invoke_local_mock(&mut self, _dispatch: &ScopedNativeId, _attempt: &NativeRef, _request: &Digest) -> Outcome<()> {
        Err(error::fault(FaultCode::Unsupported))
    }
    fn prepare_fixture(&mut self, _stimulus: &SourceStimulus) -> Outcome<()> {
        Err(error::fault(FaultCode::Unsupported))
    }
    fn begin(&mut self) -> Outcome<Box<dyn SourceTx + '_>>;
    fn open_reader(&self, scope: Scope) -> Outcome<Box<dyn Reader + '_>>;
    fn inspect(&self, key: &NativeRef) -> Outcome<Option<NativeRow>>;
}
pub trait SourceTx {
    /// The underlying owner enforces the scoped unique dispatch constraint in this transaction.
    fn claim(&mut self, admission: &Admission, dispatch: &ScopedNativeId, request: &Digest) -> Outcome<SameKey<Claim>>;
    /// Read persisted lifecycle and spend under the same transaction that appends the reservation.
    fn reserve_if_current(&mut self, grant: &Grant, claim: &Claim, attempt: &NativeRef, at: &Clock) -> Outcome<SameKey<Reservation>>;
    fn append(&mut self, row: &NativeRow) -> Outcome<()>;
    fn commit(self: Box<Self>) -> Outcome<()>;
    fn rollback(self: Box<Self>) -> Outcome<()>;
}
pub trait Reader { fn freeze(&mut self) -> Outcome<Snapshot>; }

/// crates/source/src/scope.rs
pub trait ApiA7CA26745AF3 {
    fn validate_scoped_ref(scope: &Scope, identity: &NativeRef, kind: RecordKind, eligibility: &ScopeEligibility) -> Outcome<()>;
}

/// crates/source/src/fixture/claims.rs
pub trait Api2476DE45EF50 {
    fn claim_dispatch(store: &mut dyn SourceStore, admission: &Admission, dispatch: &ScopedNativeId, request_digest: &Digest) -> Outcome<SameKey<Claim>>;
}

/// crates/source/src/review.rs
pub trait Api5980841768D7 {
    fn project_analytical_review(row: &NativeRow) -> Outcome<Envelope>;
}

/// crates/source/src/reliance.rs
pub trait Api7C6E04D78F94 {
    fn derive_reliance(history: &[VersionEvent], as_of: u64) -> Outcome<Reliance>;
}

/// crates/source/src/fixture/authority.rs
pub trait ApiB15199B5D72E {
    fn check_owner_decision(owner: &OwnerDecision, grant: &Grant) -> Outcome<Decision>;
}

/// crates/source/src/fixture/grants.rs
pub trait Api6B91AE134F61 {
    fn grant_status(grant: &Grant, history: &[GrantEvent], at: &Timestamp) -> Outcome<GrantStatus>;
}

/// crates/source/src/fixture/admission.rs
pub trait Api12B3E6760B11 {
    fn check_fixture(store: &mut dyn SourceStore, request: &Request, context: &FixtureContext, checkpoint: &Id) -> Outcome<Admission>;
}

/// crates/source/src/fixture/spend.rs
pub trait Api4F1806A870FA {
    fn reserve_attempt(store: &mut dyn SourceStore, grant: &Grant, claim: &Claim, attempt: &NativeRef, clock: &Clock) -> Outcome<SameKey<Reservation>>;
}

/// crates/source/src/fixture/request.rs
pub trait Api51176BBD0408 {
    fn bind(input: &RequestInput) -> Outcome<Request>;
    fn digest(request: &Request) -> Outcome<Digest>;
}

/// crates/source/src/gateway_record.rs
pub trait ApiBE8A03FD987C {
    fn project_gateway_decision(row: &NativeRow) -> Outcome<Envelope>;
}

/// crates/source/src/fixture/outcomes.rs
pub trait Api60DAA188013D {
    fn record_outcome(store: &mut dyn SourceStore, request: &Request, observation: &Observation) -> Outcome<Envelope>;
}

/// crates/source/src/evidence_record.rs
pub trait Api6B6F7C9D4769 {
    fn project_evidence_membership(row: &NativeRow) -> Outcome<Envelope>;
    fn project_missingness(expected: &NativeRef, reason: &Id, scope: &Scope, at: &Timestamp) -> Outcome<Envelope>;
}

/// crates/source/src/human_review.rs
pub trait ApiD7E00070B63E {
    fn project_human_review(row: &NativeRow, run: &ScopedNativeId, revision: u64) -> Outcome<Envelope>;
}

/// crates/source/src/reconciliation.rs
pub trait ApiAD7602269143 {
    fn inspect_prior_attempt(snapshot: &Snapshot, attempt: &NativeRef) -> Outcome<Observation>;
}

/// crates/source/src/owned_records.rs
pub trait Api5032B92D0E97 {
    fn project_owned_record(row: &NativeRow) -> Outcome<Envelope>;
}

/// crates/source/src/fixture/attempts.rs
pub trait Api8DCBE76DC2EE {
    fn run_fixture_attempt(store: &mut dyn SourceStore, request: &Request, context: &FixtureContext, stop: Stop) -> Outcome<Observation>;
}

/// crates/source/src/snapshot.rs
pub trait Api0192F0A3FB45 {
    fn open(store: &dyn SourceStore, scope: Scope) -> Outcome<Box<dyn Reader + '_>>;
    fn freeze(reader: &mut dyn Reader) -> Outcome<Snapshot>;
    fn read_stream(snapshot: &Snapshot, cut: &Cut) -> Outcome<Vec<Envelope>>;
}

/// crates/source/src/simulator_store.rs
pub trait ApiE3AAFE3D39F2 {
    fn begin(store: &mut dyn SourceStore) -> Outcome<Box<dyn SourceTx + '_>>;
    fn append(tx: &mut dyn SourceTx, row: &NativeRow) -> Outcome<()>;
    fn commit(tx: Box<dyn SourceTx + '_>) -> Outcome<()>;
    fn rollback(tx: Box<dyn SourceTx + '_>) -> Outcome<()>;
    fn inspect(store: &dyn SourceStore, key: &NativeRef) -> Outcome<Option<NativeRow>>;
}

/// crates/source/src/error.rs
pub trait Api31BCBBF825E7 {
    fn public_error(code: FaultCode, locus: Option<RelativeMemberPath>) -> Fault;
}

/// crates/source/src/fixture/clock.rs
pub trait Api94CB0AECD6CF {
    fn at(timestamp: &Timestamp) -> Outcome<Clock>;
    fn advance_to(clock: &mut Clock, next: &Timestamp) -> Outcome<()>;
}

/// crates/source/src/fixture/prompt_binding.rs
pub trait ApiEA856A610F67 {
    fn validate_fixture_prompt(selected: &Selection, approved: &Selection, request: &Request, at: &Timestamp) -> Outcome<Decision>;
}

/// crates/source/src/fixture/model_policy.rs
pub trait Api4F39A6AEF0BF {
    fn validate_fixture_model(policy: &Selection, request: &Request, at: &Timestamp) -> Outcome<Decision>;
}

/// crates/source/src/fixture/mock_transport.rs
pub trait Api6A8D63B22B10 {
    fn observe_mock(store: &mut dyn SourceStore, claim: &Claim, spent: &Reservation, observer: &Id) -> Outcome<MockObservation>;
}

/// crates/source/src/fixture/scenario.rs
pub trait Api054C71EC811C {
    fn run_case(spec: &CaseSpec, stimulus: &SourceStimulus, store: &mut dyn SourceStore) -> Outcome<Snapshot>;
}

/// crates/source/src/fixture/mod.rs
pub trait Api4A8E445E1960 {
    fn run_case(spec: &CaseSpec, stimulus: &SourceStimulus, store: &mut dyn SourceStore) -> Outcome<Snapshot>;
}

/// crates/source/src/lib.rs
pub trait Api5D2A88FA6F59 {
    fn run_case(spec: &CaseSpec, stimulus: &SourceStimulus, store: &mut dyn SourceStore) -> Outcome<Snapshot>;
    fn open_snapshot(store: &dyn SourceStore, scope: &Scope) -> Outcome<Snapshot>;
}

impl Api5D2A88FA6F59 for ProducerV1 {
    fn run_case(spec: &CaseSpec, stimulus: &SourceStimulus, store: &mut dyn SourceStore) -> Outcome<Snapshot> {
        fixture::scenario::run(spec, stimulus, store)
    }

    fn open_snapshot(store: &dyn SourceStore, scope: &Scope) -> Outcome<Snapshot> {
        store.open_reader(scope::copy_scope(scope)?)?.freeze()
    }
}
