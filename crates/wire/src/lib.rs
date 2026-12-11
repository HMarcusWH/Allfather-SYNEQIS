//! SYNEQIS wire values and interface declarations.
#![forbid(unsafe_code)]

mod canonical_value;
mod error;
mod limits;
mod native_digest;
mod version;
mod wire_digest;

mod control_binding;
mod envelope;
mod expected;
mod ids;
mod manifest;
mod references;
mod review_record;
mod scope;
mod snapshot;
mod timestamps;
mod trust;
mod validation;
mod verification_receipt;

/// The strict SYNEQIS wire serialization receiver.
pub struct WireV1;
/// The 64-bit PHP native serialization receiver.
pub struct B02Php;
/// The TypeScript native serialization receiver.
pub struct B01Ts;

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::path::Path;


/// The owning wire crate implements validated decoding for each supported marker.
/// Downstream implementors can read these bytes but cannot construct or mutate the witness.
pub struct CheckedDocument<T> { canonical_wire_bytes: Vec<u8>, marker: PhantomData<T> }
mod wire_seal { pub trait Sealed {} }
impl<T> wire_seal::Sealed for CheckedDocument<T> {}
pub trait WireRead: wire_seal::Sealed {
    fn canonical_wire_bytes(&self) -> &[u8];
}
impl<T> WireRead for CheckedDocument<T> {
    fn canonical_wire_bytes(&self) -> &[u8] { &self.canonical_wire_bytes }
}
/// Implement in the owning wire crate using strict bytes, the tagged local schema and limits.
pub trait FromCheckedWire: Sized {
    fn try_from_wire(bytes: &[u8], limits: &Limits) -> Outcome<Self>;
}
pub struct NativeRefTag;
pub type NativeRef = CheckedDocument<NativeRefTag>;
pub struct EvidenceEnvelopeTag;
pub type Envelope = CheckedDocument<EvidenceEnvelopeTag>;
pub struct SourceSnapshotTag;
pub type Snapshot = CheckedDocument<SourceSnapshotTag>;
pub struct EvidenceBundleManifestTag;
pub type Manifest = CheckedDocument<EvidenceBundleManifestTag>;
pub struct ExpectedSetTag;
pub type ExpectedSet = CheckedDocument<ExpectedSetTag>;
pub struct HandoffTrustTag;
pub type HandoffTrust = CheckedDocument<HandoffTrustTag>;
pub struct VerificationReceiptTag;
pub type Receipt = CheckedDocument<VerificationReceiptTag>;
pub struct ControlEvidenceBindingTag;
pub type Binding = CheckedDocument<ControlEvidenceBindingTag>;
pub struct ReviewRecordTag;
pub type Review = CheckedDocument<ReviewRecordTag>;
pub struct IntakeAckTag;
pub type Ack = CheckedDocument<IntakeAckTag>;
pub struct DisclosurePolicyTag;
pub type DisclosurePolicy = CheckedDocument<DisclosurePolicyTag>;
pub struct CaseSpecTag;
pub type CaseSpec = CheckedDocument<CaseSpecTag>;
pub struct ResearchResultTag;
pub type ResearchResult = CheckedDocument<ResearchResultTag>;
pub struct FormalSecurityCertificateTag;
pub type Certificate = CheckedDocument<FormalSecurityCertificateTag>;

pub struct Id(String);
pub struct ProfileId(String);
pub struct Timestamp(String);
pub struct RelativeMemberPath(String);
pub trait ValidatedText: Sized {
    fn try_from_text(input: &str) -> Outcome<Self>;
}
macro_rules! readonly_text {
    ($t:ty) => {
        impl $t { pub fn as_str(&self) -> &str { &self.0 } }
    };
}
readonly_text!(Id);
readonly_text!(ProfileId);
readonly_text!(Timestamp);
readonly_text!(RelativeMemberPath);
/// Source-scoped opaque native key for an actor, run, or dispatch with no envelope record kind.
pub struct ScopedNativeId { pub source_system: Id, pub tenant: Id, pub workspace: Option<Id>, pub native_id: Id }
/// This set is frozen by the receiving policy. Empty denies tenant-wide matching.
pub struct ScopeEligibility { pub tenant_wide_kinds: Vec<RecordKind> }
pub enum DigestProfile { Wire, Raw, NativeCanonical, NativeChain, JournalOperator, JournalService, LedgerGenesis, LedgerPayload, LedgerChain }
pub struct Digest { pub profile: DigestProfile, pub sha256: [u8; 32] }
pub enum Value { Null, Bool(bool), Integer(i64), Text(String), Array(Vec<Value>), Object(BTreeMap<String, Value>) }
pub struct Scope { pub source_system: Id, pub tenant: Id, pub workspace: Option<Id>, pub audience: Option<Id> }
pub enum RecordKind { OwnerDecision, GrantDefinition, GrantEvent, Request, Checkpoint, ToolDecision, DispatchClaim, AttemptReservation, MockObservation, Outcome, Evidence, Missingness, HumanReview, AnalyticalReview, JournalEvent, LedgerRecord, Reliance, Reconciliation }
pub enum Status { Valid, Invalid, Incomplete, Unverified, NotApplicable, OperationalError }
pub enum Basis { NativeRecomputed, DisclosedRecomputed, ProducerAttested, IndependentlyObserved, Unrecomputed }
pub struct Gap { pub code: Id, pub reference: Option<NativeRef>, pub detail: String, pub affected_predicates: Vec<Id> }
pub struct Check { pub id: Id, pub status: Status, pub basis: Basis, pub refs: Vec<NativeRef>, pub gap: Option<Gap> }
pub struct Limits { pub bundle_bytes: u64, pub object_bytes: u64, pub members: u32, pub depth: u32, pub string_bytes: u32, pub path_bytes: u32, pub array_items: u32, pub object_keys: u32, pub component_bytes: u32 }
pub struct VerifierPolicy { pub policy_id: Id, pub version: Id, pub limits: Limits, pub accepted_disclosure_digest: Digest, pub producer_id: Id, pub producer_release: Id, pub required_checks: Vec<Id>, pub supported_schema_versions: Vec<Id>, pub registered_conditions: Vec<Id>, pub required_link: RequiredLink, pub freeze_clock: Timestamp }
pub enum ContractKind { NativeRef, Envelope, Snapshot, Manifest, ExpectedSet, Trust, Receipt, Binding, Review, Ack, DisclosurePolicy, CaseSpec, ResearchResult, Certificate }
pub enum Validated { NativeRef(NativeRef), Envelope(Envelope), Snapshot(Snapshot), Manifest(Manifest), ExpectedSet(ExpectedSet), Trust(HandoffTrust), Receipt(Receipt), Binding(Binding), Review(Review), Ack(Ack), Policy(DisclosurePolicy), Case(CaseSpec), Research(ResearchResult), Certificate(Certificate) }
pub enum FaultCode { Encoding, Duplicate, OutOfRange, Limit, Unsupported, Shape, Scope, Identity, Conflict, InvalidTransition, Storage, Io, Busy, MissingPrerequisite, InvalidPath, InconsistentCut, BadArguments }
pub struct Fault { pub code: FaultCode, pub locus: Option<RelativeMemberPath> }
pub type Outcome<T> = Result<T, Fault>;

pub struct Coverage { pub expected: Vec<NativeRef>, pub present: Vec<NativeRef>, pub missing: Vec<NativeRef>, pub withheld: Vec<NativeRef>, pub unexpected: Vec<NativeRef>, pub unresolved: Vec<NativeRef> }
/// Construct only in the bounded reader from one captured byte sequence per member.
pub struct FrozenMember { path: RelativeMemberPath, identity: NativeRef, raw: Vec<u8>, envelope: Envelope }
impl FrozenMember {
    pub fn path(&self) -> &RelativeMemberPath { &self.path }
    pub fn identity(&self) -> &NativeRef { &self.identity }
    pub fn raw(&self) -> &[u8] { &self.raw }
    pub fn envelope(&self) -> &Envelope { &self.envelope }
}
pub struct FrozenPackage { manifest: Manifest, members: Vec<FrozenMember> }
impl FrozenPackage {
    pub fn manifest(&self) -> &Manifest { &self.manifest }
    pub fn members(&self) -> &[FrozenMember] { &self.members }
}

pub struct ReceiptInputs { pub bundle: Digest, pub expected: Digest, pub policy: Digest, pub trust: Option<Digest>, pub verifier: Id, pub at: Timestamp }

pub enum Reliance { CurrentScoped, Stale, Withdrawn, Unknown }
pub struct VersionEvent { pub identity: NativeRef, pub sequence: u64, pub basis: NativeRef, pub status: Reliance }

pub enum SameKey<T> { Created(T), Existing(T), Conflict }
pub struct CliReply { pub exit_code: u8, pub stdout_json: Option<Vec<u8>>, pub diagnostic_code: Option<Id> }

pub enum NativeValue { Null, Bool(bool), Integer(i64), FiniteFloat(f64), Text(String), Array(Vec<NativeValue>), Object(BTreeMap<String, Option<NativeValue>>) }

pub struct RequiredLink { pub from: NativeRef, pub to: NativeRef }

/// Implement within wire. Capture each ordinary file once, validate its bounds and
/// check membership and raw digests against those same immutable bytes.
pub trait CaptureDirectory {
    fn capture_directory(dir: &Path, limits: &Limits) -> Outcome<FrozenPackage>;
}

/// crates/wire/src/native_digest.rs
pub trait ApiFBD8261435E0 {
    fn canonicalize(value: &NativeValue) -> Outcome<Vec<u8>>;
    fn canonical_digest(value: &NativeValue) -> Outcome<Digest>;
    fn chain_digest(predecessor: &str, value: &NativeValue) -> Outcome<Digest>;
}

/// crates/wire/src/error.rs
pub trait Api3FE6F4A7AF20 {
    fn public_error(code: FaultCode, locus: Option<RelativeMemberPath>) -> Fault;
}

/// crates/wire/src/ids.rs
pub trait ApiB4CD883AE10B {
    fn parse_id(text: &str) -> Outcome<Id>;
}

/// crates/wire/src/version.rs
pub trait Api356B251B55B0 {
    fn parse_profile(text: &str) -> Outcome<ProfileId>;
    fn accept_version(kind: ContractKind, version: &str, profile: &ProfileId) -> Outcome<()>;
}

/// crates/wire/src/scope.rs
pub trait Api3E1FD070AF9A {
    fn compatible(left: &Scope, right: &Scope, kind: RecordKind, eligibility: &ScopeEligibility) -> bool;
}

/// crates/wire/src/timestamps.rs
pub trait ApiD7A5190CCB1B {
    fn parse_timestamp(text: &str) -> Outcome<Timestamp>;
}

/// crates/wire/src/canonical_value.rs
pub trait ApiC3938B54D1E7 {
    fn parse_strict(bytes: &[u8], limits: &Limits) -> Outcome<Value>;
    fn canonical_wire(value: &Value, limits: &Limits) -> Outcome<Vec<u8>>;
    fn digest_wire_value(value: &Value, limits: &Limits) -> Outcome<Digest>;
}

/// crates/wire/src/limits.rs
pub trait ApiD8370A14211C {
    fn validate_limits(limits: &Limits, maximum: &Limits) -> Outcome<()>;
}

/// crates/wire/src/wire_digest.rs
pub trait Api43BE90E95A9E {
    fn digest_bytes(bytes: &[u8]) -> Digest;
    fn digest_manifest(manifest: &Manifest) -> Outcome<Digest>;
    fn digest_checked_wire(document: &dyn WireRead) -> Digest;
}

/// crates/wire/src/references.rs
pub trait ApiA93320ED7B01 {
    fn parse_native_ref(bytes: &[u8], limits: &Limits) -> Outcome<NativeRef>;
}

/// crates/wire/src/envelope.rs
pub trait Api9BED3F24B465 {
    fn parse_envelope(bytes: &[u8], limits: &Limits) -> Outcome<Envelope>;
}

/// crates/wire/src/manifest.rs
pub trait ApiBC383A4AC14E {
    fn parse_manifest(bytes: &[u8], limits: &Limits) -> Outcome<Manifest>;
}

/// crates/wire/src/snapshot.rs
pub trait Api5B906F8CC3D6 {
    fn parse_snapshot(bytes: &[u8], limits: &Limits) -> Outcome<Snapshot>;
}

/// crates/wire/src/expected.rs
pub trait Api2F36A02CCBFC {
    fn parse_expected_set(bytes: &[u8], limits: &Limits) -> Outcome<ExpectedSet>;
}

/// crates/wire/src/trust.rs
pub trait Api33523201A30C {
    fn parse_handoff_trust(bytes: &[u8], limits: &Limits) -> Outcome<HandoffTrust>;
}

/// crates/wire/src/verification_receipt.rs
pub trait ApiCFC2C520AA51 {
    fn parse_receipt(bytes: &[u8], limits: &Limits) -> Outcome<Receipt>;
}

/// crates/wire/src/control_binding.rs
pub trait ApiCFF996034661 {
    fn parse_binding(bytes: &[u8], limits: &Limits) -> Outcome<Binding>;
}

/// crates/wire/src/review_record.rs
pub trait ApiCD41B0ECA059 {
    fn parse_review(bytes: &[u8], limits: &Limits) -> Outcome<Review>;
}

/// crates/wire/src/validation.rs
pub trait Api9A93412D984A {
    fn validate_contract(kind: ContractKind, bytes: &[u8], limits: &Limits) -> Outcome<Validated>;
}

/// crates/wire/src/lib.rs
pub trait Api8DE4DBF420FA {
    fn validate_contract(kind: ContractKind, bytes: &[u8], limits: &Limits) -> Outcome<Validated>;
}
