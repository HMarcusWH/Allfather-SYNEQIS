//! SYNEQIS interface projection. Implementations and product binaries are outside this scaffold.
#![forbid(unsafe_code)]

use syneqis_wire::*;
use std::path::Path;

mod coverage;
mod decision;
mod error;
mod integrity;
mod native;
mod parser;
mod receipt;
mod references;
mod trust;
mod verify;

pub struct VerifierV1;

impl ApiFAFBF5366032 for VerifierV1 {
    fn verify_bundle(package: &FrozenPackage, expected: &ExpectedSet, trust: Option<&HandoffTrust>, policy: &VerifierPolicy, disclosure: &DisclosurePolicy, witnesses: &NativeWitnesses, at: &Timestamp, verifier: &Id) -> Outcome<Receipt> {
        <Self as Api29768AFF84A6>::verify_bundle(package, expected, trust, policy, disclosure, witnesses, at, verifier)
    }
}


pub struct NativeProofInput { pub identity: NativeRef, pub kind: RecordKind, pub profile: DigestProfile, pub preimage: Option<NativeValue> }
/// A journal's initial predecessor is native null. A later bounded cut carries its predecessor.
pub enum JournalPredecessor { GenesisNull, Known(Digest) }
pub struct JournalAnchor { pub stream: Id, pub scope: Scope, pub start: u64, pub end: u64, pub prior: JournalPredecessor, pub head: Option<Digest> }
/// The M10 genesis or previous ledger digest is always explicit.
pub struct LedgerAnchor { pub stream: Id, pub scope: Scope, pub start: u64, pub end: u64, pub prior: Digest, pub head: Digest }
pub struct NativeWitnesses { pub inputs: Vec<NativeProofInput>, pub journal_anchors: Vec<JournalAnchor>, pub ledger_anchors: Vec<LedgerAnchor> }

/// crates/verifier/src/references.rs
pub trait Api57473E71B434 {
    fn check_references(package: &FrozenPackage, scope: &Scope) -> Outcome<Vec<Check>>;
}

/// crates/verifier/src/decision.rs
pub trait Api34A8A09ACF34 {
    fn check_decision_integrity(row: &Envelope, witness: &NativeProofInput, package: &FrozenPackage) -> Outcome<Vec<Check>>;
}

/// crates/verifier/src/native/ledger.rs
pub trait Api49FCC3B19464 {
    fn verify_ledger(stream: &[Envelope], inputs: &[NativeProofInput], anchor: &LedgerAnchor) -> Outcome<Vec<Check>>;
}

/// crates/verifier/src/lib.rs
pub trait ApiFAFBF5366032 {
    fn verify_bundle(package: &FrozenPackage, expected: &ExpectedSet, trust: Option<&HandoffTrust>, policy: &VerifierPolicy, disclosure: &DisclosurePolicy, witnesses: &NativeWitnesses, at: &Timestamp, verifier: &Id) -> Outcome<Receipt>;
}

/// crates/verifier/src/native/journal.rs
pub trait ApiE565BAD025CC {
    fn verify_journal_v1_v2(stream: &[Envelope], inputs: &[NativeProofInput], anchor: &JournalAnchor) -> Outcome<Vec<Check>>;
}

/// crates/verifier/src/verify.rs
pub trait Api29768AFF84A6 {
    fn verify_bundle(package: &FrozenPackage, expected: &ExpectedSet, trust: Option<&HandoffTrust>, policy: &VerifierPolicy, disclosure: &DisclosurePolicy, witnesses: &NativeWitnesses, at: &Timestamp, verifier: &Id) -> Outcome<Receipt>;
}

/// crates/verifier/src/trust.rs
pub trait Api45E7CC484F6F {
    fn check_trust(manifest: &Manifest, expected: &ExpectedSet, trust: Option<&HandoffTrust>, policy: &VerifierPolicy, at: &Timestamp) -> Outcome<Check>;
}

/// crates/verifier/src/main.rs
pub trait Api73E38FA00F15 {
    fn run_verify(argv: &[String]) -> Outcome<CliReply>;
}

/// crates/verifier/src/error.rs
pub trait ApiD66DF820FFC5 {
    fn public_error(code: FaultCode, locus: Option<RelativeMemberPath>) -> Fault;
}

/// crates/verifier/src/parser.rs
pub trait Api4BEDA9D401F7 {
    fn open_bounded_bundle(dir: &Path, limits: &Limits) -> Outcome<FrozenPackage>;
}

/// crates/verifier/src/integrity.rs
pub trait ApiC4D54B086349 {
    fn check_disclosed_bytes(package: &FrozenPackage) -> Outcome<Vec<Check>>;
}

/// crates/verifier/src/native/mod.rs
pub trait Api59E2EB4D4779 {
    fn select_native_profile(envelope: &Envelope) -> Outcome<DigestProfile>;
}

/// crates/verifier/src/coverage.rs
pub trait ApiC9CB5F1064A2 {
    fn compare_expected(expected: &ExpectedSet, package: &FrozenPackage, checks: &[Check]) -> Outcome<Coverage>;
}

/// crates/verifier/src/receipt.rs
pub trait Api75FC300C36DF {
    fn make_receipt(checks: &[Check], coverage: &Coverage, inputs: &ReceiptInputs, residuals: &[Gap]) -> Outcome<Receipt>;
}
