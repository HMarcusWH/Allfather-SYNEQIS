//! SYNEQIS interface projection. Implementations and product binaries are outside this scaffold.
#![forbid(unsafe_code)]

use syneqis_wire::*;
use std::path::{Path, PathBuf};

pub struct JoinReport { pub selected: Vec<NativeRef>, pub unresolved: Vec<NativeRef>, pub out_of_scope: Vec<NativeRef> }

pub struct ExportReceipt { pub bundle: Digest, pub directory: PathBuf, pub count: u32 }

pub struct LocalDisclosure { pub envelope: Option<Envelope>, pub withheld: Vec<Id> }

mod alias_index;
pub use alias_index::AudienceAliases;
mod scoped_metadata;
pub use scoped_metadata::{AliasCustody, MetadataAuthorization, ReconciliationPins};
mod bundle;
mod coverage;
mod disclosure;
mod error;
mod joins;
mod package_paths;

pub use bundle::PreparedBundle;

pub struct ExportV1;

impl ApiFBBD9BFE814A for ExportV1 {
    fn export_snapshot(
        snapshot: &Snapshot, policy: &DisclosurePolicy, expected_set_id: &Id,
        expected_set_digest: &Digest, out: &Path,
    ) -> Outcome<ExportReceipt> {
        Self::assemble_bundle(snapshot, policy, expected_set_id, expected_set_digest, out)
    }
}

/// crates/export/src/disclosure.rs
pub trait Api467D458C9633 {
    fn project_for_audience(record: &Envelope, policy: &DisclosurePolicy) -> Outcome<LocalDisclosure>;
}

/// crates/export/src/bundle.rs
pub trait ApiC1E88852D965 {
    fn assemble_bundle(snapshot: &Snapshot, policy: &DisclosurePolicy, expected_set_id: &Id, expected_set_digest: &Digest, out: &Path) -> Outcome<ExportReceipt>;
}

/// crates/export/src/error.rs
pub trait Api1CD53763C8C4 {
    fn public_error(code: FaultCode, locus: Option<RelativeMemberPath>) -> Fault;
}

/// crates/export/src/joins.rs
pub trait ApiDDA595EA7ABB {
    fn join_snapshot(snapshot: &Snapshot, policy: &DisclosurePolicy) -> Outcome<JoinReport>;
}

/// crates/export/src/coverage.rs
pub trait ApiE1776DF69749 {
    fn account_for_selection(snapshot: &Snapshot, selected: &[NativeRef], withheld: &[NativeRef]) -> Outcome<Coverage>;
}

/// crates/export/src/package_paths.rs
pub trait Api586245F122CC {
    fn checked_member_path(kind: RecordKind, identity: &NativeRef) -> Outcome<RelativeMemberPath>;
}

/// crates/export/src/lib.rs
pub trait ApiFBBD9BFE814A {
    fn export_snapshot(snapshot: &Snapshot, policy: &DisclosurePolicy, expected_set_id: &Id, expected_set_digest: &Digest, out: &Path) -> Outcome<ExportReceipt>;
}
