//! Local D0 recipient intake, handoff and review.
#![forbid(unsafe_code)]

use syneqis_wire::*;
use std::path::Path;

mod audience;
mod corrections;
mod error;
mod handoff;
pub mod governed_review;
pub use audience::ReleaseVersion;
pub use store::{HandoffStatus, InboxSnapshot, with_n10_snapshot};
mod inbox;
mod mapping;
mod receipt_binding;
mod review;
mod store;

pub use syneqis_storage::{SqliteSession, SqlValue};

pub struct RecipientV1;

pub enum IntakeState { Received, Pending, Acknowledged, Quarantined, Conflict, Corrected, Withdrawn }
pub struct Intent { pub id: Id, pub key: NativeRef, pub envelope_digest: Digest, pub inputs: ReceiptInputs, pub receipt_digest: Digest, pub state: IntakeState }
pub enum Reconciliation { Confirmed(Ack), Missing, Ambiguous }

pub struct PredicateDraft { pub binding: Id, pub subject: NativeRef, pub receipt: Digest, pub status: Status, pub gaps: Vec<Id> }
pub struct Prerequisites { pub expected: Digest, pub policy: Digest, pub trust: Option<Digest>, pub verifier_release: Id, pub observed_at: Timestamp }
pub struct ReviewActor { pub reviewer: Id, pub scope: Scope, pub basis: NativeRef }
pub struct HandoffPacket { pub key: NativeRef, pub receipt: Digest, pub local_reference: RelativeMemberPath }
pub struct ReviewDraft { pub packet: HandoffPacket, pub findings: Vec<PredicateDraft> }

pub trait RecipientStore {
    /// Original stores keep the historical six-field key; a new receiving
    /// profile must explicitly bind its namespace to the actual package.
    fn intake_identity(&self, subject: &NativeRef, package: &FrozenPackage) -> Outcome<Id> {
        audience::Namespace::Legacy.intake_identity(subject, package)
    }
    /// The actual native N10 store validates the receipt and retains a
    /// one-transaction write basis. Historical stores keep their original
    /// behavior. A prepared basis does not confer review authority.
    fn prepare_intake(&mut self, intent: &Intent, package: &FrozenPackage,
        receipt: &Receipt, prerequisites: &Prerequisites) -> Outcome<()> {
        let _ = (intent, package, receipt, prerequisites);
        Ok(())
    }
    fn require_review_profile(&self) -> Outcome<()> { Ok(()) }
    fn begin(&mut self) -> Outcome<Box<dyn RecipientTx + '_>>;
}
pub trait RecipientTx {
// Insert inside the existing RecipientTx trait. Preserve every inherited method unchanged.
fn append_bound_disposition(&mut self, subject: &NativeRef, review: &Review) -> Outcome<()> {
    let _ = (subject, review);
    Err(Fault { code: FaultCode::Unsupported, locus: None })
}
fn find_bound_review(&mut self, subject: &NativeRef, review_id: &Id) -> Outcome<Option<Review>> {
    let _ = (subject, review_id);
    Err(Fault { code: FaultCode::Unsupported, locus: None })
}
fn find_successor(&mut self, subject: &NativeRef, review_id: &Id) -> Outcome<Option<Review>> {
    let _ = (subject, review_id);
    Err(Fault { code: FaultCode::Unsupported, locus: None })
}
fn find_withdrawal(&mut self, subject: &NativeRef, review_id: &Id) -> Outcome<Option<VersionEvent>> {
    let _ = (subject, review_id);
    Err(Fault { code: FaultCode::Unsupported, locus: None })
}
fn append_withdrawal(&mut self, subject: &NativeRef, review_id: &Id, event: &VersionEvent) -> Outcome<SameKey<()>> {
    let _ = (subject, review_id, event);
    Err(Fault { code: FaultCode::Unsupported, locus: None })
}
    fn find_intent(&mut self, subject: &NativeRef) -> Outcome<Option<Intent>>;
    fn find_ack(&mut self, intent: &Intent) -> Outcome<Option<Ack>>;
    fn append_intent(&mut self, intent: &Intent) -> Outcome<SameKey<Intent>>;
    fn append_ack(&mut self, intent: &Intent, ack: &Ack) -> Outcome<Ack>;
    fn append_disposition(&mut self, review: &Review) -> Outcome<()>;
    fn commit(self: Box<Self>) -> Outcome<()>;
    fn rollback(self: Box<Self>) -> Outcome<()>;
}

/// crates/recipient/src/inbox.rs
pub trait Api16E0A1C8ADD9 {
    fn intake(store: &mut dyn RecipientStore, subject: &NativeRef, package: &FrozenPackage, receipt: &Receipt, prerequisites: &Prerequisites) -> Outcome<SameKey<Intent>>;
}

/// crates/recipient/src/handoff.rs
pub trait Api01143DAF75B1 {
    fn prepare(intent: &Intent, attachment: &RelativeMemberPath) -> Outcome<HandoffPacket>;
    fn record_ack(store: &mut dyn RecipientStore, intent: &Intent, ack: &Ack) -> Outcome<Ack>;
    fn reconcile(store: &mut dyn RecipientStore, intent: &Intent, observation: &Reconciliation) -> Outcome<IntakeState>;
}

/// crates/recipient/src/error.rs
pub trait Api2E2B01AFB605 {
    fn public_error(code: FaultCode, locus: Option<RelativeMemberPath>) -> Fault;
}

/// crates/recipient/src/store.rs
pub trait Api6E83CB2A0868 {
    fn open(path: &Path) -> Outcome<Box<dyn RecipientStore>>;
    fn begin(store: &mut dyn RecipientStore) -> Outcome<Box<dyn RecipientTx + '_>>;
    fn commit(tx: Box<dyn RecipientTx + '_>) -> Outcome<()>;
    fn rollback(tx: Box<dyn RecipientTx + '_>) -> Outcome<()>;
    fn append_intent(tx: &mut dyn RecipientTx, intent: &Intent) -> Outcome<SameKey<Intent>>;
    fn append_ack(tx: &mut dyn RecipientTx, intent: &Intent, ack: &Ack) -> Outcome<Ack>;
    fn append_disposition(tx: &mut dyn RecipientTx, review: &Review) -> Outcome<()>;
}

/// crates/recipient/src/receipt_binding.rs
pub trait Api79AE0833C1C6 {
    fn bind_receipt(package: &FrozenPackage, receipt: &Receipt, expect: &Prerequisites) -> Outcome<ReceiptInputs>;
}

/// crates/recipient/src/mapping.rs
pub trait Api5CE92036E095 {
    fn evaluate_binding(binding: &Binding, subject: &NativeRef, receipt: &Receipt, at: &Timestamp) -> Outcome<PredicateDraft>;
}

/// crates/recipient/src/review.rs
pub trait ApiEEC0991EE138 {
    fn append_disposition(store: &mut dyn RecipientStore, actor: &ReviewActor, draft: &PredicateDraft, review: &Review) -> Outcome<Review>;
}

/// crates/recipient/src/corrections.rs
pub trait ApiCC5415D2F39C {
    fn append_correction(store: &mut dyn RecipientStore, actor: &ReviewActor, prior: &Review, successor: &Review) -> Outcome<Review>;
    fn withdraw_reliance(store: &mut dyn RecipientStore, actor: &ReviewActor, prior: &Review, event: &VersionEvent) -> Outcome<()>;
}

/// crates/recipient/src/lib.rs
pub trait Api05BE1D8E7184 {
    fn prepare_local_review(packet: &HandoffPacket, bindings: &[Binding], receipt: &Receipt, at: &Timestamp) -> Outcome<ReviewDraft>;
}
