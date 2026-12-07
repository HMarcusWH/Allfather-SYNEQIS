//! Native identifiers, scopes and integrity digests shared by product modules.
//! The wire crate owns the rules for persisted references and UTC timestamps.
//!
//! ```compile_fail
//! use syneqis_kernel::{MissionId, ProposalId};
//! fn attach(mission: MissionId) {}
//! let proposal = ProposalId::parse("proposal-1").ok().unwrap();
//! attach(proposal);
//! ```
//!
//! ```compile_fail
//! use syneqis_kernel::{RawDigest, WireDigest};
//! fn check_disclosed(expected: WireDigest) {}
//! check_disclosed(RawDigest::of(b"1"));
//! ```
#![forbid(unsafe_code)]

mod digest;
mod identity;

pub use digest::{NativeDigest, NativeProfile, NativeReceiver, RawDigest, WireDigest};
pub use identity::*;
pub use syneqis_wire::{FromCheckedWire, NativeRef, Timestamp, ValidatedText, WireRead};
