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

/// UTC milliseconds on a common Gregorian scale, for differences between wire timestamps.
/// This number is relative to a March calendar origin, not the Unix epoch.
pub fn utc_millis(input: &str) -> syneqis_wire::Outcome<i64> {
    Timestamp::try_from_text(input)?;
    let number = |a: usize, b: usize| input[a..b].parse::<i64>().map_err(|_| syneqis_wire::Fault {
        code: syneqis_wire::FaultCode::Shape, locus: None,
    });
    let year = number(0, 4)?;
    let month = number(5, 7)?;
    let y = year - i64::from(month <= 2);
    let m = if month > 2 { month - 3 } else { month + 9 };
    let day = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + number(8, 10)?;
    Ok(
        ((day * 24 + number(11, 13)?) * 60 + number(14, 16)?) * 60000
            + number(17, 19)? * 1000
            + number(20, 23)?,
    )
}
