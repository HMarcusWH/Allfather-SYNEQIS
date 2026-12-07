//! Source-attributed selection accounting for an immutable cut.

use std::collections::BTreeSet;

use syneqis_wire::{ApiC3938B54D1E7, Coverage, FaultCode, NativeRef, Outcome, Snapshot, WireRead, WireV1};

use crate::disclosure::hard_limits;
use crate::error::fault;
use crate::joins::{index_cut, refs, CutIndex};
use crate::{ApiE1776DF69749, ExportV1};

fn selection(ids: &[NativeRef], inventory: &CutIndex) -> Outcome<BTreeSet<Vec<u8>>> {
    let mut seen = BTreeSet::new();
    for identity in ids {
        let bytes = identity.canonical_wire_bytes();
        if !inventory.rows.contains_key(bytes) || !seen.insert(bytes.to_vec()) {
            return Err(fault(FaultCode::Identity));
        }
    }
    Ok(seen)
}

impl ApiE1776DF69749 for ExportV1 {
    fn account_for_selection(
        snapshot: &Snapshot,
        selected: &[NativeRef],
        withheld: &[NativeRef],
    ) -> Outcome<Coverage> {
        let limits = hard_limits();
        let cut = WireV1::parse_strict(snapshot.canonical_wire_bytes(), &limits)?;
        let inventory = index_cut(&cut, &limits)?;
        let selected = selection(selected, &inventory)?;
        let withheld = selection(withheld, &inventory)?;
        if !selected.is_disjoint(&withheld) {
            return Err(fault(FaultCode::Identity));
        }
        let missing = inventory.rows.keys().filter(|identity| {
            !selected.contains(*identity) && !withheld.contains(*identity)
        });
        Ok(Coverage {
            expected: refs(inventory.rows.keys(), &limits)?,
            present: refs(&selected, &limits)?,
            missing: refs(missing, &limits)?,
            withheld: refs(&withheld, &limits)?,
            unexpected: Vec::new(),
            unresolved: refs(&inventory.unresolved, &limits)?,
        })
    }
}
