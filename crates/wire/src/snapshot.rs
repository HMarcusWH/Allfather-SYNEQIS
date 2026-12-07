use crate::validation::decode;
use crate::{Api5B906F8CC3D6, ContractKind, Snapshot, SourceSnapshotTag, Limits, Outcome, WireV1};

impl Api5B906F8CC3D6 for WireV1 {
    fn parse_snapshot(bytes: &[u8], limits: &Limits) -> Outcome<Snapshot> {
        decode::<SourceSnapshotTag>(ContractKind::Snapshot, bytes, limits)
    }
}
