use crate::{Api4BEDA9D401F7, VerifierV1};
use std::path::Path;
use syneqis_wire::{CaptureDirectory, FrozenPackage, Limits, Outcome, WireV1};

impl Api4BEDA9D401F7 for VerifierV1 {
    fn open_bounded_bundle(dir: &Path, limits: &Limits) -> Outcome<FrozenPackage> {
        <WireV1 as CaptureDirectory>::capture_directory(dir, limits)
    }
}
