use std::{path::Path, process::Command};

fn exercise(mode: &str) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/exercise_check.py");
    let output = Command::new("python3")
        .args(["-B"])
        .arg(script)
        .args([env!("CARGO_BIN_EXE_syneqis-research-check"), mode])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
#[test]
fn cli_checks_raw_pins_and_bounds_file_reads() {
    exercise("public");
}
#[test]
#[ignore = "supply SYNEQIS_R00_VECTORS and SYNEQIS_RESULT_SCHEMA"]
fn cli_compares_public_case_and_both_frozen_cases() {
    exercise("full");
}
