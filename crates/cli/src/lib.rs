//! SYNEQIS interface projection. Implementations and product binaries are outside this scaffold.
#![forbid(unsafe_code)]

use syneqis_wire::*;

/// crates/cli/src/main.rs
pub trait ApiA35A356E7C04 {
    fn run(argv: &[String]) -> Outcome<CliReply>;
}

/// crates/cli/src/fixture.rs
pub trait Api4B5C3ADE17C6 {
    fn run_fixture(argv: &[String]) -> Outcome<CliReply>;
}

/// crates/cli/src/export.rs
pub trait ApiA10697DE959B {
    fn run_export(argv: &[String]) -> Outcome<CliReply>;
}

/// crates/cli/src/review.rs
pub trait Api4D94DFD25FAA {
    fn run_review(argv: &[String]) -> Outcome<CliReply>;
}
