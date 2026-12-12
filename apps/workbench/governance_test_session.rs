//! Provision the synthetic N03 actors for the browser integration test.

use std::fmt::Write;
use std::path::Path;
use syneqis_identity::local::LocalAuthority;
use syneqis_kernel::{OperatorId, RawDigest};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [mode, inbox, policy] = args.as_slice() {
        assert_eq!(mode, "--n10");
        let mut authority = syneqis_identity::local::recipient_review::RecipientReviewAuthority::open(
            Path::new(inbox)).ok().expect("fixture inbox");
        let policy = std::fs::read(policy).ok().expect("fixture policy");
        authority.install_policy(None, &policy, &RawDigest::of(&policy)).ok().expect("fixture permissions");
        let actor = OperatorId::parse("full-reviewer").ok().expect("fixture actor");
        let session = authority.issue_session(&actor, 300).ok().expect("fixture session");
        for byte in session.secret.as_bytes() { print!("{byte:02x}"); }
        println!();
        return;
    }
    let [database, policy] = args.as_slice() else { panic!("expected test database and policy") };
    let policy = std::fs::read(policy).expect("synthetic N03 policy");
    let mut store = LocalAuthority::open(Path::new(database)).unwrap_or_else(|_| panic!("local N03"));
    store.install_policy(None, &policy, &RawDigest::of(&policy)).unwrap_or_else(|_| panic!("test policy"));
    for actor in ["submitter", "reviewer"] {
        let actor = OperatorId::parse(actor).unwrap_or_else(|_| panic!("actor"));
        let session = store.issue_session(&actor, 300).unwrap_or_else(|_| panic!("session"));
        let mut secret = String::new();
        for byte in session.secret.as_bytes() {
            write!(secret, "{byte:02x}").expect("string write");
        }
        println!("{secret}");
    }
}
