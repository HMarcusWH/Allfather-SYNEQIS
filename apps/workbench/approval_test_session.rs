//! Issue independent and requester sessions in a private synthetic test database.

use std::fmt::Write;
use std::path::Path;
use syneqis_identity::local::LocalAuthority;
use syneqis_kernel::OperatorId;

fn main() {
    let path = std::env::args_os().nth(1).expect("fixture database path");
    let mut store = LocalAuthority::open(Path::new(&path)).unwrap_or_else(|_| panic!("test database"));
    for actor in ["human", "producer"] {
        let operator = OperatorId::parse(actor).unwrap_or_else(|_| panic!("test operator"));
        let session = store.issue_session(&operator, 300).unwrap_or_else(|_| panic!("test session"));
        let mut secret = String::new();
        for byte in session.secret.as_bytes() {
            write!(secret, "{byte:02x}").expect("write string");
        }
        println!("{secret}");
    }
}
