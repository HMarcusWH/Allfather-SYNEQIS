//! Host-authenticated preparation. The credential enters on standard input.

use std::io::{self, Read};
use std::path::Path;

use syneqis_history::{digest_value, object, text};
use syneqis_identity::local::{LocalAuthority, SessionSecret};
use syneqis_kernel::{RawDigest, Timestamp, ValidatedText};
use syneqis_outreach::Request;
use syneqis_storage::records::RecordStore;
use syneqis_wire::{CliReply, FaultCode, Outcome, Value};

use super::{database_sidecars, distinct_paths, fault, flag_values, read_input, success};

pub(super) fn prepare(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(args, &[
        "--authority-db", "--consent-db", "--request", "--request-sha256", "--content",
    ])?;
    let authority = Path::new(flags["--authority-db"]);
    let consent = Path::new(flags["--consent-db"]);
    let request = Path::new(flags["--request"]);
    let content = Path::new(flags["--content"]);
    let [a_wal, a_shm, a_journal] = database_sidecars(authority);
    let [c_wal, c_shm, c_journal] = database_sidecars(consent);
    distinct_paths(&[authority, &a_wal, &a_shm, &a_journal, consent, &c_wal, &c_shm, &c_journal, request, content])?;
    if !authority.is_file() {
        return Err(fault(FaultCode::MissingPrerequisite));
    }
    let detached = RawDigest::from_hex(flags["--request-sha256"])?;
    let request = Request::parse(&read_input(request, 16_384)?, detached)?;
    let mut secret = Vec::new();
    io::stdin().take(66).read_to_end(&mut secret).map_err(|_| fault(FaultCode::Io))?;
    let secret = std::str::from_utf8(&secret).map_err(|_| fault(FaultCode::Encoding))?;
    let secret = RawDigest::from_hex(secret.strip_suffix('\n').unwrap_or(secret))?;
    let secret = SessionSecret::from_bytes(*secret.as_bytes());
    let mut authority = LocalAuthority::open(authority)?;
    let access = authority.evaluate(&secret, request.scope(), "outreach.prepare_local")?;
    if !access.may_request() {
        return success(object([
            ("schema", text("syneqis-outreach-preparation/v1")),
            ("authority_position", Value::Integer(access.position)),
            ("reason", text(&access.reason)),
            ("draft", Value::Null),
        ]));
    }
    let at = Timestamp::try_from_text(&access.evaluated_at)?;
    let result = request.prepare(&mut RecordStore::open_existing(consent)?, &read_input(content, 8192)?, &at)?;
    let Value::Object(mut result) = result else { return Err(fault(FaultCode::Shape)); };
    result.insert("authority_position".to_owned(), Value::Integer(access.position));
    result.insert("authority_policy_sha256".to_owned(), digest_value(access.policy_digest));
    success(Value::Object(result))
}
