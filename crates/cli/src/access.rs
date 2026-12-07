use std::collections::BTreeMap;
use std::path::Path;

use syneqis_identity::{replay_evidence_read, AccessFinding};
use syneqis_kernel::{
    FromCheckedWire, NativeRef, OperatorId, ProductScope, RawDigest, SourceSystemId, TenantId,
    Timestamp, ValidatedText, WireRead, WorkspaceId,
};
use syneqis_storage::records::RecordStore;
use syneqis_wire::{ApiC3938B54D1E7, CliReply, Outcome, Value, WireV1};

use super::{database_sidecars, distinct_paths, flag_values, limits, read_input, success};

pub(super) fn inspect(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(
        args,
        &[
            "--db",
            "--identity",
            "--source-system",
            "--tenant",
            "--workspace",
            "--operator",
            "--as-of",
            "--snapshot-sha256",
        ],
    )?;
    let db = Path::new(flags["--db"]);
    let identity_path = Path::new(flags["--identity"]);
    let [wal, shm, journal] = database_sidecars(db);
    distinct_paths(&[db, &wal, &shm, &journal, identity_path])?;

    let scope = ProductScope {
        source_system: SourceSystemId::parse(flags["--source-system"])?,
        tenant: TenantId::parse(flags["--tenant"])?,
        workspace: Some(WorkspaceId::parse(flags["--workspace"])?),
    };
    let operator = OperatorId::parse(flags["--operator"])?;
    let instant = Timestamp::try_from_text(flags["--as-of"])?;
    let pin = RawDigest::from_hex(flags["--snapshot-sha256"])?;
    let bounds = limits();
    let identity =
        NativeRef::try_from_wire(&read_input(identity_path, bounds.object_bytes)?, &bounds)?;
    let mut store = RecordStore::open_existing(db)?;
    let finding = replay_evidence_read(&mut store, &identity, &pin, &scope, &operator, &instant)?;

    let mut output = BTreeMap::from([
        (
            "mode".to_owned(),
            Value::Text("HISTORICAL_REPLAY".to_owned()),
        ),
        ("as_of".to_owned(), Value::Text(instant.as_str().to_owned())),
        (
            "permission".to_owned(),
            Value::Text("evidence.read".to_owned()),
        ),
        (
            "operator_id".to_owned(),
            Value::Text(operator.as_str().to_owned()),
        ),
        (
            "snapshot_ref".to_owned(),
            WireV1::parse_strict(identity.canonical_wire_bytes(), &bounds)?,
        ),
        (
            "snapshot_sha256".to_owned(),
            Value::Text(flags["--snapshot-sha256"].to_owned()),
        ),
    ]);
    match finding {
        AccessFinding::Matched { role_ids } => {
            output.insert("finding".to_owned(), Value::Text("MATCHED".to_owned()));
            output.insert(
                "matched_role_ids".to_owned(),
                Value::Array(role_ids.into_iter().map(Value::Text).collect()),
            );
        }
        AccessFinding::Denied(reason) => {
            output.insert("finding".to_owned(), Value::Text("DENIED".to_owned()));
            output.insert(
                "reason_code".to_owned(),
                Value::Text(reason.reason_code().to_owned()),
            );
        }
    }
    success(Value::Object(output))
}
