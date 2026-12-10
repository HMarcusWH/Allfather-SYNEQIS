//! Local fit evaluation of pinned native observation history.

use std::path::Path;

use syneqis_kernel::RawDigest;
use syneqis_storage::records::RecordStore;
use syneqis_wire::{CliReply, Outcome};

use super::{database_sidecars, distinct_paths, flag_values, limits, read_input, success};

pub(super) fn qualify(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(args, &["--db", "--request", "--request-sha256"])?;
    let database = Path::new(flags["--db"]);
    let request = Path::new(flags["--request"]);
    let [wal, shm, journal] = database_sidecars(database);
    distinct_paths(&[database, &wal, &shm, &journal, request])?;
    let pin = RawDigest::from_hex(flags["--request-sha256"])?;
    let raw = read_input(request, limits().object_bytes)?;
    success(syneqis_qualification::qualify(
        &mut RecordStore::open_existing(database)?, &raw, pin,
    )?)
}
