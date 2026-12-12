use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use syneqis_cli::Api4B5C3ADE17C6;
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_source::{Api5D2A88FA6F59, FixtureStore, LocalCallback, ProducerV1, SourceStep, SourceStimulus,
    SqlSession};
use syneqis_wire::{Api43BE90E95A9E, B02Php, CaseSpec, CliReply, Digest, DigestProfile,
    FaultCode, FromCheckedWire, Id, NativeRef, Outcome, ScopedNativeId, ValidatedText, Value, WireRead, WireV1};

use super::{database_sidecars, digest_value, distinct_paths, fault, flag_values, limits, reply, success, CliV1};

const MIGRATION: &str = include_str!("../../source/migrations/001_fixture.sql");
const CATALOGUE_DIGEST: [u8; 32] = [67, 29, 154, 241, 199, 94, 111, 183, 160, 95, 244, 96, 138, 45, 176, 252, 131, 171, 211, 206, 170, 152, 240, 193, 100, 186, 228, 182, 30, 1, 209, 45];

// Synthetic inputs from the approved producer/fixtures.json pinned by the 05 storage subject.
const T01_CASE: &str = r#"{
  "case_id": "T01-allowed",
  "expected_ref": "oracle-T01-allowed",
  "fixture_clock": "2030-01-02T09:30:00.000Z",
  "fixture_input": {
    "scenario_id": "P1:T01",
    "variant_id": "allowed"
  },
  "parent_test_id": "P1:T01",
  "schema_version": "1.0",
  "source_profile": "b02-native-v1"
}"#;
const T01_FACTS: &str = r#"{
  "attempt_cap": 1,
  "clock": "2030-01-02T09:30:00.000Z",
  "default_schedule": [
    "CHECK",
    "CLAIM",
    "RESERVE",
    "MOCK",
    "ACCEPT"
  ],
  "grant_bound_request": {
    "arguments": {
      "fixture_id": "OBJ-17"
    },
    "configuration": "cfg-a",
    "operation": "read-fixture",
    "principal": "OP-1",
    "prompt": "prompt-a",
    "request_id": "RQ-017",
    "tenant": "tenant-a",
    "workspace": "lab-a"
  },
  "grant_id": "G-1",
  "grant_status": "ADMITTED",
  "incoming_request": {
    "arguments": {
      "fixture_id": "OBJ-17"
    },
    "configuration": "cfg-a",
    "operation": "read-fixture",
    "principal": "OP-1",
    "prompt": "prompt-a",
    "request_id": "RQ-017",
    "tenant": "tenant-a",
    "workspace": "lab-a"
  },
  "owner_decision": "OD-1",
  "prior_spend": 0,
  "scope": {
    "audience": "review-lab",
    "source_system": "fixture-source",
    "tenant": "tenant-a",
    "workspace": "lab-a"
  },
  "synthetic_source_review_id": "RV-017",
  "transport": "LOCAL_MOCK",
  "valid_from": "2030-01-02T09:00:00.000Z",
  "valid_until": "2030-01-02T10:00:00.000Z"
}"#;
const T04_CASE: &str = r#"{
  "case_id": "T04-foreign-workspace",
  "expected_ref": "oracle-T04-foreign-workspace",
  "fixture_clock": "2030-01-02T09:30:00.000Z",
  "fixture_input": {
    "scenario_id": "P1:T04",
    "variant_id": "foreign-workspace"
  },
  "parent_test_id": "P1:T04",
  "schema_version": "1.0",
  "source_profile": "b02-native-v1"
}"#;
const T04_FACTS: &str = r#"{
  "attempt_cap": 1,
  "clock": "2030-01-02T09:30:00.000Z",
  "default_schedule": [
    "CHECK",
    "CLAIM",
    "RESERVE",
    "MOCK",
    "ACCEPT"
  ],
  "grant_bound_request": {
    "arguments": {
      "fixture_id": "OBJ-17"
    },
    "configuration": "cfg-a",
    "operation": "read-fixture",
    "principal": "OP-1",
    "prompt": "prompt-a",
    "request_id": "RQ-017",
    "tenant": "tenant-a",
    "workspace": "lab-a"
  },
  "grant_id": "G-1",
  "grant_status": "ADMITTED",
  "incoming_request": {
    "arguments": {
      "fixture_id": "OBJ-17"
    },
    "configuration": "cfg-a",
    "operation": "read-fixture",
    "principal": "OP-1",
    "prompt": "prompt-a",
    "request_id": "RQ-017",
    "tenant": "tenant-a",
    "workspace": "lab-b"
  },
  "owner_decision": "OD-1",
  "prior_spend": 0,
  "scope": {
    "audience": "review-lab",
    "source_system": "fixture-source",
    "tenant": "tenant-a",
    "workspace": "lab-a"
  },
  "synthetic_source_review_id": "RV-017",
  "transport": "LOCAL_MOCK",
  "valid_from": "2030-01-02T09:00:00.000Z",
  "valid_until": "2030-01-02T10:00:00.000Z"
}"#;

struct SourceSession(RefCell<SqliteSession>);

impl SourceSession {
    fn open(path: &Path) -> Outcome<Self> {
        let mut connection = SqliteSession::open(path)?;
        connection.execute("BEGIN", &[])?;
        let check = Self::check_schema(&mut connection);
        let end = connection.execute(if check.is_ok() { "COMMIT" } else { "ROLLBACK" }, &[]);
        check?;
        end?;
        if connection.execute("PRAGMA journal_mode=WAL", &[])? != vec![vec![SqlValue::Text("wal".to_owned())]] {
            return Err(fault(FaultCode::Storage));
        }
        Ok(Self(RefCell::new(connection)))
    }

    fn check_schema(connection: &mut SqliteSession) -> Outcome<()> {
        let version = connection.execute("PRAGMA user_version", &[])?;
        let application = connection.execute("PRAGMA application_id", &[])?;
        let schema = connection.execute("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL", &[])?;
        if application != vec![vec![SqlValue::Integer(0)]] { return Err(fault(FaultCode::Storage)); }
        if version == vec![vec![SqlValue::Integer(0)]] && schema.is_empty() {
            return Ok(());
        }
        if version != vec![vec![SqlValue::Integer(1)]] { return Err(fault(FaultCode::Storage)); }
        let normalize = |sql: &str| sql.split_whitespace().collect::<Vec<_>>().join(" ");
        let expected = MIGRATION.split(";\n").map(str::trim).filter(|sql| sql.starts_with("CREATE "))
            .map(|sql| normalize(&sql.replace(" IF NOT EXISTS", ""))).collect::<BTreeSet<_>>();
        let actual = schema.iter().map(|row| match row.as_slice() {
            [SqlValue::Text(sql)] => Ok(normalize(sql)),
            _ => Err(fault(FaultCode::Storage)),
        }).collect::<Outcome<BTreeSet<_>>>()?;
        if expected != actual || connection.execute("PRAGMA integrity_check", &[])? != vec![vec![SqlValue::Text("ok".to_owned())]] {
            return Err(fault(FaultCode::Storage));
        }
        Ok(())
    }
}

impl SqlSession for SourceSession {
    fn migrate(&self, script: &str) -> Outcome<()> {
        self.0.borrow_mut().migrate(script)
    }

    fn statement(&self, sql: &str, params: &[SqlValue]) -> Outcome<Vec<Vec<SqlValue>>> {
        self.0.borrow_mut().execute(sql, params)
    }
}

struct Trace { directory: PathBuf }
const O_NONBLOCK: i32 = 0o4000;
const O_NOFOLLOW: i32 = 0o400000;

fn await_peer(deadline: Instant) -> Outcome<()> {
    let remaining = deadline.checked_duration_since(Instant::now()).ok_or_else(|| fault(FaultCode::Io))?;
    if remaining.is_zero() { return Err(fault(FaultCode::Io)); }
    thread::sleep(remaining.min(Duration::from_millis(5)));
    Ok(())
}

fn fifo(path: &Path, write: bool, deadline: Instant) -> Outcome<File> {
    let entry = fs::symlink_metadata(path).map_err(|_| fault(FaultCode::Io))?;
    if !entry.file_type().is_fifo() { return Err(fault(FaultCode::Io)); }
    loop {
        if Instant::now() >= deadline { return Err(fault(FaultCode::Io)); }
        match OpenOptions::new().read(!write).write(write).custom_flags(O_NONBLOCK | O_NOFOLLOW).open(path) {
            Ok(file) => {
                let opened = file.metadata().map_err(|_| fault(FaultCode::Io))?;
                if !opened.file_type().is_fifo() || opened.dev() != entry.dev() || opened.ino() != entry.ino() {
                    return Err(fault(FaultCode::Io));
                }
                return Ok(file);
            }
            // Linux returns ENXIO for a nonblocking writer with no reader.
            Err(error) if (write && error.raw_os_error() == Some(6))
                || matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => await_peer(deadline)?,
            Err(_) => return Err(fault(FaultCode::Io)),
        }
    }
}

impl LocalCallback for Trace {
    fn entered(&self, _dispatch: &ScopedNativeId, _attempt: &NativeRef, _request: &Digest) -> Outcome<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let trace = fs::symlink_metadata(&self.directory).map_err(|_| fault(FaultCode::Io))?;
        if !trace.is_dir() { return Err(fault(FaultCode::Io)); }
        let entered_path = self.directory.join("entered");
        let ack_path = self.directory.join("ack");
        if !fs::symlink_metadata(&ack_path).map_err(|_| fault(FaultCode::Io))?.file_type().is_fifo() {
            return Err(fault(FaultCode::Io));
        }
        let mut entered = fifo(&entered_path, true, deadline)?;
        let mut remaining = b"{\"event\":\"entered\"}\n".as_slice();
        while !remaining.is_empty() {
            if Instant::now() >= deadline { return Err(fault(FaultCode::Io)); }
            match entered.write(remaining) {
                Ok(0) => return Err(fault(FaultCode::Io)),
                Ok(written) => remaining = &remaining[written..],
                Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => await_peer(deadline)?,
                Err(_) => return Err(fault(FaultCode::Io)),
            }
        }
        entered.flush().map_err(|_| fault(FaultCode::Io))?;
        drop(entered);
        let mut ack = fifo(&ack_path, false, deadline)?;
        let expected = b"OK\n";
        let mut buffer = [0; 4];
        let mut read = 0;
        loop {
            if Instant::now() >= deadline { return Err(fault(FaultCode::Io)); }
            match ack.read(&mut buffer[read..]) {
                Ok(0) if read == 0 => await_peer(deadline)?,
                Ok(0) => return Err(fault(FaultCode::Io)),
                Ok(length) => {
                    read += length;
                    if !expected.starts_with(&buffer[..read]) { return Err(fault(FaultCode::Io)); }
                    if read == expected.len() { return Ok(()); }
                }
                Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => await_peer(deadline)?,
                Err(_) => return Err(fault(FaultCode::Io)),
            }
        }
    }
}

fn check_output(path: &Path) -> Outcome<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(fault(FaultCode::Busy)),
        Err(error) if error.kind() == ErrorKind::NotFound && path.file_name().is_some() => Ok(()),
        Err(_) => Err(fault(FaultCode::Io)),
    }
}

fn snapshot_file(path: &Path, bytes: &[u8]) -> Outcome<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let lexical_parent = path.parent().ok_or_else(|| fault(FaultCode::Io))?;
    let parent = if lexical_parent.as_os_str().is_empty() { Path::new(".") } else { lexical_parent };
    for _ in 0..32 {
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(".syneqis-snapshot-{}-{serial}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary) {
            Ok(mut file) => {
                let result = (|| {
                    file.write_all(bytes).map_err(|_| fault(FaultCode::Io))?;
                    file.sync_all().map_err(|_| fault(FaultCode::Io))?;
                    fs::hard_link(&temporary, path).map_err(|error| fault(if error.kind() == ErrorKind::AlreadyExists {
                        FaultCode::Busy
                    } else { FaultCode::Io }))?;
                    Ok(())
                })();
                drop(file);
                let cleanup = fs::remove_file(&temporary);
                result?;
                cleanup.map_err(|_| fault(FaultCode::Io))?;
                return File::open(parent).and_then(|directory| directory.sync_all()).map_err(|_| fault(FaultCode::Io));
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => (),
            Err(_) => return Err(fault(FaultCode::Io)),
        }
    }
    Err(fault(FaultCode::Busy))
}

fn inputs(case_id: &str) -> Outcome<(CaseSpec, SourceStimulus, &'static str)> {
    let (definition, facts, scenario, variant) = match case_id {
        "T01-allowed" => (T01_CASE, T01_FACTS, "P1:T01", "allowed"),
        "T04-foreign-workspace" => (T04_CASE, T04_FACTS, "P1:T04", "foreign-workspace"),
        _ => return Err(fault(FaultCode::BadArguments)),
    };
    let limits = limits();
    let case = CaseSpec::try_from_wire(definition.as_bytes(), &limits)?;
    let stimulus = SourceStimulus {
        scenario_id: Id::try_from_text(scenario)?, variant_id: Id::try_from_text(variant)?,
        source_catalogue_digest: Digest { profile: DigestProfile::Raw, sha256: CATALOGUE_DIGEST },
        initial_facts: B02Php::decode_native_json(facts.as_bytes())?,
        actions: vec![SourceStep::Check, SourceStep::Claim, SourceStep::Reserve, SourceStep::Mock, SourceStep::Accept],
    };
    Ok((case, stimulus, facts))
}

// Capture the original synthetic authority input before any request is admitted.
// A new database is mandatory. This operation never invokes the callback.
pub(super) fn prepare(argv: &[String]) -> Outcome<CliReply> {
    use syneqis_source::SourceStore;
    use syneqis_wire::ApiC3938B54D1E7;
    let args = flag_values(argv, &["--case", "--db"])?;
    let path = Path::new(args["--db"]);
    let (_, stimulus, facts) = inputs(args["--case"])?;
    for sidecar in database_sidecars(path) { check_output(&sidecar)?; }
    OpenOptions::new().create_new(true).write(true).mode(0o600).open(path)
        .map_err(|e| fault(if e.kind() == ErrorKind::AlreadyExists { FaultCode::Busy } else { FaultCode::Io }))?;
    struct NoEffect;
    impl LocalCallback for NoEffect {
        fn entered(&self, _: &ScopedNativeId, _: &NativeRef, _: &Digest) -> Outcome<()> {
            Err(fault(FaultCode::InvalidTransition))
        }
    }
    let mut store = FixtureStore::open(Box::new(SourceSession::open(path)?), Box::new(NoEffect), "track-a-1")?;
    store.prepare_fixture(&stimulus)?;
    success(WireV1::parse_strict(facts.as_bytes(), &limits())?)
}

pub(super) fn command(argv: &[String]) -> Outcome<CliReply> {
    let args = flag_values(argv, &["--case", "--db", "--snapshot", "--trace", "--release"])?;
    let case_id = args["--case"];
    let (case, stimulus, _) = inputs(case_id)?;
    let db = Path::new(args["--db"]);
    let out = Path::new(args["--snapshot"]);
    let trace = Path::new(args["--trace"]);
    let release = Id::try_from_text(args["--release"])?;
    check_output(out)?;
    let database_files = database_sidecars(db);
    distinct_paths(&[db, out, trace, &database_files[0], &database_files[1], &database_files[2]])?;

    let mut store = FixtureStore::open(Box::new(SourceSession::open(db)?), Box::new(Trace { directory: trace.to_owned() }), release.as_str())?;
    let snapshot = ProducerV1::run_case(&case, &stimulus, &mut store)?;
    drop(store);
    snapshot_file(out, snapshot.canonical_wire_bytes())?;
    success(Value::Object([
        ("case_id".to_owned(), Value::Text(case_id.to_owned())),
        ("snapshot_digest".to_owned(), digest_value(&WireV1::digest_checked_wire(&snapshot))),
    ].into_iter().collect()))
}

/// Fixed historical source-data correction, never a fixture execution.
pub(super) fn correct_t04(argv:&[String])->Outcome<CliReply>{
    let args=flag_values(argv,&["--db","--predecessor","--predecessor-sha256","--snapshot"])?;
    let db=Path::new(args["--db"]);
    let prior=Path::new(args["--predecessor"]);
    let out=Path::new(args["--snapshot"]);
    check_output(out)?;
    let database_files=database_sidecars(db);
    distinct_paths(&[db,prior,out,&database_files[0],&database_files[1],&database_files[2]])?;
    if !fs::symlink_metadata(db).map_err(|_|fault(FaultCode::MissingPrerequisite))?.file_type().is_file(){
        return Err(fault(FaultCode::InvalidPath));
    }
    let raw=super::read_input(prior,65536)?;
    let predecessor=syneqis_wire::Snapshot::try_from_wire(&raw,&limits())?;
    let pin=WireV1::digest_checked_wire(&predecessor);
    if raw!=predecessor.canonical_wire_bytes() || super::hex(&pin.sha256)!=args["--predecessor-sha256"]
        || args["--predecessor-sha256"]!=syneqis_source::T04_ORIGINAL_CUT_PIN
    {return Err(fault(FaultCode::Identity));}
    let mut store=FixtureStore::open(Box::new(SourceSession::open(db)?),
        Box::new(Trace{directory:db.parent().unwrap_or_else(||Path::new(".")).to_path_buf()}),"n10-fixture")?;
    let corrected=store.correct_t04_configuration(&predecessor,&pin)?;
    drop(store);
    snapshot_file(out,corrected.canonical_wire_bytes())?;
    success(Value::Object([
        ("schema".to_owned(),Value::Text("syneqis-t04-source-correction/v1".to_owned())),
        ("predecessor".to_owned(),digest_value(&pin)),
        ("snapshot_digest".to_owned(),digest_value(&WireV1::digest_checked_wire(&corrected))),
        ("source_version".to_owned(),Value::Text("2".to_owned())),
        ("execution".to_owned(),Value::Text("NO_NEW_EXECUTION".to_owned())),
    ].into_iter().collect()))
}

impl Api4B5C3ADE17C6 for CliV1 {
    fn run_fixture(argv: &[String]) -> Outcome<CliReply> { reply(command(argv)) }
}

#[cfg(test)]
mod store_admission_tests {
    use super::*;
    use std::sync::Barrier;

    struct Database(PathBuf);

    impl Database {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("syneqis-source-{name}-{}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> PathBuf { self.0.join("fixture.sqlite") }

        fn connection(&self) -> SqliteSession { SqliteSession::open(&self.path()).ok().expect("open test database") }

        fn open_store(&self) -> Outcome<FixtureStore> {
            // Exercise the public library entry point without the CLI's separate preflight.
            let session = SourceSession(RefCell::new(SqliteSession::open(&self.path())?));
            FixtureStore::open(Box::new(session), Box::new(Trace { directory: self.0.clone() }), "test")
        }
    }

    impl Drop for Database {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    fn metadata(db: &mut SqliteSession) -> Vec<Vec<Vec<SqlValue>>> {
        ["PRAGMA application_id", "PRAGMA user_version", "SELECT type,name,sql FROM sqlite_schema ORDER BY type,name"]
            .iter().map(|sql| db.execute(sql, &[]).ok().expect("inspect database metadata")).collect()
    }

    mod restart;

    #[test]
    fn corrected_source_rolls_back_after_second_insert_failure() {
        use std::cell::Cell;
        struct FailSecond {inner:SourceSession,inserts:Cell<u32>}
        impl SqlSession for FailSecond {
            fn migrate(&self,script:&str)->Outcome<()>{self.inner.migrate(script)}
            fn statement(&self,sql:&str,params:&[SqlValue])->Outcome<Vec<Vec<SqlValue>>>{
                if sql=="INSERT INTO fixture_rows VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
                    && params.get(6)==Some(&SqlValue::Text("2".into())){
                    self.inserts.set(self.inserts.get()+1);
                    if self.inserts.get()==2{return Err(fault(FaultCode::Storage));}
                }
                self.inner.statement(sql,params)
            }
        }
        let file=Database::new("source-correction-rollback");
        let trace=file.0.join("trace");fs::create_dir(&trace).unwrap();
        let db=file.path();let prior=file.0.join("original.json");
        let arg=|p:&Path|p.to_str().unwrap().to_owned();
        command(&["--case".into(),"T04-foreign-workspace".into(),"--db".into(),arg(&db),
            "--snapshot".into(),arg(&prior),"--trace".into(),arg(&trace),"--release".into(),"n10-fixture".into()])
            .ok().expect("original fixture");
        let raw=fs::read(&prior).unwrap();
        let snapshot=syneqis_wire::Snapshot::try_from_wire(&raw,&limits()).ok().expect("original snapshot");
        let pin=WireV1::digest_checked_wire(&snapshot);
        let mut store=FixtureStore::open(Box::new(FailSecond{inner:SourceSession::open(&db).ok().expect("source DB"),
            inserts:Cell::new(0)}),Box::new(Trace{directory:trace}),"n10-fixture").ok().expect("fixture store");
        assert!(matches!(store.correct_t04_configuration(&snapshot,&pin),Err(syneqis_wire::Fault{code:FaultCode::Storage,..})));
        drop(store);
        let mut session=file.connection();
        assert_eq!(session.execute("SELECT count(*) FROM fixture_rows",&[]).ok().unwrap(),
            vec![vec![SqlValue::Integer(3)]]);
        assert_eq!(session.execute("SELECT count(*) FROM fixture_rows WHERE version='2'",&[]).ok().unwrap(),
            vec![vec![SqlValue::Integer(0)]]);
        drop(session);
        correct_t04(&["--db".into(),arg(&db),"--predecessor".into(),arg(&prior),
            "--predecessor-sha256".into(),syneqis_source::T04_ORIGINAL_CUT_PIN.into(),
            "--snapshot".into(),arg(&file.0.join("corrected.json"))]).ok().expect("recovery");
        assert_eq!(file.connection().execute("SELECT count(*) FROM fixture_rows",&[]).ok().unwrap(),
            vec![vec![SqlValue::Integer(6)]]);
    }

    #[test]
    fn foreign_unversioned_database_is_untouched() {
        let file = Database::new("foreign-schema");
        let mut db = file.connection();
        db.execute("CREATE TABLE other(value TEXT)", &[]).ok().expect("create existing table");
        db.execute("INSERT INTO other VALUES ('preserve')", &[]).ok().expect("seed existing data");
        let before = metadata(&mut db);
        assert!(matches!(file.open_store(), Err(e) if matches!(e.code, FaultCode::Storage)));
        assert_eq!(metadata(&mut db), before);
        assert_eq!(db.execute("SELECT value FROM other", &[]).ok().expect("read existing data"), [[SqlValue::Text("preserve".into())]]);
    }

    #[test]
    fn foreign_application_marker_is_preserved() {
        let file = Database::new("foreign-application");
        let mut db = file.connection();
        db.execute("PRAGMA application_id=12345", &[]).ok().expect("mark existing application");
        let before = metadata(&mut db);
        assert!(matches!(file.open_store(), Err(e) if matches!(e.code, FaultCode::Storage)));
        assert_eq!(metadata(&mut db), before);
    }

    #[test]
    fn database_from_the_original_migration_reopens_while_a_writer_is_active() {
        let file = Database::new("prior-version");
        let mut db = file.connection();
        db.migrate(MIGRATION).ok().expect("install previous schema");
        let before = metadata(&mut db);
        db.execute("BEGIN IMMEDIATE", &[]).ok().expect("reserve writer");
        drop(file.open_store().ok().expect("reopen existing schema for reading"));
        db.execute("ROLLBACK", &[]).ok().expect("release writer");
        assert_eq!(metadata(&mut db), before);
    }

    #[test]
    fn incomplete_initialization_rolls_back() {
        struct InterruptedSession(SourceSession);

        impl SqlSession for InterruptedSession {
            fn migrate(&self, script: &str) -> Outcome<()> { self.0.migrate(script) }

            fn statement(&self, sql: &str, params: &[SqlValue]) -> Outcome<Vec<Vec<SqlValue>>> {
                if sql.starts_with("CREATE TABLE IF NOT EXISTS fixture_rows ") {
                    return Err(fault(FaultCode::Storage));
                }
                self.0.statement(sql, params)
            }
        }

        let file = Database::new("rollback");
        let mut db = file.connection();
        let before = metadata(&mut db);
        let session = InterruptedSession(SourceSession(RefCell::new(file.connection())));
        let opened = FixtureStore::open(Box::new(session), Box::new(Trace { directory: file.0.clone() }), "test");
        assert!(matches!(opened, Err(e) if matches!(e.code, FaultCode::Storage)));
        assert_eq!(metadata(&mut db), before);
        drop(file.open_store().ok().expect("retry interrupted initialization"));
    }

    #[test]
    fn concurrent_first_opens_produce_one_reopenable_store() {
        let file = Database::new("concurrent");
        let start = Barrier::new(2);
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| { start.wait(); drop(file.open_store().ok().expect("open fixture store")); });
            }
        });
        let mut db = file.connection();
        let before = metadata(&mut db);
        assert_eq!(before[1], [[SqlValue::Integer(1)]]);
        drop(file.open_store().ok().expect("open fixture store"));
        assert_eq!(metadata(&mut db), before);
    }
}
