//! Shared local SQLite sessions for product-owned stores.
#![forbid(unsafe_code)]

pub mod records;

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use syneqis_wire::*;

const SESSION_PROGRAM: &str = r#""""Frozen local D0 SQLite session. Input comes from the owning Rust adapter on its private pipe."""
import hashlib
from pathlib import Path
import sqlite3
import sys

# MIGRATE accepts only the exact release-owned scripts (including N10's separate inbox schema).
MIGRATIONS = {
    "d520bff570593b0f89aa3ea061826c02583653db61affdec4c0127743e0b879e",
    "889281ca037ca707b4c8ed82959c6156cdc2282042a2ea487f07d2b5069ac20d",
    "9d9b473e2057fe77710d8cb2d33b687dd0536828e3a788c666b9266ddbb9695c",
}


def unpack(field):
    tag, body = field[:1], field[1:]
    if tag == "N" and not body:
        return None
    if tag == "I":
        return int(body)
    if tag in {"T","B"}:
        raw = bytes.fromhex(body)
        return raw.decode("utf-8") if tag == "T" else raw
    raise ValueError("bad value")


def pack(value):
    if value is None:
        return "N"
    if type(value) is int:
        return "I"+str(value)
    if type(value) is str:
        return "T"+value.encode("utf-8").hex()
    if type(value) is bytes:
        return "B"+value.hex()
    raise ValueError("unsupported column type")


def serve(path, read_only):
    target = Path(path).as_uri() + "?mode=ro" if read_only else path
    db = sqlite3.connect(target, uri=read_only, isolation_level=None, timeout=10)
    try:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA trusted_schema=OFF")
        for line in sys.stdin:
            try:
                op, *values = line.rstrip("\n").split("\t")
                args = [unpack(v) for v in values]
                if not args or type(args[0]) is not str:
                    raise ValueError("missing SQL")
                sql,*params = args
                if op == "MIGRATE" and not params and not db.in_transaction and hashlib.sha256(sql.encode()).hexdigest() in MIGRATIONS:
                    db.executescript(sql)
                    rows = ()
                elif op == "SQL":
                    rows = db.execute(sql, params)
                else:
                    raise ValueError("invalid request")
                for row in rows:
                    print("ROW"+"".join("\t"+pack(v) for v in row))
                print("END", flush=True)
            except (OverflowError,ValueError,sqlite3.Error) as exc:
                code = getattr(exc,"sqlite_errorcode",0) or 0
                print("BUSY" if (code & 0xff) in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED) else "ERR", flush=True)
    finally:
        db.close()


if __name__ == "__main__":
    serve(sys.argv[1], sys.argv[2] == "ro")
"#;

const MAX_FRAME: usize = 2 * 67_108_864 + 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SqlValue {
    Null,
    Integer(i64),
    Text(String),
    Blob(Vec<u8>),
}

fn fault(code: FaultCode) -> Fault { Fault { code, locus: None } }
fn storage() -> Fault { fault(FaultCode::Storage) }
fn hex(value: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut result = String::with_capacity(value.len() * 2);
    for &byte in value {
        result.push(char::from(DIGITS[usize::from(byte >> 4)]));
        result.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    result
}

fn unhex(bytes: &[u8]) -> Outcome<Vec<u8>> {
    fn nibble(v: u8) -> Outcome<u8> {
        match v {
            b'0'..=b'9' => Ok(v - b'0'),
            b'a'..=b'f' => Ok(v - b'a' + 10),
            _ => Err(storage()),
        }
    }
    if bytes.len() % 2 != 0 { return Err(storage()); }
    bytes.chunks_exact(2).map(|p| Ok((nibble(p[0])? << 4) | nibble(p[1])?)).collect()
}

fn pack(param: &SqlValue, frame: &mut String) -> Outcome<()> {
    let size = match param {
        SqlValue::Null => 1,
        SqlValue::Integer(_) => 22,
        SqlValue::Text(s) => s.len().checked_mul(2).and_then(|n| n.checked_add(1)).ok_or_else(storage)?,
        SqlValue::Blob(b) => b.len().checked_mul(2).and_then(|n| n.checked_add(1)).ok_or_else(storage)?,
    };
    if frame.len().checked_add(size).and_then(|n| n.checked_add(2)).is_none_or(|n| n > MAX_FRAME) {
        return Err(storage());
    }
    frame.push('\t');
    match param {
        SqlValue::Null => frame.push('N'),
        SqlValue::Integer(i) => { frame.push('I'); frame.push_str(&i.to_string()); }
        SqlValue::Text(s) => { frame.push('T'); frame.push_str(&hex(s.as_bytes())); }
        SqlValue::Blob(b) => { frame.push('B'); frame.push_str(&hex(b)); }
    }
    Ok(())
}

fn unpack(field: &[u8]) -> Outcome<SqlValue> {
    let (tag, body) = field.split_first().ok_or_else(storage)?;
    match *tag {
        b'N' if body.is_empty() => Ok(SqlValue::Null),
        b'I' => {
            let digits = std::str::from_utf8(body).map_err(|_| storage())?;
            let value = digits.parse::<i64>().map_err(|_| storage())?;
            if value.to_string() != digits { return Err(storage()); }
            Ok(SqlValue::Integer(value))
        }
        b'T' => Ok(SqlValue::Text(String::from_utf8(unhex(body)?).map_err(|_| storage())?)),
        b'B' => Ok(SqlValue::Blob(unhex(body)?)),
        _ => Err(storage()),
    }
}

pub fn prepare_database_path(path: &Path) -> Outcome<PathBuf> {
    let path = path.file_name().and_then(|_| path.to_str()).ok_or_else(|| fault(FaultCode::InvalidPath))?;
    let path = Path::new(path);
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_file() => return Err(fault(FaultCode::InvalidPath)),
        Ok(_) => (),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(path) {
                Ok(_) => (),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(_) => return Err(fault(FaultCode::Io)),
            }
        }
        Err(_) => return Err(fault(FaultCode::Io)),
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| fault(FaultCode::Io))?;
    if !metadata.file_type().is_file() { return Err(fault(FaultCode::InvalidPath)); }
    path.canonicalize().map_err(|_| fault(FaultCode::Io))
}

/// One private pipe and one SQLite connection for the lifetime of a transaction.
/// SQL supplied to this adapter is an application constant. Values travel separately.
pub struct SqliteSession {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl SqliteSession {
    pub fn open(path: &Path) -> Outcome<Self> {
        let canonical = prepare_database_path(path)?;
        Self::spawn(canonical.as_os_str(), "rw")
    }

    /// An isolated connection for comparing schemas without touching a product database.
    pub fn in_memory() -> Outcome<Self> {
        Self::spawn(OsStr::new(":memory:"), "rw")
    }

    /// Read an existing local database. SQLite enforces read-only access and
    /// cannot create a missing file, even if the path changes before connect.
    pub fn open_read_only(path: &Path) -> Outcome<Self> {
        let metadata = fs::symlink_metadata(path).map_err(|_| fault(FaultCode::Io))?;
        if !metadata.is_file() {
            return Err(fault(FaultCode::InvalidPath));
        }
        let canonical = path.canonicalize().map_err(|_| fault(FaultCode::Io))?;
        Self::spawn(canonical.as_os_str(), "ro")
    }

    fn spawn(db_path: &OsStr, mode: &str) -> Outcome<Self> {
        let mut child = Command::new("/usr/bin/python3")
            .args(["-I", "-S", "-u", "-B", "-c", SESSION_PROGRAM])
            .arg(db_path)
            .arg(mode)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| fault(FaultCode::Io))?;
        let Some(input) = child.stdin.take() else {
            let _ = child.kill(); let _ = child.wait(); return Err(fault(FaultCode::Io));
        };
        let Some(output) = child.stdout.take() else {
            let _ = child.kill(); let _ = child.wait(); return Err(fault(FaultCode::Io));
        };
        Ok(Self { child, input: Some(input), output: BufReader::new(output) })
    }

    pub fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Outcome<Vec<Vec<SqlValue>>> {
        self.request("SQL", sql, params)
    }

    pub fn migrate(&mut self, script: &str) -> Outcome<()> {
        empty(self.request("MIGRATE", script, &[])?)
    }

    fn request(&mut self, command: &str, sql: &str, params: &[SqlValue]) -> Outcome<Vec<Vec<SqlValue>>> {
        let mut frame = command.to_owned();
        pack(&SqlValue::Text(sql.to_owned()), &mut frame)?;
        for param in params { pack(param, &mut frame)?; }
        frame.push('\n');
        let Some(stdin) = self.input.as_mut() else { return Err(storage()); };
        if stdin.write_all(frame.as_bytes()).and_then(|_| stdin.flush()).is_err() {
            self.stop();
            return Err(storage());
        }
        self.reply()
    }

    fn reply(&mut self) -> Outcome<Vec<Vec<SqlValue>>> {
        let mut budget = MAX_FRAME;
        let mut line = Vec::new();
        let mut rows = Vec::new();
        loop {
            line.clear();
            let count = (&mut self.output).take(budget as u64)
                .read_until(b'\n', &mut line).unwrap_or_default();
            if count == 0 || !line.ends_with(b"\n") {
                self.stop();
                return Err(storage());
            }
            budget -= count;
            let bytes = &line[..count - 1];
            match bytes {
                b"END" => return Ok(rows),
                b"BUSY" => return Err(fault(FaultCode::Busy)),
                b"ERR" => return Err(storage()),
                _ => {
                    let Some(payload) = bytes.strip_prefix(b"ROW\t") else {
                        self.stop(); return Err(storage());
                    };
                    let parsed = payload.split(|b| *b == b'\t').map(unpack).collect::<Outcome<Vec<_>>>();
                    match parsed {
                        Ok(row) => rows.push(row),
                        Err(err) => { self.stop(); return Err(err); }
                    }
                }
            }
        }
    }

    fn stop(&mut self) {
        self.input.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for SqliteSession {
    fn drop(&mut self) {
        if self.input.take().is_some() {
            // End of input lets the fixed worker close its connection and roll back.
            let _ = self.child.wait();
        }
    }
}

fn empty(rows: Vec<Vec<SqlValue>>) -> Outcome<()> {
    if rows.is_empty() { Ok(()) } else { Err(storage()) }
}
