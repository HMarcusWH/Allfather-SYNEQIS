use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::disclosure::{
    array, as_text, check_transform, copied, digest_value, field, gap, hex, object, policy_limits,
    project_value, read, text,
};
use crate::error::fault;
use crate::joins::index_cut;
use crate::package_paths::member_for_identity;
use crate::{ApiC1E88852D965, ExportReceipt, ExportV1};
use syneqis_wire::*;

const RELEASE: &str = "syneqis-d0-export-2.4";
const PUBLICATION: &str = r###""""Embedded D0/Linux adapter. Submit a fully synced sibling directory without replacing an existing name."""
import ctypes
import errno
import os
import sys

COLLISION=10
UNSUPPORTED=20
IO=30
PUBLISHED_SYNC_UNKNOWN=31
BAD_ARGUMENTS=64


def publish(parent,stage,destination):
    names=(stage,destination)
    if stage==destination or any(not n or n in (".","..") or "/" in n or "\0" in n for n in names):
        return BAD_ARGUMENTS
    parent_fd=-1
    stage_fd=-1
    published=False
    try:
        flags=os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW
        parent_fd=os.open(parent,flags)
        stage_fd=os.open(stage,flags,dir_fd=parent_fd)
        os.fsync(stage_fd)
        rename=getattr(ctypes.CDLL(None,use_errno=True),"renameat2",None)
        if rename is None:
            return UNSUPPORTED
        rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
        rename.restype=ctypes.c_int
        if rename(parent_fd,os.fsencode(stage),parent_fd,os.fsencode(destination),1):
            code=ctypes.get_errno()
            if code in (errno.EEXIST,errno.ENOTEMPTY):
                return COLLISION
            if code in (errno.ENOSYS,errno.EINVAL,errno.EOPNOTSUPP,errno.EXDEV):
                return UNSUPPORTED
            return IO
        published=True
        os.fsync(parent_fd)
        return 0
    except OSError:
        return PUBLISHED_SYNC_UNKNOWN if published else IO
    finally:
        for fd in (stage_fd,parent_fd):
            if fd>=0:
                os.close(fd)


if __name__=="__main__":
    sys.exit(publish(*sys.argv[1:]) if len(sys.argv)==4 else BAD_ARGUMENTS)
"###;

static STAGING_ID: AtomicU64 = AtomicU64::new(0);

struct Staging(PathBuf);

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn io_fault(_: io::Error) -> Fault { fault(FaultCode::Io) }

fn staging(parent: &Path) -> Outcome<Staging> {
    for _ in 0..64 {
        let serial = STAGING_ID.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".syneqis-stage-{}-{serial}", std::process::id()));
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return Ok(Staging(path)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(io_fault(error)),
        }
    }
    Err(fault(FaultCode::Busy))
}

pub(crate) fn publish(out: &Path, files: &BTreeMap<String, Vec<u8>>) -> Outcome<()> {
    let raw = out.as_os_str().as_bytes();
    let final_part = raw.rsplit(|&byte| byte == b'/').find(|part| !part.is_empty());
    if matches!(final_part, None | Some(b"." | b"..")) || raw.contains(&0) {
        return Err(fault(FaultCode::InvalidPath));
    }
    let name = out.file_name().ok_or_else(|| fault(FaultCode::InvalidPath))?;
    let parent = out.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let parent_type = fs::symlink_metadata(parent).map_err(io_fault)?.file_type();
    if !parent_type.is_dir() {
        return Err(fault(FaultCode::InvalidPath));
    }
    let stage = staging(parent)?;
    let mut created_dirs = BTreeSet::from([stage.0.clone()]);
    for (name, data) in files {
        let target = stage.0.join(name);
        let parent = target.parent().ok_or_else(|| fault(FaultCode::InvalidPath))?;
        fs::create_dir_all(parent).map_err(io_fault)?;
        let mut current = parent;
        while current != stage.0 {
            created_dirs.insert(current.to_path_buf());
            current = current.parent().ok_or_else(|| fault(FaultCode::InvalidPath))?;
        }
        let mut file = OpenOptions::new().mode(0o600).write(true).create_new(true).open(target).map_err(io_fault)?;
        file.write_all(data).map_err(io_fault)?;
        file.sync_all().map_err(io_fault)?;
    }
    let mut directories: Vec<_> = created_dirs.into_iter().collect();
    directories.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    for path in directories {
        File::open(path).and_then(|directory| directory.sync_all()).map_err(io_fault)?;
    }
    let status = Command::new("/usr/bin/python3")
        .args(["-I", "-S", "-B", "-c", PUBLICATION])
        .arg(parent).arg(stage.0.file_name().ok_or_else(|| fault(FaultCode::InvalidPath))?).arg(name)
        .env_clear().env("LC_ALL", "C").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .status().map_err(io_fault)?;
    match status.code() {
        Some(0) => Ok(()),
        Some(10) => Err(fault(FaultCode::Conflict)),
        Some(20) => Err(fault(FaultCode::Unsupported)),
        Some(64) => Err(fault(FaultCode::InvalidPath)),
        _ => Err(fault(FaultCode::Io)),
    }
}

fn add_gap(gaps: &mut BTreeMap<Vec<u8>, Value>, limits: &Limits, value: Value) -> Outcome<()> {
    gaps.insert(WireV1::canonical_wire(&value, limits)?, value);
    Ok(())
}

/// Checked in-memory projection. Preparation performs no filesystem writes.
/// This is disclosed-byte integrity, not permission to release.
pub struct PreparedBundle {
    files: BTreeMap<String, Vec<u8>>,
    digest: Digest,
    count: u32,
}
impl PreparedBundle {
    pub fn digest(&self) -> &Digest { &self.digest }
    pub fn count(&self) -> u32 { self.count }

    /// Atomically materialize a bounded group of already-prepared local bundles.
    /// The only additional files are checked policy and expected-set documents
    /// bound in the respective manifests.
    pub fn publish_group(out: &Path,
        groups: &[(&str, &Self, &DisclosurePolicy, &ExpectedSet)],
    ) -> Outcome<()> {
        publish(out, &Self::group_files(groups)?)
    }

    /// Check the exact group inventory and bytes, and synchronize them and their
    /// parent before the owner confirms publication. False means absent only.
    /// The caller owns a trusted private directory (not a hostile same-UID tree).
    pub fn confirm_group(out: &Path,
        groups: &[(&str, &Self, &DisclosurePolicy, &ExpectedSet)],
    ) -> Outcome<bool> {
        confirm_files(out, &Self::group_files(groups)?)
    }

    fn group_files(groups: &[(&str, &Self, &DisclosurePolicy, &ExpectedSet)])
        -> Outcome<BTreeMap<String, Vec<u8>>> {
        if groups.is_empty() || groups.len() > 8 { return Err(fault(FaultCode::Limit)); }
        let mut files = BTreeMap::new();
        let mut total = 0usize;
        let hard = Limits::hard();
        for &(name, bundle, policy, expected) in groups {
            if name.is_empty() || name.len() > 64 ||
                !name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') {
                return Err(fault(FaultCode::InvalidPath));
            }
            let manifest = read(&Manifest::try_from_wire(
                bundle.files.get("manifest.json").ok_or_else(|| fault(FaultCode::Shape))?, &hard)?)?;
            let scope = field(&manifest, "scope")?;
            if as_text(field(scope, "audience")?)? != name ||
                as_text(field(&read(policy)?, "audience")?)? != name ||
                WireV1::canonical_wire(scope, &hard)? !=
                    WireV1::canonical_wire(field(&read(expected)?, "scope")?, &hard)? ||
                as_text(field(&manifest, "expected_set_id")?)? != as_text(field(&read(expected)?, "set_id")?)? ||
                as_text(field(field(&manifest, "policy_digest")?, "hex")?)? !=
                    hex(&WireV1::digest_checked_wire(policy)) ||
                as_text(field(field(&manifest, "expected_set_digest")?, "hex")?)? !=
                    hex(&WireV1::digest_checked_wire(expected)) {
                return Err(fault(FaultCode::Scope));
            }
            let mut add = |path: String, data: &[u8]| -> Outcome<()> {
                total = total.checked_add(data.len()).ok_or_else(|| fault(FaultCode::Limit))?;
                if total > hard.bundle_bytes as usize || files.len() >= hard.members as usize {
                    return Err(fault(FaultCode::Limit));
                }
                if files.insert(path, data.to_vec()).is_some() {
                    return Err(fault(FaultCode::Conflict));
                }
                Ok(())
            };
            for (path, data) in &bundle.files { add(format!("{name}/bundle/{path}"), data)?; }
            add(format!("{name}/disclosure.json"), policy.canonical_wire_bytes())?;
            add(format!("{name}/expected.json"), expected.canonical_wire_bytes())?;
        }
        Ok(files)
    }
}

pub(crate) fn confirm_files(out: &Path, files: &BTreeMap<String, Vec<u8>>) -> Outcome<bool> {
    match fs::symlink_metadata(out) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(io_fault(e)),
        Ok(m) if !m.file_type().is_dir() => return Err(fault(FaultCode::Conflict)),
        Ok(_) => (),
    }
    let mut paths = BTreeMap::new();
    for path in files.keys() {
        paths.insert(PathBuf::from(path), false);
        let mut parent = Path::new(path).parent();
        while let Some(p) = parent {
            if p.as_os_str().is_empty() { break; }
            paths.insert(p.to_owned(), true);
            parent = p.parent();
        }
    }
    let mut observed = BTreeSet::new();
    let mut dirs = vec![PathBuf::new()];
    let mut cursor = 0;
    while cursor < dirs.len() {
        let directory = dirs[cursor].clone();
        for entry in fs::read_dir(out.join(&directory)).map_err(io_fault)? {
            let entry = entry.map_err(io_fault)?;
            let relative = directory.join(entry.file_name());
            let kind = entry.file_type().map_err(io_fault)?;
            let is_dir = *paths.get(&relative).ok_or_else(|| fault(FaultCode::Conflict))?;
            if !observed.insert(relative.clone()) ||
                (is_dir && !kind.is_dir()) || (!is_dir && !kind.is_file()) {
                return Err(fault(FaultCode::Conflict));
            }
            if is_dir { dirs.push(relative); }
            else {
                let name = relative.to_str().ok_or_else(|| fault(FaultCode::InvalidPath))?;
                let bytes = files.get(name).ok_or_else(|| fault(FaultCode::Conflict))?;
                // Linux O_NOFOLLOW | O_NONBLOCK; a replaced final component
                // must not turn a bounded read into a FIFO or symlink traversal.
                let file = OpenOptions::new().read(true).custom_flags(0x20000 | 0x800)
                    .open(entry.path()).map_err(io_fault)?;
                let meta = file.metadata().map_err(io_fault)?;
                if !meta.is_file() || meta.len() != bytes.len() as u64 {
                    return Err(fault(FaultCode::Conflict));
                }
                let mut actual = Vec::new();
                (&file).take(bytes.len() as u64 + 1).read_to_end(&mut actual).map_err(io_fault)?;
                if actual != *bytes { return Err(fault(FaultCode::Conflict)); }
                file.sync_all().map_err(io_fault)?;
            }
        }
        cursor += 1;
    }
    if observed.len() != paths.len() { return Err(fault(FaultCode::Conflict)); }
    for directory in dirs.iter().rev() {
        File::open(out.join(directory)).and_then(|f| f.sync_all()).map_err(io_fault)?;
    }
    let parent = out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(||Path::new("."));
    File::open(parent).and_then(|f|f.sync_all()).map_err(io_fault)?;
    Ok(true)
}

fn briefing_files(full: &[u8], limited: &[u8]) -> Outcome<BTreeMap<String, Vec<u8>>> {
    if full.is_empty() || full.len() > 16_384 || limited.is_empty() || limited.len() > 1024 {
        return Err(fault(FaultCode::Limit));
    }
    Ok(BTreeMap::from([
        ("review-full/briefing.json".to_owned(), full.to_vec()),
        ("review-limited/briefing.json".to_owned(), limited.to_vec()),
    ]))
}

impl ExportV1 {
    /// Atomically materialize the two fixed local briefing projections.
    /// The caller checks scope, authorization and exact projection bytes.
    pub fn publish_briefing_projections(out: &Path, full: &[u8], limited: &[u8]) -> Outcome<()> {
        publish(out, &briefing_files(full, limited)?)
    }

    /// Confirm only the exact briefing inventory and bytes.
    pub fn confirm_briefing_projections(out: &Path, full: &[u8], limited: &[u8]) -> Outcome<bool> {
        confirm_files(out, &briefing_files(full, limited)?)
    }

    pub fn prepare_snapshot(
        snapshot: &Snapshot, policy: &DisclosurePolicy, expected_set_id: &Id,
        expected_set_digest: &Digest,
    ) -> Outcome<PreparedBundle> {
        let source = read(snapshot)?;
        let rules = read(policy)?;
        let scope = field(&source, "scope")?;
        let audience = field(scope, "audience")?;
        if !matches!(audience, Value::Text(value) if value == as_text(field(&rules, "audience")?)?) {
            return Err(fault(FaultCode::Scope));
        }
        check_transform(&rules)?;
        if !matches!(expected_set_digest.profile, DigestProfile::Wire) {
            return Err(fault(FaultCode::Unsupported));
        }
        let limits = policy_limits(&rules)?;
        let cut = index_cut(&source, &limits)?;
        let records = array(field(&source, "records")?)?;
        let mut files = BTreeMap::new();
        let mut members = BTreeMap::new();
        let mut omissions = BTreeMap::new();
        let mut transforms = BTreeMap::new();
        let mut total = 0u64;
        for record in records {
            let identity_value = field(record, "source_ref")?;
            let identity = NativeRef::try_from_wire(&WireV1::canonical_wire(identity_value, &limits)?, &limits)?;
            let projection = project_value(copied(record), &rules, &limits)?;
            let Some(disclosed) = projection.envelope else {
                add_gap(&mut omissions, &limits, gap("WITHHELD_KIND", copied(identity_value), "Record kind withheld by disclosure policy."))?;
                continue;
            };
            for link in array(field(record, "links")?)? {
                let bytes = WireV1::canonical_wire(link, &limits)?;
                if !cut.rows.contains_key(bytes.as_slice()) {
                    add_gap(&mut omissions, &limits, gap("UNRESOLVED_LINK", copied(link), "Linked record absent from source cut."))?;
                }
            }
            let path = member_for_identity(&identity, &limits)?.as_str().to_owned();
            let bytes = disclosed.canonical_wire_bytes();
            total = total.checked_add(bytes.len() as u64).ok_or_else(|| fault(FaultCode::Limit))?;
            if total > limits.bundle_bytes || members.len() + 1 >= limits.members as usize {
                return Err(fault(FaultCode::Limit));
            }
            if files.contains_key(&path) {
                return Err(fault(FaultCode::InvalidPath));
            }
            if !projection.withheld.is_empty() {
                let transform = format!("projection-{}", hex(&WireV1::digest_checked_wire(&identity)));
                let payload_digest = copied(field(&read(&disclosed)?, "disclosed_digest")?);
                transforms.insert(transform.clone(), object([
                    ("transform_id", text(&transform)), ("version", text("1")), ("original_digest", Value::Null),
                    ("disclosed_digest", payload_digest),
                    ("withheld_field_ids", Value::Array(projection.withheld.iter().map(|field| text(field.as_str())).collect())),
                    ("limit", text("Withheld values were not recomputed.")),
                ]));
            }
            members.insert(path.clone(), object([
                ("path", text(&path)), ("identity", copied(identity_value)), ("byte_count", Value::Integer(bytes.len() as i64)),
                ("digest", digest_value(&WireV1::digest_bytes(bytes), "sha256-raw-v1")),
            ]));
            files.insert(path, bytes.to_vec());
        }
        for unresolved in array(field(&source, "unresolved")?)? {
            add_gap(&mut omissions, &limits, gap("UNRESOLVED_SOURCE", copied(field(unresolved, "reference")?), "Source cut contains an unresolved item."))?;
        }
        let count = files.len() as u32;
        let body = object([
            ("schema_version", text("1.0")), ("wire_profile", text("syneqis-wire-v1")), ("exporter_release", text(RELEASE)),
            ("producer_release", copied(field(&source, "producer_release")?)), ("snapshot_id", copied(field(&source, "snapshot_id")?)),
            ("scope", copied(scope)), ("streams", copied(field(&source, "streams")?)),
            ("expected_set_id", text(expected_set_id.as_str())), ("expected_set_digest", digest_value(expected_set_digest, "syneqis-wire-v1")),
            ("members", Value::Array(members.into_values().collect())), ("omissions", Value::Array(omissions.into_values().collect())),
            ("transforms", Value::Array(transforms.into_values().collect())),
            ("policy_digest", digest_value(&WireV1::digest_checked_wire(policy), "syneqis-wire-v1")),
        ]);
        let body_digest = WireV1::digest_wire_value(&body, &limits)?;
        let Value::Object(mut manifest) = body else { unreachable!("manifest body is an object") };
        manifest.insert("bundle_id".to_owned(), text(&format!("bundle-{}", hex(&body_digest))));
        let bytes = WireV1::canonical_wire(&Value::Object(manifest), &limits)?;
        let manifest = Manifest::try_from_wire(&bytes, &limits)?;
        if limits.bundle_bytes - total < bytes.len() as u64 {
            return Err(fault(FaultCode::Limit));
        }
        files.insert("manifest.json".to_owned(), bytes);
        let bundle = WireV1::digest_manifest(&manifest)?;
        Ok(PreparedBundle { files, digest: bundle, count })
    }
}
impl ApiC1E88852D965 for ExportV1 {
    fn assemble_bundle(
        snapshot: &Snapshot, policy: &DisclosurePolicy, expected_set_id: &Id,
        expected_set_digest: &Digest, out: &Path,
    ) -> Outcome<ExportReceipt> {
        let prepared = Self::prepare_snapshot(snapshot, policy, expected_set_id, expected_set_digest)?;
        publish(out, &prepared.files)?;
        Ok(ExportReceipt { bundle: prepared.digest, directory: out.to_owned(), count: prepared.count })
    }
}
