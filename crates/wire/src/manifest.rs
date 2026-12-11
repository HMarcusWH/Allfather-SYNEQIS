use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::error::fault;
use crate::limits::HARD;
use crate::references::identity;
use crate::validation::{decode, decode_value, field, seal, text_field};
use crate::{
    Api43BE90E95A9E, ApiBC383A4AC14E, ApiD8370A14211C, CaptureDirectory, ContractKind,
    EvidenceBundleManifestTag, EvidenceEnvelopeTag, Fault, FaultCode, FrozenMember, FrozenPackage,
    Limits, Manifest, NativeRefTag, Outcome, RelativeMemberPath, ValidatedText, Value, WireV1,
};

const MANIFEST: &str = "manifest.json";
const O_NONBLOCK: i32 = 0o4000;
const O_DIRECTORY: i32 = 0o200000;
const O_NOFOLLOW: i32 = 0o400000;

impl ApiBC383A4AC14E for WireV1 {
    fn parse_manifest(bytes: &[u8], limits: &Limits) -> Outcome<Manifest> {
        decode::<EvidenceBundleManifestTag>(ContractKind::Manifest, bytes, limits)
    }
}

fn valid_component(component: &str) -> bool {
    let mut bytes = component.bytes();
    if !(1..=64).contains(&component.len())
        || !bytes.next().is_some_and(|byte| byte.is_ascii_alphanumeric())
        || component.ends_with('.')
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return false;
    }
    let stem = component.split('.').next().unwrap_or_default().to_ascii_uppercase();
    !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !matches!(stem.as_bytes(), [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9'])
}

pub(crate) fn valid_path(path: &str) -> bool {
    (1..=240).contains(&path.len()) && path.split('/').all(valid_component)
}

impl ValidatedText for RelativeMemberPath {
    fn try_from_text(input: &str) -> Outcome<Self> {
        if valid_path(input) {
            Ok(Self(input.to_owned()))
        } else {
            Err(fault(FaultCode::InvalidPath))
        }
    }
}

#[derive(PartialEq, Eq)]
struct Stamp {
    device: u64,
    inode: u64,
    links: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl Stamp {
    fn from_metadata(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            links: metadata.nlink(),
            size: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

fn fd_path(directory: &File) -> PathBuf {
    PathBuf::from("/proc/self/fd").join(directory.as_raw_fd().to_string())
}

fn open_input(path: &Path, directory: bool, checking_cut: bool) -> Outcome<(File, Stamp)> {
    let flags = O_NOFOLLOW | O_NONBLOCK | if directory { O_DIRECTORY } else { 0 };
    let file = OpenOptions::new().read(true).custom_flags(flags).open(path).map_err(|error| {
        match error.raw_os_error() {
            Some(2 | 20 | 40) if checking_cut => fault(FaultCode::InconsistentCut),
            Some(2 | 20 | 40) => fault(FaultCode::InvalidPath),
            _ => io_fault(error),
        }
    })?;
    let metadata = file.metadata().map_err(io_fault)?;
    if (directory && (!metadata.is_dir() || metadata.nlink() == 0))
        || (!directory && (!metadata.is_file() || metadata.nlink() != 1))
    {
        return Err(fault(if checking_cut { FaultCode::InconsistentCut } else { FaultCode::InvalidPath }));
    }
    Ok((file, Stamp::from_metadata(&metadata)))
}

fn io_fault(_: io::Error) -> Fault {
    fault(FaultCode::Io)
}

fn check_stamp(file: &File, before: &Stamp) -> Outcome<()> {
    if Stamp::from_metadata(&file.metadata().map_err(io_fault)?) != *before {
        return Err(fault(FaultCode::InconsistentCut));
    }
    Ok(())
}

fn read_once(mut file: File, before: &Stamp, ceiling: u64) -> Outcome<Vec<u8>> {
    if before.size > ceiling {
        return Err(fault(FaultCode::Limit));
    }
    let mut bytes = Vec::with_capacity(before.size as usize);
    (&mut file).take(before.size + 1).read_to_end(&mut bytes).map_err(io_fault)?;
    check_stamp(&file, before)?;
    if bytes.len() as u64 != before.size {
        return Err(fault(FaultCode::InconsistentCut));
    }
    Ok(bytes)
}

fn members(manifest: &Value) -> Outcome<&[Value]> {
    match field(manifest, "members") {
        Some(Value::Array(entries)) => Ok(entries),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn required_text<'a>(value: &'a Value, key: &str) -> Outcome<&'a str> {
    text_field(value, key).ok_or_else(|| fault(FaultCode::Shape))
}

// False denotes a file. True denotes a directory implied by at least one path.
fn expected_paths(entries: &[Value]) -> Outcome<BTreeMap<String, bool>> {
    let mut expected = BTreeMap::from([(MANIFEST.to_owned(), false)]);
    for entry in entries {
        let path = required_text(entry, "path")?;
        let mut parent = path;
        while let Some((head, _)) = parent.rsplit_once('/') {
            if expected.insert(head.to_owned(), true) == Some(false) {
                return Err(fault(FaultCode::InvalidPath));
            }
            parent = head;
        }
        if expected.insert(path.to_owned(), false).is_some() {
            return Err(fault(FaultCode::InvalidPath));
        }
    }
    Ok(expected)
}

struct Inventory {
    paths: BTreeMap<String, Stamp>,
    inodes: BTreeSet<(u64, u64)>,
}

impl Inventory {
    fn observe(
        &mut self,
        dir: &File,
        stamp: &Stamp,
        prefix: &str,
        expected: &BTreeMap<String, bool>,
    ) -> Outcome<()> {
        let mut names = BTreeSet::new();
        let descriptor_path = fd_path(dir);
        for entry in std::fs::read_dir(&descriptor_path).map_err(io_fault)? {
            let name = entry.map_err(io_fault)?.file_name().into_string()
                .map_err(|_| fault(FaultCode::InvalidPath))?;
            if !valid_component(&name) || !names.insert(name.to_ascii_lowercase()) {
                return Err(fault(FaultCode::InvalidPath));
            }
            let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
            let directory = *expected.get(&path).ok_or_else(|| fault(FaultCode::InvalidPath))?;
            let (opened, child_stamp) = open_input(&descriptor_path.join(&name), directory, false)?;
            if !self.inodes.insert((child_stamp.device, child_stamp.inode)) {
                return Err(fault(FaultCode::InvalidPath));
            }
            if directory {
                self.observe(&opened, &child_stamp, &path, expected)?;
            }
            self.paths.insert(path, child_stamp);
        }
        check_stamp(dir, stamp)
    }

    fn open_member(&self, directory: &File, path: &str) -> Outcome<(File, Stamp)> {
        let mut parent = None;
        let mut prefix = String::new();
        let mut components = path.split('/').peekable();
        while let Some(component) = components.next() {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(component);
            let is_directory = components.peek().is_some();
            let descriptor = parent.as_ref().unwrap_or(directory);
            let (child, stamp) = open_input(&fd_path(descriptor).join(component), is_directory, true)?;
            if self.paths.get(&prefix) != Some(&stamp) {
                return Err(fault(FaultCode::InconsistentCut));
            }
            if !is_directory {
                return Ok((child, stamp));
            }
            parent = Some(child);
        }
        Err(fault(FaultCode::InvalidPath))
    }
}

fn same_raw_digest(member: &Value, bytes: &[u8]) -> Outcome<bool> {
    let digest = field(member, "digest").ok_or_else(|| fault(FaultCode::Shape))?;
    let hex = required_text(digest, "hex")?;
    let actual = WireV1::digest_bytes(bytes);
    let expected = hex.as_bytes();
    Ok(expected.len() == 64 && actual.sha256.iter().zip(expected.chunks_exact(2)).all(|(&byte, pair)| {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        pair == [HEX[(byte >> 4) as usize], HEX[(byte & 15) as usize]]
    }))
}

impl CaptureDirectory for WireV1 {
    fn capture_directory(dir: &Path, limits: &Limits) -> Outcome<FrozenPackage> {
        Self::validate_limits(limits, &HARD)?;
        let (root, root_stamp) = open_input(dir, true, false)?;
        let (file, manifest_stamp) = open_input(&fd_path(&root).join(MANIFEST), false, false)?;
        let manifest_raw = read_once(file, &manifest_stamp, limits.object_bytes.min(limits.bundle_bytes))?;
        let (manifest, manifest_value) = decode_value::<EvidenceBundleManifestTag>(
            ContractKind::Manifest, &manifest_raw, limits,
        )?;
        let entries = members(&manifest_value)?;
        if entries.len() >= limits.members as usize {
            return Err(fault(FaultCode::Limit));
        }
        let paths = expected_paths(entries)?;
        let mut observed = Inventory {
            paths: BTreeMap::new(),
            inodes: BTreeSet::from([(root_stamp.device, root_stamp.inode)]),
        };
        observed.observe(&root, &root_stamp, "", &paths)?;
        if observed.paths.len() != paths.len() {
            return Err(fault(FaultCode::InvalidPath));
        }
        if observed.paths.get(MANIFEST) != Some(&manifest_stamp) {
            return Err(fault(FaultCode::InconsistentCut));
        }

        let mut remaining = limits.bundle_bytes - manifest_raw.len() as u64;
        let mut frozen = Vec::with_capacity(entries.len());
        for member in entries {
            let path = required_text(member, "path")?;
            let (file, stamp) = observed.open_member(&root, path)?;
            let raw = read_once(file, &stamp, remaining.min(limits.object_bytes))?;
            remaining -= raw.len() as u64;
            let checked_path = RelativeMemberPath::try_from_text(path)?;
            if !matches!(field(member, "byte_count"), Some(Value::Integer(count)) if u64::try_from(*count) == Ok(raw.len() as u64))
                || !same_raw_digest(member, &raw)?
            {
                return Err(Fault { code: FaultCode::Conflict, locus: Some(checked_path) });
            }
            let (envelope, envelope_value) = decode_value::<EvidenceEnvelopeTag>(
                ContractKind::Envelope, &raw, limits,
            )?;
            let declared = field(member, "identity").ok_or_else(|| fault(FaultCode::Shape))?;
            let envelope_identity = field(&envelope_value, "source_ref").and_then(identity);
            if envelope_identity.is_none() || envelope_identity != identity(declared)
                || text_field(&envelope_value, "record_kind") != text_field(declared, "kind")
            {
                return Err(fault(FaultCode::Identity));
            }
            let identity = seal::<NativeRefTag>(declared, limits)?;
            frozen.push(FrozenMember { path: checked_path, identity, raw, envelope });
        }
        check_stamp(&root, &root_stamp)?;
        Ok(FrozenPackage { manifest, members: frozen })
    }
}
