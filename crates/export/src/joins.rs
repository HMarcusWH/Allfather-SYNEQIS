//! Scoped immutable joins for the D0 source cut.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use syneqis_wire::{
    ApiC3938B54D1E7, DisclosurePolicy, FaultCode, FromCheckedWire, Limits, NativeRef, Outcome,
    Snapshot, Value, WireRead, WireV1,
};

use crate::disclosure::{allowed_kind, hard_limits, policy_limits};
use crate::error::fault;
use crate::{ApiDDA595EA7ABB, ExportV1, JoinReport};

const IDENTITY_KEYS: [&str; 6] = ["source_system", "tenant", "workspace", "kind", "native_id", "version"];

pub(crate) struct CutIndex {
    pub(crate) rows: BTreeMap<Vec<u8>, usize>,
    pub(crate) unresolved: BTreeSet<Vec<u8>>,
}

fn field<'a>(value: &'a Value, name: &str) -> Outcome<&'a Value> {
    match value {
        Value::Object(fields) => fields.get(name).ok_or_else(|| fault(FaultCode::Shape)),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn text<'a>(value: &'a Value, name: &str) -> Outcome<&'a str> {
    match field(value, name)? {
        Value::Text(value) => Ok(value),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn entries<'a>(value: &'a Value, name: &str) -> Outcome<&'a [Value]> {
    match field(value, name)? {
        Value::Array(values) => Ok(values),
        _ => Err(fault(FaultCode::Shape)),
    }
}

struct CutScope<'a> {
    source_system: &'a str,
    tenant: &'a str,
    workspace: &'a str,
}

impl<'a> CutScope<'a> {
    fn from_snapshot(value: &'a Value) -> Outcome<Self> {
        let scope = field(value, "scope")?;
        let result = Self {
            source_system: text(scope, "source_system")?,
            tenant: text(scope, "tenant")?,
            workspace: text(scope, "workspace").map_err(|_| fault(FaultCode::Scope))?,
        };
        if result.source_system != text(value, "source_system")? {
            return Err(fault(FaultCode::Scope));
        }
        Ok(result)
    }

    fn check(&self, value: &Value) -> Outcome<()> {
        if text(value, "source_system")? != self.source_system
            || text(value, "tenant")? != self.tenant
            || text(value, "workspace").ok() != Some(self.workspace)
        {
            return Err(fault(FaultCode::Scope));
        }
        Ok(())
    }
}

fn check_scoped_refs(value: &Value, scope: &CutScope<'_>) -> Outcome<()> {
    match value {
        Value::Object(fields) => {
            if fields.len() == IDENTITY_KEYS.len()
                && IDENTITY_KEYS.iter().all(|key| fields.contains_key(*key))
            {
                scope.check(value)
            } else {
                fields.values().try_for_each(|child| check_scoped_refs(child, scope))
            }
        }
        Value::Array(items) => items.iter().try_for_each(|item| check_scoped_refs(item, scope)),
        _ => Ok(()),
    }
}

fn check_record(row: &Value, identity: &Value, release: &str, limits: &Limits) -> Outcome<()> {
    if text(row, "record_kind")? != text(identity, "kind")? {
        return Err(fault(FaultCode::Identity));
    }
    if text(row, "producer_release")? != release {
        return Err(fault(FaultCode::Conflict));
    }
    let payload = field(row, "payload")?;
    let digest = WireV1::digest_wire_value(payload, limits)?;
    let mut hexadecimal = String::with_capacity(64);
    for byte in digest.sha256 {
        write!(&mut hexadecimal, "{byte:02x}").expect("String formatting is infallible");
    }
    let declared = field(row, "disclosed_digest")?;
    if text(declared, "algorithm")? != "sha256"
        || text(declared, "profile")? != "syneqis-wire-v1"
        || text(declared, "hex")? != hexadecimal
    {
        return Err(fault(FaultCode::Conflict));
    }
    Ok(())
}

pub(crate) fn index_cut(value: &Value, limits: &Limits) -> Outcome<CutIndex> {
    let scope = CutScope::from_snapshot(value)?;
    // Check complete refs in the immutable input, including refs outside the
    // selected records such as gaps, nested payloads, and stream metadata.
    check_scoped_refs(value, &scope)?;
    let release = text(value, "producer_release")?;
    let records = entries(value, "records")?;
    let mut rows = BTreeMap::new();
    for (index, row) in records.iter().enumerate() {
        // Owner decisions carry a Scope as well as a NativeRef. An explicit
        // authority scope must belong to the cut, even when policy omits the row.
        if text(row, "record_kind")? == "OWNER_DECISION" {
            let owner_scope = field(field(row, "payload")?, "scope")?;
            if text(owner_scope, "state").ok() != Some("WITHHELD") {
                scope.check(owner_scope)?;
            }
        }
        let identity = field(row, "source_ref")?;
        check_record(row, identity, release, limits)?;
        let bytes = WireV1::canonical_wire(identity, limits)?;
        if rows.insert(bytes, index).is_some() {
            return Err(fault(FaultCode::Identity));
        }
    }
    let mut unresolved = BTreeSet::new();
    for row in records {
        for link in entries(row, "links")? {
            let key = WireV1::canonical_wire(link, limits)?;
            if !rows.contains_key(&key) {
                unresolved.insert(key);
            }
        }
    }
    for gap in entries(value, "unresolved")? {
        let reference = field(gap, "reference")?;
        if !matches!(reference, Value::Null) {
            unresolved.insert(WireV1::canonical_wire(reference, limits)?);
        }
    }
    Ok(CutIndex { rows, unresolved })
}

pub(crate) fn refs<'a>(ids: impl IntoIterator<Item = &'a Vec<u8>>, limits: &Limits) -> Outcome<Vec<NativeRef>> {
    ids.into_iter().map(|bytes| NativeRef::try_from_wire(bytes, limits)).collect()
}

impl ApiDDA595EA7ABB for ExportV1 {
    fn join_snapshot(snapshot: &Snapshot, policy: &DisclosurePolicy) -> Outcome<JoinReport> {
        let hard = hard_limits();
        let cut = WireV1::parse_strict(snapshot.canonical_wire_bytes(), &hard)?;
        let policy = WireV1::parse_strict(policy.canonical_wire_bytes(), &hard)?;
        let scope = field(&cut, "scope")?;
        if text(scope, "audience").ok() != Some(text(&policy, "audience")?) {
            return Err(fault(FaultCode::Scope));
        }
        if text(&policy, "transform_version")? != "1" {
            return Err(fault(FaultCode::Unsupported));
        }
        let limits = policy_limits(&policy)?;
        let inventory = index_cut(&cut, &limits)?;
        let records = entries(&cut, "records")?;
        let mut selected = Vec::new();
        for (identity, &index) in &inventory.rows {
            let row = &records[index];
            if allowed_kind(&policy, text(row, "record_kind")?)? {
                selected.push(NativeRef::try_from_wire(identity, &limits)?);
            }
        }
        Ok(JoinReport { selected, unresolved: refs(&inventory.unresolved, &limits)?, out_of_scope: Vec::new() })
    }
}
