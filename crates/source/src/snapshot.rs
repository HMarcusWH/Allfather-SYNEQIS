use std::collections::BTreeMap;

use crate::error::fault;
use crate::owned_records::{field, hex, limits, number, object, optional, string, text};
use crate::scope::{parse, scope_value};
use crate::{Api0192F0A3FB45, Cut, ProducerV1, Reader, SourceStore, StreamStatus};
use syneqis_wire::{
    Api43BE90E95A9E, ApiC3938B54D1E7, Digest, DigestProfile, Envelope, FaultCode, FromCheckedWire, Id, Outcome,
    Scope, Snapshot, Value, WireRead, WireV1,
};

const OWNER: &str = "fixture-source";
const STREAM: &str = "fixture-events";

pub(crate) fn build(scope: &Scope, release: &str, ordered: Vec<(i64, Vec<u8>)>) -> Outcome<Snapshot> {
    let limits = limits();
    if ordered.len() > limits.array_items as usize {
        return Err(fault(FaultCode::Limit));
    }
    let count = ordered.len() as i64;
    let start = ordered.first().map_or(Value::Null, |(position, _)| text(&position.to_string()));
    let end = ordered.last().map_or(Value::Null, |(position, _)| text(&position.to_string()));
    let status = if ordered.is_empty() { "EMPTY_VERIFIED" } else { "PRESENT" };
    let stream = object([
        ("owner", text(OWNER)),
        ("stream_id", text(STREAM)),
        ("start", start),
        ("end", end),
        ("count", Value::Integer(count)),
        ("status", text(status)),
    ]);
    let mut previous = None;
    let mut records = Vec::with_capacity(ordered.len());
    for (position, raw) in ordered {
        if position < 0 || previous.is_some_and(|last| position <= last) {
            return Err(fault(FaultCode::InconsistentCut));
        }
        previous = Some(position);
        let envelope = Envelope::try_from_wire(&raw, &limits)?;
        let row = parse(&envelope)?;
        if string(field(&row, "position")?)? != position.to_string() {
            return Err(fault(FaultCode::InconsistentCut));
        }
        records.push(row);
    }
    let body = object([
        ("schema_version", text("1.0")),
        ("source_system", text(scope.source_system.as_str())),
        ("producer_release", text(release)),
        ("scope", scope_value(scope)),
        ("cut_kind", text("CONSISTENT_READ")),
        ("streams", Value::Array(vec![stream])),
        ("records", Value::Array(records)),
        ("unresolved", Value::Array(Vec::new())),
    ]);
    seal(body, "snapshot-")
}

fn seal(body: Value, prefix: &str) -> Outcome<Snapshot> {
    let limits = limits();
    let basis = WireV1::digest_wire_value(&body, &limits)?;
    let Value::Object(mut complete) = body else { unreachable!("snapshot body is an object") };
    complete.insert("snapshot_id".to_owned(), text(&format!("{prefix}{}", hex(&basis))));
    Snapshot::try_from_wire(&WireV1::canonical_wire(&Value::Object(complete), &limits)?, &limits)
}

impl Api0192F0A3FB45 for ProducerV1 {
    fn open(store: &dyn SourceStore, scope: Scope) -> Outcome<Box<dyn Reader + '_>> {
        store.open_reader(scope)
    }

    fn freeze(reader: &mut dyn Reader) -> Outcome<Snapshot> {
        reader.freeze()
    }

    fn read_stream(snapshot: &Snapshot, cut: &Cut) -> Outcome<Vec<Envelope>> {
        inspect_cut(snapshot, &cut.scope, Some(cut), |_, _, _| Ok(()))
    }
}

fn inspect_cut(
    snapshot: &Snapshot,
    scope: &Scope,
    cut: Option<&Cut>,
    mut visit: impl FnMut(&str, &Value, &[Value]) -> Outcome<()>,
) -> Outcome<Vec<Envelope>> {
    let mut value = parse(snapshot)?;
    let declared_scope = field(&value, "scope")?;

    if string(field(&value, "source_system")?)? != scope.source_system.as_str()
        || string(field(declared_scope, "source_system")?)? != scope.source_system.as_str()
        || string(field(declared_scope, "tenant")?)? != scope.tenant.as_str()
        || optional(field(declared_scope, "workspace")?)? != scope.workspace.as_ref().map(Id::as_str)
        || optional(field(declared_scope, "audience")?)? != scope.audience.as_ref().map(Id::as_str)
    {
        return Err(fault(FaultCode::Scope));
    }
    let vector = string(field(&value, "cut_kind")?)? == "IMMUTABLE_VECTOR";
    if cut.is_none() && !vector {
        return Err(fault(FaultCode::Unsupported));
    }
    if vector {
        let Value::Object(ref mut map) = value else { return Err(fault(FaultCode::Shape)) };
        let Some(Value::Text(token)) = map.remove("snapshot_id") else { return Err(fault(FaultCode::Shape)) };
        let digest = WireV1::digest_wire_value(&value, &limits())?;
        if token != format!("{VECTOR}{}", hex(&digest)) {
            return Err(fault(FaultCode::InconsistentCut));
        }
    }
    let Value::Array(streams) = field(&value, "streams")? else { return Err(fault(FaultCode::Shape)) };
    let Value::Array(rows) = field(&value, "records")? else { return Err(fault(FaultCode::Shape)) };
    // A legacy consistent read has no membership map. Never infer one
    // from overlapping positions or return all records for every stream.
    if !vector && streams.len() > 1 {
        return Err(fault(FaultCode::Unsupported));
    }
    let release = string(field(&value, "producer_release")?)?;
    let mut offset = 0usize;
    let mut seen = std::collections::BTreeSet::new();
    let mut selected = None;
    for stream in streams {
        let name = string(field(stream, "stream_id")?)?;
        let owner = string(field(stream, "owner")?)?;
        if owner != scope.source_system.as_str() {
            return Err(fault(FaultCode::Scope));
        }
        if !seen.insert(name) {
            return Err(fault(FaultCode::Conflict));
        }
        let count =
            usize::try_from(number(field(stream, "count")?)?).map_err(|_| fault(FaultCode::InconsistentCut))?;
        let end = offset.checked_add(count).ok_or_else(|| fault(FaultCode::Limit))?;
        let group = rows.get(offset..end).ok_or_else(|| fault(FaultCode::InconsistentCut))?;
        let low = optional(field(stream, "start")?)?;
        let high = optional(field(stream, "end")?)?;
        let state = string(field(stream, "status")?)?;
        if (state == "PRESENT") != !group.is_empty() || bounds(group, scope, release)? != (low, high) {
            return Err(fault(FaultCode::InconsistentCut));
        }
        visit(release, stream, group)?;
        if let Some(cut) = cut.filter(|c| name == c.stream.as_str()) {
            if state != status(&cut.status)
                || count as u64 != cut.count
                || low != cut.low.as_ref().map(Id::as_str)
                || high != cut.high.as_ref().map(Id::as_str)
            {
                return Err(fault(FaultCode::InconsistentCut));
            }
            if matches!(cut.status, StreamStatus::Missing | StreamStatus::Withheld) {
                return Err(fault(FaultCode::MissingPrerequisite));
            }
            selected = Some(group);
        }
        offset = end;
    }
    if offset != rows.len() {
        return Err(fault(FaultCode::InconsistentCut));
    }
    if cut.is_none() {
        return Ok(Vec::new());
    }
    let group = selected.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
    let limits = limits();
    group.iter().map(|row| Envelope::try_from_wire(&WireV1::canonical_wire(row, &limits)?, &limits)).collect()
}

// This profile assigns consecutive row slices in descriptor order. The
// canonical snapshot digest commits membership, positions and empty slices.
// Separate streams can share a position, never a full six-field identity.
const VECTOR: &str = "stream-vector-v1-";

/// A local sidecar to the frozen v1 snapshot. All heads use the wire SHA-256
/// profile. Retain the whole map independently, not only the snapshot head.
#[derive(Clone, PartialEq, Eq)]
pub struct VectorAnchor {
    pub scope: [u8; 32],
    pub snapshot: [u8; 32],
    pub streams: BTreeMap<String, StreamLink>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct StreamLink {
    pub previous: Option<[u8; 32]>,
    pub head: [u8; 32],
}

fn wire_head(sha256: [u8; 32]) -> Digest {
    Digest { profile: DigestProfile::Wire, sha256 }
}

pub struct StreamBatch<'a> {
    pub stream: &'a Id,
    pub status: StreamStatus,
    pub records: &'a [Envelope],
}

fn status(state: &StreamStatus) -> &'static str {
    match state {
        StreamStatus::Present => "PRESENT",
        StreamStatus::EmptyVerified => "EMPTY_VERIFIED",
        StreamStatus::Missing => "MISSING",
        StreamStatus::Withheld => "WITHHELD",
    }
}

fn bounds<'a>(rows: &'a [Value], scope: &Scope, release: &str) -> Outcome<(Option<&'a str>, Option<&'a str>)> {
    let mut previous = None;
    let (mut low, mut high) = (None, None);
    for row in rows {
        let reference = field(row, "source_ref")?;
        if string(field(reference, "source_system")?)? != scope.source_system.as_str()
            || string(field(reference, "tenant")?)? != scope.tenant.as_str()
            || optional(field(reference, "workspace")?)? != scope.workspace.as_ref().map(Id::as_str)
        {
            return Err(fault(FaultCode::Scope));
        }
        let raw = string(field(row, "position")?)?;
        let n = raw.parse::<u64>().map_err(|_| fault(FaultCode::InconsistentCut))?;
        if raw != n.to_string()
            || previous.is_some_and(|last| n <= last)
            || string(field(row, "producer_release")?)? != release
        {
            return Err(fault(FaultCode::InconsistentCut));
        }
        previous = Some(n);
        low.get_or_insert(raw);
        high = Some(raw);
    }
    Ok((low, high))
}

impl ProducerV1 {
    /// Seal already captured, immutable streams under a single owner and
    /// audience. A missing or withheld stream has zero disclosed members,
    /// but can never be read back as verified empty.
    pub fn freeze_vector(scope: &Scope, release: &Id, batches: &[StreamBatch<'_>]) -> Outcome<Snapshot> {
        let cap = limits();
        if batches.is_empty() || batches.len() > cap.array_items as usize {
            return Err(fault(FaultCode::Limit));
        }
        let mut streams = Vec::new();
        let mut rows = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let mut bytes = 0u64;
        for batch in batches {
            if !seen.insert(batch.stream.as_str()) {
                return Err(fault(FaultCode::Conflict));
            }
            if matches!(batch.status, StreamStatus::Present) != !batch.records.is_empty() {
                return Err(fault(FaultCode::InconsistentCut));
            }
            let begin = rows.len();
            for record in batch.records {
                bytes = bytes
                    .checked_add(record.canonical_wire_bytes().len() as u64)
                    .ok_or_else(|| fault(FaultCode::Limit))?;
                if bytes > cap.object_bytes || rows.len() == cap.members as usize {
                    return Err(fault(FaultCode::Limit));
                }
                rows.push(parse(record)?);
            }
            let (start, end) = bounds(&rows[begin..], scope, release.as_str())?;
            streams.push(object([
                ("owner", text(scope.source_system.as_str())),
                ("stream_id", text(batch.stream.as_str())),
                ("start", start.map_or(Value::Null, text)),
                ("end", end.map_or(Value::Null, text)),
                ("count", Value::Integer(batch.records.len() as i64)),
                ("status", text(status(&batch.status))),
            ]));
        }
        seal(
            object([
                ("schema_version", text("1.0")),
                ("source_system", text(scope.source_system.as_str())),
                ("producer_release", text(release.as_str())),
                ("scope", scope_value(scope)),
                ("cut_kind", text("IMMUTABLE_VECTOR")),
                ("streams", Value::Array(streams)),
                ("records", Value::Array(rows)),
                ("unresolved", Value::Array(Vec::new())),
            ]),
            VECTOR,
        )
    }

    /// Extend the global snapshot chain and a separate chain per named
    /// stream. Reordering descriptors does not change individual stream heads.
    /// Keep a fixed inventory across checkpoints. A lost stream must be
    /// represented explicitly as missing or withheld, never silently dropped.
    /// None is only for a separately authorized genesis.
    pub fn anchor_vector(
        snapshot: &Snapshot,
        scope: &Scope,
        prior: Option<&VectorAnchor>,
    ) -> Outcome<VectorAnchor> {
        let cap = limits();
        let scoped = WireV1::digest_wire_value(&scope_value(scope), &cap)?;
        if prior.is_some_and(|p| p.scope != scoped.sha256) {
            return Err(fault(FaultCode::Scope));
        }
        let mut streams = BTreeMap::new();
        inspect_cut(snapshot, scope, None, |release, descriptor, rows| {
            let name = string(field(descriptor, "stream_id")?)?;
            let previous = prior
                .map(|p| p.streams.get(name).map(|s| s.head).ok_or_else(|| fault(FaultCode::InconsistentCut)))
                .transpose()?;
            let mut members = Vec::with_capacity(rows.len());
            for row in rows {
                members.push(text(&hex(&WireV1::digest_wire_value(row, &cap)?)));
            }
            let head = WireV1::digest_wire_value(
                &object([
                    ("profile", text("stream-chain-v1")),
                    ("scope", text(&hex(&scoped))),
                    ("producer_release", text(release)),
                    ("descriptor", text(&hex(&WireV1::digest_wire_value(descriptor, &cap)?))),
                    ("prior", previous.map_or(Value::Null, |d| text(&hex(&wire_head(d))))),
                    ("members", Value::Array(members)),
                ]),
                &cap,
            )?;
            streams.insert(name.to_owned(), StreamLink { previous, head: head.sha256 });
            Ok(())
        })?;
        if streams.is_empty() || prior.is_some_and(|p| p.streams.len() != streams.len()) {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let global = Self::snapshot_head(snapshot, prior.map(|p| wire_head(p.snapshot)).as_ref())?;
        Ok(VectorAnchor { scope: scoped.sha256, snapshot: global.sha256, streams })
    }

    /// Check every predecessor against the preceding checkpoint and every
    /// head against an independently retained expectation before disclosing
    /// any records. An anchor provided by the snapshot producer alone does
    /// not establish freshness or authenticity.
    pub fn read_chained_stream(
        snapshot: &Snapshot,
        cut: &Cut,
        prior: Option<&VectorAnchor>,
        expected: &VectorAnchor,
    ) -> Outcome<Vec<Envelope>> {
        if Self::anchor_vector(snapshot, &cut.scope, prior)? != *expected {
            return Err(fault(FaultCode::InconsistentCut));
        }
        Self::read_stream(snapshot, cut)
    }

    /// Retain the returned chain head independently from the snapshot.
    /// The caller must supply the preceding head, or None for genesis.
    pub fn snapshot_head(snapshot: &Snapshot, prior: Option<&Digest>) -> Outcome<Digest> {
        if prior.is_some_and(|d| !matches!(d.profile, DigestProfile::Wire)) {
            return Err(fault(FaultCode::Unsupported));
        }
        WireV1::digest_wire_value(
            &object([
                ("profile", text("snapshot-chain-v1")),
                ("snapshot", text(&hex(&WireV1::digest_checked_wire(snapshot)))),
                ("prior", prior.map_or(Value::Null, |d| text(&hex(d)))),
            ]),
            &limits(),
        )
    }

    pub fn read_anchored_stream(
        snapshot: &Snapshot,
        cut: &Cut,
        prior: Option<&Digest>,
        head: &Digest,
    ) -> Outcome<Vec<Envelope>> {
        if !matches!(head.profile, DigestProfile::Wire)
            || Self::snapshot_head(snapshot, prior)?.sha256 != head.sha256
        {
            return Err(fault(FaultCode::InconsistentCut));
        }
        Self::read_stream(snapshot, cut)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owned_records::{digest_value, make_envelope};
    use crate::scope::reference;
    use crate::NativeRow;
    use syneqis_wire::{Fault, NativeValue, RecordKind, Timestamp, ValidatedText};

    fn id(s: &str) -> Id {
        Id::try_from_text(s).ok().unwrap()
    }
    fn scope() -> Scope {
        Scope {
            source_system: id("fixture-source"),
            tenant: id("test"),
            workspace: Some(id("a")),
            audience: Some(id("review")),
        }
    }
    fn request(name: &str, position: i64) -> Envelope {
        let row = NativeRow {
            identity: reference(&scope(), RecordKind::Request, name).ok().unwrap(),
            kind: RecordKind::Request,
            sequence: position as u64,
            observed_at: Timestamp::try_from_text("2030-01-02T09:30:00.000Z").ok().unwrap(),
            fields: NativeValue::Null,
        };
        let digest = WireV1::digest_checked_wire(&row.identity);
        let data = object([
            ("case_id", text("demo")),
            ("request_digest", text(&hex(&digest))),
            ("links", Value::Array(Vec::new())),
            (
                "payload",
                object([
                    ("request_ref", parse(&row.identity).ok().unwrap()),
                    ("operation_id", text("read")),
                    ("request_digest", digest_value(&digest, "b02-native-v1")),
                    ("configuration_digest", digest_value(&digest, "b02-native-v1")),
                ]),
            ),
        ]);
        make_envelope(&row, position, "demo", &data).ok().unwrap()
    }
    fn vector(rows: &[Envelope]) -> Snapshot {
        ProducerV1::freeze_vector(
            &scope(),
            &id("demo"),
            &[
                StreamBatch { stream: &id("a"), status: StreamStatus::Present, records: rows },
                StreamBatch { stream: &id("b"), status: StreamStatus::Present, records: &[request("r3", 1)] },
                StreamBatch { stream: &id("c"), status: StreamStatus::EmptyVerified, records: &[] },
                StreamBatch { stream: &id("d"), status: StreamStatus::Missing, records: &[] },
                StreamBatch { stream: &id("e"), status: StreamStatus::Withheld, records: &[] },
            ],
        )
        .ok()
        .unwrap()
    }
    fn cut(stream: &str, count: u64, status: StreamStatus) -> Cut {
        Cut {
            stream: id(stream),
            scope: scope(),
            low: (count > 0).then(|| id("1")),
            high: (count > 0).then(|| id(&count.to_string())),
            count,
            status,
        }
    }

    #[test]
    fn disjoint_ranges_preserve_overlapping_positions_and_missing_states() {
        let snapshot = vector(&[request("r1", 1), request("r2", 2)]);
        let read = |s, n, status| ProducerV1::read_stream(&snapshot, &cut(s, n, status));
        assert_eq!(read("a", 2, StreamStatus::Present).ok().unwrap().len(), 2);
        let b = read("b", 1, StreamStatus::Present).ok().unwrap();
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].canonical_wire_bytes(), request("r3", 1).canonical_wire_bytes());
        assert!(read("c", 0, StreamStatus::EmptyVerified).ok().unwrap().is_empty());
        assert!(matches!(
            read("d", 0, StreamStatus::Missing),
            Err(Fault { code: FaultCode::MissingPrerequisite, .. })
        ));
        assert!(matches!(
            read("e", 0, StreamStatus::Withheld),
            Err(Fault { code: FaultCode::MissingPrerequisite, .. })
        ));
        assert!(matches!(
            read("d", 0, StreamStatus::EmptyVerified),
            Err(Fault { code: FaultCode::InconsistentCut, .. })
        ));
        assert!(read("a", 1, StreamStatus::Present).is_err());
    }

    #[test]
    fn frozen_membership_and_independent_predecessor_survive_late_arrival() {
        let mut rows = vec![request("r1", 1)];
        let first = vector(&rows);
        let head = ProducerV1::snapshot_head(&first, None).ok().unwrap();
        rows.push(request("r2", 2));
        let next = vector(&rows);
        let after = ProducerV1::snapshot_head(&next, Some(&head)).ok().unwrap();
        let one = cut("a", 1, StreamStatus::Present);
        let mut two = cut("a", 2, StreamStatus::Present);
        assert_eq!(ProducerV1::read_anchored_stream(&first, &one, None, &head).ok().unwrap().len(), 1);
        assert_eq!(ProducerV1::read_anchored_stream(&next, &two, Some(&head), &after).ok().unwrap().len(), 2);
        assert!(ProducerV1::read_anchored_stream(&next, &two, None, &after).is_err());
        two.scope.audience = Some(id("other"));
        assert!(matches!(ProducerV1::read_stream(&next, &two), Err(Fault { code: FaultCode::Scope, .. })));
    }

    #[test]
    fn stream_chain_rejects_replaced_predecessor_and_silent_omission() {
        let first = vector(&[request("r1", 1)]);
        let next = vector(&[request("r1", 1), request("r2", 2)]);
        let initial = ProducerV1::anchor_vector(&first, &scope(), None).ok().unwrap();
        let second = ProducerV1::anchor_vector(&next, &scope(), Some(&initial)).ok().unwrap();
        for name in ["a", "b", "c", "d", "e"] {
            assert_eq!(second.streams[name].previous, Some(initial.streams[name].head));
        }
        // The global head and the changed stream must diverge. Other
        // stream heads have the same descriptors, rows and predecessors.
        let alternate = vector(&[request("r1", 1), request("r-other", 2)]);
        let fork = ProducerV1::anchor_vector(&alternate, &scope(), Some(&initial)).ok().unwrap();
        assert_ne!(fork.snapshot, second.snapshot);
        assert_ne!(fork.streams["a"].head, second.streams["a"].head);
        assert_eq!(fork.streams["b"].head, second.streams["b"].head);
        let selected = cut("a", 2, StreamStatus::Present);
        let read =
            |previous, expected| ProducerV1::read_chained_stream(&next, &selected, Some(previous), expected);
        assert_eq!(read(&initial, &second).ok().unwrap().len(), 2);
        assert!(read(&initial, &fork).is_err());
        // Keep the correct global predecessor, perturb only a sibling stream.
        let mut swapped = initial.clone();
        swapped.streams.get_mut("b").unwrap().head = initial.streams["a"].head;
        assert!(read(&swapped, &second).is_err());
        let mut missing = initial.clone();
        missing.streams.remove("e");
        assert!(read(&missing, &second).is_err());
        let mut changed = second.clone();
        changed.streams.get_mut("c").unwrap().previous = None;
        assert!(read(&initial, &changed).is_err());
        let mut changed = second.clone();
        changed.streams.get_mut("d").unwrap().head[0] ^= 1;
        assert!(read(&initial, &changed).is_err());
        assert!(ProducerV1::read_chained_stream(&next, &selected, None, &second).is_err());
    }

    #[test]
    fn streams_require_unambiguous_ordered_positions_and_correct_owner() {
        let freeze = |rows: &[Envelope]| {
            ProducerV1::freeze_vector(
                &scope(),
                &id("demo"),
                &[StreamBatch { stream: &id("a"), status: StreamStatus::Present, records: rows }],
            )
        };
        assert!(freeze(&[request("a", 1), request("b", 1)]).is_err());
        assert!(freeze(&[request("a", 2), request("b", 1)]).is_err());
        assert!(freeze(&[request("a", 1), request("a", 2)]).is_err());
        let mut other = scope();
        other.tenant = id("another");
        let batch = StreamBatch { stream: &id("a"), status: StreamStatus::Present, records: &[request("r", 1)] };
        assert!(ProducerV1::freeze_vector(&other, &id("demo"), &[batch]).is_err());
    }
}
