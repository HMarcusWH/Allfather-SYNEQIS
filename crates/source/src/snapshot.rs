use crate::error::fault;
use crate::owned_records::{field, hex, limits, number, object, optional, string, text};
use crate::scope::{parse, scope_value};
use crate::{Api0192F0A3FB45, Cut, ProducerV1, Reader, SourceStore, StreamStatus};
use syneqis_wire::{
    ApiC3938B54D1E7, Envelope, FaultCode, FromCheckedWire, Id, Outcome, Scope, Snapshot, Value, WireV1,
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
        ("owner", text(OWNER)), ("stream_id", text(STREAM)), ("start", start),
        ("end", end), ("count", Value::Integer(count)), ("status", text(status)),
    ]);
    let mut previous = None;
    let mut records = Vec::with_capacity(ordered.len());
    for (position, raw) in ordered {
        if position < 0 || previous.is_some_and(|last| position <= last) {
            return Err(fault(FaultCode::InconsistentCut));
        }
        previous = Some(position);
        let envelope = Envelope::try_from_wire(&raw, &limits)?;
        records.push(parse(&envelope)?);
    }
    let body = object([
        ("schema_version", text("1.0")), ("source_system", text(scope.source_system.as_str())),
        ("producer_release", text(release)), ("scope", scope_value(scope)),
        ("cut_kind", text("CONSISTENT_READ")), ("streams", Value::Array(vec![stream])),
        ("records", Value::Array(records)), ("unresolved", Value::Array(Vec::new())),
    ]);
    let basis = WireV1::digest_wire_value(&body, &limits)?;
    let Value::Object(mut complete) = body else { unreachable!("snapshot body is an object") };
    complete.insert("snapshot_id".to_owned(), text(&format!("snapshot-{}", hex(&basis))));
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
        let value = parse(snapshot)?;
        let declared_scope = field(&value, "scope")?;
        let scope = &cut.scope;
        if string(field(declared_scope, "source_system")?)? != scope.source_system.as_str()
            || string(field(declared_scope, "tenant")?)? != scope.tenant.as_str()
            || optional(field(declared_scope, "workspace")?)? != scope.workspace.as_ref().map(Id::as_str)
        {
            return Err(fault(FaultCode::Scope));
        }
        let Value::Array(streams) = field(&value, "streams")? else { return Err(fault(FaultCode::Shape)) };
        let stream = streams.iter().find(|stream| {
            field(stream, "owner").and_then(string).is_ok_and(|owner| owner == scope.source_system.as_str())
                && field(stream, "stream_id").and_then(string).is_ok_and(|id| id == cut.stream.as_str())
        }).ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        let status = match cut.status {
            StreamStatus::Present => "PRESENT",
            StreamStatus::EmptyVerified => "EMPTY_VERIFIED",
            StreamStatus::Missing | StreamStatus::Withheld => return Err(fault(FaultCode::MissingPrerequisite)),
        };
        if string(field(stream, "status")?)? != status
            || u64::try_from(number(field(stream, "count")?)?).ok() != Some(cut.count)
            || optional(field(stream, "start")?)? != cut.low.as_ref().map(Id::as_str)
            || optional(field(stream, "end")?)? != cut.high.as_ref().map(Id::as_str)
        {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let Value::Array(rows) = field(&value, "records")? else { return Err(fault(FaultCode::Shape)) };
        if rows.len() as u64 != cut.count {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let limits = limits();
        rows.iter().map(|row| Envelope::try_from_wire(&WireV1::canonical_wire(row, &limits)?, &limits)).collect()
    }
}
