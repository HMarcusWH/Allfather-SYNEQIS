use super::*;
use syneqis_kernel::{FromCheckedWire, Timestamp, ValidatedText};

pub(crate) const ROUTE: &str = "M15_SYNTHETIC_EVIDENCE";
pub(crate) const LIMIT: i64 = 8192;
const SCHEMA: &str = "syneqis-synthetic-intake-schedule/v1";

pub(crate) struct Schedule {
    pub source: NativeRef,
    pub source_digest: RawDigest,
    pub due: String,
    pub expiry: String,
    pub predecessor: Option<RawDigest>,
}

pub(crate) fn ref_value(source: &NativeRef) -> Outcome<Value> {
    WireV1::parse_strict(source.canonical_wire_bytes(), &Limits::hard())
}

fn native_scope(scope: &ProductScope, source: &NativeRef) -> Outcome<()> {
    let Value::Object(fields) = ref_value(source)? else {
        return Err(bad());
    };
    let expected = scope.record_ref(
        "EVIDENCE",
        string(&fields, "native_id")?,
        string(&fields, "version")?,
        &Limits::hard(),
    )?;
    if !expected.same_identity(source) {
        return Err(bad());
    }
    Ok(())
}

// Day numbers for UTC Gregorian dates, used only after the wire timestamp validator.
fn millis(input: &str) -> Outcome<i64> {
    Timestamp::try_from_text(input)?;
    let number = |a: usize, b: usize| input[a..b].parse::<i64>().map_err(|_| bad());
    let year = number(0, 4)?;
    let month = number(5, 7)?;
    let y = year - i64::from(month <= 2);
    let m = if month > 2 { month - 3 } else { month + 9 };
    let day = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + number(8, 10)?;
    Ok(
        ((day * 24 + number(11, 13)?) * 60 + number(14, 16)?) * 60000
            + number(17, 19)? * 1000
            + number(20, 23)?,
    )
}

/// Canonical action to submit as N04 proposal content before its council and exact approval.
pub fn descriptor(
    scope: &ProductScope,
    source: &NativeRef,
    digest: &RawDigest,
    due_at: &str,
    expires_at: &str,
    supersedes: Option<&RawDigest>,
) -> Outcome<Vec<u8>> {
    native_scope(scope, source)?;
    if !(1..=86_400_000).contains(&(millis(expires_at)? - millis(due_at)?)) {
        return Err(bad());
    }
    let mut f = scoped(scope)?;
    f.extend(Fields::from([
        ("schema".into(), v(SCHEMA)),
        ("source".into(), ref_value(source)?),
        ("source_sha256".into(), hex_value(digest)),
        ("route".into(), v(ROUTE)),
        ("due_at".into(), v(due_at)),
        ("expires_at".into(), v(expires_at)),
        (
            "supersedes_request_sha256".into(),
            supersedes.map(hex_value).unwrap_or(Value::Null),
        ),
    ]));
    let bytes = encode(f)?;
    if bytes.len() > LIMIT as usize {
        return Err(bad());
    }
    Ok(bytes)
}

pub(crate) fn parse(scope: &ProductScope, bytes: &[u8]) -> Outcome<Schedule> {
    if bytes.len() > LIMIT as usize {
        return Err(bad());
    }
    let f = object(bytes)?;
    let source = f.get("source").ok_or_else(bad)?;
    let raw = WireV1::canonical_wire(source, &Limits::hard())?;
    let s = Schedule {
        source: NativeRef::try_from_wire(&raw, &Limits::hard())?,
        source_digest: RawDigest::from_hex(string(&f, "source_sha256")?)?,
        due: string(&f, "due_at")?.into(),
        expiry: string(&f, "expires_at")?.into(),
        predecessor: match f.get("supersedes_request_sha256") {
            Some(Value::Null) => None,
            Some(Value::Text(h)) => Some(RawDigest::from_hex(h)?),
            _ => return Err(bad()),
        },
    };
    if descriptor(
        scope,
        &s.source,
        &s.source_digest,
        &s.due,
        &s.expiry,
        s.predecessor.as_ref(),
    )? != bytes
    {
        return Err(bad());
    }
    Ok(s)
}

pub(crate) fn new_revision(previous: &[u8], current: &NativeRef) -> Outcome<bool> {
    let p = object(previous)?;
    let Value::Object(c) = ref_value(current)? else {
        return Err(storage());
    };
    // Scope and EVIDENCE kind are independently checked before this comparison.
    Ok(string(&p, "native_id")? == string(&c, "native_id")?
        && string(&p, "version")? != string(&c, "version")?)
}
