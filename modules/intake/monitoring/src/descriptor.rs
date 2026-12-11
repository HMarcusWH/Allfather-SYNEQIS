use super::*;
use syneqis_kernel::{FromCheckedWire, Timestamp, ValidatedText};

pub(crate) const ROUTE: &str = "M15_SYNTHETIC_EVIDENCE";
pub(crate) const LIMIT: i64 = 8192;
const SCHEMA: &str = "syneqis-synthetic-intake-schedule/v1";
const RECURRING_SCHEMA: &str = "syneqis-synthetic-intake-schedule/v2";
const MAX_RECURRING_HORIZON: i64 = 3_600_000;
pub(crate) const MAX_OCCURRENCES: u32 = 32;

/// A finite cadence for one exact source revision and approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recurrence {
    pub cadence_ms: u32,
    pub occurrences: u32,
}

impl Recurrence {
    pub(crate) fn offset(&self, occurrence: u32) -> Option<i64> {
        if !(1..=self.occurrences).contains(&occurrence) {
            return None;
        }
        Some(i64::from(self.cadence_ms) * i64::from(occurrence - 1))
    }
}

pub(crate) struct Schedule {
    pub source: NativeRef,
    pub source_digest: RawDigest,
    pub due: String,
    pub expiry: String,
    pub predecessor: Option<RawDigest>,
    pub recurrence: Option<Recurrence>,
}

impl Schedule {
    pub(crate) fn expires(&self, now: &str) -> Outcome<bool> {
        match self.recurrence {
            None => Ok(now >= self.expiry.as_str()),
            Some(recurrence) => {
                let last = recurrence.offset(recurrence.occurrences).ok_or_else(bad)?;
                Ok(millis(now)? >= millis(&self.expiry)? + last)
            }
        }
    }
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
pub(crate) fn millis(input: &str) -> Outcome<i64> {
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
    schedule_descriptor(scope, source, digest, due_at, expires_at, supersedes, None)
}

/// An exact action for a finite set of nonoverlapping local evidence windows.
/// The first window is inclusive at `due_at` and exclusive at `expires_at`.
pub fn recurring_descriptor(
    scope: &ProductScope,
    source: &NativeRef,
    digest: &RawDigest,
    due_at: &str,
    expires_at: &str,
    recurrence: Recurrence,
) -> Outcome<Vec<u8>> {
    schedule_descriptor(
        scope, source, digest, due_at, expires_at, None, Some(recurrence),
    )
}

fn schedule_descriptor(
    scope: &ProductScope,
    source: &NativeRef,
    digest: &RawDigest,
    due_at: &str,
    expires_at: &str,
    supersedes: Option<&RawDigest>,
    recurrence: Option<Recurrence>,
) -> Outcome<Vec<u8>> {
    native_scope(scope, source)?;
    let expiry = millis(expires_at)?;
    let duration = expiry - millis(due_at)?;
    if !(1..=86_400_000).contains(&duration) {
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
    if let Some(recurrence) = recurrence {
        if supersedes.is_some()
            || !(2..=MAX_OCCURRENCES).contains(&recurrence.occurrences)
            || i64::from(recurrence.cadence_ms) < duration
        {
            return Err(bad());
        }
        let last = recurrence.offset(recurrence.occurrences).ok_or_else(bad)?;
        if last + duration > MAX_RECURRING_HORIZON
            || expiry + last > millis("9999-12-31T23:59:59.999Z")?
        {
            return Err(bad());
        }
        f.insert("schema".into(), v(RECURRING_SCHEMA));
        f.insert("cadence_ms".into(), Value::Integer(i64::from(recurrence.cadence_ms)));
        f.insert("occurrences".into(), Value::Integer(i64::from(recurrence.occurrences)));
    }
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
    let recurrence = match string(&f, "schema")? {
        SCHEMA => None,
        RECURRING_SCHEMA => {
            let number = |name| match f.get(name) {
                Some(Value::Integer(number)) => u32::try_from(*number).map_err(|_| bad()),
                _ => Err(bad()),
            };
            Some(Recurrence {
                cadence_ms: number("cadence_ms")?,
                occurrences: number("occurrences")?,
            })
        }
        _ => return Err(bad()),
    };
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
        recurrence,
    };
    if schedule_descriptor(
        scope,
        &s.source,
        &s.source_digest,
        &s.due,
        &s.expiry,
        s.predecessor.as_ref(),
        recurrence,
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
