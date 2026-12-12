//! Local organization-to-offer fit observations over independently pinned native revisions.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use syneqis_kernel::RawDigest;
use syneqis_storage::records::RecordStore;
use syneqis_wire::{
    ApiC3938B54D1E7, ApiD7A5190CCB1B, Fault, FaultCode, FromCheckedWire, Limits, NativeRef,
    Outcome, Timestamp, ValidatedText, Value, WireV1,
};

fn fault(code: FaultCode) -> Fault {
    Fault { code, locus: None }
}

fn object(value: &Value) -> Outcome<&BTreeMap<String, Value>> {
    match value {
        Value::Object(fields) => Ok(fields),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn exact<'a>(value: &'a Value, names: &[&str]) -> Outcome<&'a BTreeMap<String, Value>> {
    let fields = object(value)?;
    if fields.len() != names.len() || names.iter().any(|name| !fields.contains_key(*name)) {
        return Err(fault(FaultCode::Shape));
    }
    Ok(fields)
}

fn text(value: &Value) -> Outcome<&str> {
    match value {
        Value::Text(value) => Ok(value),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn label(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn row<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(fields.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}

fn list(value: &Value) -> Outcome<&[Value]> {
    match value {
        Value::Array(values) if values.len() <= 128 => Ok(values),
        Value::Array(_) => Err(fault(FaultCode::Limit)),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn term(value: &Value) -> Outcome<&str> {
    let value = text(value)?;
    if !(3..=64).contains(&value.len())
        || !value.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return Err(fault(FaultCode::Shape));
    }
    Ok(value)
}

fn terms(value: &Value) -> Outcome<BTreeSet<&str>> {
    list(value)?.iter().map(term).collect()
}

fn hex(digest: RawDigest) -> String {
    digest.as_bytes().iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Input {
    provenance: Value,
    data: Value,
}

fn input(
    store: &mut RecordStore,
    selection: &Value,
    scope: &BTreeMap<String, Value>,
    limits: &Limits,
) -> Outcome<Input> {
    let selection = exact(selection, &["ref", "payload_sha256"])?;
    let fields = object(&selection["ref"])?;
    for key in ["source_system", "tenant", "workspace"] {
        if fields.get(key).map(text).transpose()? != Some(text(&scope[key])?) {
            return Err(fault(FaultCode::Scope));
        }
    }
    if fields.get("kind").map(text).transpose()? != Some("EVIDENCE") {
        return Err(fault(FaultCode::Identity));
    }
    let reference = WireV1::canonical_wire(&selection["ref"], limits)?;
    let identity = NativeRef::try_from_wire(&reference, limits)?;
    let pin = RawDigest::from_hex(text(&selection["payload_sha256"])?)?;
    let stored = store.get(&identity)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
    if RawDigest::of(&stored.payload) != pin {
        return Err(fault(FaultCode::Identity));
    }
    let data = WireV1::parse_strict(&stored.payload, limits)?;
    let provenance = row([
        ("ref", WireV1::parse_strict(&stored.reference, limits)?),
        ("payload_sha256", label(&hex(pin))),
        ("reference_sha256", label(&hex(RawDigest::of(&stored.reference)))),
        ("position", Value::Integer(stored.position)),
    ]);
    Ok(Input { provenance, data })
}

fn time_allows(fields: &BTreeMap<String, Value>, at: &Timestamp) -> Outcome<bool> {
    let start = WireV1::parse_timestamp(text(&fields["valid_from"])?)?;
    let end = WireV1::parse_timestamp(text(&fields["valid_until"])?)?;
    if start.as_str() >= end.as_str() {
        return Err(fault(FaultCode::Shape));
    }
    Ok(start.as_str() <= at.as_str() && at.as_str() < end.as_str())
}

/// Fit coverage is a ratio of counts. The half-coverage threshold is exact.
fn fit(offer: &BTreeSet<&str>, signal: &BTreeSet<&str>) -> (Value, &'static str) {
    if offer.is_empty() || signal.is_empty() {
        return (Value::Null, "INSUFFICIENT_FIT_EVIDENCE");
    }
    let overlap = offer.intersection(signal).copied().collect::<Vec<_>>();
    let half = overlap.len() * 2 >= offer.len();
    let (band, reason) = match overlap.len() {
        0 => ("UNFIT", "OUTSIDE_CUSTOMER_INTEREST"),
        3.. if half => ("STRONG", "REASON_TO_INVESTIGATE"),
        count if count >= 2 || half => ("PROBABLE", "REASON_TO_INVESTIGATE"),
        _ => ("WEAK", "REASON_TO_INVESTIGATE"),
    };
    (row([
        ("band", label(band)),
        ("overlap", Value::Integer(overlap.len() as i64)),
        ("offer_term_count", Value::Integer(offer.len() as i64)),
        ("matching_terms", Value::Array(overlap.into_iter().map(label).collect())),
    ]), reason)
}

fn whole_term_match(value: &Value, facts: &BTreeSet<&str>) -> Outcome<bool> {
    let mut matched = false;
    for entry in list(value)? {
        let terms = terms(entry)?;
        if terms.is_empty() {
            return Err(fault(FaultCode::Shape));
        }
        matched |= terms.is_subset(facts);
    }
    Ok(matched)
}

fn company_size(size: &Value) -> Outcome<Option<&str>> {
    match size {
        Value::Null => Ok(None),
        value => {
            let size = text(value)?;
            if size.is_empty() || size.len() > 40 || !size.bytes().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')
            }) {
                return Err(fault(FaultCode::Shape));
            }
            Ok(Some(size))
        }
    }
}

fn icp(profile: Input, facts: &BTreeSet<&str>, size: Option<&str>, at: &Timestamp) -> Outcome<(Value, bool)> {
    let fields = exact(&profile.data, &[
        "schema", "status", "valid_from", "valid_until", "industries",
        "geographies", "company_size_band", "buyer_role_classes", "excluded_segments",
    ])?;
    if text(&fields["schema"])? != "syneqis-icp/v1" {
        return Err(fault(FaultCode::Unsupported));
    }
    if !time_allows(fields, at)? || text(&fields["status"])? != "ACTIVE" {
        return Err(fault(FaultCode::MissingPrerequisite));
    }
    let profile_size = company_size(&fields["company_size_band"])?;
    let excluded = whole_term_match(&fields["excluded_segments"], facts)?;
    let dimensions = [
        ("industries", whole_term_match(&fields["industries"], facts)?, 25),
        ("geographies", whole_term_match(&fields["geographies"], facts)?, 20),
        ("company_size_band", size.is_some() && size == profile_size, 20),
        ("buyer_role_classes", whole_term_match(&fields["buyer_role_classes"], facts)?, 20),
        ("excluded_segments", excluded, -35),
    ];
    let matched = dimensions.iter().filter(|(_, matches, _)| *matches);
    let score = matched.clone().map(|(_, _, weight)| *weight).sum();
    Ok((row([
        ("score", Value::Integer(score)),
        ("matched_dimensions", Value::Array(matched.map(|(dimension, _, _)| label(dimension)).collect())),
        ("profile", profile.provenance),
    ]), excluded))
}

/// The signal owner supplies the exact local selection receipt. Validate its
/// commitment, scope and times here. Replaying the underlying prefix requires
/// the separate source store and the original selection command.
fn selection(
    signal: &BTreeMap<String, Value>,
    scope: &BTreeMap<String, Value>,
    at: &Timestamp,
) -> Outcome<(&'static str, Value)> {
    let learned = WireV1::parse_timestamp(text(&signal["observed_at"])?)?;
    let receipt = exact(&signal["selection"], &["report", "report_sha256"])?;
    let pin = RawDigest::from_hex(text(&receipt["report_sha256"])?)?;
    if pin != RawDigest::of(&WireV1::canonical_wire(&receipt["report"], &Limits::hard())?) {
        return Err(fault(FaultCode::Identity));
    }
    let report = exact(&receipt["report"], &["schema", "basis", "label", "identity_key", "status", "candidates"])?;
    if text(&report["schema"])? != "syneqis-twin-selection/v1" {
        return Err(fault(FaultCode::Unsupported));
    }
    let basis = exact(&report["basis"], &["scope", "through", "prefix_sha256", "window_start", "window_end"])?;
    let source = exact(&basis["scope"], &["source_system", "tenant", "workspace"])?;
    for key in ["source_system", "tenant", "workspace"] {
        if text(&scope[key])? != text(&source[key])? {
            return Err(fault(FaultCode::Scope));
        }
    }
    let start = WireV1::parse_timestamp(text(&basis["window_start"])?)?;
    let end = WireV1::parse_timestamp(text(&basis["window_end"])?)?;
    if start.as_str() >= end.as_str() || end.as_str() > learned.as_str() || learned.as_str() > at.as_str() {
        return Err(fault(FaultCode::MissingPrerequisite));
    }
    let Value::Integer(through @ 0..=512) = basis["through"] else { return Err(fault(FaultCode::Shape)); };
    let prefix = RawDigest::from_hex(text(&basis["prefix_sha256"])?)?;
    let name = text(&report["label"])?;
    if name.trim().is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
        return Err(fault(FaultCode::Shape));
    }
    let requested = match &report["identity_key"] {
        Value::Null => None,
        value => Some(text(value)?),
    };
    if let Some(key) = requested { syneqis_wire::Id::try_from_text(key)?; }
    let Value::Array(candidates) = &report["candidates"] else { return Err(fault(FaultCode::Shape)); };
    let mut positions = BTreeSet::new();
    let mut unique = false;
    for candidate in candidates {
        let fields = exact(candidate, &["subject", "identity_key", "effective_at", "position", "unique_stable_head"])?;
        let key = text(&fields["identity_key"])?;
        syneqis_wire::Id::try_from_text(key)?;
        syneqis_wire::Id::try_from_text(text(&fields["subject"])?)?;
        let effective = WireV1::parse_timestamp(text(&fields["effective_at"])?)?;
        let Value::Integer(position) = fields["position"] else { return Err(fault(FaultCode::Shape)); };
        let Value::Bool(stable) = fields["unique_stable_head"] else { return Err(fault(FaultCode::Shape)); };
        if !positions.insert(position) || !(1..=through).contains(&position) || effective.as_str() >= end.as_str()
            || requested.is_some_and(|k| k != key)
        {
            return Err(fault(FaultCode::Identity));
        }
        unique = stable;
    }
    let status = match candidates.len() {
        0 => "UNOBSERVED",
        1 if unique => "RESOLVED",
        _ => "AMBIGUOUS",
    };
    if text(&report["status"])? != status {
        return Err(fault(FaultCode::Conflict));
    }
    Ok((status, row([
        ("report_sha256", label(&hex(pin))),
        ("prefix_sha256", label(&hex(prefix))),
        ("status", label(status)),
        ("observed_at", label(learned.as_str())),
        ("candidate_count", Value::Integer(candidates.len() as i64)),
    ])))
}

/// Produces a bounded research input for human review from an exact, pinned request.
/// It does not publish an artifact, admit a prospect or initiate a contact.
pub fn qualify(store: &mut RecordStore, request: &[u8], expected: RawDigest) -> Outcome<Value> {
    let limits = Limits::hard();
    if RawDigest::of(request) != expected {
        return Err(fault(FaultCode::Identity));
    }
    let request = WireV1::parse_strict(request, &limits)?;
    let request = exact(&request, &["schema", "scope", "as_of", "offer", "signal", "icp"])?;
    let v2 = match text(&request["schema"])? {
        "syneqis-fit-request/v1" => false,
        "syneqis-fit-request/v2" => true,
        _ => return Err(fault(FaultCode::Unsupported)),
    };
    let scope = exact(&request["scope"], &["source_system", "tenant", "workspace"])?;
    for key in ["source_system", "tenant", "workspace"] {
        syneqis_wire::Id::try_from_text(text(&scope[key])?)?;
    }
    let at = WireV1::parse_timestamp(text(&request["as_of"])?)?;
    let offer = input(store, &request["offer"], scope, &limits)?;
    let signal = input(store, &request["signal"], scope, &limits)?;
    let offered = exact(&offer.data, &[
        "schema", "catalogue_status", "offer_status", "valid_from", "valid_until", "terms",
    ])?;
    let mut names = vec!["schema", "release_status", "valid_from", "valid_until", "terms", "company_size_band"];
    if v2 { names.extend(["observed_at", "selection"]); }
    let observed = exact(&signal.data, &names)?;
    let signal_schema = if v2 { "syneqis-fit-signal/v2" } else { "syneqis-fit-signal/v1" };
    if text(&offered["schema"])? != "syneqis-fit-offer/v1"
        || text(&observed["schema"])? != signal_schema
    {
        return Err(fault(FaultCode::Unsupported));
    }
    if !time_allows(offered, &at)? || !time_allows(observed, &at)?
        || text(&offered["catalogue_status"])? != "ACTIVE"
        || text(&offered["offer_status"])? != "ACTIVE"
        || text(&observed["release_status"])? != "RELEASED"
    {
        return Err(fault(FaultCode::MissingPrerequisite));
    }
    let offered_terms = terms(&offered["terms"])?;
    let observed_terms = terms(&observed["terms"])?;
    let size = company_size(&observed["company_size_band"])?;
    let (fit, reason) = fit(&offered_terms, &observed_terms);
    let (component, excluded) = match &request["icp"] {
        Value::Null => (Value::Null, false),
        selection => icp(input(store, selection, scope, &limits)?, &observed_terms, size, &at)?,
    };
    let resolution = v2.then(|| selection(observed, scope, &at)).transpose()?;
    let hold = match &resolution {
        Some(("AMBIGUOUS", _)) => Some("AMBIGUOUS_ENTITY"),
        Some(("UNOBSERVED", _)) => Some("ENTITY_UNOBSERVED"),
        _ => None,
    };
    let reason = hold.unwrap_or(if excluded { "ICP_EXCLUDED_SEGMENT" } else { reason });
    let schema = if v2 { "syneqis-fit-observation/v2" } else { "syneqis-fit-observation/v1" };
    let mut report = row([
        ("schema", label(schema)),
        ("scope", row([
            ("source_system", label(text(&scope["source_system"])?)),
            ("tenant", label(text(&scope["tenant"])?)),
            ("workspace", label(text(&scope["workspace"])?)),
        ])),
        ("as_of", label(at.as_str())),
        ("request_sha256", label(&hex(expected))),
        ("offer", offer.provenance),
        ("signal", signal.provenance),
        ("fit", if hold.is_some() { Value::Null } else { fit }),
        ("icp", if hold.is_some() { Value::Null } else { component }),
        ("reason", label(reason)),
        ("disposition", label(if reason == "REASON_TO_INVESTIGATE" { "REVIEW_REQUIRED" } else { "HOLD" })),
    ]);
    if let (Value::Object(fields), Some((_, selection))) = (&mut report, resolution) {
        fields.insert("selection".into(), selection);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_boundaries_use_the_offer_denominator() {
        let offer = BTreeSet::from(["one", "two", "three", "four", "five", "six"]);
        for (observed, expected) in [
            (vec!["one", "two", "three"], "STRONG"),
            (vec!["one", "two"], "PROBABLE"),
            (vec!["one"], "WEAK"),
            (vec!["seven"], "UNFIT"),
        ] {
            let (value, _) = fit(&offer, &observed.into_iter().collect());
            let fields = object(&value).ok().expect("fit result must be an object");
            assert_eq!(text(&fields["band"]).ok(), Some(expected));
        }
        assert_eq!(fit(&offer, &BTreeSet::new()).1, "INSUFFICIENT_FIT_EVIDENCE");
        assert_eq!(fit(&BTreeSet::new(), &offer).1, "INSUFFICIENT_FIT_EVIDENCE");
    }

    #[test]
    fn declared_exclusion_requires_every_term_even_a_legacy_stopword() {
        let entry = Value::Array(vec![Value::Array(vec![label("signal"), label("filter")])]);
        assert_eq!(whole_term_match(&entry, &BTreeSet::from(["filter"])).ok(), Some(false));
        assert_eq!(whole_term_match(&entry, &BTreeSet::from(["signal", "filter"])).ok(), Some(true));
    }
}

#[cfg(test)]
mod resolution_tests {
    use super::*;
    use syneqis_storage::records::ImportRecord;

    fn admitted<T>(value: Outcome<T>) -> T {
        value.unwrap_or_else(|_| panic!("expected a checked local profile"))
    }

    fn bytes(value: &Value) -> Vec<u8> {
        admitted(WireV1::canonical_wire(value, &Limits::hard()))
    }

    fn scope() -> Value {
        row([("source_system",label("demo")), ("tenant",label("tenant")), ("workspace", label("lab"))])
    }

    fn selection_at(count: usize, status: &str) -> Value {
        let report = row([
            ("schema", label("syneqis-twin-selection/v1")),
            ("basis", row([
                ("scope", scope()), ("through", Value::Integer(2)),
                ("prefix_sha256", label(&hex(RawDigest::of(b"local-history")))),
                ("window_start", label("2026-01-01T00:00:00.000Z")),
                ("window_end", label("2026-01-02T00:00:00.000Z")),
            ])),
            ("label", label("Acme")), ("identity_key", Value::Null), ("status", label(status)),
            ("candidates", Value::Array((1..=count).map(|id| row([
                ("subject", label(&format!("subject-{id}"))), ("identity_key", label(&format!("key-{id}"))),
                ("effective_at", label("2026-01-01T00:00:00.000Z")),
                ("position", Value::Integer(id as i64)), ("unique_stable_head", Value::Bool(true)),
            ])).collect())),
        ]);
        row([("report_sha256", label(&hex(RawDigest::of(&bytes(&report))))), ("report", report)])
    }

    #[test]
    fn held_selection_and_late_information_cannot_yield_an_apparent_fit() {
        let id = syneqis_kernel::OperatorId::new_v4().unwrap();
        let path = std::env::temp_dir().join(format!("syneqis-fit-{}.sqlite", id.as_str()));
        let mut store = admitted(RecordStore::open(&path));
        let query = |store: &mut RecordStore, count, status, at| {
            let input = |store: &mut RecordStore, name: &str, data: Value| {
                let reference = row([
                    ("source_system", label("demo")), ("tenant", label("tenant")), ("workspace", label("lab")),
                    ("kind", label("EVIDENCE")), ("native_id", label(name)), ("version", label("01")),
                ]);
                let source = bytes(&data);
                admitted(store.import(&[ImportRecord {reference: &bytes(&reference), payload: &source}], &Limits::hard()));
                row([("ref", reference), ("payload_sha256", label(&hex(RawDigest::of(&source))))])
            };
            let offer = input(store, "offer", row([
                ("schema", label("syneqis-fit-offer/v1")), ("catalogue_status", label("ACTIVE")),
                ("offer_status", label("ACTIVE")), ("valid_from", label("2026-01-01T00:00:00.000Z")),
                ("valid_until", label("2026-01-04T00:00:00.000Z")), ("terms", Value::Array(vec![label("cloud")])),
            ]));
            let signal = input(store, &format!("signal-{count}-{status}"), row([
                ("schema", label("syneqis-fit-signal/v2")), ("release_status", label("RELEASED")),
                ("valid_from", label("2026-01-01T00:00:00.000Z")), ("valid_until", label("2026-01-04T00:00:00.000Z")),
                ("terms", Value::Array(vec![label("cloud")])), ("company_size_band", Value::Null),
                ("selection", selection_at(count, status)), ("observed_at", label("2026-01-02T00:00:00.000Z")),
            ]));
            let request = bytes(&row([
                ("schema", label("syneqis-fit-request/v2")), ("scope", scope()), ("as_of", label(at)),
                ("offer", offer), ("signal", signal), ("icp", Value::Null),
            ]));
            qualify(store, &request, RawDigest::of(&request))
        };
        let cut = "2026-01-03T00:00:00.000Z";
        for (n, status, reason) in [(0, "UNOBSERVED", "ENTITY_UNOBSERVED"),
                                   (1, "RESOLVED", "REASON_TO_INVESTIGATE"),
                                   (2, "AMBIGUOUS", "AMBIGUOUS_ENTITY")] {
            let reply = admitted(query(&mut store, n, status, cut));
            let result = admitted(object(&reply));
            assert_eq!(admitted(text(&result["reason"])), reason);
            assert_eq!(matches!(result["fit"], Value::Null), n != 1);
        }
        assert!(query(&mut store, 2, "RESOLVED", cut).is_err());
        assert!(query(&mut store, 1, "RESOLVED", "2026-01-01T00:00:00.000Z").is_err());
        drop(store);
        std::fs::remove_file(path).unwrap();
    }
}
