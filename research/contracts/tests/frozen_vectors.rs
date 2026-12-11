//! Explicit local replay of the separately supplied R00-v1 development vectors.
use std::{collections::BTreeMap, env, fs, path::Path};
use syneqis_research_contracts::{compare, Hash, Status, Submission, TrustPins};
use syneqis_wire::{ApiC3938B54D1E7, Limits, Value, WireV1};

fn object(v: &Value) -> &BTreeMap<String, Value> {
    match v {
        Value::Object(map) => map,
        _ => panic!("expected object"),
    }
}
fn text(v: &Value) -> &str {
    match v {
        Value::Text(s) => s,
        _ => panic!("expected string"),
    }
}
fn bytes(s: &str) -> Vec<u8> {
    assert!(s.is_ascii() && s.len() % 2 == 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn pinned(pin: &Value, profile: &str) -> Hash {
    let d = object(pin);
    assert_eq!(text(&d["algorithm"]), "sha256");
    assert_eq!(text(&d["profile"]), profile);
    bytes(text(&d["hex"])).try_into().unwrap()
}
fn verify_vector(dir: &Path, status: Status) {
    let limits = Limits::hard();
    let load = |name: &str| {
        WireV1::parse_strict(&fs::read(dir.join(name)).unwrap(), &limits)
            .ok()
            .unwrap()
    };
    let candidate = load("synthetic.json");
    let documents = object(&candidate);
    let canonical = |k: &str| WireV1::canonical_wire(&documents[k], &limits).ok().unwrap();
    let blobs = object(&documents["blobs"])
        .iter()
        .map(|(id, payload)| (bytes(id).try_into().unwrap(), bytes(text(payload))))
        .collect();
    let submission = Submission {
        request: &canonical("request"),
        catalogue: &canonical("catalogue"),
        result: &canonical("result"),
        report: &canonical("report"),
        receipt: &canonical("receipt"),
        payloads: &blobs,
    };
    let trust = load("reviewer-pins.json");
    let wire = "syneqis-wire-v1";
    let raw = "sha256-raw-v1";
    let trust = object(&trust);
    let comparison = compare(
        &submission,
        &TrustPins {
            catalogue_wire: pinned(&trust["catalogue"], wire),
            report_raw: pinned(&trust["report"], raw),
        },
        &limits,
    )
    .unwrap();
    let expected = load("expected.json");
    let e = object(&expected);
    assert_eq!(comparison.status, status);
    assert_eq!(comparison.request_wire, pinned(&e["request"], wire));
    assert_eq!(comparison.catalogue_wire, pinned(&e["catalogue"], wire));
    assert_eq!(comparison.result_wire, pinned(&e["result"], wire));
    assert_eq!(comparison.report_raw, pinned(&e["checker_report"], raw));
    for (field, path) in [
        ("request", "request"),
        ("result", "result"),
        ("catalogue", "catalogue"),
        ("report", "checker-report"),
    ] {
        assert_eq!(
            canonical(field),
            fs::read(dir.join(format!("{path}.canonical.json"))).unwrap()
        );
    }
    let Value::Array(rows) = &e["residuals"] else {
        panic!("expected residuals")
    };
    let Value::Array(reported_rows) = &object(&documents["report"])["residuals"] else {
        panic!("expected reported rows")
    };
    assert_eq!(rows.len(), comparison.residuals.len());
    for ((expected_row, row), reported) in rows.iter().zip(&comparison.residuals).zip(reported_rows)
    {
        assert_eq!(row.row_wire, pinned(expected_row, wire));
        assert_eq!(
            WireV1::canonical_wire(reported, &limits).ok().unwrap(),
            fs::read(dir.join("residual.canonical.json")).unwrap()
        );
    }
}

#[test]
#[ignore = "supply the independently stored vectors in SYNEQIS_R00_VECTORS"]
fn frozen_general_profile_v1() {
    let dir = env::var_os("SYNEQIS_R00_VECTORS")
        .expect("set SYNEQIS_R00_VECTORS to the R00-v1 vector directory");
    let dir = Path::new(&dir);
    verify_vector(dir, Status::Exhausted);
    verify_vector(&dir.join("covered"), Status::CheckedScoped);
}
