use std::collections::{BTreeMap, BTreeSet};

use crate::error::fault;
use crate::verify::{array, decoded, field, native_ref, HARD};
use crate::{ApiC9CB5F1064A2, VerifierV1};
use syneqis_wire::{
    Check, Coverage, ExpectedSet, FaultCode, FromCheckedWire, FrozenMember, FrozenPackage, NativeRef, Outcome,
    Status, WireRead,
};

// Wire capture already enforces six-field uniqueness. Keep tiny fixture
// packages on the linear path, and borrow canonical bytes for larger ones.
// No lookup can outlive the captured package to which it refers.
pub(crate) struct MemberIndex<'a> {
    pub(crate) package: &'a FrozenPackage,
    entries: Option<BTreeMap<&'a [u8], &'a FrozenMember>>,
}

impl<'a> MemberIndex<'a> {
    pub(crate) fn new(package: &'a FrozenPackage) -> Self {
        let entries = (package.members().len() > 8).then(|| {
            package.members().iter().map(|member| (member.identity().canonical_wire_bytes(), member)).collect()
        });
        Self { package, entries }
    }

    pub(crate) fn get(&self, identity: &NativeRef) -> Option<&'a FrozenMember> {
        match &self.entries {
            Some(entries) => entries.get(identity.canonical_wire_bytes()).copied(),
            None => self.package.members().iter().find(|m| m.identity().same_identity(identity)),
        }
    }

    pub(crate) fn compare(&self, expected: &ExpectedSet, checks: &[Check]) -> Outcome<Coverage> {
        let value = decoded(expected)?;
        let mut coverage = Coverage {
            expected: Vec::new(),
            present: Vec::new(),
            missing: Vec::new(),
            withheld: Vec::new(),
            unexpected: Vec::new(),
            unresolved: Vec::new(),
        };
        let mut expected_ids = BTreeSet::new();
        let gaps = gap_index(checks)?;
        for case in array(field(&value, "case_specs")?)? {
            for identity in array(field(case, "required_event_refs")?)? {
                let checked = native_ref(identity)?;
                let key = checked.canonical_wire_bytes();
                if !expected_ids.insert(key.to_vec()) {
                    continue;
                }
                if expected_ids.len() > HARD.members as usize {
                    return Err(fault(FaultCode::Limit));
                }
                let bucket = if self.get(&checked).is_some() {
                    &mut coverage.present
                } else {
                    match gaps.get(key) {
                        Some((_, "WITHHELD")) => &mut coverage.withheld,
                        Some((Status::Unverified, _)) => &mut coverage.unresolved,
                        _ => &mut coverage.missing,
                    }
                };
                bucket.push(NativeRef::try_from_wire(key, &HARD)?);
                coverage.expected.push(checked);
            }
        }
        // Preserve the frozen manifest order rather than sorting the result.
        for member in self.package.members() {
            let key = member.identity().canonical_wire_bytes();
            if !expected_ids.contains(key) {
                coverage.unexpected.push(NativeRef::try_from_wire(key, &HARD)?);
            }
        }
        Ok(coverage)
    }
}

fn gap_index(checks: &[Check]) -> Outcome<BTreeMap<&[u8], (&Status, &str)>> {
    if checks.len() > HARD.members as usize {
        return Err(fault(FaultCode::Limit));
    }
    let mut gaps = BTreeMap::new();
    for check in checks {
        if let Some(gap) = &check.gap {
            if let Some(identity) = &gap.reference {
                // Preserve the first matching check even when later checks disagree.
                gaps.entry(identity.canonical_wire_bytes()).or_insert((&check.status, gap.code.as_str()));
            }
        }
    }
    Ok(gaps)
}

impl ApiC9CB5F1064A2 for VerifierV1 {
    fn compare_expected(expected: &ExpectedSet, package: &FrozenPackage, checks: &[Check]) -> Outcome<Coverage> {
        MemberIndex::new(package).compare(expected, checks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::{digest_value, id, obj, text, wire_digest};
    use crate::Api75FC300C36DF;
    use std::fs;
    use std::path::{Path, PathBuf};
    use syneqis_wire::{
        Api43BE90E95A9E, ApiC3938B54D1E7, Basis, CaptureDirectory, Digest, DigestProfile, Fault, Gap,
        ReceiptInputs, Timestamp, ValidatedText, Value, WireV1,
    };

    fn identity(version: usize) -> Value {
        obj([
            ("source_system", text("demo")),
            ("tenant", text("test")),
            ("workspace", text("lab")),
            ("kind", text("REQUEST")),
            ("native_id", text("same")),
            ("version", text(&version.to_string())),
        ])
    }

    fn scope() -> Value {
        obj([
            ("source_system", text("demo")),
            ("tenant", text("test")),
            ("workspace", text("lab")),
            ("audience", text("review")),
        ])
    }

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "coverage-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn write_fixture(dir: &Path, offset: usize, count: usize, expected: Option<&ExpectedSet>) -> Outcome<()> {
        let last = offset + count;
        let mut members = vec![];
        for i in offset + 1..=last {
            let digest = || digest_value(&Digest { profile: DigestProfile::NativeCanonical, sha256: [0; 32] });
            let payload = obj([
                ("operation_id", text("demo")),
                ("request_ref", identity(i)),
                ("request_digest", digest()),
                ("configuration_digest", digest()),
            ]);
            let row = obj([
                ("schema_version", text("1.0")),
                ("profile", text("b02-native-v1")),
                ("producer_release", text("demo")),
                ("envelope_id", text(&format!("row-{i}"))),
                ("case_id", text("case")),
                ("source_ref", identity(i)),
                ("record_kind", text("REQUEST")),
                ("transport_class", text("SYNTHETIC")),
                ("native_digest", Value::Null),
                ("disclosed_digest", digest_value(&wire_digest(&payload)?)),
                ("payload", payload),
                (
                    "links",
                    Value::Array(vec![identity(if count == 500 && i == last { last + 40 } else { last })]),
                ),
                ("limitations", Value::Array(vec![])),
            ]);
            let raw = WireV1::canonical_wire(&row, &HARD)?;
            let path = format!("request-{i:04}.json");
            fs::write(dir.join(&path), &raw).unwrap();
            members.push(obj([
                ("identity", identity(i)),
                ("path", text(&path)),
                ("byte_count", Value::Integer(raw.len() as i64)),
                ("digest", digest_value(&WireV1::digest_bytes(&raw))),
            ]));
        }
        // The fixed-width paths and digests make version 1 a shortest member.
        let minimum = WireV1::canonical_wire(&members[0], &HARD)?.len() as u64;
        assert!(minimum * u64::from(HARD.members) > HARD.object_bytes);
        let pin = match expected {
            Some(set) => digest_value(&WireV1::digest_checked_wire(set)),
            None => digest_value(&wire_digest(&scope())?),
        };
        let bundle = if offset == 0 { text("example") } else { text(&format!("example-{offset}")) };
        let manifest = fixture_manifest(bundle, members, pin)?;
        fs::write(dir.join("manifest.json"), WireV1::canonical_wire(&manifest, &HARD)?).unwrap();
        Ok(())
    }

    fn fixture_manifest(bundle: Value, members: Vec<Value>, pin: Value) -> Outcome<Value> {
        Ok(obj([
            ("schema_version", text("1.0")),
            ("wire_profile", text("syneqis-wire-v1")),
            ("exporter_release", text("demo")),
            ("producer_release", text("demo")),
            ("bundle_id", bundle),
            ("snapshot_id", text("snapshot")),
            ("scope", scope()),
            ("streams", Value::Array(vec![])),
            ("expected_set_id", text("test")),
            ("expected_set_digest", pin),
            ("members", Value::Array(members)),
            ("omissions", Value::Array(vec![])),
            ("transforms", Value::Array(vec![])),
            ("policy_digest", digest_value(&wire_digest(&scope())?)),
        ]))
    }

    fn package(count: usize) -> Outcome<FrozenPackage> {
        let dir = Fixture::new();
        write_fixture(&dir.0, 0, count, None)?;
        WireV1::capture_directory(&dir.0, &HARD)
    }

    fn check(version: usize, code: &str) -> Check {
        Check {
            id: id("reason").ok().unwrap(),
            status: Status::Unverified,
            basis: Basis::Unrecomputed,
            refs: vec![],
            gap: Some(Gap {
                code: id(code).ok().unwrap(),
                detail: "demo".into(),
                affected_predicates: vec![],
                reference: Some(native_ref(&identity(version)).ok().unwrap()),
            }),
        }
    }

    fn same_coverage(first: &Coverage, second: &Coverage) {
        for (lhs, rhs) in [
            (&first.expected, &second.expected),
            (&first.present, &second.present),
            (&first.missing, &second.missing),
            (&first.withheld, &second.withheld),
            (&first.unexpected, &second.unexpected),
            (&first.unresolved, &second.unresolved),
        ] {
            assert_eq!(lhs.len(), rhs.len());
            assert!(lhs.iter().zip(rhs).all(|(a, b)| a.canonical_wire_bytes() == b.canonical_wire_bytes()));
        }
    }

    #[test]
    fn exact_identity_first_gap_and_order_survive_both_lookup_paths() {
        for count in [1, 32, 100, 500, 1024] {
            let withheld = count + 41;
            let unresolved = count + 42;
            let package = package(count).ok().unwrap();
            let index = MemberIndex::new(&package);
            let case = |name, refs| {
                obj([
                    ("case_id", text(name)),
                    ("request_ref", identity(1)),
                    ("required_event_refs", Value::Array(refs)),
                    ("expected_mock_count", Value::Integer(0)),
                    ("expected_stage", text("demo")),
                    ("required_links", Value::Array(vec![])),
                ])
            };
            let expected = obj([
                ("schema_version", text("1.0")),
                ("set_id", text("test")),
                ("version", text("1")),
                ("scope", scope()),
                ("observer_id", text("review")),
                ("freeze_time", text("2030-01-02T09:30:00.000Z")),
                ("required_predicates", Value::Array(vec![])),
                (
                    "case_specs",
                    Value::Array(vec![
                        case("first", vec![identity(count), identity(withheld), identity(unresolved)]),
                        case("second", vec![identity(1), identity(count + 40), identity(withheld)]),
                    ]),
                ),
            ]);
            let expected =
                ExpectedSet::try_from_wire(&WireV1::canonical_wire(&expected, &HARD).ok().unwrap(), &HARD)
                    .ok()
                    .unwrap();
            let gaps = [check(withheld, "WITHHELD"), check(withheld, "later"), check(unresolved, "unknown")];
            let coverage = index.compare(&expected, &gaps).ok().unwrap();
            let linear = MemberIndex { package: &package, entries: None };
            let baseline = linear.compare(&expected, &gaps).ok().unwrap();
            same_coverage(&baseline, &coverage);
            let verify = |list: &[NativeRef], ids: &[usize]| {
                assert_eq!(list.len(), ids.len());
                for (value, version) in list.iter().zip(ids) {
                    assert!(value.same_identity(&native_ref(&identity(*version)).ok().unwrap()));
                }
            };
            verify(&coverage.withheld, &[withheld]);
            verify(&coverage.unresolved, &[unresolved]);
            verify(&coverage.missing, &[count + 40]);
            if count == 1 {
                verify(&coverage.expected, &[1, withheld, unresolved, 41]);
                verify(&coverage.present, &[1]);
            } else {
                verify(&coverage.expected, &[count, withheld, unresolved, 1, count + 40]);
                verify(&coverage.present, &[count, 1]);
            }
            verify(&coverage.unexpected, &(2..count).collect::<Vec<_>>());
            if count == 1024 {
                // In v1 a 4,096-entry member manifest of this shape exceeds the
                // 1,048,576-byte object cap even though the bundle permits 64 MiB.
                // Exercise all 4,096 expected references and gap keys with a real
                // 1,024-member package, preserving both independent byte limits.
                let cap = HARD.members as usize;
                let request = obj([
                    ("schema_version", text("1.0")),
                    ("set_id", text("test")),
                    ("version", text("1")),
                    ("scope", scope()),
                    ("observer_id", text("review")),
                    ("freeze_time", text("2030-01-02T09:30:00.000Z")),
                    ("required_predicates", Value::Array(vec![])),
                    ("case_specs", Value::Array(vec![case("all", (1..=cap).rev().map(identity).collect())])),
                ]);
                let raw = WireV1::canonical_wire(&request, &HARD).ok().unwrap();
                let full = ExpectedSet::try_from_wire(&raw, &HARD).ok().unwrap();
                let mut checks: Vec<_> = (1..=cap).map(|i| check(i, "WITHHELD")).collect();
                let indexed = index.compare(&full, &checks).ok().unwrap();
                let baseline = linear.compare(&full, &checks).ok().unwrap();
                same_coverage(&baseline, &indexed);
                assert_eq!(indexed.expected.len(), cap);
                assert_eq!(indexed.present.len(), count);
                assert_eq!(indexed.withheld.len(), cap - count);
                assert!(indexed.unexpected.is_empty());
                checks.push(check(cap + 1, "WITHHELD"));
                assert!(matches!(gap_index(&checks), Err(syneqis_wire::Fault { code: FaultCode::Limit, .. })));
            }
            let scoped = crate::references::scope_value(&scope()).ok().unwrap();
            let links = index.reference_checks(&scoped).ok().unwrap();
            if count == 500 {
                assert!(matches!(links[0].status, Status::Incomplete));
                let gap = links[0].gap.as_ref().unwrap();
                assert!(gap.reference.as_ref().unwrap().same_identity(&coverage.missing[0]));
            } else {
                assert!(matches!(links[0].status, Status::Valid));
            }
        }
    }

    fn reversed_expected(offset: usize, count: usize) -> ExpectedSet {
        let case = obj([
            ("case_id", text("demo")),
            ("request_ref", identity(offset + 1)),
            ("required_event_refs", Value::Array((offset + 1..=offset + count).rev().map(identity).collect())),
            ("expected_mock_count", Value::Integer(0)),
            ("expected_stage", text("demo")),
            ("required_links", Value::Array(vec![])),
        ]);
        let request = obj([
            ("schema_version", text("1.0")),
            ("set_id", text("test")),
            ("version", text("1")),
            ("scope", scope()),
            ("observer_id", text("review")),
            ("freeze_time", text("2030-01-02T09:30:00.000Z")),
            ("required_predicates", Value::Array(vec![])),
            ("case_specs", Value::Array(vec![case])),
        ]);
        let raw = WireV1::canonical_wire(&request, &HARD).ok().unwrap();
        ExpectedSet::try_from_wire(&raw, &HARD).ok().unwrap()
    }

    fn receipt_inputs(package: &FrozenPackage, expected: &ExpectedSet) -> ReceiptInputs {
        ReceiptInputs {
            bundle: WireV1::digest_checked_wire(package.manifest()),
            expected: WireV1::digest_checked_wire(expected),
            policy: wire_digest(&scope()).ok().unwrap(),
            trust: None,
            verifier: id(crate::receipt::RELEASE).ok().unwrap(),
            at: Timestamp::try_from_text("2030-01-02T09:30:00.000Z").ok().unwrap(),
        }
    }

    #[cfg(target_os = "linux")]
    fn peak_kib() -> usize {
        let stats = fs::read_to_string("/proc/self/status").unwrap();
        stats.lines().find(|line| line.starts_with("VmHWM:")).unwrap()
            .split_whitespace().nth(1).unwrap().parse().unwrap()
    }

    #[test]
    fn four_packages_cover_4096_distinct_versions() {
        const TOTAL: usize = 4096;
        const PART: usize = 1024;
        let mut captured = BTreeSet::new();
        let mut receipts = BTreeSet::new();
        let mut all_members = Vec::new();
        for offset in (0..TOTAL).step_by(PART) {
            let expected = reversed_expected(offset, PART);
            let dir = Fixture::new();
            write_fixture(&dir.0, offset, PART, Some(&expected)).ok().unwrap();
            let package = WireV1::capture_directory(&dir.0, &HARD).ok().unwrap();
            assert_eq!(package.members().len(), PART);
            let linear = MemberIndex { package: &package, entries: None };
            let baseline = linear.compare(&expected, &[]).ok().unwrap();
            let indexed = VerifierV1::compare_expected(&expected, &package, &[]).ok().unwrap();
            same_coverage(&baseline, &indexed);
            assert_eq!(indexed.present.len(), PART);
            for (record, version) in indexed.present.iter().zip((offset + 1..=offset + PART).rev()) {
                assert!(record.same_identity(&native_ref(&identity(version)).ok().unwrap()));
                assert!(captured.insert(record.canonical_wire_bytes().to_vec()));
            }
            let inputs = receipt_inputs(&package, &expected);
            let checks = [check(offset + 1, "UNVERIFIED")];
            let make = |coverage| VerifierV1::make_receipt(&checks, coverage, &inputs, &[]).ok().unwrap();
            let receipt = make(&indexed);
            assert!(receipt.canonical_wire_bytes() == make(&baseline).canonical_wire_bytes());
            assert!(receipts.insert(WireV1::digest_checked_wire(&receipt).sha256));

            // Keep just the descriptors for an oversized single-manifest control.
            let Value::Object(mut manifest) = decoded(package.manifest()).ok().unwrap() else { panic!() };
            let Some(Value::Array(members)) = manifest.remove("members") else {
                panic!("captured manifest lacks its member array")
            };
            all_members.extend(members);
        }
        assert_eq!(captured.len(), TOTAL);
        assert_eq!(receipts.len(), TOTAL / PART);
        assert_eq!(all_members.len(), TOTAL);
        let full = reversed_expected(0, TOTAL);
        let pin = digest_value(&WireV1::digest_checked_wire(&full));
        let manifest = fixture_manifest(text("oversize"), all_members, pin).ok().unwrap();
        assert!(matches!(
            WireV1::canonical_wire(&manifest, &HARD),
            Err(Fault { code: FaultCode::Limit, .. })
        ));
        #[cfg(target_os = "linux")]
        println!(
            "Captured {} versions in {} packages. Combined test VmHWM {} KiB.",
            captured.len(), receipts.len(), peak_kib()
        );
    }

    #[test]
    fn capture_enforces_inclusive_manifest_byte_ceiling() {
        // Keep the member count constant to isolate the raw manifest byte cap.
        let dir = Fixture::new();
        write_fixture(&dir.0, 0, 1, None).ok().unwrap();
        let path = dir.0.join("manifest.json");
        let mut bytes = fs::read(&path).unwrap();
        bytes.resize(HARD.object_bytes as usize, b' ');
        fs::write(&path, &bytes).unwrap();
        assert_eq!(WireV1::capture_directory(&dir.0, &HARD).ok().unwrap().members().len(), 1);
        bytes.push(b' ');
        fs::write(&path, &bytes).unwrap();
        assert!(matches!(
            WireV1::capture_directory(&dir.0, &HARD),
            Err(Fault { code: FaultCode::Limit, .. })
        ));
    }

    // Run each size in a fresh test process for Linux VmHWM. The measured
    // peak includes test fixture construction, capture, coverage and receipt.
    // It is not the allocation size of just the borrowed map.
    #[test]
    fn coverage_receipt() {
        let count = std::env::var("SYNEQIS_RSS_REFS").map_or(32, |s| s.parse::<usize>().unwrap());
        assert!(matches!(count, 1 | 32 | 1024 | 4096));
        let captured = count.min(1024);
        let package = package(captured).ok().unwrap();
        let expected = reversed_expected(0, count);
        let inputs = receipt_inputs(&package, &expected);
        let observed = |index: MemberIndex<'_>| {
            let coverage = index.compare(&expected, &[]).ok().unwrap();
            assert_eq!(coverage.present.len(), captured);
            assert_eq!(coverage.missing.len(), count - captured);
            let checks = [check(count + 1, "UNVERIFIED")];
            let receipt = VerifierV1::make_receipt(&checks, &coverage, &inputs, &[]).ok().unwrap();
            WireV1::digest_checked_wire(&receipt).sha256
        };
        let mode = std::env::var("SYNEQIS_RSS_MODE").unwrap_or_else(|_| "both".into());
        let digest = match mode.as_str() {
            "linear" => observed(MemberIndex { package: &package, entries: None }),
            "adaptive" => observed(MemberIndex::new(&package)),
            "both" => {
                let digest = observed(MemberIndex::new(&package));
                assert_eq!(digest, observed(MemberIndex { package: &package, entries: None }));
                digest
            }
            _ => panic!("invalid RSS mode"),
        };
        #[cfg(target_os = "linux")]
        if mode != "both" {
            let peak = peak_kib();
            println!("RSS {mode} {captured} {count} {peak} {}", crate::verify::hex(&digest));
        }
    }
}
