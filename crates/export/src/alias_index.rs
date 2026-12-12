//! Optional, local metadata preview. The v1 bundle and receipt contracts are
//! unchanged. This preview conveys occurrence counts and, only for the links
//! variant, topology. It cannot establish original identity or content.

use std::collections::{BTreeMap, BTreeSet};

use crate::disclosure::{
    allowed_kind, array, as_text, field, hard_limits, object, object_ref, policy_limits, read, text,
};
use crate::error::fault;
use crate::joins::index_cut;
use crate::ExportV1;
use syneqis_wire::*;

/// Supplied and retained by the source custodian. Assign fresh opaque tokens
/// independently per snapshot and audience. Never send this table with a view.
/// Pins bind the assignments to a particular cut and audience policy.
pub struct AudienceAliases {
    pub snapshot: Digest,
    pub policy: Digest,
    pub assignments: Vec<(NativeRef, [u8; 16])>,
}

pub(crate) fn pinned(pin: &Digest, document: &dyn WireRead) -> bool {
    matches!(pin.profile, DigestProfile::Wire) && pin.sha256 == WireV1::digest_checked_wire(document).sha256
}

impl ExportV1 {
    /// Build a fresh allowlisted document without rewriting the native bundle.
    /// Both alias policies withhold every payload field, position, clock,
    /// native header, filename, free-text reason, digest and scope identifier.
    /// Only alias-links-v1 includes the declared targets of selected records.
    pub fn preview_aliases(
        snapshot: &Snapshot,
        policy: &DisclosurePolicy,
        aliases: &AudienceAliases,
    ) -> Outcome<Vec<u8>> {
        Self::render_metadata(snapshot, policy, aliases, "METADATA_PREVIEW_ONLY")
    }

    pub(crate) fn render_metadata(
        snapshot: &Snapshot,
        policy: &DisclosurePolicy,
        aliases: &AudienceAliases,
        basis: &'static str,
    ) -> Outcome<Vec<u8>> {
        if !pinned(&aliases.snapshot, snapshot) || !pinned(&aliases.policy, policy) {
            return Err(fault(FaultCode::Conflict));
        }
        let source = read(snapshot)?;
        let rules = read(policy)?;
        let version = as_text(field(&rules, "transform_version")?)?;
        let links = match version {
            "alias-index-v1" => false,
            "alias-links-v1" => true,
            _ => return Err(fault(FaultCode::Unsupported)),
        };
        if as_text(field(field(&source, "scope")?, "audience")?)? != as_text(field(&rules, "audience")?)? {
            return Err(fault(FaultCode::Scope));
        }
        for fields in object_ref(field(&rules, "allowed_fields")?)?.values() {
            if !array(fields)?.is_empty() {
                return Err(fault(FaultCode::Unsupported));
            }
        }
        let limits = policy_limits(&rules)?;
        let inventory = index_cut(&source, &hard_limits())?;
        if aliases.assignments.len() > limits.members as usize {
            return Err(fault(FaultCode::Limit));
        }
        let mut tokens = BTreeMap::new();
        let mut unique = BTreeSet::new();
        for (reference, token) in &aliases.assignments {
            let key = reference.canonical_wire_bytes();
            if *token == [0; 16]
                || !unique.insert(token)
                || tokens.insert(key, format!("a-{:032x}", u128::from_be_bytes(*token))).is_some()
                || (!inventory.rows.contains_key(key) && !inventory.unresolved.contains(key))
            {
                return Err(fault(FaultCode::Identity));
            }
        }
        let alias = |key: &[u8]| tokens.get(key).ok_or_else(|| fault(FaultCode::MissingPrerequisite));
        let records = array(field(&source, "records")?)?;
        let mut rows = BTreeMap::new();
        let mut omissions = BTreeMap::new();
        for (key, &position) in &inventory.rows {
            let id = alias(key)?;
            let record = &records[position];
            let kind = as_text(field(record, "record_kind")?)?;
            if !allowed_kind(&rules, kind)? {
                omissions.insert(id, object([("alias", text(id)), ("reason", text("WITHHELD"))]));
                continue;
            }
            let targets = if links {
                let mut refs = Vec::new();
                for link in array(field(record, "links")?)? {
                    refs.push(alias(&WireV1::canonical_wire(link, &hard_limits())?)?);
                }
                refs.sort();
                Value::Array(refs.into_iter().map(|name| text(name)).collect())
            } else {
                Value::Null
            };
            rows.insert(
                id,
                object([
                    ("alias", text(id)),
                    ("kind", text(kind)),
                    ("links", targets),
                    ("has_limitations", Value::Bool(!array(field(record, "limitations")?)?.is_empty())),
                ]),
            );
        }
        // Keep unresolved references separate from withheld records. An
        // unresolved gap may itself name a selected or withheld source row.
        let mut unresolved = inventory.unresolved.iter().map(|key| alias(key)).collect::<Outcome<Vec<_>>>()?;
        unresolved.sort();
        let unnamed = array(field(&source, "unresolved")?)?
            .iter()
            .filter(|gap| matches!(field(gap, "reference"), Ok(Value::Null)))
            .count();
        let view = object([
            ("profile", text(version)),
            ("basis", text(basis)),
            ("records", Value::Array(rows.into_values().collect())),
            ("omissions", Value::Array(omissions.into_values().collect())),
            ("unresolved", Value::Array(unresolved.into_iter().map(|name| text(name)).collect())),
            ("unattributed_gaps", Value::Integer(unnamed as i64)),
        ]);
        WireV1::canonical_wire(&view, &limits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disclosure::{copied, digest_value};

    fn sample(audience: &str, transform: &str, seed: u8) -> (Snapshot, DisclosurePolicy, AudienceAliases) {
        let limits = hard_limits();
        let identity = |name| {
            object([
                ("source_system", text("private-source")),
                ("tenant", text("private-tenant")),
                ("workspace", text("private-workspace")),
                ("kind", text("REQUEST")),
                ("native_id", text(name)),
                ("version", text("private-version")),
            ])
        };
        let request = identity("private-request");
        let target = identity("private-target");
        let digest = WireV1::digest_bytes(b"private-evidence");
        let payload = object([
            ("request_ref", copied(&request)),
            ("operation_id", text("private-operation")),
            ("request_digest", digest_value(&digest, "b02-native-v1")),
            ("configuration_digest", digest_value(&digest, "b02-native-v1")),
        ]);
        let payload_digest = WireV1::digest_wire_value(&payload, &limits).ok().unwrap();
        let row = object([
            ("schema_version", text("1.0")),
            ("profile", text("b02-native-v1")),
            ("envelope_id", text("private-envelope")),
            ("source_ref", copied(&request)),
            ("producer_release", text("private-release")),
            ("case_id", text("private-case")),
            ("record_kind", text("REQUEST")),
            ("transport_class", text("SYNTHETIC")),
            ("event_time", text("2030-01-02T09:30:00.000Z")),
            ("position", text("private-position")),
            ("payload", payload),
            ("links", Value::Array(vec![copied(&target)])),
            ("native_digest", digest_value(&digest, "b02-native-v1")),
            ("disclosed_digest", digest_value(&payload_digest, "syneqis-wire-v1")),
            (
                "limitations",
                Value::Array(vec![crate::disclosure::gap("private-code", copied(&request), "private-note")]),
            ),
        ]);
        let cut = object([
            ("schema_version", text("1.0")),
            ("snapshot_id", text("private-snapshot")),
            ("source_system", text("private-source")),
            ("producer_release", text("private-release")),
            (
                "scope",
                object([
                    ("source_system", text("private-source")),
                    ("tenant", text("private-tenant")),
                    ("workspace", text("private-workspace")),
                    ("audience", text(audience)),
                ]),
            ),
            ("cut_kind", text("CONSISTENT_READ")),
            ("streams", Value::Array(vec![])),
            ("records", Value::Array(vec![row])),
            ("unresolved", Value::Array(vec![])),
        ]);
        let snapshot =
            Snapshot::try_from_wire(&WireV1::canonical_wire(&cut, &limits).ok().unwrap(), &limits).ok().unwrap();
        let kinds = if seed == 3 {
            r#""allowed_kinds":[],"allowed_fields":{}"#
        } else {
            r#""allowed_kinds":["REQUEST"],"allowed_fields":{"REQUEST":[]}"#
        };
        let json = format!(
            r#"{{
            "schema_version":"1.0","policy_id":"private-policy","policy_version":"1",
            "audience":"{audience}","transform_version":"{transform}",{kinds},
            "limits":{{"max_bundle_bytes":1048576,"max_object_bytes":65536,"max_members":32,
                       "max_depth":24,"max_string_bytes":4096,"max_path_bytes":240}}
        }}"#
        );
        let policy = DisclosurePolicy::try_from_wire(json.as_bytes(), &limits).ok().unwrap();
        let aliases = AudienceAliases {
            snapshot: WireV1::digest_checked_wire(&snapshot),
            policy: WireV1::digest_checked_wire(&policy),
            assignments: [request, target]
                .into_iter()
                .enumerate()
                .map(|(i, r)| {
                    let key =
                        NativeRef::try_from_wire(&WireV1::canonical_wire(&r, &limits).ok().unwrap(), &limits)
                            .ok()
                            .unwrap();
                    (key, [seed + i as u8; 16])
                })
                .collect(),
        };
        (snapshot, policy, aliases)
    }

    #[test]
    fn audience_specific_aliases_hide_source_headers_links_and_omissions() {
        let (s, p, a) = sample("private-full", "alias-links-v1", 1);
        let (t, q, b) = sample("private-limited", "alias-index-v1", 3);
        assert!(a.assignments[0].0.same_identity(&b.assignments[0].0));
        assert!(ExportV1::preview_aliases(&s, &p, &b).is_err());
        let preview = |s, p, a| String::from_utf8(ExportV1::preview_aliases(s, p, a).ok().unwrap()).unwrap();
        let first = preview(&s, &p, &a);
        let second = preview(&t, &q, &b);
        for view in [&first, &second] {
            assert!(!view.contains("private-"));
            assert!(!view.contains("2030-"));
            assert!(!view.contains(&crate::disclosure::hex(&WireV1::digest_bytes(b"private-evidence"))));
        }
        assert!(first.contains(r#""links":["a-02020202"#));
        assert!(!second.contains("a-01010101"));
        assert!(second.contains(r#""reason":"WITHHELD""#));
        assert!(second.contains(r#""records":[]"#));
    }

    #[test]
    fn aliases_are_total_and_injective_and_link_release_is_explicit() {
        let (s, p, mut a) = sample("private-a", "alias-index-v1", 5);
        let preview = ExportV1::preview_aliases(&s, &p, &a).ok().unwrap();
        assert!(String::from_utf8(preview).unwrap().contains(r#""links":null"#));
        a.assignments[1].1 = a.assignments[0].1;
        assert!(ExportV1::preview_aliases(&s, &p, &a).is_err());
        a.assignments.pop();
        assert!(ExportV1::preview_aliases(&s, &p, &a).is_err());
    }
    fn authorize(audience: &str, s: &Snapshot, p: &DisclosurePolicy) -> crate::MetadataAuthorization {
        crate::MetadataAuthorization {
            audience: Id::try_from_text(audience).ok().unwrap(),
            snapshot: WireV1::digest_checked_wire(s),
            policy: WireV1::digest_checked_wire(p),
        }
    }

    fn published_view(dir: &std::path::Path) -> Value {
        let files = std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().file_name()).collect::<Vec<_>>();
        assert_eq!(files, ["metadata.json"]);
        let bytes = std::fs::read(dir.join("metadata.json")).unwrap();
        let data = std::str::from_utf8(&bytes).unwrap();
        assert!(data.contains("SCOPED_METADATA_ONLY"));
        for canary in [
            "private-",
            "2030-",
            "digest",
            "envelope",
            "position",
            "source_ref",
            "policy_id",
            "audience",
            &crate::disclosure::hex(&WireV1::digest_bytes(b"private-evidence")),
        ] {
            assert!(!data.contains(canary));
        }
        WireV1::parse_strict(&bytes, &hard_limits()).ok().unwrap()
    }

    fn first_field<'a>(view: &'a Value, key: &str) -> &'a Value {
        array(field(view, key).ok().unwrap()).ok().unwrap().first().unwrap()
    }
    fn first_alias<'a>(view: &'a Value, key: &str) -> &'a str {
        as_text(field(first_field(view, key), "alias").ok().unwrap()).ok().unwrap()
    }

    #[test]
    fn published_aliases_require_owner_pairing_and_exact_inventory() {
        use std::fs;
        let (s, p, _) = sample("private-full", "alias-links-v1", 1);
        let (t, q, _) = sample("private-limited", "alias-index-v1", 3);
        let full = ExportV1::prepare_scoped_metadata(&s, &p, &authorize("private-full", &s, &p)).ok().unwrap();
        let limited =
            ExportV1::prepare_scoped_metadata(&t, &q, &authorize("private-limited", &t, &q)).ok().unwrap();
        let root = std::env::temp_dir().join(format!("alias-views-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let left = root.join("first");
        let right = root.join("second");
        full.publish(&left).ok().unwrap();
        limited.publish(&right).ok().unwrap();
        assert!(limited.publish(&left).is_err());
        let a = published_view(&left);
        let b = published_view(&right);
        let disclosed = first_alias(&a, "records");
        let omitted = first_alias(&b, "omissions");
        let unresolved = as_text(first_field(&a, "unresolved")).ok().unwrap();
        let other_unresolved = as_text(first_field(&b, "unresolved")).ok().unwrap();
        assert_eq!(unresolved, as_text(first_field(first_field(&a, "records"), "links")).ok().unwrap());
        assert_ne!(unresolved, other_unresolved);
        assert_ne!(disclosed, omitted);
        assert!(array(field(&b, "records").ok().unwrap()).ok().unwrap().is_empty());
        for hidden in [disclosed, unresolved] {
            assert!(!fs::read_to_string(right.join("metadata.json")).unwrap().contains(hidden));
        }
        let pair = crate::ReconciliationPins { from: full.digest(), to: limited.digest() };
        let reverse = crate::ReconciliationPins { from: limited.digest(), to: full.digest() };
        let resolve = |token| full.reconcile_alias(&left, token, &limited, &right, &pair);
        assert_eq!(resolve(disclosed).ok(), Some(omitted));
        assert_eq!(resolve(unresolved).ok(), Some(other_unresolved));
        assert_eq!(limited.reconcile_alias(&right, omitted, &full, &left, &reverse).ok(), Some(disclosed));
        assert!(resolve(omitted).is_err());
        assert!(full.reconcile_alias(&left, disclosed, &limited, &right, &reverse).is_err());
        assert!(full.reconcile_alias(&right, disclosed, &limited, &left, &pair).is_err());
        fs::write(right.join("private-extra"), b"private-unexpected").unwrap();
        assert!(resolve(disclosed).is_err());
        fs::remove_file(right.join("private-extra")).unwrap();
        fs::write(right.join("metadata.json"), b"{}").unwrap();
        assert!(resolve(disclosed).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn metadata_release_binds_exact_cut_policy_and_audience() {
        let (s, p, _) = sample("private-a", "alias-index-v1", 1);
        let (t, q, _) = sample("private-b", "alias-index-v1", 1);
        let a = authorize("private-a", &s, &p);
        assert!(ExportV1::prepare_scoped_metadata(&t, &p, &a).is_err());
        assert!(ExportV1::prepare_scoped_metadata(&s, &q, &a).is_err());
        assert!(ExportV1::prepare_scoped_metadata(&s, &p, &authorize("private-b", &s, &p)).is_err());
        let mut wrong_profile = authorize("private-a", &s, &p);
        wrong_profile.snapshot.profile = DigestProfile::Raw;
        assert!(ExportV1::prepare_scoped_metadata(&s, &p, &wrong_profile).is_err());
        let (_, legacy, _) = sample("private-a", "1", 1);
        assert!(matches!(
            ExportV1::prepare_scoped_metadata(&s, &legacy, &authorize("private-a", &s, &legacy)),
            Err(Fault { code: FaultCode::Unsupported, .. })
        ));
        let first = ExportV1::prepare_scoped_metadata(&s, &p, &a).ok().unwrap();
        let retry = ExportV1::prepare_scoped_metadata(&s, &p, &a).ok().unwrap();
        assert_ne!(first.digest().sha256, retry.digest().sha256);
        let data =
            std::str::from_utf8(t.canonical_wire_bytes()).unwrap().replace("private-case", "private-changed");
        let changed = Snapshot::try_from_wire(data.as_bytes(), &hard_limits()).ok().unwrap();
        let other =
            ExportV1::prepare_scoped_metadata(&changed, &q, &authorize("private-b", &changed, &q)).ok().unwrap();
        let pair = crate::ReconciliationPins { from: first.digest(), to: other.digest() };
        let dir = std::path::Path::new(".");
        assert!(matches!(
            first.reconcile_alias(dir, "unknown", &other, dir, &pair),
            Err(Fault { code: FaultCode::Scope, .. })
        ));
    }
}
