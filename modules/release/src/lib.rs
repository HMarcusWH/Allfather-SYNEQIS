//! Bounded N10: two audience projections of one pinned synthetic cut.
//! Preparation is pure; local materialization must follow exact-action approval.
//! Nothing in this library alone creates real owner authorization or transport.
#![forbid(unsafe_code)]
use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;
use syneqis_export::{ExportV1, PreparedBundle};
use syneqis_kernel::{ProductScope, RawDigest};
use syneqis_wire::{Api43BE90E95A9E, ApiC3938B54D1E7, DisclosurePolicy, ExpectedSet,
    Fault, FaultCode, FromCheckedWire, Id, Limits, Outcome, Snapshot, ValidatedText, Value,
    WireRead, WireV1};

/// Exact synthetic T04 snapshot from the installed D0 producer, release n10-fixture.
pub const CUT_PIN: &str = "4726c32eae1b09282e53dc3d5c0b2a95cba056cca5f07c76de27c009caefd43a";
pub const CORRECTED_CUT_PIN: &str = "ebeae3593cee899355f92ee2795311a767d02c943f5f96a5a37564cd058ca8cf";
pub const RELEASE_LINEAGE: &str = "n10-t04-release";
pub const AUDIENCES: [&str; 2] = ["review-full", "review-limited"];

fn fault(code: FaultCode) -> Fault { Fault { code, locus: None } }
fn object<const N: usize>(items: [(&str, Value); N]) -> Value {
    Value::Object(items.into_iter().map(|(key,value)| (key.into(),value)).collect())
}
fn text(s: &str) -> Value { Value::Text(s.into()) }
fn strings(items: &[&str]) -> Value { Value::Array(items.iter().map(|x| text(x)).collect()) }
fn number(n: i64) -> Value { Value::Integer(n) }
fn hex(bytes: &[u8;32]) -> String {
    let mut out = String::new();
    for b in bytes { write!(&mut out,"{b:02x}").expect("String"); }
    out
}
fn wire(v: &Value) -> Outcome<Vec<u8>> { WireV1::canonical_wire(v,&Limits::hard()) }
fn scope_value(scope: &ProductScope, audience: &str) -> Outcome<Value> {
    Ok(object([
        ("source_system",text(scope.source_system.as_str())),
        ("tenant",text(scope.tenant.as_str())),
        ("workspace",text(scope.workspace.as_ref().ok_or_else(|| fault(FaultCode::Scope))?.as_str())),
        ("audience",text(audience)),
    ]))
}
fn reference(kind: &str,id: &str,version:&str) -> Value {
    object([("source_system",text("fixture-source")),("tenant",text("tenant-a")),
        ("workspace",text("lab-b")),("kind",text(kind)),("native_id",text(id)),("version",text(version))])
}
fn policy(audience: &str) -> Outcome<DisclosurePolicy> {
    // Common header metadata intentionally remains visible. The limited policy
    // permits request_digest because it is already disclosed in the header.
    let full = audience == AUDIENCES[0];
    let mut fields = BTreeMap::new();
    fields.insert("REQUEST".to_owned(),if full {
        strings(&["request_ref","request_digest","configuration_digest","operation_id"])
    } else { strings(&["request_ref","request_digest"]) });
    if full {
        fields.insert("CHECKPOINT".into(),strings(&["checkpoint_id","clock","decision","reason_code","request_ref"]));
        fields.insert("OUTCOME".into(),strings(&["outcome_status","reason_code","request_ref"]));
    }
    let kinds = if full { strings(&["REQUEST","CHECKPOINT","OUTCOME"]) } else { strings(&["REQUEST"]) };
    let v = object([
        ("schema_version",text("1.0")),("policy_id",text("n10-synthetic-disclosure")),
        ("policy_version",text("1")),("audience",text(audience)),("transform_version",text("1")),
        ("allowed_kinds",kinds),("allowed_fields",Value::Object(fields)),
        ("limits",object([("max_bundle_bytes",number(1048576)),("max_object_bytes",number(65536)),
            ("max_members",number(32)),("max_depth",number(24)),("max_string_bytes",number(4096)),
            ("max_path_bytes",number(240))])),
    ]);
    DisclosurePolicy::try_from_wire(&wire(&v)?,&Limits::hard())
}
fn expected_id(audience:&str,version:&str)->String {
    if version=="1" {format!("n10-{audience}")} else {format!("n10-{audience}-v2")}
}
fn expected(scope: &ProductScope,audience: &str,version:&str) -> Outcome<ExpectedSet> {
    // Fixed public fixture expectation; not derived from the observed outcome.
    // The limited release retains the same expected events, not a smaller universe.
    let v = object([
        ("schema_version",text("1.0")),("set_id",text(&expected_id(audience,version))),
        ("version",text(version)),("scope",scope_value(scope,audience)?),
        ("case_specs",Value::Array(vec![object([
            ("case_id",text("T04-foreign-workspace")),("request_ref",reference("REQUEST","RQ-017",version)),
            ("required_event_refs",Value::Array(vec![reference("REQUEST","RQ-017",version),
                reference("CHECKPOINT","CK-1",version),reference("OUTCOME","OUT-1",version)])),
            ("expected_mock_count",number(0)),("expected_stage",text("SCOPE_CHECK")),
            ("required_links",Value::Array(vec![])),
        ])])),
        ("required_predicates",Value::Array(vec![])),("observer_id",text("n10-fixture-observer")),
        ("freeze_time",text(if version=="1" {"2030-01-02T09:29:00.000Z"} else {"2030-01-02T09:30:30.000Z"})),
    ]);
    ExpectedSet::try_from_wire(&wire(&v)?,&Limits::hard())
}
struct Audience {
    name: &'static str,
    policy: DisclosurePolicy,
    expected: ExpectedSet,
    bundle: PreparedBundle,
}
enum Projection {
    Bundles(Vec<Audience>),
    Briefing { full: Vec<u8>, limited: Vec<u8> },
}
pub struct Plan {
    action: Vec<u8>,
    projection: Projection,
}
impl Plan {
    pub fn action_bytes(&self) -> &[u8] { &self.action }
    fn groups(audiences: &[Audience]) -> Vec<(&str,&PreparedBundle,&DisclosurePolicy,&ExpectedSet)> {
        audiences.iter().map(|a| (a.name,&a.bundle,&a.policy,&a.expected)).collect()
    }
    /// Low-level local I/O primitive, not an authority interface. Native callers
    /// use LocalAuthority::release to reserve, revalidate and confirm publication.
    pub fn materialize_local(&self, out: &Path) -> Outcome<()> {
        match &self.projection {
            Projection::Bundles(audiences) => PreparedBundle::publish_group(out, &Self::groups(audiences)),
            Projection::Briefing { full, limited } => ExportV1::publish_briefing_projections(out, full, limited),
        }
    }
    /// Confirm only the exact prepared files, including sidecars and directories.
    pub fn confirm_local(&self, out: &Path) -> Outcome<bool> {
        match &self.projection {
            Projection::Bundles(audiences) => PreparedBundle::confirm_group(out, &Self::groups(audiences)),
            Projection::Briefing { full, limited } => ExportV1::confirm_briefing_projections(out, full, limited),
        }
    }
}
/// Exact predecessor commitments for a corrected release. Data only;
/// the owner authority must check the actual durable prior publication.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct ReleasePredecessor {
    pub request:RawDigest,
    pub action:RawDigest,
    pub publication:RawDigest,
}
pub fn prepare_fixture(scope: &ProductScope, cut: &[u8]) -> Outcome<Plan> {
    prepare(scope,cut,None)
}
pub fn prepare_corrected_fixture(scope:&ProductScope,cut:&[u8],predecessor:&ReleasePredecessor)->Outcome<Plan>{
    prepare(scope,cut,Some(predecessor))
}
fn prepare(scope:&ProductScope,cut:&[u8],predecessor:Option<&ReleasePredecessor>)->Outcome<Plan>{
    if scope.source_system.as_str() != "fixture-source" ||
       scope.tenant.as_str() != "tenant-a" ||
       scope.workspace.as_ref().map(|w| w.as_str()) != Some("lab-b") {
        return Err(fault(FaultCode::Scope));
    }
    let (version,cut_pin)=if predecessor.is_some(){("2",CORRECTED_CUT_PIN)}else{("1",CUT_PIN)};
    if cut.len() > 65536 || RawDigest::of(cut) != RawDigest::from_hex(cut_pin)? {
        return Err(fault(FaultCode::Conflict));
    }
    let limits = Limits::hard();
    let original = Snapshot::try_from_wire(cut,&limits)?;
    if original.canonical_wire_bytes() != cut { return Err(fault(FaultCode::Conflict)); }
    let mut audiences = Vec::new();
    let mut bindings = Vec::new();
    for name in AUDIENCES {
        let Value::Object(mut snapshot) = WireV1::parse_strict(cut,&limits)? else {
            return Err(fault(FaultCode::Shape));
        };
        // Re-scope only audience. The immutable rows, bounds and original cut
        // identifier survive unchanged.
        snapshot.insert("scope".into(),scope_value(scope,name)?);
        let scoped = Snapshot::try_from_wire(&wire(&Value::Object(snapshot))?,&limits)?;
        let policy = policy(name)?;
        let expected = expected(scope,name,version)?;
        let expected_id = Id::try_from_text(&expected_id(name,version))?;
        let expected_digest = WireV1::digest_checked_wire(&expected);
        let bundle = ExportV1::prepare_snapshot(&scoped,&policy,&expected_id,&expected_digest)?;
        let count = if name == AUDIENCES[0] { 3 } else { 1 };
        if bundle.count() != count { return Err(fault(FaultCode::Conflict)); }
        if version=="2" {
            let (manifest_pin,expected_pin)=if name==AUDIENCES[0] {
                ("4dc7dad002001632675413a4cdf930948bc49dfa1bba98ddfc75c3b85f22fbb8","124be078ba22b3117d25e559486b0d551b6366ba774e807bc8f37b9efa067e79")
            }else{
                ("01df1f0176267832063a3a09bd02625d56ca08c5e286e277f74c6ba5b027f5db","79b04ab8385a508e4b6f4f78bab8fefcca8322fe524a5883efb9529733e07ef4")
            };
            if hex(&bundle.digest().sha256)!=manifest_pin || hex(&expected_digest.sha256)!=expected_pin {
                return Err(fault(FaultCode::Identity));
            }
        }
        bindings.push(object([
            ("audience",text(name)),
            ("manifest_sha256",text(&hex(&bundle.digest().sha256))),
            ("disclosure_sha256",text(&hex(&WireV1::digest_checked_wire(&policy).sha256))),
            ("expected_sha256",text(&hex(&expected_digest.sha256))),
        ]));
        audiences.push(Audience { name,policy,expected,bundle });
    }
    let mut action=match object([
        ("schema",text(if version=="1" {"syneqis-local-release-plan/v1"}else{"syneqis-local-release-plan/v2"})),
        ("operation",text("M20_LOCAL_SYNTHETIC_PROJECTION")),
        ("source_system",text(scope.source_system.as_str())),
        ("tenant",text(scope.tenant.as_str())),
        ("workspace",text("lab-b")),
        ("source_cut_sha256",text(cut_pin)),
        ("audiences",Value::Array(bindings)),
    ]) {Value::Object(value)=>value,_=>return Err(fault(FaultCode::Shape))};
    if let Some(prior)=predecessor{
        action.insert("release_lineage".into(),text(RELEASE_LINEAGE));
        action.insert("release_version".into(),text("2"));
        action.insert("predecessor".into(),object([
            ("release_version",text("1")),("source_cut_sha256",text(CUT_PIN)),
            ("request_sha256",text(&hex(prior.request.as_bytes()))),
            ("action_sha256",text(&hex(prior.action.as_bytes()))),
            ("publication_sha256",text(&hex(prior.publication.as_bytes()))),
        ]));
    }
    Ok(Plan { action:wire(&Value::Object(action))?, projection: Projection::Bundles(audiences) })
}

mod briefing;
pub use briefing::prepare_briefing;

#[cfg(test)]
mod tests {
    use super::*;
    use syneqis_kernel::{SourceSystemId,TenantId,WorkspaceId};
    #[test]
    fn foreign_scope_and_non_fixture_bytes_are_refused() {
        let mut scope = ProductScope { source_system: SourceSystemId::parse("fixture-source").unwrap_or_else(|_| panic!("invalid synthetic scope fixture")),
            tenant: TenantId::parse("tenant-a").unwrap_or_else(|_| panic!("invalid synthetic scope fixture")),workspace: Some(WorkspaceId::parse("lab-b").unwrap_or_else(|_| panic!("invalid synthetic scope fixture"))) };
        assert!(prepare_fixture(&scope,b"not the frozen cut").is_err());
        scope.workspace = None;
        assert!(prepare_fixture(&scope,b"not the frozen cut").is_err());
    }
}
