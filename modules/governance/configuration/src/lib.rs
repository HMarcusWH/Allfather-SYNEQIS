//! Owner-local command boundary for authenticated configuration selection.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write;
use std::io::Read;
use std::path::Path;

use syneqis_identity::local::adaptation::{Candidate, Content, Finding, Pins, SelectedConfiguration, SelectionPlan};
use syneqis_identity::local::approval::{Action, PinnedProposal};
use syneqis_identity::local::{LocalAuthority, SessionSecret};
use syneqis_kernel::{ProductScope, ProposalId, RawDigest, SourceSystemId, TenantId, WorkspaceId};
use syneqis_wire::{ApiC3938B54D1E7, Fault, FaultCode, Limits, Outcome, Value, WireV1};

const FORMAT: &str = "syneqis-configuration-command/v1";
const MAX_CONTENT: usize = 65_536;

type Fields = BTreeMap<String, Value>;

pub struct Request {
    scope: ProductScope,
    operation: String,
    details: Fields,
}

#[must_use]
pub struct Reply {
    pub finding: Finding,
    pub selected: Option<SelectedConfiguration>,
}

impl Reply {
    pub fn recorded(&self) -> bool {
        self.finding.digest.is_some()
    }

    pub fn response(&self) -> Outcome<Value> {
        let selection = self.selected.as_ref().map(resolution).transpose()?;
        Ok(object([
            ("schema", text("syneqis-configuration-result/v1")),
            ("authority_position", Value::Integer(self.finding.authority_position)),
            ("reason", text(&self.finding.reason)),
            ("digest", optional_digest(self.finding.digest)),
            ("selected", selection.unwrap_or(Value::Null)),
        ]))
    }
}

impl Request {
    pub fn parse(bytes: &[u8], expected: RawDigest) -> Outcome<Self> {
        if bytes.len() as u64 > Limits::hard().object_bytes {
            return Err(fault(FaultCode::Limit));
        }
        if RawDigest::of(bytes) != expected {
            return Err(fault(FaultCode::Identity));
        }
        let mut root = into_fields(WireV1::parse_strict(bytes, &Limits::hard())?)?;
        exact(&root, &["schema", "operation", "scope", "details"])?;
        if read_text(&root, "schema")? != FORMAT {
            return Err(fault(FaultCode::Unsupported));
        }
        let scope = read_scope(fields(get(&root, "scope")?)?)?;
        let operation = read_text(&root, "operation")?.to_owned();
        if !matches!(operation.as_str(), "preview" | "stage" | "assess" | "activate" | "rollback" | "resolve") {
            return Err(fault(FaultCode::Unsupported));
        }
        let details = into_fields(root.remove("details").ok_or_else(shape)?)?;
        Ok(Self { scope, operation, details })
    }

    pub fn is_preview(&self) -> bool { self.operation == "preview" }

    /// Render the exact bytes for an N06 proposal. No authority store is open.
    pub fn preview(&self) -> Outcome<Value> {
        if !self.is_preview() {
            return Err(fault(FaultCode::BadArguments));
        }
        let action = read_plan(&self.details)?.action_bytes(&self.scope)?;
        Ok(object([
            ("schema", text("syneqis-configuration-preview/v1")),
            ("action", raw_text(&action)?),
            ("action_sha256", digest_value(RawDigest::of(&action))),
        ]))
    }

    /// Delegate every state transition to the current authority owner.
    pub fn execute(&self, authority: &mut LocalAuthority, secret: &SessionSecret) -> Outcome<Reply> {
        let details = &self.details;
        let scope = &self.scope;
        let finding = match self.operation.as_str() {
            "stage" => {
                exact(details, &["slot", "version", "modality", "content", "pins"])?;
                let content = fields(get(details, "content")?)?;
                exact(content, &["configuration", "prompt", "provider", "schema"])?;
                let configuration = read_bytes(get(content, "configuration")?, MAX_CONTENT)?;
                let prompt = read_bytes(get(content, "prompt")?, MAX_CONTENT)?;
                let provider = read_bytes(get(content, "provider")?, MAX_CONTENT)?;
                let schema = read_bytes(get(content, "schema")?, MAX_CONTENT)?;
                authority.stage_adaptation(secret, scope, &Candidate {
                    slot: read_text(details, "slot")?,
                    version: read_text(details, "version")?,
                    modality: read_text(details, "modality")?,
                    content: Content {
                        configuration: &configuration, prompt: &prompt, provider: &provider, schema: &schema,
                    },
                    expected: read_pins(fields(get(details, "pins")?)?)?,
                })?
            }
            "assess" => {
                exact(details, &["slot", "report", "report_sha256"])?;
                let report = read_bytes(get(details, "report")?, 4_096)?;
                authority.assess_adaptation(secret, scope, read_text(details, "slot")?,
                                            &report, read_digest(details, "report_sha256")?)?
            }
            operation @ ("activate" | "rollback") => {
                exact(details, &["plan", "approval"])?;
                let plan = read_plan(fields(get(details, "plan")?)?)?;
                if plan.restore.is_some() != (operation == "rollback") {
                    return Err(fault(FaultCode::BadArguments));
                }
                let approval = fields(get(details, "approval")?)?;
                exact(approval, &["proposal", "proposal_sha256", "verdict_sha256", "action_sha256", "request_sha256"])?;
                let proposal = ProposalId::parse(read_text(approval, "proposal")?)?;
                let proposal_digest = read_digest(approval, "proposal_sha256")?;
                let verdict = read_digest(approval, "verdict_sha256")?;
                let action_digest = read_digest(approval, "action_sha256")?;
                let request = read_digest(approval, "request_sha256")?;
                let bytes = plan.action_bytes(scope)?;
                let action = Action {
                    proposal: PinnedProposal { id: &proposal, digest: &proposal_digest },
                    verdict: &verdict,
                    bytes: &bytes,
                    digest: &action_digest,
                };
                authority.apply_adaptation(secret, scope, &plan, action, &request)?
            }
            "resolve" => {
                exact(details, &["slot", "selection_sha256", "pins"])?;
                let result = authority.resolve_adaptation(
                    secret, scope, read_text(details, "slot")?,
                    read_optional_digest(details, "selection_sha256")?,
                    read_pins(fields(get(details, "pins")?)?)?,
                )?;
                return Ok(Reply { finding: result.finding, selected: result.selected });
            }
            _ => return Err(fault(FaultCode::Unsupported)),
        };
        Ok(Reply { finding, selected: None })
    }
}

pub fn read_session(input: impl Read) -> Outcome<SessionSecret> {
    let mut bytes = Vec::new();
    input.take(66).read_to_end(&mut bytes).map_err(|_| fault(FaultCode::Io))?;
    let token = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let token = std::str::from_utf8(token).map_err(|_| fault(FaultCode::Encoding))?;
    let secret = RawDigest::from_hex(token)?;
    Ok(SessionSecret::from_bytes(*secret.as_bytes()))
}

/// Verify an operator-pinned detached copy using native N20 and N06 readbacks.
pub fn verify_recovery(database: &Path, bytes: &[u8], expected: RawDigest) -> Outcome<Value> {
    if bytes.len() as u64 > Limits::hard().object_bytes { return Err(fault(FaultCode::Limit)); }
    if RawDigest::of(bytes) != expected { return Err(fault(FaultCode::Identity)); }
    let value = WireV1::parse_strict(bytes, &Limits::hard())?;
    let data = fields(&value)?;
    exact(data, &["schema", "scope", "slot", "selection_head_sha256", "decision_sequence", "decision_tip_sha256"])?;
    if read_text(data, "schema")? != "syneqis-authority-recovery-checkpoint/v1" {
        return Err(fault(FaultCode::Unsupported));
    }
    let scope = read_scope(fields(get(data, "scope")?)?)?;
    let slot = read_text(data, "slot")?;
    let head = read_digest(data, "selection_head_sha256")?;
    let tip = read_digest(data, "decision_tip_sha256")?;
    let Value::Integer(sequence) = get(data, "decision_sequence")? else { return Err(shape()); };
    let history = LocalAuthority::verify_recovery_copy(database, &scope, slot, head, *sequence, &tip)?;
    let selections = history.into_iter().map(|(entry, version)| object([
        ("authority_position", Value::Integer(entry.position)),
        ("version", text(&version)),
        ("selection_sha256", digest_value(entry.digest)),
        ("predecessor_sha256", optional_digest(entry.predecessor)),
        ("restore_sha256", optional_digest(entry.restores)),
        ("candidate_sha256", digest_value(entry.candidate)),
        ("assessment_sha256", digest_value(entry.assessment)),
        ("approval_request_sha256", digest_value(entry.request)),
        ("approval_effect_position", Value::Integer(entry.effect_position)),
    ])).collect();
    Ok(object([
        ("schema", text("syneqis-authority-recovery-observation/v1")),
        ("checkpoint_sha256", digest_value(expected)),
        ("selection_head_sha256", digest_value(head)),
        ("decision_sequence", Value::Integer(*sequence)),
        ("decision_tip_sha256", digest_value(tip)),
        ("selections", Value::Array(selections)),
    ]))
}

fn read_plan(fields: &Fields) -> Outcome<SelectionPlan<'_>> {
    exact(fields, &["slot", "candidate_sha256", "assessment_sha256",
                    "expected_current_sha256", "restore_sha256"])?;
    Ok(SelectionPlan {
        slot: read_text(fields, "slot")?,
        candidate: read_digest(fields, "candidate_sha256")?,
        assessment: read_digest(fields, "assessment_sha256")?,
        expected_current: read_optional_digest(fields, "expected_current_sha256")?,
        restore: read_optional_digest(fields, "restore_sha256")?,
    })
}

fn read_scope(fields: &Fields) -> Outcome<ProductScope> {
    exact(fields, &["source_system", "tenant", "workspace"])?;
    Ok(ProductScope {
        source_system: SourceSystemId::parse(read_text(fields, "source_system")?)?,
        tenant: TenantId::parse(read_text(fields, "tenant")?)?,
        workspace: Some(WorkspaceId::parse(read_text(fields, "workspace")?)?),
    })
}

fn read_pins(fields: &Fields) -> Outcome<Pins> {
    exact(fields, &["configuration", "prompt", "provider", "schema"])?;
    Ok(Pins {
        configuration: read_digest(fields, "configuration")?,
        prompt: read_digest(fields, "prompt")?,
        provider: read_digest(fields, "provider")?,
        schema: read_digest(fields, "schema")?,
    })
}

fn read_bytes(value: &Value, max: usize) -> Outcome<Vec<u8>> {
    match value {
        Value::Text(content) if content.len() <= max => Ok(content.as_bytes().to_vec()),
        Value::Text(_) => Err(fault(FaultCode::Limit)),
        Value::Array(parts) => {
            let mut bytes = Vec::new();
            for part in parts {
                let Value::Text(part) = part else { return Err(shape()); };
                if part.len() > max - bytes.len() { return Err(fault(FaultCode::Limit)); }
                bytes.extend_from_slice(part.as_bytes());
            }
            Ok(bytes)
        }
        _ => Err(shape()),
    }
}

fn raw_text(bytes: &[u8]) -> Outcome<Value> {
    let mut content = std::str::from_utf8(bytes).map_err(|_| fault(FaultCode::Encoding))?;
    let max = Limits::hard().string_bytes as usize;
    if content.len() <= max { return Ok(text(content)); }
    let mut segments = Vec::new();
    while !content.is_empty() {
        let mut length = content.len().min(max);
        while !content.is_char_boundary(length) { length -= 1; }
        let (part, remaining) = content.split_at(length);
        segments.push(text(part));
        content = remaining;
    }
    Ok(Value::Array(segments))
}

fn resolution(selected: &SelectedConfiguration) -> Outcome<Value> {
    let selection = &selected.selection;
    Ok(object([
        ("version", text(&selected.version)),
        ("modality", text(&selected.modality)),
        ("selection_sha256", digest_value(selection.digest)),
        ("predecessor_sha256", optional_digest(selection.predecessor)),
        ("restore_sha256", optional_digest(selection.restores)),
        ("candidate_sha256", digest_value(selection.candidate)),
        ("assessment_sha256", digest_value(selection.assessment)),
        ("approval_request_sha256", digest_value(selection.request)),
        ("approval_effect_position", Value::Integer(selection.effect_position)),
        ("content", object([
            ("configuration", raw_text(&selected.configuration)?),
            ("prompt", raw_text(&selected.prompt)?),
            ("provider", raw_text(&selected.provider)?),
            ("schema", raw_text(&selected.schema)?),
        ])),
        ("pins", object([
            ("configuration", digest_value(selected.pins.configuration)),
            ("prompt", digest_value(selected.pins.prompt)),
            ("provider", digest_value(selected.pins.provider)),
            ("schema", digest_value(selected.pins.schema)),
        ])),
    ]))
}

fn read_digest(fields: &Fields, key: &str) -> Outcome<RawDigest> {
    RawDigest::from_hex(read_text(fields, key)?)
}

fn read_optional_digest(fields: &Fields, key: &str) -> Outcome<Option<RawDigest>> {
    match get(fields, key)? {
        Value::Null => Ok(None),
        Value::Text(pin) => RawDigest::from_hex(pin).map(Some),
        _ => Err(shape()),
    }
}

fn fault(code: FaultCode) -> Fault { Fault { code, locus: None } }
fn shape() -> Fault { fault(FaultCode::Shape) }
fn fields(value: &Value) -> Outcome<&Fields> {
    match value { Value::Object(map) => Ok(map), _ => Err(shape()) }
}
fn into_fields(value: Value) -> Outcome<Fields> {
    match value { Value::Object(map) => Ok(map), _ => Err(shape()) }
}
fn get<'a>(fields: &'a Fields, key: &str) -> Outcome<&'a Value> { fields.get(key).ok_or_else(shape) }
fn read_text<'a>(fields: &'a Fields, key: &str) -> Outcome<&'a str> {
    match get(fields, key)? { Value::Text(value) => Ok(value), _ => Err(shape()) }
}
fn exact(fields: &Fields, keys: &[&str]) -> Outcome<()> {
    if fields.len() != keys.len() || keys.iter().any(|key| !fields.contains_key(*key)) {
        return Err(shape());
    }
    Ok(())
}
fn object<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Object(entries.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}
fn text(value: &str) -> Value { Value::Text(value.to_owned()) }
fn optional_digest(value: Option<RawDigest>) -> Value { value.map(digest_value).unwrap_or(Value::Null) }
fn digest_value(value: RawDigest) -> Value {
    let mut hex = String::with_capacity(64);
    for byte in value.as_bytes() { write!(&mut hex, "{byte:02x}").expect("writing to a String"); }
    Value::Text(hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok<T>(value: Outcome<T>) -> T {
        value.unwrap_or_else(|_| panic!("configuration encoding failed"))
    }

    #[test]
    fn exact_large_utf8_content_survives_the_command_string_limit() {
        let content = "å𐀀a".repeat(9_000);
        assert!(content.len() > Limits::hard().string_bytes as usize);
        let encoded = ok(raw_text(content.as_bytes()));
        let expected = ok(WireV1::canonical_wire(&encoded, &Limits::hard()));
        let decoded = ok(WireV1::parse_strict(&expected, &Limits::hard()));
        assert_eq!(ok(read_bytes(&decoded, MAX_CONTENT)), content.as_bytes());
        assert!(matches!(read_bytes(&decoded, MAX_CONTENT - 8_000),
                         Err(error) if matches!(error.code, FaultCode::Limit)));
    }
}
