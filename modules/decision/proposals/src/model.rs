use crate::fault;
use std::collections::BTreeMap;
use std::fmt::Write;
use syneqis_kernel::{
    CapabilityContractId, MissionId, NativeRef, OperatorId, ProductScope, ProposalId, RawDigest,
    ValkyrieId, WireRead,
};
use syneqis_wire::{ApiC3938B54D1E7, FaultCode, Limits, Outcome, Value, WireV1};

#[derive(Clone, Copy)]
pub struct MissionSpec<'a> {
    pub id: &'a MissionId,
    pub objective: &'a str,
    pub agent: &'a ValkyrieId,
    pub contract: &'a CapabilityContractId,
    pub version: i64,
}
#[derive(Clone, Copy)]
pub struct EvidenceInput<'a> {
    pub mission: &'a MissionId,
    pub reference: &'a NativeRef,
    pub payload: &'a [u8],
    pub digest: &'a RawDigest,
}
#[derive(Clone, Copy)]
pub struct Citation<'a> {
    pub reference: &'a NativeRef,
    pub digest: &'a RawDigest,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceRestriction {
    Withheld,
    Quarantined,
}
impl EvidenceRestriction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Withheld => "WITHHELD",
            Self::Quarantined => "QUARANTINED",
        }
    }
}
#[derive(Clone, Copy)]
pub struct RestrictionInput<'a> {
    pub mission: &'a MissionId,
    pub reference: &'a NativeRef,
    pub digest: &'a RawDigest,
    pub restriction: EvidenceRestriction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalProfile {
    ResearchNote,
    ReplayAssessment,
}
impl ProposalProfile {
    pub fn tool(self) -> &'static str {
        match self {
            Self::ResearchNote => "evidence_catalogue",
            Self::ReplayAssessment => "replay_catalogue",
        }
    }
    pub fn operation(self) -> &'static str {
        match self {
            Self::ResearchNote => "read",
            Self::ReplayAssessment => "inspect",
        }
    }
    pub fn action_class(self) -> &'static str {
        match self {
            Self::ResearchNote => "OBSERVE",
            Self::ReplayAssessment => "ANALYZE",
        }
    }
    pub fn output(self) -> &'static str {
        match self {
            Self::ResearchNote => "INTERNAL_RESEARCH_NOTE",
            Self::ReplayAssessment => "REPLAY_TEST_ASSESSMENT",
        }
    }
    pub fn data_scope(self) -> &'static str {
        "SYNTHETIC_TEST_FIXTURES"
    }
}
#[derive(Clone, Copy)]
pub struct ProposalInput<'a> {
    pub id: &'a ProposalId,
    pub mission: &'a MissionId,
    pub agent: &'a ValkyrieId,
    pub contract: &'a CapabilityContractId,
    pub version: i64,
    pub profile: ProposalProfile,
    pub content: &'a [u8],
    pub evidence: &'a [Citation<'a>],
}
/// Caller-held expectations for a configuration-dependent proposal. The
/// authority assigns the use position, never the caller.
#[derive(Clone, Copy)]
pub struct ConfigurationUse<'a> {
    pub slot: &'a str,
    pub selection: RawDigest,
    pub configuration: RawDigest,
    pub prompt: RawDigest,
    pub provider: RawDigest,
    pub schema: RawDigest,
}

#[derive(Clone, Copy)]
pub enum Command<'a> {
    CreateMission(MissionSpec<'a>),
    ActivateMission(&'a MissionId),
    AttachEvidence(EvidenceInput<'a>),
    RestrictEvidence(RestrictionInput<'a>),
    SubmitProposal(ProposalInput<'a>),
    SubmitConfigured(ProposalInput<'a>, ConfigurationUse<'a>),
}
pub const MAX_EVIDENCE_BYTES: usize = 1_048_576;
pub const MAX_CITATIONS: usize = 16;
pub const MAX_PROPOSAL_BYTES: usize = 65_536;
const MAX_OBJECTIVE_BYTES: usize = 4096;

pub(super) fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}
pub(super) fn hex(digest: &RawDigest) -> Value {
    let mut s = String::with_capacity(64);
    for byte in digest.as_bytes() {
        write!(&mut s, "{byte:02x}").expect("writing to String");
    }
    Value::Text(s)
}
fn native(reference: &NativeRef) -> Outcome<Value> {
    WireV1::parse_strict(reference.canonical_wire_bytes(), &Limits::hard())
}

impl Command<'_> {
    pub fn mission(&self) -> &MissionId {
        match self {
            Self::CreateMission(m) => m.id,
            Self::ActivateMission(m) => m,
            Self::AttachEvidence(e) => e.mission,
            Self::RestrictEvidence(e) => e.mission,
            Self::SubmitProposal(p) | Self::SubmitConfigured(p, _) => p.mission,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Self::CreateMission(_) => "CREATE_MISSION",
            Self::ActivateMission(_) => "ACTIVATE_MISSION",
            Self::AttachEvidence(_) => "ATTACH_EVIDENCE",
            Self::RestrictEvidence(_) => "RESTRICT_EVIDENCE",
            Self::SubmitProposal(_) | Self::SubmitConfigured(_, _) => "SUBMIT_PROPOSAL",
        }
    }
    pub fn proposal_id(&self) -> Option<&ProposalId> {
        if let Self::SubmitProposal(p) | Self::SubmitConfigured(p, _) = self {
            Some(p.id)
        } else {
            None
        }
    }
    /// Bound work before hashing bytes or serializing the attempt.
    pub fn validate(&self) -> Outcome<()> {
        if let Self::SubmitConfigured(_, basis) = self {
            use syneqis_wire::{Id, ValidatedText};
            Id::try_from_text(basis.slot)?;
        }
        match self {
            Self::CreateMission(m) => {
                if m.objective.len() > MAX_OBJECTIVE_BYTES {
                    return Err(fault(FaultCode::Limit));
                }
                if m.objective.trim().is_empty() || m.version <= 0 {
                    return Err(fault(FaultCode::BadArguments));
                }
            }
            Self::AttachEvidence(e) => {
                if e.payload.len() > MAX_EVIDENCE_BYTES {
                    return Err(fault(FaultCode::Limit));
                }
                if e.payload.is_empty() {
                    return Err(fault(FaultCode::BadArguments));
                }
            }
            Self::SubmitProposal(p) | Self::SubmitConfigured(p, _) => {
                if p.content.len() > MAX_PROPOSAL_BYTES || p.evidence.len() > MAX_CITATIONS {
                    return Err(fault(FaultCode::Limit));
                }
                if p.content.is_empty() || p.version <= 0 {
                    return Err(fault(FaultCode::BadArguments));
                }
            }
            _ => (),
        }
        Ok(())
    }

    pub(crate) fn intent(
        &self,
        scope: &ProductScope,
        actor: Option<&OperatorId>,
        position: i64,
    ) -> Outcome<Vec<u8>> {
        self.validate()?;
        let mut fields = BTreeMap::from([
            ("schema".to_owned(), text("syneqis-decision-command/v1")),
            ("command".to_owned(), text(self.label())),
            (
                "source_system".to_owned(),
                text(scope.source_system.as_str()),
            ),
            ("tenant".to_owned(), text(scope.tenant.as_str())),
            (
                "workspace".to_owned(),
                scope
                    .workspace
                    .as_ref()
                    .map(|v| text(v.as_str()))
                    .unwrap_or(Value::Null),
            ),
            (
                "actor".to_owned(),
                actor.map(|v| text(v.as_str())).unwrap_or(Value::Null),
            ),
            ("mission".to_owned(), text(self.mission().as_str())),
        ]);
        if let Self::SubmitConfigured(_, basis) = self {
            fields.insert("schema".into(), text("syneqis-decision-command/v2"));
            fields.insert("configuration_use".into(), Value::Object(BTreeMap::from([
                ("schema".into(), text("syneqis-configuration-use/v1")),
                ("slot".into(), text(basis.slot)),
                ("use_position".into(), Value::Integer(position)),
                ("selection_sha256".into(), hex(&basis.selection)),
                ("configuration_sha256".into(), hex(&basis.configuration)),
                ("prompt_sha256".into(), hex(&basis.prompt)),
                ("provider_sha256".into(), hex(&basis.provider)),
                ("contract_schema_sha256".into(), hex(&basis.schema)),
            ])));
        }
        let pairs = match self {
            Self::CreateMission(m) => vec![
                (
                    "objective_sha256",
                    hex(&RawDigest::of(m.objective.as_bytes())),
                ),
                ("agent", text(m.agent.as_str())),
                ("contract", text(m.contract.as_str())),
                ("contract_version", text(&m.version.to_string())),
            ],
            Self::ActivateMission(_) => vec![],
            Self::AttachEvidence(e) => vec![
                ("reference", native(e.reference)?),
                ("expected_sha256", hex(e.digest)),
                ("payload_sha256", hex(&RawDigest::of(e.payload))),
                ("payload_bytes", Value::Integer(e.payload.len() as i64)),
            ],
            Self::RestrictEvidence(e) => vec![
                ("reference", native(e.reference)?),
                ("expected_sha256", hex(e.digest)),
                ("restriction", text(e.restriction.label())),
            ],
            Self::SubmitProposal(p) | Self::SubmitConfigured(p, _) => {
                let mut citations = Vec::with_capacity(p.evidence.len());
                for citation in p.evidence {
                    citations.push(Value::Object(BTreeMap::from([
                        ("reference".to_owned(), native(citation.reference)?),
                        ("payload_sha256".to_owned(), hex(citation.digest)),
                    ])));
                }
                vec![
                    ("proposal", text(p.id.as_str())),
                    ("agent", text(p.agent.as_str())),
                    ("contract", text(p.contract.as_str())),
                    ("contract_version", text(&p.version.to_string())),
                    ("tool", text(p.profile.tool())),
                    ("operation", text(p.profile.operation())),
                    ("action_class", text(p.profile.action_class())),
                    ("output", text(p.profile.output())),
                    ("data_scope", text(p.profile.data_scope())),
                    ("content_sha256", hex(&RawDigest::of(p.content))),
                    ("content_bytes", Value::Integer(p.content.len() as i64)),
                    ("citations", Value::Array(citations)),
                ]
            }
        };
        fields.extend(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)));
        WireV1::canonical_wire(&Value::Object(fields), &Limits::hard())
    }
}
