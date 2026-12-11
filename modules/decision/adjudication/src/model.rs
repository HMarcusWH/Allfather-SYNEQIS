use std::collections::BTreeMap;
use std::fmt::Write;
use syneqis_kernel::{
    CapabilityContractId, OperatorId, ProductScope, ProposalId, RawDigest, ValkyrieId, WireRead,
};
use syneqis_proposals::Citation;
use syneqis_wire::{ApiC3938B54D1E7, Fault, FaultCode, Limits, Outcome, Value, WireV1};

#[derive(Clone, Copy)]
pub struct PinnedProposal<'a> {
    pub id: &'a ProposalId,
    pub digest: &'a RawDigest,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Recommendation {
    Block,
    Hold,
    ProceedToReview,
}
impl Recommendation {
    pub fn label(self) -> &'static str {
        match self {
            Self::Block => "BLOCK",
            Self::Hold => "HOLD",
            Self::ProceedToReview => "PROCEED_TO_ARBITER",
        }
    }

    pub(crate) fn from_label(value: &str) -> Outcome<Self> {
        match value {
            "BLOCK" => Ok(Self::Block),
            "HOLD" => Ok(Self::Hold),
            "PROCEED_TO_ARBITER" => Ok(Self::ProceedToReview),
            _ => Err(storage()),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Assessment<'a> {
    pub proposal: PinnedProposal<'a>,
    pub reviewer_agent: &'a ValkyrieId,
    pub reviewer_contract: &'a CapabilityContractId,
    pub version: i64,
    pub recommendation: Recommendation,
    pub evidence: Citation<'a>,
    pub rationale: &'a str,
}
#[derive(Clone, Copy)]
pub enum Command<'a> {
    Open(PinnedProposal<'a>),
    Assess(Assessment<'a>),
    Freeze(PinnedProposal<'a>),
    Arbitrate {
        proposal: PinnedProposal<'a>,
        council_digest: Option<&'a RawDigest>,
    },
}
pub const MAX_ASSESSMENTS: usize = 32;
pub const MAX_RATIONALE_BYTES: usize = 4096;

impl<'a> Command<'a> {
    pub fn validate(&self) -> Outcome<()> {
        if let Self::Assess(input) = self {
            if input.rationale.len() > MAX_RATIONALE_BYTES {
                return Err(fault(FaultCode::Limit));
            }
            if input.version <= 0 || input.rationale.trim().is_empty() {
                return Err(fault(FaultCode::BadArguments));
            }
        }
        Ok(())
    }
    pub fn proposal(&self) -> PinnedProposal<'a> {
        match self {
            Self::Open(p) | Self::Freeze(p) | Self::Arbitrate { proposal: p, .. } => *p,
            Self::Assess(a) => a.proposal,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Self::Open(_) => "OPEN_COUNCIL",
            Self::Assess(_) => "RECORD_ASSESSMENT",
            Self::Freeze(_) => "FREEZE_COUNCIL",
            Self::Arbitrate { .. } => "ARBITRATE",
        }
    }
    pub(crate) fn request(
        &self,
        scope: &ProductScope,
        actor: Option<&OperatorId>,
    ) -> Outcome<Vec<u8>> {
        let mut fields = basis_fields(
            "syneqis-adjudication-command/v1",
            scope,
            self.proposal(),
            actor,
        );
        fields.insert("command".into(), v(self.label()));
        match self {
            Self::Assess(a) => {
                fields.extend(a.fields()?);
            }
            Self::Arbitrate { council_digest, .. } => {
                fields.insert("council_sha256".into(), opt_pin(*council_digest));
            }
            _ => (),
        }
        encode(fields)
    }
}
impl Assessment<'_> {
    pub(crate) fn fields(&self) -> Outcome<Fields> {
        let reference = WireV1::parse_strict(
            self.evidence.reference.canonical_wire_bytes(),
            &Limits::hard(),
        )?;
        Ok(Fields::from([
            ("reviewer_agent".into(), v(self.reviewer_agent.as_str())),
            (
                "reviewer_contract".into(),
                v(self.reviewer_contract.as_str()),
            ),
            ("contract_version".into(), v(&self.version.to_string())),
            ("role".into(), v("EVIDENCE_CRITIC")),
            ("independence".into(), v("INDEPENDENT_DECLARED_REVIEWER")),
            (
                "rationale_sha256".into(),
                pin(&RawDigest::of(self.rationale.as_bytes())),
            ),
            ("recommendation".into(), v(self.recommendation.label())),
            ("evidence".into(), reference),
            ("evidence_sha256".into(), pin(self.evidence.digest)),
        ]))
    }
}
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct Finding {
    pub authority_position: i64,
    pub reason: String,
    pub digest: Option<RawDigest>,
    pub verdict: Option<String>,
}
pub(crate) type Fields = BTreeMap<String, Value>;
pub(crate) fn fault(code: FaultCode) -> Fault {
    Fault { code, locus: None }
}
pub(crate) fn storage() -> Fault {
    fault(FaultCode::Storage)
}
pub(crate) fn v(s: &str) -> Value {
    Value::Text(s.to_owned())
}
pub(crate) fn pin(d: &RawDigest) -> Value {
    let mut s = String::with_capacity(64);
    for byte in d.as_bytes() {
        write!(&mut s, "{byte:02x}").expect("String");
    }
    Value::Text(s)
}
pub(crate) fn opt_pin(d: Option<&RawDigest>) -> Value {
    d.map(pin).unwrap_or(Value::Null)
}
pub(crate) fn basis_fields(
    schema: &str,
    scope: &ProductScope,
    p: PinnedProposal<'_>,
    actor: Option<&OperatorId>,
) -> Fields {
    Fields::from([
        ("schema".into(), v(schema)),
        ("source_system".into(), v(scope.source_system.as_str())),
        ("tenant".into(), v(scope.tenant.as_str())),
        (
            "workspace".into(),
            scope
                .workspace
                .as_ref()
                .map(|w| v(w.as_str()))
                .unwrap_or(Value::Null),
        ),
        ("proposal".into(), v(p.id.as_str())),
        ("proposal_sha256".into(), pin(p.digest)),
        (
            "actor".into(),
            actor.map(|o| v(o.as_str())).unwrap_or(Value::Null),
        ),
    ])
}
pub(crate) fn encode(fields: Fields) -> Outcome<Vec<u8>> {
    WireV1::canonical_wire(&Value::Object(fields), &Limits::hard())
}
pub(crate) fn decode(bytes: &[u8]) -> Outcome<Fields> {
    match WireV1::parse_strict(bytes, &Limits::hard()) {
        Ok(Value::Object(f)) => Ok(f),
        _ => Err(storage()),
    }
}
pub(crate) fn string<'a>(f: &'a Fields, name: &str) -> Outcome<&'a str> {
    match f.get(name) {
        Some(Value::Text(s)) => Ok(s),
        _ => Err(storage()),
    }
}
