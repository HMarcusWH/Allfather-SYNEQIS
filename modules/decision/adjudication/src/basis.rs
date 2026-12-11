//! Read the exact retained N04 record. Its canonical envelope owns the author,
//! use profile and ordered citations. Later changes to evidence remain visible.
use super::model::*;
use syneqis_kernel::{FromCheckedWire, NativeRef, OperatorId, ProductScope, RawDigest, WireRead};
use syneqis_proposals::{
    inspect::{self, ReadOutcome},
    ProposalProfile, MAX_CITATIONS,
};
use syneqis_storage::SqliteSession;
use syneqis_wire::{ApiC3938B54D1E7, Limits, Outcome, Value, WireV1};

pub(crate) struct Proposal {
    author: String,
    agent: String,
    pub profile: Option<ProposalProfile>,
    pub citations: Vec<(NativeRef, RawDigest)>,
}
pub(crate) fn proposal(
    db: &mut SqliteSession,
    scope: &ProductScope,
    p: PinnedProposal<'_>,
) -> Outcome<Result<Proposal, &'static str>> {
    let fields = match inspect::proposal(db, scope, p.id, p.digest)? {
        ReadOutcome::Found {
            envelope: Some(bytes),
            ..
        } => decode(&bytes)?,
        ReadOutcome::Refused(r) => {
            return Ok(Err(if r == "PIN_MISMATCH" {
                "PROPOSAL_PIN_MISMATCH"
            } else if r == "PROPOSAL_NOT_FOUND" {
                "PROPOSAL_NOT_FOUND"
            } else {
                return Err(storage());
            }))
        }
        _ => return Err(storage()),
    };
    let tool = string(&fields, "tool")?;
    let operation = string(&fields, "operation")?;
    let action = string(&fields, "action_class")?;
    let output = string(&fields, "output")?;
    let data = string(&fields, "data_scope")?;
    let profile = [
        ProposalProfile::ResearchNote,
        ProposalProfile::ReplayAssessment,
    ]
    .into_iter()
    .find(|p| {
        (tool, operation, action, output, data)
            == (
                p.tool(),
                p.operation(),
                p.action_class(),
                p.output(),
                p.data_scope(),
            )
    });
    let Some(Value::Array(items)) = fields.get("citations") else {
        return Err(storage());
    };
    if items.is_empty() || items.len() > MAX_CITATIONS {
        return Err(storage());
    }
    let limits = Limits::hard();
    let mut citations = Vec::with_capacity(items.len());
    for item in items {
        let Value::Object(f) = item else {
            return Err(storage());
        };
        let bytes = WireV1::canonical_wire(f.get("reference").ok_or_else(storage)?, &limits)?;
        let r = NativeRef::try_from_wire(&bytes, &limits)?;
        let d = RawDigest::from_hex(string(f, "payload_sha256")?)?;
        if citations
            .iter()
            .any(|(prior, _): &(NativeRef, RawDigest)| prior.same_identity(&r))
        {
            return Err(storage());
        }
        citations.push((r, d));
    }
    Ok(Ok(Proposal {
        author: string(&fields, "actor")?.to_owned(),
        agent: string(&fields, "agent")?.to_owned(),
        profile,
        citations,
    }))
}
impl Proposal {
    pub fn independent(&self, actor: &OperatorId, assessment: &Assessment<'_>) -> bool {
        self.author != actor.as_str() && self.agent != assessment.reviewer_agent.as_str()
    }
    pub fn cites(&self, assessment: &Assessment<'_>) -> bool {
        self.citations.iter().any(|(r, d)| {
            r.same_identity(assessment.evidence.reference) && d == assessment.evidence.digest
        })
    }
}
pub(crate) fn evidence_status(
    db: &mut SqliteSession,
    scope: &ProductScope,
    r: &NativeRef,
    d: &RawDigest,
) -> Outcome<&'static str> {
    match inspect::evidence(db, scope, r, d)? {
        ReadOutcome::Found { .. } => Ok("READY"),
        ReadOutcome::Refused(reason) => match reason.as_str() {
            "EVIDENCE_QUARANTINED" => Ok("EVIDENCE_QUARANTINED"),
            "EVIDENCE_WITHHELD" => Ok("EVIDENCE_WITHHELD"),
            // A pinned record originally admitted with the verified envelope must exist.
            _ => Err(storage()),
        },
    }
}
pub(crate) fn readiness(
    db: &mut SqliteSession,
    scope: &ProductScope,
    p: &Proposal,
) -> Outcome<(Value, bool, bool)> {
    let mut rows = Vec::new();
    let mut quarantined = false;
    let mut withheld = false;
    for (r, d) in &p.citations {
        let status = evidence_status(db, scope, r, d)?;
        quarantined |= status == "EVIDENCE_QUARANTINED";
        withheld |= status == "EVIDENCE_WITHHELD";
        rows.push(Value::Object(Fields::from([
            (
                "reference".into(),
                WireV1::parse_strict(r.canonical_wire_bytes(), &Limits::hard())?,
            ),
            ("sha256".into(), pin(d)),
            ("status".into(), v(status)),
        ])));
    }
    Ok((Value::Array(rows), quarantined, withheld))
}
