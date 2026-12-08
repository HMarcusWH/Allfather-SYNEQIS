//! Read an immutable decision record at a caller-selected digest inside the owner's transaction.
use syneqis_kernel::{NativeRef, ProductScope, ProposalId, RawDigest, WireRead};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{ApiC3938B54D1E7, FaultCode, Limits, Outcome, Value, WireV1};

use crate::{fault, MAX_EVIDENCE_BYTES, MAX_PROPOSAL_BYTES};

pub enum Target<'a> {
    Proposal(&'a ProposalId),
    Evidence(&'a NativeRef),
}

#[derive(Debug)]
pub enum ReadOutcome {
    Found {
        payload: Vec<u8>,
        /// The exact submission envelope binds the content and ordered citations.
        envelope: Option<Vec<u8>>,
        original_position: i64,
    },
    Refused(String),
}

#[derive(Debug)]
pub struct Inspection {
    pub authority_position: i64,
    pub outcome: ReadOutcome,
}

fn refused(reason: &str) -> ReadOutcome {
    ReadOutcome::Refused(reason.to_owned())
}
fn txt(s: &str) -> SqlValue {
    SqlValue::Text(s.to_owned())
}
fn blob(bytes: &[u8]) -> SqlValue {
    SqlValue::Blob(bytes.to_vec())
}
fn corrupt() -> syneqis_wire::Fault {
    fault(FaultCode::Storage)
}

impl Target<'_> {
    pub fn permission(&self) -> &'static str {
        match self {
            Self::Proposal(_) => "proposal.read",
            Self::Evidence(_) => "evidence.read",
        }
    }
    fn identity(&self) -> (&'static str, &[u8]) {
        match self {
            Self::Proposal(id) => ("PROPOSAL", id.as_str().as_bytes()),
            Self::Evidence(reference) => ("EVIDENCE", reference.canonical_wire_bytes()),
        }
    }
}

/// The authenticated owner supplies a fresh evaluation from this transaction.
/// A refused operator never causes a lookup of the target bytes.
pub fn read(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    target: Target<'_>,
    pin: &RawDigest,
    operator_refusal: Option<&str>,
) -> Outcome<Inspection> {
    let outcome = if let Some(reason) = operator_refusal {
        refused(reason)
    } else {
        match target {
            Target::Proposal(id) => proposal(db, scope, id, pin)?,
            Target::Evidence(reference) => evidence(db, scope, reference, pin)?,
        }
    };
    let reason = match &outcome {
        ReadOutcome::Found { .. } => "FOUND",
        ReadOutcome::Refused(reason) => reason,
    };
    let (kind, identity) = target.identity();
    db.execute("INSERT INTO decision_reads(authority_position,kind,target,expected_digest,outcome) VALUES(?,?,?,?,?)",
        &[SqlValue::Integer(position),txt(kind),blob(identity),blob(pin.as_bytes()),txt(reason)])?;
    Ok(Inspection {
        authority_position: position,
        outcome,
    })
}

fn scope_params(scope: &ProductScope) -> Outcome<[SqlValue; 3]> {
    let workspace = scope
        .workspace
        .as_ref()
        .ok_or_else(|| fault(FaultCode::Scope))?;
    Ok([
        txt(scope.source_system.as_str()),
        txt(scope.tenant.as_str()),
        txt(workspace.as_str()),
    ])
}

/// Verify a frozen proposal through a trusted, already authorized local transaction.
/// The caller owns the permission decision and audit record for this operation.
pub fn proposal(
    db: &mut SqliteSession,
    scope: &ProductScope,
    id: &ProposalId,
    pin: &RawDigest,
) -> Outcome<ReadOutcome> {
    let [source, tenant, workspace] = scope_params(scope)?;
    let mut rows = db.execute(
        "SELECT p.submitted_at, p.submission_digest,
                CASE WHEN p.submission_digest=?5 AND length(p.envelope)<=?6 THEN p.envelope END,
                CASE WHEN p.submission_digest=?5 AND length(p.content)<=?7 THEN p.content END
         FROM decision_proposals p JOIN decision_missions m USING(mission_id)
         WHERE p.proposal_id=?1 AND m.source_system=?2 AND m.tenant=?3 AND m.workspace=?4",
        &[
            txt(id.as_str()),
            source,
            tenant,
            workspace,
            blob(pin.as_bytes()),
            SqlValue::Integer(Limits::hard().object_bytes as i64),
            SqlValue::Integer(MAX_PROPOSAL_BYTES as i64),
        ],
    )?;
    let Some(row) = rows.pop() else {
        return Ok(refused("PROPOSAL_NOT_FOUND"));
    };
    let [SqlValue::Integer(original_position), SqlValue::Blob(stored), envelope, content] =
        <[SqlValue; 4]>::try_from(row).map_err(|_| corrupt())?
    else {
        return Err(corrupt());
    };
    if stored.as_slice() != pin.as_bytes() {
        return Ok(refused("PIN_MISMATCH"));
    }
    let (SqlValue::Blob(envelope), SqlValue::Blob(payload)) = (envelope, content) else {
        return Err(corrupt());
    };
    if RawDigest::of(&envelope) != *pin {
        return Err(corrupt());
    }
    let Value::Object(fields) = WireV1::parse_strict(&envelope, &Limits::hard())? else {
        return Err(corrupt());
    };
    let string = |key: &str| match fields.get(key) {
        Some(Value::Text(value)) => Ok(value.as_str()),
        _ => Err(corrupt()),
    };
    if string("command")? != "SUBMIT_PROPOSAL"
        || string("proposal")? != id.as_str()
        || string("source_system")? != scope.source_system.as_str()
        || string("tenant")? != scope.tenant.as_str()
        || Some(string("workspace")?) != scope.workspace.as_ref().map(|w| w.as_str())
        || RawDigest::from_hex(string("content_sha256")?)? != RawDigest::of(&payload)
        || !matches!(fields.get("content_bytes"),Some(Value::Integer(len)) if *len == payload.len() as i64)
    {
        return Err(corrupt());
    }
    Ok(ReadOutcome::Found {
        payload,
        envelope: Some(envelope),
        original_position,
    })
}

/// Verify exact evidence and current restrictions inside an authorized local transaction.
/// The caller owns the permission decision and audit record for this operation.
pub fn evidence(
    db: &mut SqliteSession,
    scope: &ProductScope,
    reference: &NativeRef,
    pin: &RawDigest,
) -> Outcome<ReadOutcome> {
    let [source, tenant, workspace] = scope_params(scope)?;
    let mut rows=db.execute(
        "SELECT e.attached_at, e.payload_digest, r.restriction,
                CASE WHEN r.reference IS NULL AND e.payload_digest=?5 AND length(e.payload)<=?6 THEN e.payload END
         FROM decision_evidence e JOIN decision_missions m USING(mission_id)
         LEFT JOIN decision_restrictions r ON r.reference=e.reference
         WHERE e.reference=?1 AND m.source_system=?2 AND m.tenant=?3 AND m.workspace=?4",
        &[blob(reference.canonical_wire_bytes()),source,tenant,workspace,blob(pin.as_bytes()),SqlValue::Integer(MAX_EVIDENCE_BYTES as i64)])?;
    let Some(row) = rows.pop() else {
        return Ok(refused("EVIDENCE_NOT_FOUND"));
    };
    let [SqlValue::Integer(original_position), SqlValue::Blob(stored), restriction, payload] =
        <[SqlValue; 4]>::try_from(row).map_err(|_| corrupt())?
    else {
        return Err(corrupt());
    };
    match restriction {
        SqlValue::Null => (),
        SqlValue::Text(reason) if reason == "WITHHELD" => return Ok(refused("EVIDENCE_WITHHELD")),
        SqlValue::Text(reason) if reason == "QUARANTINED" => {
            return Ok(refused("EVIDENCE_QUARANTINED"))
        }
        _ => return Err(corrupt()),
    }
    if stored.as_slice() != pin.as_bytes() {
        return Ok(refused("PIN_MISMATCH"));
    }
    let SqlValue::Blob(payload) = payload else {
        return Err(corrupt());
    };
    if RawDigest::of(&payload) != *pin {
        return Err(corrupt());
    }
    Ok(ReadOutcome::Found {
        payload,
        envelope: None,
        original_position,
    })
}
