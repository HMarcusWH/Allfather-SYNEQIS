//! Exercise a scoped one-shot intake schedule through its normal product entry points.
use std::path::{Path, PathBuf};

use syneqis_identity::local::adjudication::{PinnedProposal, Recommendation};
use syneqis_identity::local::admission::{EvidenceInput, EvidenceRestriction, RestrictionInput};
use syneqis_identity::local::approval::{Action, Command as Approval};
use syneqis_identity::local::monitoring::{descriptor, Command, Finding};
use syneqis_identity::local::{IssuedSession, LocalAuthority};
use syneqis_kernel::{OperatorId, ProductScope, RawDigest, WireRead, WorkspaceId};
use syneqis_wire::{ApiC3938B54D1E7, CliReply, FaultCode, Outcome, Value, WireV1};

use super::adjudication_demo::{
    input, object, prepare, review, text, DemoInput, Mission, Operators,
};
use super::demo_authority::{open_new_at, DATABASE};
use super::{fault, hex, limits, success};

const POLICY_PIN: &str = "be61ff3f49980ef0235bcd51a0add65cf4046be330e01363ad7e4c1226f00d7f";
const REVISION_02: &[u8] =
    b"Synthetic intake correction: the second observation replaces the first.";
const REVISION_03: &[u8] =
    b"Synthetic intake correction: the third observation is withheld pending review.";

fn open_store(directory: &Path) -> Outcome<(LocalAuthority, PathBuf)> {
    let mut policy = WireV1::parse_strict(super::approval_demo::POLICY, &limits())?;
    let Value::Object(fields) = &mut policy else {
        return Err(fault(FaultCode::Shape));
    };
    let Some(Value::Array(grants)) = fields.get_mut("role_permissions") else {
        return Err(fault(FaultCode::Shape));
    };
    for role in ["producer", "observer"] {
        for permission in ["intake.register_local_schedule", "evidence.read"] {
            grants.push(object([
                ("role_id", text(role)),
                ("permission_key", text(permission)),
            ]));
        }
    }
    open_new_at(
        directory,
        &WireV1::canonical_wire(&policy, &limits())?,
        POLICY_PIN,
    )
}

fn pin(value: &RawDigest) -> Value {
    text(&hex(value.as_bytes()))
}

fn prerequisite() -> syneqis_wire::Fault {
    fault(FaultCode::MissingPrerequisite)
}

pub(super) struct ApprovedSchedule {
    pub(super) request: RawDigest,
    pub(super) action: RawDigest,
    pub(super) effect_position: i64,
    pub(super) ledger_sequence: i64,
    pub(super) ledger_tip: RawDigest,
    proposal: RawDigest,
    verdict: RawDigest,
}

pub(super) fn approved_schedule(
    db: &mut LocalAuthority,
    users: &Operators,
    human: &IssuedSession,
    mission: &Mission,
    id: &str,
    due: &str,
    expires: &str,
    supersedes: Option<&RawDigest>,
) -> Outcome<ApprovedSchedule> {
    let bytes = descriptor(
        &mission.scope,
        &mission.reference,
        &mission.evidence_pin,
        due,
        expires,
        supersedes,
    )?;
    let hash = RawDigest::of(&bytes);
    let reviewed = review(
        db,
        users,
        mission,
        (id, &bytes, "Review the exact scheduled intake descriptor."),
        Recommendation::ProceedToReview,
    )?;
    let action = Action {
        proposal: PinnedProposal {
            id: &reviewed.id,
            digest: &reviewed.proposal_pin,
        },
        verdict: &reviewed.verdict_pin,
        bytes: &bytes,
        digest: &hash,
    };
    let producer = &users.producer.secret;
    let requested = db.approval(
        producer,
        &mission.scope,
        Approval::Request {
            action,
            ttl_seconds: 180,
        },
    )?;
    if requested.reason != "APPROVAL_REQUESTED" {
        return Err(prerequisite());
    }
    let request = requested.request_digest.ok_or_else(prerequisite)?;
    let grant = db.approval(
        &human.secret,
        &mission.scope,
        Approval::Approve {
            action,
            request: &request,
        },
    )?;
    if grant.reason != "APPROVED" {
        return Err(prerequisite());
    }
    let effect = db.approval(
        producer,
        &mission.scope,
        Approval::Consume {
            action,
            request: &request,
        },
    )?;
    if effect.reason != "LOCAL_RECORD_WRITTEN" || effect.effect_digest != Some(hash) {
        return Err(prerequisite());
    }
    Ok(ApprovedSchedule {
        request,
        action: hash,
        effect_position: effect.authority_position,
        ledger_sequence: effect.sequence.ok_or_else(prerequisite)?,
        ledger_tip: effect.entry_digest.ok_or_else(prerequisite)?,
        proposal: reviewed.proposal_pin,
        verdict: reviewed.verdict_pin,
    })
}

fn registration<'a>(schedule: &'a ApprovedSchedule) -> Command<'a> {
    Command::Register {
        request: &schedule.request,
        action: &schedule.action,
    }
}

fn step(finding: Finding, expected: &str) -> Outcome<Value> {
    if finding.reason != expected {
        return Err(prerequisite());
    }
    Ok(object([
        (
            "authority_position",
            Value::Integer(finding.authority_position),
        ),
        ("reason", text(&finding.reason)),
        (
            "capture_sha256",
            finding
                .capture_sha256
                .as_ref()
                .map(pin)
                .unwrap_or(Value::Null),
        ),
    ]))
}

fn revise(
    db: &mut LocalAuthority,
    users: &Operators,
    mission: &mut Mission,
    version: &str,
    payload: &[u8],
) -> Outcome<()> {
    let Value::Object(reference) =
        WireV1::parse_strict(mission.reference.canonical_wire_bytes(), &limits())?
    else {
        return Err(fault(FaultCode::Shape));
    };
    let Some(Value::Text(id)) = reference.get("native_id") else {
        return Err(fault(FaultCode::Shape));
    };
    mission.reference = mission
        .scope
        .record_ref("EVIDENCE", id, version, &limits())?;
    mission.evidence_pin = RawDigest::of(payload);
    let attached = db.attach_evidence(
        &users.producer.secret,
        &mission.scope,
        &EvidenceInput {
            mission: &mission.id,
            reference: &mission.reference,
            payload,
            digest: &mission.evidence_pin,
        },
    )?;
    attached.digest.ok_or_else(prerequisite)?;
    Ok(())
}

fn correction(
    db: &mut LocalAuthority,
    users: &Operators,
    human: &IssuedSession,
    mission: &Mission,
    previous: &RawDigest,
    id: &str,
    due: &str,
    withhold: bool,
) -> Outcome<(ApprovedSchedule, Value)> {
    let approved = approved_schedule(
        db,
        users,
        human,
        mission,
        id,
        due,
        &users.producer.expires_at,
        Some(previous),
    )?;
    let producer = &users.producer.secret;
    let registered = step(
        db.monitor(producer, &mission.scope, registration(&approved))?,
        "SCHEDULE_REGISTERED",
    )?;
    if withhold {
        db.restrict_evidence(
            producer,
            &mission.scope,
            &RestrictionInput {
                mission: &mission.id,
                reference: &mission.reference,
                digest: &mission.evidence_pin,
                restriction: EvidenceRestriction::Withheld,
            },
        )?
        .digest
        .ok_or_else(prerequisite)?;
    }
    let finding = db.monitor(
        producer,
        &mission.scope,
        Command::Tick {
            request: &approved.request,
        },
    )?;
    let (label, tick) = if withhold {
        ("withheld", step(finding, "EVIDENCE_WITHHELD")?)
    } else {
        ("capture", step(finding, "CAPTURED")?)
    };
    let report = object([
        ("request_digest", pin(&approved.request)),
        ("action_digest", pin(&approved.action)),
        ("supersedes_request_sha256", pin(previous)),
        ("evidence_digest", pin(&mission.evidence_pin)),
        ("register", registered),
        (label, tick),
    ]);
    Ok((approved, report))
}

pub(super) fn run(args: &[String]) -> Outcome<CliReply> {
    if matches!(args,[flag] if flag=="--help") {
        return success(object([
            ("command",text("intake-demo")),
            ("usage",text("syneqis-cli intake-demo --out NEW_DIRECTORY [--evidence FILE --evidence-sha256 HEX]")),
            ("route",text("M15_SYNTHETIC_EVIDENCE")),
            ("description",text("Approve a scoped local evidence schedule, capture its due observation, and review corrected and withheld revisions.")),
        ]));
    }
    let data = input(args)?;
    let (mut db, path) = open_store(data.directory)?;
    let users = Operators::issue(&mut db)?;
    let human = db.issue_session(&OperatorId::parse("human")?, 300)?;
    let observer = db.issue_session(&OperatorId::parse("observer")?, 300)?;
    let output = exercise(db, &path, &users, &human, &observer, &data);
    let mut db = LocalAuthority::open(&path)?;
    users.revoke(&mut db)?;
    db.revoke_session(&human.session_id)?;
    db.revoke_session(&observer.session_id)?;
    output
}

fn exercise(
    mut db: LocalAuthority,
    path: &Path,
    users: &Operators,
    human: &IssuedSession,
    observer: &IssuedSession,
    data: &DemoInput<'_>,
) -> Outcome<CliReply> {
    let mut mission = prepare(&mut db, users, &data.payload, data.pin, data.supplied)?;
    let scope = mission.scope.clone();
    let producer = &users.producer.secret;
    let due = db.evaluate(producer, &scope, "evidence.read")?.evaluated_at;
    let expires = &users.producer.expires_at;
    let first = approved_schedule(
        &mut db,
        users,
        human,
        &mission,
        "original-intake",
        &due,
        expires,
        None,
    )?;
    let register = step(
        db.monitor(producer, &scope, registration(&first))?,
        "SCHEDULE_REGISTERED",
    )?;
    let tick = || Command::Tick {
        request: &first.request,
    };
    let foreign = ProductScope {
        workspace: Some(WorkspaceId::parse("another-lab")?),
        ..scope.clone()
    };
    let wrong = step(db.monitor(producer, &foreign, tick())?, "SCOPE_MISMATCH")?;
    let other = step(
        db.monitor(&observer.secret, &scope, tick())?,
        "ACTOR_MISMATCH",
    )?;
    let actual = db.monitor(producer, &scope, tick())?;
    let capture_digest = actual.capture_sha256.ok_or_else(prerequisite)?;
    let capture = step(actual, "CAPTURED")?;
    drop(db);
    let mut db = LocalAuthority::open(path)?;
    let replay = db.monitor(producer, &scope, tick())?;
    if replay.capture_sha256 != Some(capture_digest) {
        return Err(prerequisite());
    }
    let retry = step(replay, "ALREADY_CAPTURED")?;
    revise(&mut db, users, &mut mission, "02", REVISION_02)?;
    let (second, corrected) = correction(
        &mut db,
        users,
        human,
        &mission,
        &first.request,
        "corrected-intake",
        &due,
        false,
    )?;
    revise(&mut db, users, &mut mission, "03", REVISION_03)?;
    let (last, withheld) = correction(
        &mut db,
        users,
        human,
        &mission,
        &second.request,
        "withheld-intake",
        &due,
        true,
    )?;
    let check = db.verify_decision_history(
        &observer.secret,
        &scope,
        last.ledger_sequence,
        &last.ledger_tip,
    )?;
    if check.reason != "VERIFIED"
        || check
            .entry
            .as_ref()
            .is_none_or(|e| RawDigest::of(e) != last.ledger_tip)
    {
        return Err(prerequisite());
    }
    success(object([
        ("mode", text("LOCAL_INTAKE_DEMO")),
        ("database", text(DATABASE)),
        (
            "scope",
            object([
                ("source_system", text(scope.source_system.as_str())),
                ("tenant", text(scope.tenant.as_str())),
                (
                    "workspace",
                    text(scope.workspace.as_ref().ok_or_else(prerequisite)?.as_str()),
                ),
            ]),
        ),
        ("evidence_digest", pin(&data.pin)),
        ("request_digest", pin(&first.request)),
        ("action_digest", pin(&first.action)),
        ("proposal_digest", pin(&first.proposal)),
        ("verdict_digest", pin(&first.verdict)),
        (
            "approval_effect_position",
            Value::Integer(first.effect_position),
        ),
        ("due_at", text(&due)),
        ("expires_at", text(expires)),
        ("register", register),
        ("capture", capture),
        ("retry", retry),
        ("wrong_workspace", wrong),
        ("other_operator", other),
        ("captured_correction", corrected),
        ("correction", withheld),
        (
            "history",
            object([
                ("sequence", Value::Integer(last.ledger_sequence)),
                ("tip", pin(&last.ledger_tip)),
            ]),
        ),
    ]))
}

#[cfg(test)]
#[path = "intake_owner_tests.rs"]
mod owner_tests;
