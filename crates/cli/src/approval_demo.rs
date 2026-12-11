//! Exact local approval, single consumption and audit replay on a fresh synthetic store.
use std::collections::BTreeMap;
use syneqis_identity::local::adjudication::{PinnedProposal, Recommendation};
use syneqis_identity::local::admission::{EvidenceRestriction, RestrictionInput};
use syneqis_identity::local::approval::{Action, Command, Finding};
use syneqis_identity::local::{IssuedSession, LocalAuthority};
use syneqis_kernel::{OperatorId, ProductScope, RawDigest, WorkspaceId};
use syneqis_wire::{ApiC3938B54D1E7, CliReply, FaultCode, Outcome, Value, WireV1};

use super::adjudication_demo::{input, object, prepare, review, text, Mission, Operators};
use super::demo_authority::{open_new_at, DATABASE};
use super::{fault, hex, limits, success};

pub(super) const POLICY: &[u8] = include_bytes!("approval_demo_policy.json");
pub(super) const POLICY_PIN: &str = "a37d738029b8afc5ea14ea16e4b5f845fb8f9eeddfc6cc57f7da30a16a2cdb5a";

#[derive(Clone, Copy, PartialEq)]
enum Scenario {
    Write,
    Deny,
    Revoke,
    WrongWorkspace,
    Withhold,
}

struct Report {
    cases: BTreeMap<String, Value>,
    tip: Option<(i64, RawDigest)>,
}

impl Report {
    fn record(&mut self, label: &str, f: Finding) {
        if let (Some(sequence), Some(pin)) = (f.sequence, f.entry_digest) {
            if self.tip.is_none_or(|(latest, _)| sequence > latest) {
                self.tip = Some((sequence, pin));
            }
        }
        self.cases.insert(
            label.to_owned(),
            object([
                ("authority_position", Value::Integer(f.authority_position)),
                ("reason", Value::Text(f.reason)),
                ("request_digest", digest(f.request_digest)),
                ("entry_digest", digest(f.entry_digest)),
                ("effect_digest", digest(f.effect_digest)),
                (
                    "sequence",
                    f.sequence.map(Value::Integer).unwrap_or(Value::Null),
                ),
            ]),
        );
    }
}

fn digest(pin: Option<RawDigest>) -> Value {
    pin.map(|p| text(&hex(p.as_bytes()))).unwrap_or(Value::Null)
}

fn run_case(
    db: &mut LocalAuthority,
    users: &Operators,
    human: &IssuedSession,
    mission: &Mission,
    name: &str,
    bytes: &[u8],
    scenario: Scenario,
) -> Outcome<(Value, (i64, RawDigest))> {
    let reviewed = review(
        db,
        users,
        mission,
        (
            name,
            bytes,
            "The exact local record is ready for human review.",
        ),
        Recommendation::ProceedToReview,
    )?;
    let scope = &mission.scope;
    let producer = &users.producer.secret;
    let proposed = PinnedProposal {
        id: &reviewed.id,
        digest: &reviewed.proposal_pin,
    };
    let action_hash = RawDigest::of(bytes);
    let action = Action {
        proposal: proposed,
        verdict: &reviewed.verdict_pin,
        bytes,
        digest: &action_hash,
    };
    let mut steps = Report {
        cases: BTreeMap::new(),
        tip: None,
    };
    let requested = db.approval(
        producer,
        scope,
        Command::Request {
            action,
            ttl_seconds: 180,
        },
    )?;
    let request = &requested
        .request_digest
        .ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
    steps.record("request", requested);
    let approve = Command::Approve { action, request };
    let consume = Command::Consume { action, request };
    let foreign = ProductScope {
        workspace: Some(WorkspaceId::parse("another-lab")?),
        ..scope.clone()
    };
    if scenario == Scenario::Write {
        steps.record("self_approval", db.approval(producer, scope, approve)?);
        steps.record(
            "premature_consumption",
            db.approval(producer, scope, consume)?,
        );
        let substitute = b"Write a different synthetic record.";
        let substitute_pin = RawDigest::of(substitute);
        steps.record(
            "substituted_action",
            db.approval(
                &human.secret,
                scope,
                Command::Approve {
                    action: Action {
                        bytes: substitute,
                        digest: &substitute_pin,
                        ..action
                    },
                    request,
                },
            )?,
        );
        steps.record(
            "wrong_workspace",
            db.approval(&human.secret, &foreign, approve)?,
        );
    }
    if scenario == Scenario::Deny {
        steps.record(
            "deny",
            db.approval(&human.secret, scope, Command::Deny { action, request })?,
        );
    } else {
        steps.record("approve", db.approval(&human.secret, scope, approve)?);
    }
    if scenario == Scenario::Revoke {
        steps.record(
            "revoke",
            db.approval(&human.secret, scope, Command::Revoke { action, request })?,
        );
    }
    if scenario == Scenario::Withhold {
        let restricted = db.restrict_evidence(
            producer,
            scope,
            &RestrictionInput {
                mission: &mission.id,
                reference: &mission.reference,
                digest: &mission.evidence_pin,
                restriction: EvidenceRestriction::Withheld,
            },
        )?;
        if restricted.digest.is_none() {
            return Err(fault(FaultCode::MissingPrerequisite));
        }
    }
    let consumption_scope = if scenario == Scenario::WrongWorkspace {
        &foreign
    } else {
        scope
    };
    steps.record(
        "consume",
        db.approval(producer, consumption_scope, consume)?,
    );
    if scenario == Scenario::Write {
        steps.record("retry", db.approval(producer, scope, consume)?);
    }
    let tip = steps
        .tip
        .ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
    Ok((
        object([
            ("proposal_id", text(reviewed.id.as_str())),
            ("proposal_digest", digest(Some(reviewed.proposal_pin))),
            ("verdict_digest", digest(Some(reviewed.verdict_pin))),
            ("action_digest", digest(Some(action_hash))),
            ("cases", Value::Object(steps.cases)),
        ]),
        tip,
    ))
}

pub(super) fn run(args: &[String]) -> Outcome<CliReply> {
    if matches!(args, [flag] if flag == "--help") {
        return success(object([
            ("command", text("approval-demo")),
            ("usage", text("syneqis-cli approval-demo --out NEW_DIRECTORY [--evidence FILE --evidence-sha256 HEX]")),
            ("action", text("APPEND_SYNTHETIC_RECORD")),
            ("description", text("Create a private local demonstration store and exercise scoped approval, one synthetic record append, and independently verified decision history.")),
        ]));
    }
    let data = input(args)?;
    let (mut db, path) = open_new_at(data.directory, POLICY, POLICY_PIN)?;
    let users = Operators::issue(&mut db)?;
    let human = db.issue_session(&OperatorId::parse("human")?, 300)?;
    let observer = db.issue_session(&OperatorId::parse("observer")?, 300)?;
    let traces = (|| {
        let mission = prepare(&mut db, &users, &data.payload, data.pin, data.supplied)?;
        let mut scenarios = BTreeMap::new();
        let mut last = None;
        for (name, bytes, scenario) in [
            (
                "written",
                &b"Append a synthetic review receipt."[..],
                Scenario::Write,
            ),
            (
                "denied",
                &b"Append a synthetic note for the denied case."[..],
                Scenario::Deny,
            ),
            (
                "revoked",
                &b"Append a synthetic note for the revoked case."[..],
                Scenario::Revoke,
            ),
            (
                "wrong_workspace",
                &b"Append a synthetic note restricted to the original workspace."[..],
                Scenario::WrongWorkspace,
            ),
            (
                "withheld",
                &b"Append a synthetic note for the withheld case."[..],
                Scenario::Withhold,
            ),
        ] {
            let (trace, tip) = run_case(&mut db, &users, &human, &mission, name, bytes, scenario)?;
            scenarios.insert(name.to_owned(), trace);
            last = Some(tip);
        }
        Ok((
            mission.scope,
            scenarios,
            last.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?,
        ))
    })();
    drop(db);
    let mut db = LocalAuthority::open(&path)?;
    let output = traces.and_then(|(scope, scenarios, (sequence, ledger_pin))| {
        let check = db.verify_decision_history(&observer.secret, &scope, sequence, &ledger_pin)?;
        let entry = check
            .entry
            .ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        if RawDigest::of(&entry) != ledger_pin {
            return Err(fault(FaultCode::Conflict));
        }
        let wrong = db.verify_decision_history(
            &observer.secret,
            &scope,
            sequence,
            &RawDigest::of(b"wrong ledger tip"),
        )?;
        success(object([
            ("mode", text("LOCAL_APPROVAL_DEMO")),
            ("database", text(DATABASE)),
            ("evidence_digest", digest(Some(data.pin))),
            ("scenarios", Value::Object(scenarios)),
            (
                "history",
                object([
                    (
                        "authority_position",
                        Value::Integer(check.authority_position),
                    ),
                    ("reason", Value::Text(check.reason)),
                    ("sequence", Value::Integer(sequence)),
                    ("tip", digest(Some(ledger_pin))),
                    ("entry", WireV1::parse_strict(&entry, &limits())?),
                    ("wrong_tip_reason", Value::Text(wrong.reason)),
                    (
                        "wrong_tip_position",
                        Value::Integer(wrong.authority_position),
                    ),
                ]),
            ),
        ]))
    });
    users.revoke(&mut db)?;
    db.revoke_session(&human.session_id)?;
    db.revoke_session(&observer.session_id)?;
    output
}

#[cfg(test)]
#[path = "approval_demo_tests.rs"]
mod tests;

/// Populate only synthetic pending requests. The operator session is provisioned
/// separately by the native local authority owner.
pub(super) fn pending(args: &[String]) -> Outcome<CliReply> {
    if args.len() != 2 {
        return Err(fault(FaultCode::BadArguments));
    }
    let data = input(args)?;
    let (mut db, _) = open_new_at(data.directory, POLICY, POLICY_PIN)?;
    let users = Operators::issue(&mut db)?;
    let mission = prepare(&mut db, &users, &data.payload, data.pin, data.supplied)?;
    let scope = &mission.scope;
    let workspace = scope.workspace.as_ref().ok_or_else(|| fault(FaultCode::Scope))?;
    let mut cases = BTreeMap::new();
    for (name, action_bytes) in [
        ("pending-a", &b"Append a synthetic lab note for case A."[..]),
        ("pending-b", &b"Append a synthetic lab note for case B."[..]),
        ("pending-c", &b"Append a synthetic lab note for case C."[..]),
    ] {
        let reviewed = review(
            &mut db,
            &users,
            &mission,
            (name, action_bytes, "The synthetic lab note is ready for independent review."),
            Recommendation::ProceedToReview,
        )?;
        let action_pin = RawDigest::of(action_bytes);
        let request = db.approval(
            &users.producer.secret,
            scope,
            Command::Request {
                action: Action {
                    proposal: PinnedProposal { id: &reviewed.id, digest: &reviewed.proposal_pin },
                    verdict: &reviewed.verdict_pin,
                    bytes: action_bytes,
                    digest: &action_pin,
                },
                ttl_seconds: 900,
            },
        )?;
        if request.reason != "APPROVAL_REQUESTED" {
            return Err(fault(FaultCode::InvalidTransition));
        }
        let filename = format!("{name}.txt");
        let path = data.directory.join(&filename);
        std::fs::write(path, action_bytes).map_err(|_| fault(FaultCode::Io))?;
        cases.insert(name.to_owned(), object([
            ("database", text(DATABASE)),
            ("action", text(&filename)),
            ("scope", object([
                ("source_system", text(scope.source_system.as_str())),
                ("tenant", text(scope.tenant.as_str())),
                ("workspace", text(workspace.as_str())),
            ])),
            ("proposal_id", text(reviewed.id.as_str())),
            ("proposal_sha256", digest(Some(reviewed.proposal_pin))),
            ("verdict_sha256", digest(Some(reviewed.verdict_pin))),
            ("action_sha256", digest(Some(action_pin))),
            ("request_sha256", digest(request.request_digest)),
        ]));
    }
    users.revoke(&mut db)?;
    success(object([
        ("schema", text("syneqis-approval-pending-demo/v1")),
        ("cases", Value::Object(cases)),
    ]))
}
