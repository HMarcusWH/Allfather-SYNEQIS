//! Exercise two synthetic, evidence-bound decisions through authenticated product entry points.
use std::collections::BTreeMap;
use std::path::Path;

use syneqis_identity::local::adjudication::{
    Assessment, Command, Finding, PinnedProposal, Recommendation, RecordKind,
};
use syneqis_identity::local::admission::{
    Citation, ConfigurationUse, EvidenceInput, MissionSpec, ProposalInput, ProposalProfile, MAX_EVIDENCE_BYTES,
};
use syneqis_identity::local::inspection::ReadOutcome;
use syneqis_identity::local::registry::ContractProfile;
use syneqis_identity::local::{IssuedSession, LocalAuthority};
use syneqis_kernel::{
    CapabilityContractId, MissionId, NativeRef, OperatorId, ProductScope, ProposalId, RawDigest,
    SourceSystemId, TenantId, ValkyrieId, WorkspaceId,
};
use syneqis_wire::{ApiC3938B54D1E7, CliReply, FaultCode, Outcome, Value, WireV1};

use super::demo_authority::{activate_agent, open_new_at, DATABASE};
use super::{fault, flag_values, hex, limits, read_input, success};

const POLICY: &[u8] = include_bytes!("adjudication_demo_policy.json");
const POLICY_PIN: &str = "7a677bbf62ed2efe36ce450dabd4f569eaae68e961534d7e8d493b049414bbdc";
const SAMPLE: &[u8] = b"Fixture: two samples, one missing calibration.\n";
const SAMPLE_PIN: &str = "452fe435d9786f80b4893c74667c274001898f9fc6636210dadc4b962731c25d";

pub(super) struct Operators {
    pub(super) producer: IssuedSession,
    critic: IssuedSession,
    chair: IssuedSession,
    arbiter: IssuedSession,
}

pub(super) struct Mission {
    pub(super) scope: ProductScope,
    pub(super) id: MissionId,
    author_agent: ValkyrieId,
    author_contract: CapabilityContractId,
    critic_agent: ValkyrieId,
    critic_contract: CapabilityContractId,
    pub(super) reference: NativeRef,
    pub(super) evidence_pin: RawDigest,
}

pub(super) struct DemoInput<'a> {
    pub(super) directory: &'a Path,
    pub(super) payload: Vec<u8>,
    pub(super) pin: RawDigest,
    pub(super) supplied: bool,
}

pub(super) fn input(args: &[String]) -> Outcome<DemoInput<'_>> {
    // Both evidence flags form a pair. Validate and pin the same bytes we attach before
    // claiming an output directory or issuing a local session.
    let flags = match args.len() {
        2 => flag_values(args, &["--out"])?,
        _ => flag_values(args, &["--out", "--evidence", "--evidence-sha256"])?,
    };
    let supplied = flags.contains_key("--evidence");
    let (payload, pin) = if supplied {
        let pin = RawDigest::from_hex(flags["--evidence-sha256"])?;
        let bytes = read_input(Path::new(flags["--evidence"]), MAX_EVIDENCE_BYTES as u64)?;
        if bytes.is_empty() {
            return Err(fault(FaultCode::BadArguments));
        }
        (bytes, pin)
    } else {
        (SAMPLE.to_vec(), RawDigest::from_hex(SAMPLE_PIN)?)
    };
    if RawDigest::of(&payload) != pin {
        return Err(fault(FaultCode::Conflict));
    }
    Ok(DemoInput {
        directory: Path::new(flags["--out"]),
        payload,
        pin,
        supplied,
    })
}

impl Operators {
    pub(super) fn issue(db: &mut LocalAuthority) -> Outcome<Self> {
        let mut issue = |id: &str| db.issue_session(&OperatorId::parse(id)?, 300);
        Ok(Self {
            producer: issue("producer")?,
            critic: issue("critic")?,
            chair: issue("chair")?,
            arbiter: issue("arbiter")?,
        })
    }

    pub(super) fn revoke(&self, db: &mut LocalAuthority) -> Outcome<()> {
        for user in [&self.producer, &self.critic, &self.chair, &self.arbiter] {
            db.revoke_session(&user.session_id)?;
        }
        Ok(())
    }
}

pub(super) fn run(args: &[String]) -> Outcome<CliReply> {
    let DemoInput {
        directory,
        payload,
        pin,
        supplied,
    } = input(args)?;
    let (mut db, path) = open_new_at(directory, POLICY, POLICY_PIN)?;
    let users = Operators::issue(&mut db)?;
    let outcomes = (|| {
        let mission = prepare(&mut db, &users, &payload, pin, supplied)?;
        let (blocked, eligible) = if supplied {
            (
                (
                    "advance-receipt",
                    &b"Advance the supplied math receipt without checking its scope."[..],
                    "A receipt alone does not establish a claim beyond its declared scope.",
                ),
                (
                    "review-receipt",
                    &b"Send the exact math receipt for human review."[..],
                    "Human review can examine the receipt and its declared assumptions.",
                ),
            )
        } else {
            (
                (
                    "release-all",
                    &b"Treat both samples as calibrated."[..],
                    "The cited record identifies a missing calibration.",
                ),
                (
                    "request-calibration",
                    &b"Request human review of the missing calibration."[..],
                    "The proposed review acknowledges the recorded limitation.",
                ),
            )
        };
        let blocked = review(&mut db, &users, &mission, blocked, Recommendation::Block)?;
        let eligible = review(
            &mut db,
            &users,
            &mission,
            eligible,
            Recommendation::ProceedToReview,
        )?;
        Ok((mission.scope, blocked, eligible))
    })();
    drop(db);
    // Reopen the same database and authenticate historical reads using the existing sessions.
    let mut db = LocalAuthority::open(&path)?;
    let output = outcomes.and_then(|(scope, blocked, eligible)| {
        let mut report = BTreeMap::from([
            ("mode".to_owned(), text("LOCAL_ADJUDICATION_DEMO")),
            ("database".to_owned(), text(DATABASE)),
            (
                "blocked".to_owned(),
                recover(&mut db, &users, &scope, blocked)?,
            ),
            (
                "eligible".to_owned(),
                recover(&mut db, &users, &scope, eligible)?,
            ),
        ]);
        if supplied {
            report.insert("evidence_sha256".to_owned(), text(&hex(pin.as_bytes())));
        }
        success(Value::Object(report))
    });
    users.revoke(&mut db)?;
    output
}

pub(super) fn prepare(
    db: &mut LocalAuthority,
    users: &Operators,
    payload: &[u8],
    pin: RawDigest,
    supplied: bool,
) -> Outcome<Mission> {
    let (mission, evidence, objective) = if supplied {
        (
            "math-receipt-review",
            "math-receipt",
            "Review two synthetic proposals citing the supplied receipt",
        )
    } else {
        (
            "calibration-review",
            "calibration-log",
            "Review two synthetic calibration proposals",
        )
    };
    let scope = ProductScope {
        source_system: SourceSystemId::parse("demo")?,
        tenant: TenantId::parse("synthetic")?,
        workspace: Some(WorkspaceId::parse("council-lab")?),
    };
    prepare_named(db, users, payload, pin, scope, (mission, evidence, objective))
}

pub(super) fn prepare_named(
    db: &mut LocalAuthority,
    users: &Operators,
    payload: &[u8],
    pin: RawDigest,
    scope: ProductScope,
    (mission, evidence, objective): (&str, &str, &str),
) -> Outcome<Mission> {
    let fixture = Mission {
        id: MissionId::parse(mission)?,
        author_agent: ValkyrieId::parse("author-agent")?,
        author_contract: CapabilityContractId::parse("author-contract")?,
        critic_agent: ValkyrieId::parse("critic-agent")?,
        critic_contract: CapabilityContractId::parse("critic-contract")?,
        reference: scope.record_ref("EVIDENCE", evidence, "01", &limits())?,
        evidence_pin: pin,
        scope,
    };
    let scope = &fixture.scope;
    let producer = &users.producer.secret;
    activate_agent(
        db,
        producer,
        scope,
        &fixture.author_agent,
        &fixture.author_contract,
        1,
        ContractProfile::ResearchNote,
    )?;
    activate_agent(
        db,
        &users.critic.secret,
        scope,
        &fixture.critic_agent,
        &fixture.critic_contract,
        1,
        ContractProfile::ReplayAssessment,
    )?;
    let spec = MissionSpec {
        id: &fixture.id,
        objective,
        agent: &fixture.author_agent,
        contract: &fixture.author_contract,
        version: 1,
    };
    let evidence = EvidenceInput {
        mission: &fixture.id,
        reference: &fixture.reference,
        payload,
        digest: &fixture.evidence_pin,
    };
    require_digest(db.create_mission(producer, scope, &spec)?.digest)?;
    require_digest(db.activate_mission(producer, scope, &fixture.id)?.digest)?;
    require_digest(db.attach_evidence(producer, scope, &evidence)?.digest)?;
    Ok(fixture)
}

pub(super) struct Reviewed {
    pub(super) id: ProposalId,
    pub(super) proposal_pin: RawDigest,
    council_pin: RawDigest,
    pub(super) verdict_pin: RawDigest,
    cases: Value,
}

pub(super) fn review(
    db: &mut LocalAuthority,
    users: &Operators,
    mission: &Mission,
    note: (&str, &[u8], &str),
    recommendation: Recommendation,
) -> Outcome<Reviewed> {
    review_with_configuration(db, users, mission, note, recommendation, None)
}

pub(super) fn review_with_configuration(
    db: &mut LocalAuthority,
    users: &Operators,
    mission: &Mission,
    (id, content, rationale): (&str, &[u8], &str),
    recommendation: Recommendation,
    usage: Option<ConfigurationUse<'_>>,
) -> Outcome<Reviewed> {
    let id = ProposalId::parse(id)?;
    let scope = &mission.scope;
    let citation = Citation {
        reference: &mission.reference,
        digest: &mission.evidence_pin,
    };
    let input = ProposalInput {
        id: &id,
        mission: &mission.id,
        agent: &mission.author_agent,
        contract: &mission.author_contract,
        version: 1,
        profile: ProposalProfile::ResearchNote,
        content,
        evidence: &[citation],
    };
    let submission = if let Some(usage) = usage {
        db.submit_configured_proposal(&users.producer.secret, scope, &input, usage)?
    } else {
        db.submit_proposal(&users.producer.secret, scope, &input)?
    };
    let proposal_pin = require_digest(submission.digest)?;
    let proposal = PinnedProposal {
        id: &id,
        digest: &proposal_pin,
    };
    let assessment = Assessment {
        proposal,
        reviewer_agent: &mission.critic_agent,
        reviewer_contract: &mission.critic_contract,
        version: 1,
        recommendation,
        evidence: citation,
        rationale,
    };
    let opened = db.adjudicate(&users.chair.secret, scope, Command::Open(proposal))?;
    let denied = db.adjudicate(&users.producer.secret, scope, Command::Assess(assessment))?;
    let assessed = db.adjudicate(&users.critic.secret, scope, Command::Assess(assessment))?;
    let frozen = db.adjudicate(&users.chair.secret, scope, Command::Freeze(proposal))?;
    let council_pin = require_digest(frozen.digest)?;
    let substituted = PinnedProposal {
        id: &id,
        digest: &RawDigest::of(b"substituted pin"),
    };
    let wrong_pin = db.adjudicate(
        &users.arbiter.secret,
        scope,
        Command::Arbitrate {
            proposal: substituted,
            council_digest: Some(&council_pin),
        },
    )?;
    let verdict = db.adjudicate(
        &users.arbiter.secret,
        scope,
        Command::Arbitrate {
            proposal,
            council_digest: Some(&council_pin),
        },
    )?;
    let verdict_pin = require_digest(verdict.digest)?;
    Ok(Reviewed {
        id,
        proposal_pin,
        council_pin,
        verdict_pin,
        cases: object([
            ("opened", finding(opened)),
            ("self_review", finding(denied)),
            ("assessment", finding(assessed)),
            ("frozen", finding(frozen)),
            ("substituted_proposal", finding(wrong_pin)),
            ("verdict", finding(verdict)),
        ]),
    })
}

fn recover(
    db: &mut LocalAuthority,
    users: &Operators,
    scope: &ProductScope,
    reviewed: Reviewed,
) -> Outcome<Value> {
    let proposal = PinnedProposal {
        id: &reviewed.id,
        digest: &reviewed.proposal_pin,
    };
    let mut readback = BTreeMap::new();
    for (name, reader, kind, pin) in [
        (
            "council",
            &users.chair,
            RecordKind::Council,
            &reviewed.council_pin,
        ),
        (
            "verdict",
            &users.arbiter,
            RecordKind::Verdict,
            &reviewed.verdict_pin,
        ),
    ] {
        let inspection = db.inspect_adjudication(&reader.secret, scope, proposal, kind, pin)?;
        let ReadOutcome::Found {
            payload,
            original_position,
            ..
        } = inspection.outcome
        else {
            return Err(fault(FaultCode::MissingPrerequisite));
        };
        if RawDigest::of(&payload) != *pin {
            return Err(fault(FaultCode::Conflict));
        }
        readback.insert(
            name.into(),
            object([
                (
                    "authority_position",
                    Value::Integer(inspection.authority_position),
                ),
                ("original_position", Value::Integer(original_position)),
                ("digest", text(&hex(pin.as_bytes()))),
                ("record", WireV1::parse_strict(&payload, &limits())?),
            ]),
        );
    }
    let replay = db.adjudicate(
        &users.arbiter.secret,
        scope,
        Command::Arbitrate {
            proposal,
            council_digest: Some(&reviewed.council_pin),
        },
    )?;
    if replay.digest != Some(reviewed.verdict_pin) {
        return Err(fault(FaultCode::Conflict));
    }
    Ok(object([
        ("proposal_id", text(reviewed.id.as_str())),
        (
            "proposal_digest",
            text(&hex(reviewed.proposal_pin.as_bytes())),
        ),
        ("cases", reviewed.cases),
        ("readback", Value::Object(readback)),
        ("retry", finding(replay)),
    ]))
}

fn require_digest(pin: Option<RawDigest>) -> Outcome<RawDigest> {
    pin.ok_or_else(|| fault(FaultCode::MissingPrerequisite))
}

fn finding(value: Finding) -> Value {
    object([
        (
            "authority_position",
            Value::Integer(value.authority_position),
        ),
        ("reason", Value::Text(value.reason)),
        (
            "digest",
            value
                .digest
                .map(|pin| text(&hex(pin.as_bytes())))
                .unwrap_or(Value::Null),
        ),
        (
            "verdict",
            value.verdict.map(Value::Text).unwrap_or(Value::Null),
        ),
    ])
}

pub(super) fn text(value: &str) -> Value {
    Value::Text(value.into())
}
pub(super) fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    )
}
