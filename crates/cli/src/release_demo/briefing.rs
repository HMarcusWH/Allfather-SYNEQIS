//! End-to-end synthetic N12 briefing publication and recipient reliance.
use super::{approve_case, hex, missing, object, open_new_at, pin, prepare_named, release_result,
    text, CliReply, FaultCode, LocalAuthority, OperatorId, Operators, Outcome, ProductScope, RawDigest,
    Release, SourceSystemId, TenantId, Value, WorkspaceId, DATABASE};
use crate::{adjudication_demo, approval_demo, fault, limits, success};
use syneqis_identity::local::release::briefing::{Command, Finding, Input};
use syneqis_identity::local::SessionSecret;
use syneqis_release::ReleasePredecessor;
use syneqis_wire::{ApiC3938B54D1E7, WireV1};

fn policy() -> Outcome<Vec<u8>> {
    let original = approval_demo::POLICY;
    if RawDigest::of(original) != RawDigest::from_hex(approval_demo::POLICY_PIN)? {
        return Err(fault(FaultCode::Conflict));
    }
    let Value::Object(mut document) = WireV1::parse_strict(original, &limits())? else {
        return Err(fault(FaultCode::Shape));
    };
    for (field, entry) in [
        ("operators", &br#"{"operator_id":"briefing-recipient","tenant_id":"synthetic","status":"ACTIVE"}"#[..]),
        ("roles", &br#"{"role_id":"briefing-recipient","status":"ACTIVE"}"#[..]),
        ("workspace_memberships", &br#"{"membership_id":"briefing-recipient-membership","tenant_id":"synthetic","workspace_id":"council-lab","principal_type":"OPERATOR","principal_id":"briefing-recipient","role_id":"briefing-recipient","status":"ACTIVE","valid_from":"2000-01-01T00:00:00.000Z","valid_until":null}"#[..]),
        ("role_permissions", &br#"{"role_id":"producer","permission_key":"release.publish_local"}"#[..]),
        ("role_permissions", &br#"{"role_id":"briefing-recipient","permission_key":"recipient.review.full"}"#[..]),
        ("role_permissions", &br#"{"role_id":"briefing-recipient","permission_key":"recipient.reliance.activate.full"}"#[..]),
        ("role_permissions", &br#"{"role_id":"briefing-recipient","permission_key":"recipient.reliance.withdraw.full"}"#[..]),
    ] {
        let Some(Value::Array(rows)) = document.get_mut(field) else { return Err(fault(FaultCode::Shape)); };
        rows.push(WireV1::parse_strict(entry, &limits())?);
    }
    WireV1::canonical_wire(&Value::Object(document), &limits())
}

fn event(finding: Finding, expected: &str) -> Outcome<(i64, RawDigest)> {
    if finding.reason != expected { return Err(missing()); }
    finding.event.ok_or_else(missing)
}

fn refused(finding: Finding, expected: &str) -> Outcome<Value> {
    if finding.reason != expected || finding.event.is_some() { return Err(missing()); }
    Ok(text(finding.reason))
}

fn receipt(event: (i64, RawDigest)) -> Value {
    object([("position", Value::Integer(event.0)), ("digest", pin(&event.1))])
}

pub(super) fn run(args: &[String]) -> Outcome<CliReply> {
    let retain = args.first().is_some_and(|flag| flag == "--retain-publication-snapshot");
    let input = adjudication_demo::input(if retain { &args[1..] } else { args })?;
    if !input.supplied { return Err(fault(FaultCode::BadArguments)); }
    let scope = ProductScope {
        source_system: SourceSystemId::parse("demo")?, tenant: TenantId::parse("synthetic")?,
        workspace: Some(WorkspaceId::parse("council-lab")?),
    };
    let plan = syneqis_release::prepare_briefing(&scope, &input.payload)?;
    let policy = policy()?;
    let policy_pin = RawDigest::of(&policy);
    let (mut db, path) = open_new_at(input.directory, &policy, &hex(policy_pin.as_bytes()))?;
    let users = Operators::issue(&mut db)?;
    let human = db.issue_session(&OperatorId::parse("human")?, 300)?;
    let observer = db.issue_session(&OperatorId::parse("observer")?, 300)?;
    let recipient = db.issue_session(&OperatorId::parse("briefing-recipient")?, 300)?;
    let work = (|| -> Outcome<CliReply> {
        let mission = prepare_named(&mut db, &users, &input.payload, input.pin, scope.clone(),
            ("briefing-release", "competition-briefing", "Review the exact synthetic competition briefing."))?;
        let bytes = plan.action_bytes();
        let denied = approve_case(&mut db, &users, &human, &mission, "briefing-denied", bytes, true, &path)?;
        let approved = approve_case(&mut db, &users, &human, &mission, "briefing-approved", bytes, false, &path)?;
        let sequence = approved.consume.sequence.ok_or_else(missing)?;
        let tip = approved.consume.entry_digest.ok_or_else(missing)?;
        let checkpoint = db.verify_decision_history(&observer.secret, &scope, sequence, &tip)?;
        if checkpoint.reason != "VERIFIED" || checkpoint.entry.as_ref().is_none_or(|value| RawDigest::of(value) != tip) {
            return Err(missing());
        }
        let destination = input.directory.join("release");
        let producer = &users.producer.secret;
        let denied_input = denied.release_input(bytes, &mission.reference, &destination);
        let denied_receipt = release_result(&db.release(producer, &scope, Release::Reserve, &denied_input)?, "ACTION_NOT_CONSUMED")?;
        let approved_input = approved.release_input(bytes, &mission.reference, &destination);
        let no_reservation = release_result(&db.release(producer, &scope, Release::Publish, &approved_input)?, "RESERVATION_REQUIRED")?;
        let _reservation = release_result(&db.release(producer, &scope, Release::Reserve, &approved_input)?, "RELEASE_RESERVED")?;
        let mut reopened = LocalAuthority::open(&path)?;
        let done = reopened.release(producer, &scope, Release::Publish, &approved_input)?;
        let publication = done.receipt.ok_or_else(missing)?;
        let _published = release_result(&done, "RELEASE_PUBLISHED")?;
        let retry = reopened.release(producer, &scope, Release::Publish, &approved_input)?;
        if retry.receipt != Some(publication) { return Err(missing()); }
        let _replayed = release_result(&retry, "ALREADY_PUBLISHED")?;

        // Only this fixture owns the fresh directory. Close both sessions before
        // retaining the exact committed database, without rewriting the header.
        let prior = if retain {
            drop(reopened);
            drop(db);
            for sidecar in crate::database_sidecars(&path) {
                if sidecar.try_exists().map_err(|_| fault(FaultCode::Io))? {
                    return Err(fault(FaultCode::InconsistentCut));
                }
            }
            let bytes = crate::read_input(&path, limits().object_bytes)?;
            if bytes.get(60..64) != Some(&9_u32.to_be_bytes()[..]) {
                return Err(fault(FaultCode::Unsupported));
            }
            super::private_file(&input.directory.join("publication-v9.sqlite3"), &bytes)?;
            reopened = LocalAuthority::open(&path)?;
            Some(RawDigest::of(&bytes))
        } else {
            None
        };
        let basis = ReleasePredecessor { request: approved.request, action: approved.action, publication };
        let review = Input { publication: basis, report: &input.pin, audience: "review-full", predecessor: None };
        let secret = &recipient.secret;
        let unauthorized = refused(reopened.briefing_recipient(&SessionSecret::from_bytes([0;32]), &scope, Command::Review, &review)?, "AUTHORITY_DENIED")?;
        let limited = refused(reopened.briefing_recipient(secret, &scope, Command::Review,
            &Input { audience: "review-limited", ..review })?, "AUDIENCE_WITHHELD")?;
        let wrong_publication = refused(reopened.briefing_recipient(secret, &scope, Command::Review,
            &Input { publication: ReleasePredecessor { publication: RawDigest::of(b"different-publication"), ..basis }, ..review })?, "PUBLICATION_PIN_MISMATCH")?;
        let wrong_report = RawDigest::of(b"different-briefing");
        let substituted_report = refused(reopened.briefing_recipient(secret, &scope, Command::Review,
            &Input { report: &wrong_report, ..review })?, "REPORT_PIN_MISMATCH")?;
        let no_review = refused(reopened.briefing_recipient(secret, &scope, Command::Activate, &review)?, "RECIPIENT_PREDECESSOR_MISMATCH")?;
        let reviewed = event(reopened.briefing_recipient(secret, &scope, Command::Review, &review)?, "RECORDED")?;
        drop(reopened);
        let mut reopened = LocalAuthority::open(&path)?;
        let migrated = reopened.verify_decision_history(&observer.secret, &scope, sequence, &tip)?;
        if migrated.reason != "VERIFIED" || migrated.entry != checkpoint.entry { return Err(missing()); }
        if event(reopened.briefing_recipient(secret, &scope, Command::Review, &review)?, "EXISTING")? != reviewed {
            return Err(missing());
        }
        let activation = Input { predecessor: Some(reviewed.1), ..review };
        let active = event(reopened.briefing_recipient(secret, &scope, Command::Activate, &activation)?, "RECORDED")?;
        if event(reopened.briefing_recipient(secret, &scope, Command::Activate, &activation)?, "EXISTING")? != active {
            return Err(missing());
        }
        let withdrawal = Input { predecessor: Some(active.1), ..review };
        let withdrawn = event(reopened.briefing_recipient(secret, &scope, Command::Withdraw, &withdrawal)?, "RECORDED")?;
        let later_activation = refused(reopened.briefing_recipient(secret, &scope, Command::Activate, &activation)?, "RELIANCE_WITHDRAWN")?;
        let mut result = object([
            ("mode", text("LOCAL_BRIEFING_RELEASE_DEMO")), ("database", text(DATABASE)),
            ("source_cut_sha256", pin(&input.pin)), ("action_sha256", pin(&approved.action)),
            ("request_sha256", pin(&approved.request)), ("denied_request_sha256", pin(&denied.request)),
            ("publication_sha256", pin(&publication)),
            ("history", object([("sequence", Value::Integer(sequence)), ("tip", pin(&tip))])),
            ("recipient", object([("review", receipt(reviewed)), ("activation", receipt(active)),
                ("withdrawal", receipt(withdrawn)), ("cut", Value::Integer(active.0))])),
            ("controls", object([("denied_release", denied_receipt), ("no_reservation", no_reservation),
                ("unauthorized", unauthorized), ("limited", limited), ("wrong_publication", wrong_publication),
                ("wrong_report", substituted_report), ("no_review", no_review), ("later_activation", later_activation)])),
        ]);
        if let Some(snapshot) = prior {
            let Value::Object(fields) = &mut result else { return Err(missing()); };
            fields.insert("publication_snapshot_sha256".into(), pin(&snapshot));
        }
        success(result)
    })();
    let mut db = LocalAuthority::open(&path)?;
    users.revoke(&mut db)?;
    for session in [human, observer, recipient] { db.revoke_session(&session.session_id)?; }
    work
}
