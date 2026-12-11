//! Recipient review and reliance for the bounded local briefing profile.
use super::{b, checked_publication, fault, hex, inspect, n, pin, storage, t, LocalAuthority,
    ProductScope, Profile, RawDigest, ReadOutcome, ReleasePredecessor, SessionSecret, SqlValue,
    Value, WireV1, Limits, Outcome, FaultCode};
use crate::local::{create_schema, history_schema, number, verify_schema, v10_schema, Schema};
use std::collections::BTreeMap;
use syneqis_wire::ApiC3938B54D1E7;

const TABLES: &[(&str, &str)] = &[
    ("briefing_recipient_events", "CREATE TABLE briefing_recipient_events (position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position), request_digest BLOB NOT NULL REFERENCES release_publications(request_digest), command TEXT NOT NULL CHECK(command IN ('REVIEW','ACTIVATE','WITHDRAW')), actor TEXT NOT NULL, predecessor BLOB REFERENCES briefing_recipient_events(digest), envelope BLOB NOT NULL CHECK(length(envelope) BETWEEN 1 AND 16384), digest BLOB NOT NULL UNIQUE CHECK(length(digest)=32), UNIQUE(request_digest,command), CHECK((command='REVIEW')=(predecessor IS NULL))) STRICT"),
];
const INSERT_GUARD: &str = "CREATE TRIGGER briefing_recipient_authority BEFORE INSERT ON briefing_recipient_events WHEN NOT EXISTS(SELECT 1 FROM authority_evaluations a JOIN authority_sessions s ON a.session_id=s.session_id AND a.actor=s.actor JOIN release_publications p ON p.request_digest=NEW.request_digest JOIN authority_evaluations producer ON producer.position=p.position WHERE a.position=NEW.position AND p.position<a.position AND a.actor=NEW.actor AND a.actor<>producer.actor AND a.reason='GRANTED' AND a.source_system=producer.source_system AND a.tenant=producer.tenant AND a.workspace=producer.workspace AND a.generation=s.generation AND a.generation=(SELECT max(generation) FROM authority_policies) AND s.issued_at<=a.evaluated_at AND a.evaluated_at<s.expires_at AND NOT EXISTS(SELECT 1 FROM authority_revocations r WHERE r.session_id=s.session_id) AND a.permission=CASE NEW.command WHEN 'REVIEW' THEN 'recipient.review.full' WHEN 'ACTIVATE' THEN 'recipient.reliance.activate.full' WHEN 'WITHDRAW' THEN 'recipient.reliance.withdraw.full' END) BEGIN SELECT RAISE(ABORT,'missing exact briefing recipient authority'); END";

pub(in crate::local) fn schema() -> Schema {
    let mut schema = history_schema(TABLES);
    schema.push(("briefing_recipient_authority".into(), INSERT_GUARD.into()));
    schema
}

#[derive(Clone, Copy)]
pub enum Command { Review, Activate, Withdraw }

impl Command {
    fn label(self) -> &'static str { match self {
        Self::Review => "REVIEW", Self::Activate => "ACTIVATE", Self::Withdraw => "WITHDRAW",
    } }
    fn permission(self) -> &'static str { match self {
        Self::Review => "recipient.review.full",
        Self::Activate => "recipient.reliance.activate.full",
        Self::Withdraw => "recipient.reliance.withdraw.full",
    } }
}

/// A recipient must supply both the independently retained publication pins and
/// the exact previous native review or activation digest.
pub struct Input<'a> {
    pub publication: ReleasePredecessor,
    pub report: &'a RawDigest,
    pub audience: &'a str,
    pub predecessor: Option<RawDigest>,
}

#[must_use]
pub struct Finding {
    pub authority_position: i64,
    pub reason: &'static str,
    pub event: Option<(i64, RawDigest)>,
}

fn envelope(scope: &ProductScope, command: Command, input: &Input<'_>, actor: &str, position: i64)
    -> Outcome<Vec<u8>> {
    let value = |text: &str| Value::Text(text.to_owned());
    let digest = |pin: &RawDigest| value(&hex(pin));
    WireV1::canonical_wire(&Value::Object(BTreeMap::from([
        ("schema".into(), value("syneqis-local-briefing-recipient-event/v1")),
        ("command".into(), value(command.label())),
        ("source_system".into(), value(scope.source_system.as_str())),
        ("tenant".into(), value(scope.tenant.as_str())),
        ("workspace".into(), value(scope.workspace.as_ref().ok_or_else(storage)?.as_str())),
        ("audience".into(), value(input.audience)),
        ("actor".into(), value(actor)),
        ("authority_position".into(), Value::Integer(position)),
        ("release_request_sha256".into(), digest(&input.publication.request)),
        ("publication_sha256".into(), digest(&input.publication.publication)),
        ("action_sha256".into(), digest(&input.publication.action)),
        ("report_sha256".into(), digest(input.report)),
        ("projection_sha256".into(), digest(input.report)),
        ("predecessor_sha256".into(), input.predecessor.as_ref().map(digest).unwrap_or(Value::Null)),
    ])), &Limits::hard())
}

impl LocalAuthority {
    /// Record receipt review, a distinct reliance activation, or a terminal
    /// withdrawal for a single already published, exact full-audience briefing.
    pub fn briefing_recipient(&mut self, secret: &SessionSecret, scope: &ProductScope,
        command: Command, input: &Input<'_>) -> Outcome<Finding> {
        self.with_evaluation(secret, scope, command.permission(), |db, authority| {
            let refuse = |reason| Ok(Finding { authority_position: authority.position, reason, event: None });
            if !authority.may_request() { return refuse("AUTHORITY_DENIED"); }
            if input.audience != "review-full" { return refuse("AUDIENCE_WITHHELD"); }
            let Some(released) = checked_publication(db, scope, &input.publication)? else {
                return refuse("PUBLICATION_PIN_MISMATCH");
            };
            let actor = authority.actor.as_deref().ok_or_else(storage)?;
            if actor == released.owner || actor == released.signer { return refuse("RECIPIENT_NOT_INDEPENDENT"); }
            match Profile::from_action(&released.action)? {
                Profile::Briefing(hash) if hash == *input.report => (),
                _ => return refuse("REPORT_PIN_MISMATCH"),
            }
            let data = match inspect::evidence(db, scope, &released.source, input.report)? {
                ReadOutcome::Found { payload, .. } => payload,
                ReadOutcome::Refused(_) => return refuse("REPORT_UNAVAILABLE"),
            };
            let planned = syneqis_release::prepare_briefing(scope, &data)?;
            if planned.action_bytes() != released.action || !matches!(planned.confirm_local(&released.destination), Ok(true)) {
                return refuse("PROJECTION_UNRESOLVED");
            }
            let version = number(db, "PRAGMA user_version")?;
            let rows = match version {
                9 => Vec::new(),
                10 => db.execute("SELECT position,command,actor,predecessor,envelope,digest FROM briefing_recipient_events WHERE request_digest=? ORDER BY position LIMIT 4", &[pin(&input.publication.request)])?,
                _ => return Err(fault(FaultCode::Unsupported)),
            };
            let stages = [Command::Review, Command::Activate, Command::Withdraw];
            let mut last = None;
            let mut replay = None;
            for (index, row) in rows.iter().enumerate() {
                let expected = *stages.get(index).ok_or_else(storage)?;
                let [SqlValue::Integer(position), SqlValue::Text(recorded), SqlValue::Text(owner),
                    predecessor, SqlValue::Blob(body), SqlValue::Blob(raw_digest)] = row.as_slice()
                    else { return Err(storage()); };
                if *position <= released.position || *position >= authority.position || recorded != expected.label()
                    || owner == &released.owner || owner == &released.signer
                    || predecessor != &last.as_ref().map(pin).unwrap_or(SqlValue::Null) {
                    return Err(storage());
                }
                let inspected = Input { publication: input.publication, report: input.report,
                    audience: input.audience, predecessor: last };
                let event_pin = RawDigest::of(body);
                if event_pin.as_bytes().as_slice() != raw_digest || envelope(scope, expected, &inspected, owner, *position)? != *body {
                    return Err(storage());
                }
                if !matches!(db.execute("SELECT 1 FROM authority_evaluations WHERE position=? AND actor=? AND permission=? AND reason='GRANTED' AND source_system=? AND tenant=? AND workspace=?", &[n(*position),t(owner),t(expected.permission()),t(scope.source_system.as_str()),t(scope.tenant.as_str()),t(scope.workspace.as_ref().ok_or_else(storage)?.as_str())])?.as_slice(), [row] if row.as_slice()==[n(1)]) {
                    return Err(storage());
                }
                if recorded == command.label() && owner == actor && last == input.predecessor {
                    replay = Some((*position, event_pin));
                }
                last = Some(event_pin);
            }
            let want_stage = stages.get(rows.len()).map(|stage| stage.label());
            if let Some(event) = replay {
                if matches!(command, Command::Activate) && rows.len() == stages.len() {
                    return refuse("RELIANCE_WITHDRAWN");
                }
                return Ok(Finding { authority_position: authority.position, reason: "EXISTING", event: Some(event) });
            }
            if want_stage != Some(command.label()) || last != input.predecessor {
                return refuse("RECIPIENT_PREDECESSOR_MISMATCH");
            }
            if version == 9 {
                create_schema(db, schema())?;
                db.execute("PRAGMA user_version=10", &[])?;
                verify_schema(db, v10_schema())?;
            }
            let body = envelope(scope, command, input, actor, authority.position)?;
            let event_pin = RawDigest::of(&body);
            db.execute("INSERT INTO briefing_recipient_events VALUES(?,?,?,?,?,?,?)", &[
                n(authority.position),pin(&input.publication.request),t(command.label()),t(actor),
                input.predecessor.as_ref().map(pin).unwrap_or(SqlValue::Null),b(&body),pin(&event_pin),
            ])?;
            Ok(Finding { authority_position: authority.position, reason: "RECORDED",
                event: Some((authority.position, event_pin)) })
        })
    }
}
