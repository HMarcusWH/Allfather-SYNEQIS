//! Product-owned evidence case history for an admitted P05 intake.
#![forbid(unsafe_code)]

mod history;
mod cases;
pub use cases::{recover_cases, CaseRecoveryRequest, CaseWork};
pub use history::recovery::{recover, RecoveryRequest, RecoveryResult};

use std::path::{Path, PathBuf};

use history::{History, Row};
use syneqis_identity::local::{Evaluation, LocalAuthority, SessionSecret};
use syneqis_kernel::{ProductScope, RawDigest};
use syneqis_recipient::{
    governed_review::{Audience, Basis, Disposition},
    ReleaseVersion,
};
use syneqis_wire::{
    ApiC3938B54D1E7, Fault, FaultCode, FromCheckedWire, Id, Limits, NativeRef, Outcome,
    Receipt, Timestamp, ValidatedText, Value, WireRead, WireV1,
};

fn fault(code: FaultCode) -> Fault {
    Fault { code, locus: None }
}

pub struct Intake<'a> {
    pub revision: ReleaseVersion,
    pub receipt: &'a Receipt,
    pub expected_receipt: RawDigest,
    pub expires_at: &'a Timestamp,
}

pub enum Action<'a> {
    Register(Intake<'a>),
    Supersede(Intake<'a>),
    Challenge,
    Review(Disposition),
    Reopen,
    Withdraw,
}

impl Action<'_> {
    fn name(&self) -> &'static str {
        match self {
            Self::Register(_) => "REGISTER",
            Self::Supersede(_) => "SUPERSEDE",
            Self::Challenge => "CHALLENGE",
            Self::Review(_) => "REVIEW",
            Self::Reopen => "REOPEN",
            Self::Withdraw => "WITHDRAW",
        }
    }

    fn permission(&self, audience: Audience) -> &'static str {
        match self {
            Self::Register(_) | Self::Supersede(_) => "evidence.submit",
            Self::Challenge | Self::Reopen | Self::Withdraw => "evidence.annotate",
            Self::Review(_) => review_permission(audience),
        }
    }
}

pub struct Command<'a> {
    pub case_id: &'a str,
    pub command_id: &'a str,
    /// Exact current event position, or absence for the initial registration.
    pub predecessor: Option<i64>,
    pub reason: &'a str,
    pub action: Action<'a>,
}

impl Command<'_> {
    fn pin(&self) -> Outcome<RawDigest> {
        Id::try_from_text(self.case_id)?;
        Id::try_from_text(self.command_id)?;
        if self.reason.trim().is_empty()
            || self.reason.len() > 1024
            || self.predecessor.is_some_and(|position| position <= 0)
        {
            return Err(fault(FaultCode::BadArguments));
        }
        let details = match &self.action {
            Action::Register(intake) | Action::Supersede(intake) => {
                let actual = RawDigest::of(intake.receipt.canonical_wire_bytes());
                if actual != intake.expected_receipt {
                    return Err(fault(FaultCode::Identity));
                }
                Value::Object(
                    [
                        ("version".to_owned(), text(intake.revision.as_str())),
                        ("receipt".to_owned(), text(&hex(actual.as_bytes()))),
                        ("expires_at".to_owned(), text(intake.expires_at.as_str())),
                    ]
                    .into_iter()
                    .collect(),
                )
            }
            Action::Review(disposition) => text(disposition.as_str()),
            _ => Value::Null,
        };
        let value = Value::Object(
            [
                ("schema".to_owned(), text("syneqis-i01-command/v1")),
                ("case".to_owned(), text(self.case_id)),
                ("command".to_owned(), text(self.command_id)),
                (
                    "predecessor".to_owned(),
                    self.predecessor
                        .map(|position| text(&position.to_string()))
                        .unwrap_or(Value::Null),
                ),
                ("action".to_owned(), text(self.action.name())),
                ("reason".to_owned(), text(self.reason)),
                ("details".to_owned(), details),
            ]
            .into_iter()
            .collect(),
        );
        Ok(RawDigest::of(&WireV1::canonical_wire(&value, &Limits::hard())?))
    }
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn hex(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(64);
    for byte in bytes {
        write!(output, "{byte:02x}").expect("writing to a String cannot fail");
    }
    output
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    PendingReview,
    Challenged,
    Reviewed,
    Withdrawn,
}

impl State {
    fn code(self) -> &'static str {
        match self {
            Self::PendingReview => "PENDING_REVIEW",
            Self::Challenged => "CHALLENGED",
            Self::Reviewed => "REVIEWED",
            Self::Withdrawn => "WITHDRAWN",
        }
    }

    fn parse(value: &str) -> Outcome<Self> {
        match value {
            "PENDING_REVIEW" => Ok(Self::PendingReview),
            "CHALLENGED" => Ok(Self::Challenged),
            "REVIEWED" => Ok(Self::Reviewed),
            "WITHDRAWN" => Ok(Self::Withdrawn),
            _ => Err(fault(FaultCode::Storage)),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Evidence {
    pub revision: ReleaseVersion,
    pub subject: Vec<u8>,
    pub intent_id: String,
    pub binding_id: String,
    pub exact_receipt: Vec<u8>,
    pub receipt_digest: RawDigest,
    pub evidence_status: String,
    pub intake_state: String,
    pub expires_at: String,
    pub submitter: String,
}

#[derive(Debug)]
pub struct Event {
    pub position: i64,
    pub predecessor: Option<i64>,
    pub command_id: String,
    pub action: String,
    pub reason: String,
    pub actor: String,
    pub evaluated_at: String,
    pub authority_position: i64,
    pub audience_authority_position: i64,
    pub policy_generation: i64,
    pub policy_digest: RawDigest,
    pub evidence: Evidence,
    pub state: State,
    pub disposition: Option<Disposition>,
}

impl Event {
    /// Freshness at the requested instant is independent of the stored review.
    pub fn expired_at(&self, at: &Timestamp) -> bool {
        self.evidence.expires_at.as_str() <= at.as_str()
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct WriteResult {
    pub position: i64,
    pub replay: bool,
}

pub struct CaseView {
    pub head: Event,
    pub evaluated_at: Timestamp,
    pub expired: bool,
}

pub struct Discovery {
    pub evaluated_at: Timestamp,
    pub heads: Vec<(String, Event)>,
    pub after: Option<String>,
}

fn review_permission(audience: Audience) -> &'static str {
    match audience {
        Audience::Full => "recipient.review.full",
        Audience::Limited => "recipient.review.limited",
    }
}

struct AuthorityCut {
    audience: Evaluation,
    operation: Option<Evaluation>,
}

impl AuthorityCut {
    fn action(&self) -> &Evaluation {
        self.operation.as_ref().unwrap_or(&self.audience)
    }
}

/// A short-lived, read-only view over a single authorized history cut.
/// Both the audience and the scope are fixed before any case can be read.
pub struct SettledHistory<'a> {
    history: &'a mut History,
    authority: AuthorityCut,
    key: Vec<u8>,
    audience: Audience,
    evaluated_at: Timestamp,
}

impl SettledHistory<'_> {
    /// The authorized read and audience evaluations, in that order.
    pub fn authority(&self) -> (&Evaluation, &Evaluation) {
        (self.authority.action(), &self.authority.audience)
    }

    pub fn evaluated_at(&self) -> &Timestamp {
        &self.evaluated_at
    }

    pub fn head(&mut self, case: &str) -> Outcome<Option<Event>> {
        Id::try_from_text(case)?;
        self.history.head(&self.key, self.audience, case)
    }

    pub fn page(&mut self, case: &str, after: i64, limit: u32) -> Outcome<Vec<Event>> {
        Id::try_from_text(case)?;
        if after < 0 || !(1..=64).contains(&limit) {
            return Err(fault(FaultCode::BadArguments));
        }
        self.history.page(&self.key, self.audience, case, after, limit)
    }
}

/// All paths are selected by the trusted local product host. Requesters only
/// supply a scope, an audience, a command and their N03 session credential.
pub struct Governance {
    authority: LocalAuthority,
    history: History,
    inbox: PathBuf,
}

impl Governance {
    pub fn open(history: &Path, authority: &Path, inbox: &Path) -> Outcome<Self> {
        let authority_path = history::owned_input(authority)?;
        let inbox_path = history::owned_input(inbox)?;
        if authority_path == inbox_path {
            return Err(fault(FaultCode::InvalidPath));
        }
        let authority = LocalAuthority::open(&authority_path)?;
        syneqis_recipient::governed_review::check_inbox(&inbox_path)?;
        let history = History::open(history, &authority_path, &inbox_path)?;
        Ok(Self {
            authority,
            history,
            inbox: inbox_path,
        })
    }

    pub fn apply(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        audience: Audience,
        command: &Command<'_>,
    ) -> Outcome<WriteResult> {
        let pin = command.pin()?;
        let scope_key = scope_key(scope)?;
        let authority = &mut self.authority;
        let inbox = &self.inbox;
        self.history.write(|history| {
            let cut = evaluate(authority, secret, scope, audience, command.action.permission(audience))?;
            let auth = cut.action();
            let actor = auth.actor.as_deref().ok_or_else(|| fault(FaultCode::Identity))?;
            if let Some((position, stored_actor, stored_pin)) =
                history.command(&scope_key, audience, command.command_id)?
            {
                if stored_actor == actor && stored_pin == pin {
                    return Ok(WriteResult { position, replay: true });
                }
                return Err(fault(FaultCode::Conflict));
            }

            let prior = history.head(&scope_key, audience, command.case_id)?;
            if prior.as_ref().map(|event| event.position) != command.predecessor {
                return Err(fault(FaultCode::Conflict));
            }
            let (evidence, state, disposition) =
                transition(inbox, scope, audience, command, prior, actor, &auth.evaluated_at)?;
            let position = history.append(Row {
                scope_key: &scope_key,
                audience,
                command,
                pin,
                actor,
                auth,
                audience_authority_position: cut.audience.position,
                evidence,
                state,
                disposition,
            })?;
            Ok(WriteResult { position, replay: false })
        })
    }

    /// Reserve I01 in the same order used by apply, then evaluate N03.
    /// A concurrent writer with an earlier timestamp must finish before
    /// the first read. Later writers cannot backdate a row into this cut.
    /// Reads under this callback never append evidence events.
    pub fn with_history_cut<T>(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        audience: Audience,
        project: impl FnOnce(SettledHistory<'_>) -> Outcome<T>,
    ) -> Outcome<T> {
        let key = scope_key(scope)?;
        let authority = &mut self.authority;
        self.history.write(|history| {
            let cut = evaluate(authority, secret, scope, audience, "evidence.read")?;
            let evaluated_at = Timestamp::try_from_text(&cut.action().evaluated_at)?;
            project(SettledHistory { history, authority: cut, key, audience, evaluated_at })
        })
    }

    pub fn inspect(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        audience: Audience,
        case_id: &str,
    ) -> Outcome<Option<CaseView>> {
        Id::try_from_text(case_id)?;
        let scope_key = scope_key(scope)?;
        let cut = evaluate(&mut self.authority, secret, scope, audience, "evidence.read")?;
        let evaluated_at = Timestamp::try_from_text(&cut.action().evaluated_at)?;
        Ok(self.history.head(&scope_key, audience, case_id)?.map(|head| CaseView {
            expired: head.expired_at(&evaluated_at),
            head,
            evaluated_at,
        }))
    }

    /// Discover a bounded page of case heads with the same scope and audience
    /// authority as a direct read. The caller must open a case to retrieve its receipt.
    pub fn discover(
        &mut self, secret: &SessionSecret, scope: &ProductScope, audience: Audience,
        after: Option<&str>, limit: u32,
    ) -> Outcome<Discovery> {
        if !(1..=8).contains(&limit) { return Err(fault(FaultCode::BadArguments)); }
        if let Some(after) = after { Id::try_from_text(after)?; }
        let key = scope_key(scope)?;
        let cut = evaluate(&mut self.authority, secret, scope, audience, "evidence.read")?;
        let evaluated_at = Timestamp::try_from_text(&cut.action().evaluated_at)?;
        let mut heads = self.history.heads(&key, audience, after.unwrap_or(""), limit + 1)?;
        let after = if heads.len() > limit as usize {
            heads.pop();
            heads.last().map(|(id, _)| id.clone())
        } else { None };
        Ok(Discovery { evaluated_at, heads, after })
    }

    /// The caller can continue after the last returned position.
    pub fn history(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        audience: Audience,
        case_id: &str,
        after: i64,
        limit: u32,
    ) -> Outcome<Vec<Event>> {
        Id::try_from_text(case_id)?;
        if after < 0 || !(1..=64).contains(&limit) {
            return Err(fault(FaultCode::BadArguments));
        }
        let scope_key = scope_key(scope)?;
        evaluate(&mut self.authority, secret, scope, audience, "evidence.read")?;
        self.history.page(&scope_key, audience, case_id, after, limit)
    }
}

fn evaluate(
    authority: &mut LocalAuthority,
    secret: &SessionSecret,
    scope: &ProductScope,
    audience: Audience,
    operation: &str,
) -> Outcome<AuthorityCut> {
    let permission = review_permission(audience);
    let allowed = authority.evaluate(secret, scope, permission)?;
    if !allowed.may_request() || allowed.scope != *scope || allowed.permission != permission {
        return Err(fault(FaultCode::Scope));
    }
    let operation = if operation == permission {
        None
    } else {
        let action = authority.evaluate(secret, scope, operation)?;
        if !action.may_request()
            || action.scope != *scope
            || action.permission != operation
            || action.actor != allowed.actor
            || action.generation != allowed.generation
            || action.policy_digest != allowed.policy_digest
        {
            return Err(fault(FaultCode::Scope));
        }
        Some(action)
    };
    Ok(AuthorityCut { audience: allowed, operation })
}

fn scope_key(scope: &ProductScope) -> Outcome<Vec<u8>> {
    Ok(scope.record_ref("REQUEST", "i01-scope", "1", &Limits::hard())?
        .canonical_wire_bytes()
        .to_vec())
}

fn submitted(
    inbox: &Path,
    scope: &ProductScope,
    audience: Audience,
    intake: &Intake<'_>,
    actor: &str,
) -> Outcome<Evidence> {
    let version = intake.revision;
    let basis = Basis::load_for(inbox, audience, version, intake.receipt)?;
    let subject = NativeRef::try_from_wire(version.subject_bytes(), &Limits::hard())?;
    let parsed = WireV1::parse_strict(subject.canonical_wire_bytes(), &Limits::hard())?;
    let Value::Object(fields) = parsed else { return Err(fault(FaultCode::Shape)) };
    let (Some(Value::Text(kind)), Some(Value::Text(id)), Some(Value::Text(revision))) =
        (fields.get("kind"), fields.get("native_id"), fields.get("version"))
    else {
        return Err(fault(FaultCode::Shape));
    };
    if !subject.same_identity(&scope.record_ref(kind, id, revision, &Limits::hard())?) {
        return Err(fault(FaultCode::Scope));
    }
    Ok(Evidence {
        revision: version,
        subject: subject.canonical_wire_bytes().to_vec(),
        intent_id: basis.intent_id().to_owned(),
        binding_id: syneqis_recipient::governed_review::binding_id(version).to_owned(),
        exact_receipt: basis.receipt().canonical_wire_bytes().to_vec(),
        receipt_digest: intake.expected_receipt,
        evidence_status: basis.evidence_status().to_owned(),
        intake_state: basis.intake_state().to_owned(),
        expires_at: intake.expires_at.as_str().to_owned(),
        submitter: actor.to_owned(),
    })
}

fn transition(
    inbox: &Path,
    scope: &ProductScope,
    audience: Audience,
    command: &Command<'_>,
    previous: Option<Event>,
    actor: &str,
    observed_at: &str,
) -> Outcome<(Evidence, State, Option<Disposition>)> {
    let invalid = || fault(FaultCode::InvalidTransition);
    if let Action::Register(intake) = &command.action {
        if previous.is_some() {
            return Err(invalid());
        }
        return Ok((submitted(inbox, scope, audience, intake, actor)?, State::PendingReview, None));
    }
    let prior = previous.ok_or_else(invalid)?;
    let evidence = prior.evidence;
    if let Action::Supersede(intake) = &command.action {
        if actor != evidence.submitter {
            return Err(fault(FaultCode::Scope));
        }
        if evidence.revision != ReleaseVersion::V1 || intake.revision != ReleaseVersion::V2 {
            return Err(invalid());
        }
        return Ok((submitted(inbox, scope, audience, intake, actor)?, State::PendingReview, None));
    }
    if prior.state == State::Withdrawn {
        return Err(invalid());
    }
    let (state, disposition) = match &command.action {
        Action::Challenge if prior.state != State::Challenged => (State::Challenged, None),
        Action::Reopen if prior.state == State::Reviewed => (State::PendingReview, None),
        Action::Withdraw if actor == evidence.submitter => (State::Withdrawn, None),
        Action::Review(review) if matches!(prior.state, State::PendingReview | State::Challenged) => {
            if actor == evidence.submitter {
                return Err(fault(FaultCode::Scope));
            }
            if *review == Disposition::SupportedScoped
                && (evidence.evidence_status != "VALID" || evidence.intake_state != "RECEIVED"
                    || evidence.expires_at.as_str() <= observed_at)
            {
                return Err(fault(FaultCode::MissingPrerequisite));
            }
            (State::Reviewed, Some(*review))
        }
        _ => return Err(invalid()),
    };
    Ok((evidence, state, disposition))
}
