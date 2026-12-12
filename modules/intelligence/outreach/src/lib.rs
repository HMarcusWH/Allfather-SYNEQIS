//! Prepare an internal outreach draft against an observed native consent cut.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use syneqis_history::{as_text, digest_value, fault, object, text, Capture, Head, Revision, Snapshot, Window};
use syneqis_kernel::{ProductScope, RawDigest, SourceSystemId, TenantId, Timestamp, ValidatedText, WorkspaceId};
use syneqis_storage::records::RecordStore;
use syneqis_wire::{ApiC3938B54D1E7, FaultCode, Id, Limits, Outcome, Value, WireV1};

const PURPOSE: &str = "LOCAL_OUTREACH_DRAFT";
const EARLIEST: &str = "1970-01-01T00:00:00.000Z";

pub struct Request {
    scope: ProductScope,
    subject: String,
    through: i64,
    consent_cut: RawDigest,
    content_pin: RawDigest,
    request_pin: RawDigest,
    release: Option<Release>,
}

fn fields<'a>(value: &'a Value, names: &[&str]) -> Outcome<&'a BTreeMap<String, Value>> {
    match value {
        Value::Object(fields) if fields.len() == names.len()
            && names.iter().all(|name| fields.contains_key(*name)) => Ok(fields),
        _ => Err(fault(FaultCode::Shape)),
    }
}

#[derive(PartialEq, Eq)]
struct Release {
    audience: String,
    version: String,
    pin: RawDigest,
    outcome_subject: String,
}

impl Release {
    fn parse(value: &Value) -> Outcome<Self> {
        let fields = fields(value, &["audience", "version", "sha256", "outcome_subject"])?;
        for name in ["audience", "version", "outcome_subject"] {
            Id::try_from_text(as_text(fields, name)?)?;
        }
        Ok(Self {
            audience: as_text(fields, "audience")?.into(),
            version: as_text(fields, "version")?.into(),
            pin: RawDigest::from_hex(as_text(fields, "sha256")?)?,
            outcome_subject: as_text(fields, "outcome_subject")?.into(),
        })
    }

    fn value(&self) -> Value {
        object([
            ("audience", text(&self.audience)),
            ("version", text(&self.version)),
            ("sha256", digest_value(self.pin)),
            ("outcome_subject", text(&self.outcome_subject)),
        ])
    }

    /// Retain the full correction chain. The grant chooses the outcome stream,
    /// so a different subject cannot be used to hide a prior dispute.
    fn outcome(&self, snapshot: &Snapshot, consent: &Revision, subject: &str, content: RawDigest) -> Outcome<Value> {
        let mut history = Vec::new();
        let mut observed = None;
        let Value::Object(basis) = consent.provenance() else { return Err(fault(FaultCode::Shape)); };
        let expected = as_text(&basis, "payload_sha256")?;
        if let Some(revisions) = snapshot.revisions(&self.outcome_subject) {
            for revision in revisions {
                let status = if let Some(event) = revision.historical_value() {
                    let event = fields(event, &["schema", "subject", "release", "content_sha256",
                                                "consent_sha256", "observed_at", "status"])?;
                    if as_text(event, "schema")? != "syneqis-outreach-observation/v1"
                        || as_text(event, "subject")? != subject
                        || as_text(event, "consent_sha256")? != expected
                        || RawDigest::from_hex(as_text(event, "content_sha256")?)? != content
                        || Release::parse(&event["release"])? != *self
                        || revision.position() <= consent.position()
                    {
                        return Err(fault(FaultCode::Conflict));
                    }
                    let at = as_text(event, "observed_at")?;
                    Timestamp::try_from_text(at)?;
                    if at < consent.effective_at() || at > revision.effective_at()
                        || observed.is_some_and(|prior| prior != at)
                    {
                        return Err(fault(FaultCode::InvalidTransition));
                    }
                    observed = Some(at);
                    match as_text(event, "status")? {
                        status @ ("MET" | "NOT_MET" | "DISPUTED") => status,
                        _ => return Err(fault(FaultCode::Shape)),
                    }
                } else {
                    "WITHDRAWN"
                };
                history.push(object([
                    ("revision", revision.provenance()),
                    ("status", text(status)),
                ]));
            }
        }
        let status = match snapshot.head(&self.outcome_subject) {
            None => "UNOBSERVED",
            Some(Head::Ambiguous(_)) => "DISPUTED",
            Some(Head::Ineligible(_)) => "WITHDRAWN",
            Some(Head::Current(_, Value::Object(event))) => as_text(event, "status")?,
            _ => return Err(fault(FaultCode::Shape)),
        };
        Ok(object([
            ("status", text(status)),
            ("observed_at", observed.map_or(Value::Null, text)),
            ("history", Value::Array(history)),
            ("impact", text("ADVISORY_ONLY")),
        ]))
    }
}

impl Request {
    pub fn parse(raw: &[u8], expected: RawDigest) -> Outcome<Self> {
        if RawDigest::of(raw) != expected {
            return Err(fault(FaultCode::Identity));
        }
        let value = WireV1::parse_strict(raw, &Limits::hard())?;
        let Value::Object(document) = &value else { return Err(fault(FaultCode::Shape)); };
        let mut names = vec!["schema", "scope", "subject", "consent_through", "consent_cut_sha256", "content_sha256"];
        match as_text(document, "schema")? {
            "syneqis-outreach-request/v1" => (),
            "syneqis-outreach-request/v2" => names.push("release"),
            _ => return Err(fault(FaultCode::Unsupported)),
        }
        let request = fields(&value, &names)?;
        let release = request.get("release").map(Release::parse).transpose()?;
        let scope = fields(&request["scope"], &["source_system", "tenant", "workspace"])?;
        let scope = ProductScope {
            source_system: SourceSystemId::parse(as_text(scope, "source_system")?)?,
            tenant: TenantId::parse(as_text(scope, "tenant")?)?,
            workspace: Some(WorkspaceId::parse(as_text(scope, "workspace")?)?),
        };
        let subject = as_text(request, "subject")?;
        Id::try_from_text(subject)?;
        if release.as_ref().is_some_and(|r| r.outcome_subject == subject) {
            return Err(fault(FaultCode::Conflict));
        }
        let Value::Integer(through) = request["consent_through"] else {
            return Err(fault(FaultCode::Shape));
        };
        Ok(Self {
            scope,
            subject: subject.to_owned(),
            through,
            consent_cut: RawDigest::from_hex(as_text(request, "consent_cut_sha256")?)?,
            content_pin: RawDigest::from_hex(as_text(request, "content_sha256")?)?,
            request_pin: expected,
            release,
        })
    }

    pub fn scope(&self) -> &ProductScope { &self.scope }

    /// The caller supplies the authenticated operator evaluation time. This
    /// creates a draft for review as of this observed cut and has no send path.
    pub fn prepare(&self, native: &mut RecordStore, content: &[u8], at: &Timestamp) -> Outcome<Value> {
        if RawDigest::of(content) != self.content_pin {
            return Err(fault(FaultCode::Identity));
        }
        let content = WireV1::parse_strict(content, &Limits::hard())?;
        let message = fields(&content, &["schema", "title", "body"])?;
        if as_text(message, "schema")? != "syneqis-outreach-content/v1" {
            return Err(fault(FaultCode::Unsupported));
        }
        let title = as_text(message, "title")?;
        let body = as_text(message, "body")?;
        if title.is_empty() || title.len() > 200 || title.chars().any(char::is_control)
            || body.is_empty() || body.len() > 4096
        {
            return Err(fault(FaultCode::Shape));
        }
        let snapshot = Capture::read(native, self.scope.clone(), self.through)?
            .reconstruct(self.consent_cut, Window::through(EARLIEST, at.as_str())?)?;
        if native.next_after(self.through)?.is_some() {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let mut outcome = Value::Null;
        let (reason, consent) = match snapshot.head(&self.subject) {
            None => ("CONSENT_MISSING", Value::Null),
            Some(Head::Ambiguous(_)) => ("CONSENT_AMBIGUOUS", Value::Null),
            Some(Head::Ineligible(revision)) => ("CONSENT_WITHDRAWN", revision.provenance()),
            Some(Head::Current(revision, grant)) => {
                let mut keys = vec!["schema", "purpose", "expires_at"];
                let schema = if self.release.is_some() {
                    keys.extend(["release", "content_sha256"]);
                    "syneqis-local-consent/v2"
                } else {
                    "syneqis-local-consent/v1"
                };
                let grant = fields(grant, &keys)?;
                if as_text(grant, "schema")? != schema {
                    return Err(fault(FaultCode::Unsupported));
                }
                let expires_at = Timestamp::try_from_text(as_text(grant, "expires_at")?)?;
                let reason = if as_text(grant, "purpose")? != PURPOSE {
                    "CONSENT_PURPOSE_MISMATCH"
                } else if expires_at.as_str() <= at.as_str() {
                    "CONSENT_EXPIRED"
                } else if let Some(release) = &self.release {
                    if Release::parse(&grant["release"])? != *release
                        || RawDigest::from_hex(as_text(grant, "content_sha256")?)? != self.content_pin
                    {
                        "CONSENT_RELEASE_MISMATCH"
                    } else {
                        outcome = release.outcome(&snapshot, revision, &self.subject, self.content_pin)?;
                        "LOCAL_REVIEW_REQUIRED"
                    }
                } else {
                    "LOCAL_REVIEW_REQUIRED"
                };
                (reason, revision.provenance())
            }
        };
        let draft = if reason == "LOCAL_REVIEW_REQUIRED" {
            object([("title", text(title)), ("body", text(body)), ("purpose", text(PURPOSE))])
        } else {
            Value::Null
        };
        let mut response = object([
            ("schema", text("syneqis-outreach-preparation/v1")),
            ("subject", text(&self.subject)),
            ("request_sha256", digest_value(self.request_pin)),
            ("content_sha256", digest_value(self.content_pin)),
            ("consent_scope_and_cut", snapshot.basis()?),
            ("consent", consent),
            ("reason", text(reason)),
            ("draft", draft),
        ]);
        if let (Value::Object(fields), Some(release)) = (&mut response, &self.release) {
            fields.insert("schema".into(), text("syneqis-outreach-preparation/v2"));
            fields.insert("release".into(), release.value());
            fields.insert("outcome".into(), outcome);
        }
        Ok(response)
    }
}
