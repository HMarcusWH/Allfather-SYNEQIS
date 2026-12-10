//! Prepare an internal outreach draft against an observed native consent cut.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use syneqis_history::{as_text, digest_value, fault, object, text, Capture, Head, Window};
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
}

fn fields<'a>(value: &'a Value, names: &[&str]) -> Outcome<&'a BTreeMap<String, Value>> {
    match value {
        Value::Object(fields) if fields.len() == names.len()
            && names.iter().all(|name| fields.contains_key(*name)) => Ok(fields),
        _ => Err(fault(FaultCode::Shape)),
    }
}

impl Request {
    pub fn parse(raw: &[u8], expected: RawDigest) -> Outcome<Self> {
        if RawDigest::of(raw) != expected {
            return Err(fault(FaultCode::Identity));
        }
        let value = WireV1::parse_strict(raw, &Limits::hard())?;
        let request = fields(&value, &[
            "schema", "scope", "subject", "consent_through", "consent_cut_sha256", "content_sha256",
        ])?;
        if as_text(request, "schema")? != "syneqis-outreach-request/v1" {
            return Err(fault(FaultCode::Unsupported));
        }
        let scope = fields(&request["scope"], &["source_system", "tenant", "workspace"])?;
        let scope = ProductScope {
            source_system: SourceSystemId::parse(as_text(scope, "source_system")?)?,
            tenant: TenantId::parse(as_text(scope, "tenant")?)?,
            workspace: Some(WorkspaceId::parse(as_text(scope, "workspace")?)?),
        };
        let subject = as_text(request, "subject")?;
        Id::try_from_text(subject)?;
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
        let (reason, consent) = match snapshot.head(&self.subject) {
            None => ("CONSENT_MISSING", Value::Null),
            Some(Head::Ambiguous(_)) => ("CONSENT_AMBIGUOUS", Value::Null),
            Some(Head::Ineligible(revision)) => ("CONSENT_WITHDRAWN", revision.provenance()),
            Some(Head::Current(revision, grant)) => {
                let grant = fields(grant, &["schema", "purpose", "expires_at"])?;
                if as_text(grant, "schema")? != "syneqis-local-consent/v1" {
                    return Err(fault(FaultCode::Unsupported));
                }
                let expires_at = Timestamp::try_from_text(as_text(grant, "expires_at")?)?;
                let reason = if as_text(grant, "purpose")? != PURPOSE {
                    "CONSENT_PURPOSE_MISMATCH"
                } else if expires_at.as_str() <= at.as_str() {
                    "CONSENT_EXPIRED"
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
        Ok(object([
            ("schema", text("syneqis-outreach-preparation/v1")),
            ("subject", text(&self.subject)),
            ("request_sha256", digest_value(self.request_pin)),
            ("content_sha256", digest_value(self.content_pin)),
            ("consent_scope_and_cut", snapshot.basis()?),
            ("consent", consent),
            ("reason", text(reason)),
            ("draft", draft),
        ]))
    }
}
