//! Immutable, scope-bound policies for the local arbiter. Proposing a document
//! and explicitly activating the pinned proposal are separate operations.
use super::{b, model::*, n, t, Verdict};
use std::collections::BTreeSet;
use syneqis_kernel::{ProductScope, RawDigest};
use syneqis_proposals::{ProposalProfile, MAX_CITATIONS};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{ApiC3938B54D1E7, FaultCode, Limits, Outcome, Value, WireV1};

pub const MAX_POLICY_BYTES: usize = 16_384;
pub const MAX_RULES: usize = 32;
const SCHEMA: &str = "syneqis-arbiter-rules/v1";

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct PolicyHead {
    pub revision: i64,
    pub digest: RawDigest,
}
pub(crate) struct Policy {
    pub head: PolicyHead,
    predecessor: Option<RawDigest>,
    rules: Vec<Rule>,
}
struct Rule {
    key: String,
    priority: i64,
    profile: Option<ProposalProfile>,
    minimum: usize,
    outcome: RuleOutcome,
}
enum RuleOutcome {
    Block,
    Hold,
}

impl Policy {
    pub(crate) fn ordinary<'a>(
        &'a self,
        profile: ProposalProfile,
        citations: usize,
    ) -> Option<(Verdict, &'a str)> {
        // Rule rows were validated and sorted on admission. The first applicable
        // failed requirement decides, even when a lower-priority rule also fails.
        let rule = self
            .rules
            .iter()
            .find(|r| r.profile.is_none_or(|p| p == profile) && citations < r.minimum)?;
        Some((
            Verdict {
                label: match rule.outcome {
                    RuleOutcome::Block => "BLOCK",
                    RuleOutcome::Hold => "HOLD",
                },
                next_stage: "NO_PROGRESSION",
                basis: "ARBITER_POLICY_MINIMUM_CITATIONS",
            },
            rule.key.as_str(),
        ))
    }
}

fn default_policy(scope: &ProductScope) -> Outcome<Policy> {
    let workspace = scope
        .workspace
        .as_ref()
        .ok_or_else(|| fault(FaultCode::Scope))?;
    let bytes = encode(Fields::from([
        ("schema".into(), v(SCHEMA)),
        ("source_system".into(), v(scope.source_system.as_str())),
        ("tenant".into(), v(scope.tenant.as_str())),
        ("workspace".into(), v(workspace.as_str())),
        ("revision".into(), Value::Integer(0)),
        ("predecessor_sha256".into(), Value::Null),
        ("rules".into(), Value::Array(vec![])),
    ]))?;
    Ok(Policy {
        head: PolicyHead {
            revision: 0,
            digest: RawDigest::of(&bytes),
        },
        predecessor: None,
        rules: vec![],
    })
}
fn integer(f: &Fields, k: &str) -> Option<i64> {
    match f.get(k) {
        Some(Value::Integer(n)) => Some(*n),
        _ => None,
    }
}
fn text<'a>(f: &'a Fields, k: &str) -> Option<&'a str> {
    match f.get(k) {
        Some(Value::Text(s)) => Some(s),
        _ => None,
    }
}
fn parse(scope: &ProductScope, bytes: &[u8]) -> Result<Policy, &'static str> {
    if bytes.len() > MAX_POLICY_BYTES {
        return Err("POLICY_TOO_LARGE");
    }
    let Ok(Value::Object(f)) = WireV1::parse_strict(bytes, &Limits::hard()) else {
        return Err("POLICY_FORMAT_INVALID");
    };
    if f.len() != 7 || text(&f, "schema") != Some(SCHEMA) {
        return Err("POLICY_FORMAT_INVALID");
    }
    if text(&f, "source_system") != Some(scope.source_system.as_str())
        || text(&f, "tenant") != Some(scope.tenant.as_str())
        || scope
            .workspace
            .as_ref()
            .is_none_or(|w| text(&f, "workspace") != Some(w.as_str()))
    {
        return Err("POLICY_SCOPE_MISMATCH");
    }
    let revision = integer(&f, "revision")
        .filter(|n| *n > 0)
        .ok_or("POLICY_REVISION_INVALID")?;
    let predecessor =
        RawDigest::from_hex(text(&f, "predecessor_sha256").ok_or("POLICY_PREDECESSOR_INVALID")?)
            .map_err(|_| "POLICY_PREDECESSOR_INVALID")?;
    let Some(Value::Array(items)) = f.get("rules") else {
        return Err("POLICY_FORMAT_INVALID");
    };
    if items.len() > MAX_RULES {
        return Err("POLICY_RULE_LIMIT");
    }
    let mut keys = BTreeSet::new();
    let mut rules = Vec::with_capacity(items.len());
    for item in items {
        let Value::Object(row) = item else {
            return Err("UNSUPPORTED_POLICY_RULE");
        };
        if row.len() != 5 {
            return Err("UNSUPPORTED_POLICY_RULE");
        }
        let key = text(row, "key").ok_or("UNSUPPORTED_POLICY_RULE")?;
        if key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
            || !keys.insert(key)
        {
            return Err("POLICY_RULE_KEY_INVALID");
        }
        let priority = integer(row, "priority")
            .filter(|n| (0..=10_000).contains(n))
            .ok_or("UNSUPPORTED_POLICY_RULE")?;
        let minimum = integer(row, "minimum_citations")
            .filter(|n| (1..=(MAX_CITATIONS + 1) as i64).contains(n))
            .ok_or("UNSUPPORTED_POLICY_RULE")? as usize;
        let profile = match text(row, "profile") {
            Some("ANY") => None,
            Some("RESEARCH_NOTE") => Some(ProposalProfile::ResearchNote),
            Some("REPLAY_ASSESSMENT") => Some(ProposalProfile::ReplayAssessment),
            _ => return Err("UNSUPPORTED_POLICY_RULE"),
        };
        let outcome = match text(row, "on_failure") {
            Some("BLOCK") => RuleOutcome::Block,
            Some("HOLD") => RuleOutcome::Hold,
            _ => return Err("UNSUPPORTED_POLICY_OUTCOME"),
        };
        rules.push(Rule {
            key: key.to_owned(),
            priority,
            profile,
            minimum,
            outcome,
        });
    }
    rules.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.key.cmp(&b.key)));
    Ok(Policy {
        head: PolicyHead {
            revision,
            digest: RawDigest::of(bytes),
        },
        predecessor: Some(predecessor),
        rules,
    })
}

pub(crate) fn current(db: &mut SqliteSession, scope: &ProductScope) -> Outcome<Policy> {
    let workspace = scope
        .workspace
        .as_ref()
        .ok_or_else(|| fault(FaultCode::Scope))?;
    let rows=db.execute("SELECT h.revision,h.digest,h.predecessor_digest, CASE WHEN length(p.document)<=?4 THEN p.document END
        FROM adjudication_policy_history h LEFT JOIN adjudication_policy_proposals p ON p.digest=h.digest
        WHERE h.source_system=?1 AND h.tenant=?2 AND h.workspace=?3 ORDER BY h.revision DESC LIMIT 1",
        &[t(scope.source_system.as_str()),t(scope.tenant.as_str()),t(workspace.as_str()),n(MAX_POLICY_BYTES as i64)])?;
    let Some(row) = rows.first() else {
        return default_policy(scope);
    };
    let [SqlValue::Integer(revision), SqlValue::Blob(digest), SqlValue::Blob(predecessor), SqlValue::Blob(bytes)] =
        row.as_slice()
    else {
        return Err(storage());
    };
    let active = parse(scope, bytes).map_err(|_| storage())?;
    if *revision != active.head.revision
        || digest.as_slice() != active.head.digest.as_bytes()
        || !active
            .predecessor
            .is_some_and(|d| d.as_bytes() == predecessor.as_slice())
    {
        return Err(storage());
    }
    Ok(active)
}

pub fn head(db: &mut SqliteSession, scope: &ProductScope) -> Outcome<PolicyHead> {
    Ok(current(db, scope)?.head)
}

fn successor(current: PolicyHead, next: &Policy) -> bool {
    next.predecessor == Some(current.digest)
        && current.revision.checked_add(1) == Some(next.head.revision)
}

#[derive(Debug)]
pub struct PolicyProposal {
    pub authority_position: i64,
    pub reason: String,
    pub digest: Option<RawDigest>,
}
/// The authority host evaluates the donor's policy_change.propose permission
/// and supplies its result under the same transaction as this append.
pub fn propose(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    document: &[u8],
    pin: &RawDigest,
    refusal: Option<&str>,
) -> Outcome<PolicyProposal> {
    if document.len() > MAX_POLICY_BYTES {
        return Err(fault(FaultCode::Limit));
    }
    let actual = RawDigest::of(document);
    let reason = if let Some(reason) = refusal {
        reason
    } else if pin != &actual {
        "POLICY_PIN_MISMATCH"
    } else {
        match parse(scope, document) {
            Err(reason) => reason,
            Ok(next) => {
                let prior = db.execute(
                    "SELECT 1 FROM adjudication_policy_proposals WHERE digest=?",
                    &[b(pin.as_bytes())],
                )?;
                if !prior.is_empty() {
                    "ALREADY_PROPOSED"
                } else if !successor(head(db, scope)?, &next) {
                    "STALE_POLICY_PREDECESSOR"
                } else {
                    db.execute("INSERT INTO adjudication_policy_proposals(digest,position,document) VALUES(?,?,?)",&[b(pin.as_bytes()),n(position),b(document)])?;
                    "POLICY_PROPOSED"
                }
            }
        }
    };
    db.execute("INSERT INTO adjudication_policy_attempts(authority_position,expected_digest,content_digest,reason) VALUES(?,?,?,?)",
        &[n(position),b(pin.as_bytes()),b(actual.as_bytes()),t(reason)])?;
    Ok(PolicyProposal {
        authority_position: position,
        reason: reason.to_owned(),
        digest: matches!(reason, "POLICY_PROPOSED" | "ALREADY_PROPOSED").then_some(actual),
    })
}
/// The separately controlled host activates one exact previously proposed document
/// with a compare-and-swap against its independently selected predecessor.
pub fn activate(
    db: &mut SqliteSession,
    scope: &ProductScope,
    expected: PolicyHead,
    approved: &RawDigest,
) -> Outcome<PolicyHead> {
    let workspace = scope
        .workspace
        .as_ref()
        .ok_or_else(|| fault(FaultCode::Scope))?;
    let active = current(db, scope)?;
    if active.head.digest == *approved && successor(expected, &active) {
        return Ok(active.head);
    }
    if active.head != expected {
        return Err(fault(FaultCode::Conflict));
    }
    let rows=db.execute("SELECT CASE WHEN length(document)<=?2 THEN document END FROM adjudication_policy_proposals WHERE digest=?1",
        &[b(approved.as_bytes()),n(MAX_POLICY_BYTES as i64)])?;
    let Some(row) = rows.first() else {
        return Err(fault(FaultCode::MissingPrerequisite));
    };
    let [SqlValue::Blob(bytes)] = row.as_slice() else {
        return Err(storage());
    };
    if RawDigest::of(bytes) != *approved {
        return Err(storage());
    }
    let next = parse(scope, bytes).map_err(|reason| {
        if reason == "POLICY_SCOPE_MISMATCH" {
            fault(FaultCode::Scope)
        } else {
            storage()
        }
    })?;
    if !successor(expected, &next) {
        return Err(fault(FaultCode::Conflict));
    }
    db.execute("INSERT INTO adjudication_policy_history(source_system,tenant,workspace,revision,digest,predecessor_digest) VALUES(?,?,?,?,?,?)",
        &[t(scope.source_system.as_str()),t(scope.tenant.as_str()),t(workspace.as_str()),n(next.head.revision),b(approved.as_bytes()),b(expected.digest.as_bytes())])?;
    Ok(next.head)
}
