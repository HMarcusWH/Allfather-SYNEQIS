use std::fmt::Write;
use crate::model::{document, fault, hash, id, optional_hash, text, Assessment};
use crate::{Candidate, Content, Pins, SelectionPlan};
use syneqis_kernel::{ProductScope, RawDigest};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{FaultCode, Outcome, Value};

pub const TABLES: &[(&str, &str)] = &[
    (
        "adaptation_candidates",
        "CREATE TABLE adaptation_candidates (
            digest BLOB PRIMARY KEY NOT NULL CHECK(length(digest)=32),
            position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position),
            source_system TEXT NOT NULL, tenant TEXT NOT NULL, workspace TEXT NOT NULL,
            slot TEXT NOT NULL, version TEXT NOT NULL, modality TEXT NOT NULL,
            configuration BLOB NOT NULL CHECK(length(configuration)<=65536),
            prompt BLOB NOT NULL CHECK(length(prompt)<=65536),
            provider BLOB NOT NULL CHECK(length(provider)<=65536),
            contract_schema BLOB NOT NULL CHECK(length(contract_schema)<=65536),
            UNIQUE(source_system,tenant,workspace,slot,version)) STRICT",
    ),
    (
        "adaptation_assessments",
        "CREATE TABLE adaptation_assessments (
            digest BLOB PRIMARY KEY NOT NULL CHECK(length(digest)=32),
            position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position),
            candidate BLOB NOT NULL REFERENCES adaptation_candidates(digest),
            report BLOB NOT NULL CHECK(length(report)<=4096)) STRICT",
    ),
    (
        "adaptation_selections",
        "CREATE TABLE adaptation_selections (
            position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position),
            source_system TEXT NOT NULL, tenant TEXT NOT NULL, workspace TEXT NOT NULL,
            slot TEXT NOT NULL, request BLOB NOT NULL UNIQUE REFERENCES record_requests(request_digest),
            effect_position INTEGER NOT NULL UNIQUE REFERENCES record_effects(position),
            candidate BLOB NOT NULL REFERENCES adaptation_candidates(digest),
            assessment BLOB NOT NULL REFERENCES adaptation_assessments(digest),
            predecessor BLOB UNIQUE REFERENCES adaptation_selections(digest),
            restores BLOB REFERENCES adaptation_selections(digest),
            action BLOB NOT NULL CHECK(length(action)=32),
            digest BLOB NOT NULL UNIQUE CHECK(length(digest)=32)) STRICT",
    ),
    (
        "adaptation_attempts",
        "CREATE TABLE adaptation_attempts (
            position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position),
            command TEXT NOT NULL CHECK(command IN ('STAGE','ASSESS','APPLY','RESOLVE')),
            reason TEXT NOT NULL, digest BLOB CHECK(digest IS NULL OR length(digest)=32)) STRICT",
    ),
];

#[derive(Debug)]
#[must_use]
pub struct Finding {
    pub authority_position: i64,
    pub reason: String,
    pub digest: Option<RawDigest>,
}

#[derive(Clone, Debug)]
pub struct Selection {
    pub position: i64,
    pub digest: RawDigest,
    pub predecessor: Option<RawDigest>,
    pub restores: Option<RawDigest>,
    pub candidate: RawDigest,
    pub assessment: RawDigest,
    pub request: RawDigest,
    pub effect_position: i64,
}

#[derive(Debug)]
#[must_use]
pub struct Resolution {
    pub finding: Finding,
    pub selected: Option<SelectedConfiguration>,
}

#[derive(Debug)]
pub struct SelectedConfiguration {
    pub selection: Selection,
    pub version: String,
    pub modality: String,
    pub pins: Pins,
    pub configuration: Vec<u8>,
    pub prompt: Vec<u8>,
    pub provider: Vec<u8>,
    pub schema: Vec<u8>,
}

/// Evidence rechecked by the N06 and N03 owners during the same writer
/// transaction. An origin is an input to the owner-side store, not a credential.
pub struct ApprovalOrigin {
    pub request: RawDigest,
    pub action: RawDigest,
    pub effect_position: i64,
}

fn storage() -> syneqis_wire::Fault {
    fault(FaultCode::Storage)
}

fn t(value: &str) -> SqlValue {
    SqlValue::Text(value.to_owned())
}

fn n(value: i64) -> SqlValue {
    SqlValue::Integer(value)
}

fn b(value: &[u8]) -> SqlValue {
    SqlValue::Blob(value.to_vec())
}

fn pin(value: RawDigest) -> SqlValue {
    b(value.as_bytes())
}

fn opt_pin(value: Option<RawDigest>) -> SqlValue {
    value.map(pin).unwrap_or(SqlValue::Null)
}

fn scope_columns(scope: &ProductScope) -> Outcome<[SqlValue; 3]> {
    let workspace = scope.workspace.as_ref().ok_or_else(|| fault(FaultCode::Scope))?;
    Ok([
        t(scope.source_system.as_str()),
        t(scope.tenant.as_str()),
        t(workspace.as_str()),
    ])
}

fn digest(value: &SqlValue) -> Outcome<RawDigest> {
    let SqlValue::Blob(bytes) = value else { return Err(storage()); };
    if bytes.len() != 32 { return Err(storage()); }
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        write!(&mut hex, "{byte:02x}").expect("writing to a String");
    }
    RawDigest::from_hex(&hex).map_err(|_| storage())
}

fn opt_digest(value: &SqlValue) -> Outcome<Option<RawDigest>> {
    match value {
        SqlValue::Null => Ok(None),
        value => digest(value).map(Some),
    }
}

fn record(
    db: &mut SqliteSession,
    position: i64,
    command: &str,
    reason: &str,
    digest: Option<RawDigest>,
) -> Outcome<Finding> {
    db.execute(
        "INSERT INTO adaptation_attempts(position,command,reason,digest) VALUES(?,?,?,?)",
        &[n(position), t(command), t(reason), opt_pin(digest)],
    )?;
    Ok(Finding {
        authority_position: position,
        reason: reason.into(),
        digest,
    })
}

pub fn record_denial(
    db: &mut SqliteSession,
    position: i64,
    command: &str,
    reason: &str,
) -> Outcome<Finding> {
    record(db, position, command, reason, None)
}

struct StoredCandidate {
    position: i64,
    version: String,
    modality: String,
    configuration: Vec<u8>,
    prompt: Vec<u8>,
    provider: Vec<u8>,
    schema: Vec<u8>,
}

impl StoredCandidate {
    fn content(&self) -> Content<'_> {
        Content {
            configuration: &self.configuration,
            prompt: &self.prompt,
            provider: &self.provider,
            schema: &self.schema,
        }
    }
}

fn load_candidate(
    db: &mut SqliteSession,
    scope: &ProductScope,
    slot: &str,
    expected: RawDigest,
) -> Outcome<Option<StoredCandidate>> {
    let [source, tenant, workspace] = scope_columns(scope)?;
    let rows = db.execute(
        "SELECT position,version,modality,configuration,prompt,provider,contract_schema
         FROM adaptation_candidates WHERE source_system=? AND tenant=? AND workspace=? AND slot=? AND digest=?",
        &[source, tenant, workspace, t(slot), pin(expected)],
    )?;
    let Some(row) = rows.into_iter().next() else { return Ok(None); };
    let [SqlValue::Integer(position), SqlValue::Text(version), SqlValue::Text(modality), SqlValue::Blob(configuration),
         SqlValue::Blob(prompt), SqlValue::Blob(provider), SqlValue::Blob(schema)] =
        <[SqlValue; 7]>::try_from(row).map_err(|_| storage())?
    else { return Err(storage()); };
    let stored = StoredCandidate { position, version, modality, configuration, prompt, provider, schema };
    let content = stored.content();
    let candidate = Candidate {
        slot,
        version: &stored.version,
        modality: &stored.modality,
        content,
        expected: content.pins(),
    };
    if candidate.commitment(scope).map_err(|_| storage())? != expected {
        return Err(storage());
    }
    Ok(Some(stored))
}

pub fn stage(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    candidate: &Candidate<'_>,
) -> Outcome<Finding> {
    let commitment = candidate.commitment(scope)?;
    let [source, tenant, workspace] = scope_columns(scope)?;
    let existing = db.execute(
        "SELECT digest FROM adaptation_candidates WHERE source_system=? AND tenant=? AND workspace=? AND slot=? AND version=?",
        &[source.clone(), tenant.clone(), workspace.clone(), t(candidate.slot), t(candidate.version)],
    )?;
    if let Some(row) = existing.first() {
        let [old] = row.as_slice() else { return Err(storage()); };
        if digest(old)? != commitment {
            return record_denial(db, position, "STAGE", "VERSION_CONFLICT");
        }
        load_candidate(db, scope, candidate.slot, commitment)?.ok_or_else(storage)?;
        return record(db, position, "STAGE", "ALREADY_STAGED", Some(commitment));
    }
    let content = candidate.content;
    db.execute(
        "INSERT INTO adaptation_candidates(
         digest,position,source_system,tenant,workspace,slot,version,modality,configuration,prompt,provider,contract_schema)
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            pin(commitment), n(position), source, tenant, workspace,
            t(candidate.slot), t(candidate.version), t(candidate.modality),
            b(content.configuration), b(content.prompt), b(content.provider), b(content.schema),
        ],
    )?;
    record(db, position, "STAGE", "STAGED", Some(commitment))
}

pub fn assess(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    slot: &str,
    bytes: &[u8],
    expected: RawDigest,
) -> Outcome<Finding> {
    id(slot)?;
    let report = Assessment::parse(bytes, expected)?;
    let Some(candidate) = load_candidate(db, scope, slot, report.candidate)? else {
        return record_denial(db, position, "ASSESS", "CANDIDATE_NOT_FOUND");
    };
    let authors = db.execute(
        "SELECT evaluator.actor,author.actor FROM authority_evaluations evaluator
         JOIN authority_evaluations author ON author.position=?2 AND author.reason='GRANTED'
         WHERE evaluator.position=?1 AND evaluator.reason='GRANTED'",
        &[n(position), n(candidate.position)],
    )?;
    let Some([SqlValue::Text(evaluator), SqlValue::Text(author)]) = authors.first().map(Vec::as_slice)
    else { return Err(storage()); };
    if evaluator == author {
        return record_denial(db, position, "ASSESS", "INDEPENDENT_ASSESSOR_REQUIRED");
    }
    let rows = db.execute("SELECT candidate,report FROM adaptation_assessments WHERE digest=?", &[pin(expected)])?;
    match rows.first().map(Vec::as_slice) {
        Some([candidate, SqlValue::Blob(stored)])
            if digest(candidate)? == report.candidate && stored == bytes =>
        {
            return record(db, position, "ASSESS", "ALREADY_ASSESSED", Some(expected));
        }
        Some(_) => return Err(storage()),
        None => (),
    }
    db.execute(
        "INSERT INTO adaptation_assessments(digest,position,candidate,report) VALUES(?,?,?,?)",
        &[pin(expected), n(position), pin(report.candidate), b(bytes)],
    )?;
    let reason = if report.passed { "ASSESSMENT_PASSED" } else { "ASSESSMENT_FAILED" };
    record(db, position, "ASSESS", reason, Some(expected))
}

fn selection_digest(
    scope: &ProductScope,
    slot: &str,
    selection: &Selection,
    action: RawDigest,
) -> Outcome<RawDigest> {
    Ok(RawDigest::of(&document(scope, [
        ("schema", text("syneqis-adaptation-selection/v1")),
        ("slot", text(slot)),
        ("authority_position", Value::Integer(selection.position)),
        ("effect_position", Value::Integer(selection.effect_position)),
        ("candidate_sha256", hash(selection.candidate)),
        ("assessment_sha256", hash(selection.assessment)),
        ("request_sha256", hash(selection.request)),
        ("action_sha256", hash(action)),
        ("predecessor_sha256", optional_hash(selection.predecessor)),
        ("restores_sha256", optional_hash(selection.restores)),
    ])?))
}

fn decode_selection(
    scope: &ProductScope,
    slot: &str,
    row: &[SqlValue],
) -> Outcome<Selection> {
    let [SqlValue::Integer(position), expected, previous, restores, candidate, assessment,
         request, SqlValue::Integer(effect_position), action] = row
    else { return Err(storage()); };
    let selection = Selection {
        position: *position,
        digest: digest(expected)?,
        predecessor: opt_digest(previous)?,
        restores: opt_digest(restores)?,
        candidate: digest(candidate)?,
        assessment: digest(assessment)?,
        request: digest(request)?,
        effect_position: *effect_position,
    };
    let plan = SelectionPlan {
        slot,
        candidate: selection.candidate,
        assessment: selection.assessment,
        expected_current: selection.predecessor,
        restore: selection.restores,
    };
    let action = digest(action)?;
    if *effect_position >= *position
        || selection_digest(scope, slot, &selection, action)? != selection.digest
        || RawDigest::of(&plan.action_bytes(scope)?) != action
    {
        return Err(storage());
    }
    Ok(selection)
}

enum Lookup {
    Current,
    Historical(RawDigest),
    Request(RawDigest),
}

fn find_selection(
    db: &mut SqliteSession,
    scope: &ProductScope,
    slot: &str,
    lookup: Lookup,
) -> Outcome<Option<Selection>> {
    let [source, tenant, workspace] = scope_columns(scope)?;
    let (digest, request) = match lookup {
        Lookup::Current => (None, None),
        Lookup::Historical(pin) => (Some(pin), None),
        Lookup::Request(pin) => (None, Some(pin)),
    };
    let rows = db.execute(
        "SELECT position,digest,predecessor,restores,candidate,assessment,request,effect_position,action
         FROM adaptation_selections
         WHERE source_system=?1 AND tenant=?2 AND workspace=?3 AND slot=?4
         AND (?5 IS NULL OR digest=?5) AND (?6 IS NULL OR request=?6)
         ORDER BY position DESC LIMIT 1",
        &[source, tenant, workspace, t(slot), opt_pin(digest), opt_pin(request)],
    )?;
    rows.first().map(|row| decode_selection(scope, slot, row)).transpose()
}

/// Verify every selected revision in one bounded owner-local cut without
/// emitting content or appending an authority evaluation.
pub fn verify_recovery_history(
    db: &mut SqliteSession,
    scope: &ProductScope,
    slot: &str,
    expected_head: RawDigest,
) -> Outcome<Vec<(Selection, String)>> {
    id(slot)?;
    let [source, tenant, workspace] = scope_columns(scope)?;
    let count = db.execute(
        "SELECT count(*) FROM adaptation_selections WHERE source_system=? AND tenant=? AND workspace=? AND slot=?",
        &[source, tenant, workspace, t(slot)],
    )?;
    let Some([SqlValue::Integer(count)]) = count.first().map(Vec::as_slice) else { return Err(storage()); };
    if !(1..=1_024).contains(count) { return Err(fault(FaultCode::Limit)); }
    let mut current = find_selection(db, scope, slot, Lookup::Current)?.ok_or_else(storage)?;
    if current.digest != expected_head { return Err(fault(FaultCode::Conflict)); }
    let mut newest_first = Vec::new();
    for _ in 0..*count {
        let candidate = load_candidate(db, scope, slot, current.candidate)?.ok_or_else(storage)?;
        let assessments = db.execute(
            "SELECT report FROM adaptation_assessments WHERE digest=? AND candidate=?",
            &[pin(current.assessment), pin(current.candidate)],
        )?;
        let Some([SqlValue::Blob(report)]) = assessments.first().map(Vec::as_slice) else { return Err(storage()); };
        let assessment = Assessment::parse(report, current.assessment)?;
        if !assessment.passed || assessment.candidate != current.candidate { return Err(storage()); }
        let plan = SelectionPlan { slot, candidate: current.candidate, assessment: current.assessment,
                                   expected_current: current.predecessor, restore: current.restores };
        let action = RawDigest::of(&plan.action_bytes(scope)?);
        let effect = db.execute(
            "SELECT 1 FROM record_effects WHERE position=? AND request_digest=? AND payload_digest=?",
            &[n(current.effect_position), pin(current.request), pin(action)],
        )?;
        if effect.is_empty() { return Err(storage()); }
        let previous = current.predecessor;
        let position = current.position;
        newest_first.push((current, candidate.version));
        let Some(previous) = previous else { break; };
        current = find_selection(db, scope, slot, Lookup::Historical(previous))?.ok_or_else(storage)?;
        if current.position >= position { return Err(storage()); }
    }
    if newest_first.len() != *count as usize || newest_first.last().is_none_or(|(row, _)| row.predecessor.is_some()) {
        return Err(storage());
    }
    newest_first.reverse();
    let mut earlier = std::collections::BTreeMap::new();
    for (row, _) in &newest_first {
        if let Some(restore) = row.restores {
            if earlier.get(restore.as_bytes()) != Some(&row.candidate) { return Err(storage()); }
        }
        earlier.insert(*row.digest.as_bytes(), row.candidate);
    }
    Ok(newest_first)
}

pub fn apply(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    plan: &SelectionPlan<'_>,
    origin: ApprovalOrigin,
) -> Outcome<Finding> {
    let deny = |db: &mut SqliteSession, why| record_denial(db, position, "APPLY", why);
    if RawDigest::of(&plan.action_bytes(scope)?) != origin.action || origin.effect_position >= position {
        return deny(db, "ACTION_PIN_MISMATCH");
    }
    if let Some(existing) = find_selection(db, scope, plan.slot, Lookup::Request(origin.request))? {
        if existing.candidate != plan.candidate || existing.assessment != plan.assessment
            || existing.predecessor != plan.expected_current || existing.restores != plan.restore
            || existing.effect_position != origin.effect_position
        {
            return deny(db, "APPROVAL_BINDING_MISMATCH");
        }
        return record(db, position, "APPLY", "ALREADY_APPLIED", Some(existing.digest));
    }
    if load_candidate(db, scope, plan.slot, plan.candidate)?.is_none() {
        return deny(db, "CANDIDATE_NOT_FOUND");
    }
    let rows = db.execute(
        "SELECT report FROM adaptation_assessments WHERE candidate=? AND digest=?",
        &[pin(plan.candidate), pin(plan.assessment)],
    )?;
    let Some([SqlValue::Blob(report)]) = rows.first().map(Vec::as_slice) else {
        return deny(db, "ASSESSMENT_REQUIRED");
    };
    let report = Assessment::parse(report, plan.assessment).map_err(|_| storage())?;
    if report.candidate != plan.candidate { return Err(storage()); }
    if !report.passed { return deny(db, "ASSESSMENT_NOT_PASSING"); }
    let latest = db.execute(
        "SELECT digest FROM adaptation_assessments WHERE candidate=? ORDER BY position DESC LIMIT 1",
        &[pin(plan.candidate)],
    )?;
    let Some([latest]) = latest.first().map(Vec::as_slice) else { return Err(storage()); };
    if digest(latest)? != plan.assessment { return deny(db, "ASSESSMENT_SUPERSEDED"); }
    let current = find_selection(db, scope, plan.slot, Lookup::Current)?;
    if current.as_ref().map(|event| event.digest) != plan.expected_current {
        return deny(db, "STALE_SELECTION");
    }
    if current.as_ref().is_some_and(|event| event.candidate == plan.candidate) {
        return deny(db, "CANDIDATE_ALREADY_SELECTED");
    }
    if let Some(restore) = plan.restore {
        let earlier = find_selection(db, scope, plan.slot, Lookup::Historical(restore))?;
        if !matches!((earlier.as_ref(), current.as_ref()), (Some(earlier), Some(current))
            if earlier.position < current.position && earlier.candidate == plan.candidate
                && earlier.assessment == plan.assessment)
        {
            return deny(db, "ROLLBACK_TARGET_MISMATCH");
        }
    }
    let mut event = Selection {
        position,
        digest: origin.action,
        predecessor: plan.expected_current,
        restores: plan.restore,
        candidate: plan.candidate,
        assessment: plan.assessment,
        request: origin.request,
        effect_position: origin.effect_position,
    };
    event.digest = selection_digest(scope, plan.slot, &event, origin.action)?;
    let [source, tenant, workspace] = scope_columns(scope)?;
    db.execute(
        "INSERT INTO adaptation_selections(position,source_system,tenant,workspace,slot,request,
         effect_position,candidate,assessment,predecessor,restores,action,digest)
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            n(position), source, tenant, workspace, t(plan.slot), pin(event.request),
            n(event.effect_position), pin(event.candidate), pin(event.assessment),
            opt_pin(event.predecessor), opt_pin(event.restores), pin(origin.action), pin(event.digest),
        ],
    )?;
    let reason = if plan.restore.is_some() { "ROLLED_BACK" } else { "ACTIVATED" };
    record(db, position, "APPLY", reason, Some(event.digest))
}

/// Identify the last selection strictly before proposal use in this scope.
/// The caller holds the authority writer transaction. A historical retry
/// rechecks the original cut without treating it as a new selection.
pub fn check_use(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    slot: &str,
    expected: RawDigest,
    pins: Pins,
) -> Outcome<Option<&'static str>> {
    id(slot)?;
    let [source, tenant, workspace] = scope_columns(scope)?;
    let rows = db.execute(
        "SELECT position,digest,predecessor,restores,candidate,assessment,request,effect_position,action
         FROM adaptation_selections
         WHERE source_system=? AND tenant=? AND workspace=? AND slot=? AND position<?
         ORDER BY position DESC LIMIT 1",
        &[source, tenant, workspace, t(slot), n(position)],
    )?;
    let Some(row) = rows.first() else { return Ok(Some("SELECTION_NOT_FOUND")); };
    let selection = decode_selection(scope, slot, row)?;
    if selection.digest != expected { return Ok(Some("STALE_SELECTION")); }
    let candidate = load_candidate(db, scope, slot, selection.candidate)?.ok_or_else(storage)?;
    if candidate.content().pins() != pins { return Ok(Some("CONTENT_PIN_MISMATCH")); }
    let head = find_selection(db, scope, slot, Lookup::Current)?.ok_or_else(storage)?;
    verify_recovery_history(db, scope, slot, head.digest)?;
    Ok(None)
}

pub fn resolve(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    slot: &str,
    historical: Option<RawDigest>,
    expected: Pins,
) -> Outcome<Resolution> {
    let deny = |db: &mut SqliteSession, why| {
        Ok(Resolution { finding: record_denial(db, position, "RESOLVE", why)?, selected: None })
    };
    id(slot)?;
    let lookup = historical.map(Lookup::Historical).unwrap_or(Lookup::Current);
    let Some(selection) = find_selection(db, scope, slot, lookup)? else {
        return deny(db, "SELECTION_NOT_FOUND");
    };
    let candidate = load_candidate(db, scope, slot, selection.candidate)?.ok_or_else(storage)?;
    let pins = candidate.content().pins();
    if pins != expected {
        return deny(db, "CONTENT_PIN_MISMATCH");
    }
    let finding = record(db, position, "RESOLVE", "RESOLVED", Some(selection.digest))?;
    Ok(Resolution {
        finding,
        selected: Some(SelectedConfiguration {
            selection,
            version: candidate.version,
            modality: candidate.modality,
            pins,
            configuration: candidate.configuration,
            prompt: candidate.prompt,
            provider: candidate.provider,
            schema: candidate.schema,
        }),
    })
}
