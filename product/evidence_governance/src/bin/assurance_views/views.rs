use super::*;
use records::Row;

struct Projected {
    status: &'static str,
    details: Value,
}

pub(super) fn project(ctx: &mut ViewContext<'_>) -> Outcome<Value> {
    let catalogue = ctx.catalogue;
    let mut assessed = Vec::new();
    let mut rows = Vec::new();
    let mut in_scope = 0;
    let mut excluded = 0;
    let mut pending = 0;
    let mut waived = 0;
    let mut editions = BTreeSet::new();
    let mut acknowledged = BTreeSet::new();
    for (index, row) in catalogue.rows.iter().enumerate() {
        let current = catalogue.current(index);
        let projection = match row.kind.as_str() {
            "CONTROL" => control(ctx, row)?,
            "POLICY" => policy(ctx, row)?,
            "ASSIGNMENT" => assignment(ctx, row, index, &assessed)?,
            "ACKNOWLEDGMENT" => acknowledgment(ctx, row, index, &assessed, &mut acknowledged)?,
            "ROLE" => role(ctx, row)?,
            "GATE" => gate(ctx, row, index, &assessed)?,
            "ARTIFACT" => artifact(ctx, row)?,
            "ACCESS" => access(ctx, row, index, &assessed)?,
            "HANDOFF" => handoff(ctx, row, index, &assessed)?,
            "COLLECTION" => collection(ctx, row)?,
            "CONNECTOR" => connector(ctx, row, index, &assessed)?,
            "NOTICE" => notice(ctx, row)?,
            "DELIVERY" => delivery(ctx, row, index, &assessed)?,
            _ => return Err(fault(FaultCode::Unsupported)),
        };
        if row.kind == "CONTROL" && current {
            let f = fields_obj(&row.details)?;
            editions.insert(local_id(string(f, "catalogue_edition")?)?);
            match projection.status {
                "APPLICABLE" => in_scope += 1,
                "NOT_APPLICABLE_REVIEWED" => excluded += 1,
                "WAIVER_REVIEWED" => waived += 1,
                _ => pending += 1,
            }
        }
        assessed.push(projection);
    }
    for (index, (row, projection)) in catalogue.rows.iter().zip(assessed).enumerate() {
        let mut details = projection.details;
        if row.kind == "ASSIGNMENT" {
            let Value::Object(ref mut fields) = details else {
                return Err(fault(FaultCode::Shape));
            };
            // Acknowledgment does not change policy assignment or its review state.
            fields.insert("acknowledgment_observed".to_owned(), Value::Bool(acknowledged.contains(&index)));
        }
        rows.push(object([
            ("reference", row.reference()),
            ("author", text(&row.author)),
            ("predecessor", row.previous.map(|prior| catalogue.rows[prior].reference()).unwrap_or(Value::Null)),
            ("current", Value::Bool(catalogue.current(index))),
            ("status", text(projection.status)),
            ("details", details),
        ]));
    }
    let denominator = if editions.len() == 1 && pending == 0 { Value::Integer(in_scope) } else { Value::Null };
    Ok(object([
        ("records", Value::Array(rows)),
        ("applicability", object([
            ("catalogue_editions", Value::Array(editions.into_iter().map(text).collect())),
            ("applicable", Value::Integer(in_scope)),
            ("reviewed_not_applicable", Value::Integer(excluded)),
            ("reviewed_waiver", Value::Integer(waived)),
            ("pending_review", Value::Integer(pending)),
            ("denominator", denominator),
        ])),
    ]))
}

fn reason(f: &Fields, key: &str) -> Outcome<Value> {
    let value = string(f, key)?;
    if value.trim().is_empty() || value.len() > 512 {
        return Err(fault(FaultCode::Limit));
    }
    Ok(text(value))
}

fn window_state(cutoff: &Timestamp, from: &Timestamp, until: &Timestamp) -> &'static str {
    if cutoff.as_str() < from.as_str() {
        "NOT_YET_EFFECTIVE"
    } else if cutoff.as_str() >= until.as_str() {
        "EXPIRED"
    } else {
        "ACTIVE"
    }
}

fn control(ctx: &mut ViewContext<'_>, row: &Row) -> Outcome<Projected> {
    let f = closed(&row.details, &["catalogue_edition", "applicability", "reason",
        "effective_from", "effective_until", "review"])?;
    let edition = local_id(string(f, "catalogue_edition")?)?;
    let applicability = enum_text(f, "applicability", &["APPLICABLE", "NOT_APPLICABLE", "WAIVED"])?;
    let (from, until) = range(f)?;
    let review = ctx.review(get(f, "review")?, &[&row.author])?;
    let window = window_state(ctx.cutoff, &from, &until);
    let status = match (window, applicability, review.status) {
        ("ACTIVE", "APPLICABLE", _) => "APPLICABLE",
        ("ACTIVE", "NOT_APPLICABLE", "REVIEWED_SCOPED") => "NOT_APPLICABLE_REVIEWED",
        ("ACTIVE", "WAIVED", "REVIEWED_SCOPED") => "WAIVER_REVIEWED",
        ("EXPIRED", "WAIVED", _) => "WAIVER_EXPIRED_REVIEW_REQUIRED",
        ("NOT_YET_EFFECTIVE", _, _) => "NOT_YET_EFFECTIVE",
        _ => "REVIEW_REQUIRED",
    };
    Ok(Projected { status, details: object([
        ("catalogue_edition", text(edition)), ("applicability_declared", text(applicability)),
        ("window", text(window)), ("effective_from", text(from.as_str())),
        ("effective_until", text(until.as_str())), ("reason", reason(f, "reason")?),
        ("review", review.provenance),
    ]) })
}

fn policy(ctx: &mut ViewContext<'_>, row: &Row) -> Outcome<Projected> {
    let f = closed(&row.details, &["document_sha256", "effective_from", "effective_until", "renewal_at",
        "written_retention_days", "approval", "observed_retention"])?;
    let document = pin(f, "document_sha256")?;
    let (from, until) = range(f)?;
    let renewal = date(f, "renewal_at")?;
    if renewal.as_str() < from.as_str() || renewal.as_str() > until.as_str() {
        return Err(fault(FaultCode::InconsistentCut));
    }
    let schedule = integer(f, "written_retention_days")?;
    if !(1..=36_500).contains(&schedule) {
        return Err(fault(FaultCode::OutOfRange));
    }
    let review = ctx.review(get(f, "approval")?, &[&row.author])?;
    let implementation = ctx.review(get(f, "observed_retention")?, &[&row.author])?;
    let window = window_state(ctx.cutoff, &from, &until);
    let status = if window != "ACTIVE" {
        window
    } else if review.status != "REVIEWED_SCOPED" {
        "POLICY_REVIEW_REQUIRED"
    } else if renewal.as_str() <= ctx.cutoff.as_str() {
        "RENEWAL_DUE"
    } else {
        "REVIEWED_POLICY"
    };
    Ok(Projected { status, details: object([
        ("document_sha256", text(&hex(document))), ("approval", review.provenance),
        ("effective_from", text(from.as_str())), ("effective_until", text(until.as_str())),
        ("renewal_at", text(renewal.as_str())), ("written_retention_days", Value::Integer(schedule)),
        ("implementation_status", text(implementation.status)),
        ("observed_retention", implementation.provenance),
    ]) })
}

fn recipient(f: &Fields) -> Outcome<(&str, &str)> {
    let kind = enum_text(f, "recipient_kind", &["PERSON", "GROUP"])?;
    let id = local_id(string(f, "recipient_id")?)?;
    Ok((kind, id))
}

fn assignment(ctx: &mut ViewContext<'_>, row: &Row, index: usize, assessed: &[Projected]) -> Outcome<Projected> {
    let f = closed(&row.details, &["policy", "recipient_kind", "recipient_id", "due_at"])?;
    let parent = ctx.catalogue.linked(f, "policy", "POLICY", index)?;
    let (kind, id) = recipient(f)?;
    let due = date(f, "due_at")?;
    let status = if !ctx.catalogue.current(parent) || assessed[parent].status != "REVIEWED_POLICY" {
        "POLICY_REVIEW_REQUIRED"
    } else if due.as_str() <= ctx.cutoff.as_str() {
        "ASSIGNMENT_DUE"
    } else {
        "ASSIGNED"
    };
    Ok(Projected { status, details: object([
        ("policy", ctx.catalogue.rows[parent].reference()), ("recipient_kind", text(kind)),
        ("recipient_id", text(id)), ("due_at", text(due.as_str())),
    ]) })
}

fn acknowledgment(ctx: &mut ViewContext<'_>, row: &Row, index: usize, assessed: &[Projected],
    acknowledged: &mut BTreeSet<usize>) -> Outcome<Projected> {
    let f = closed(&row.details, &["assignment", "recipient_kind", "recipient_id", "acknowledged_at", "review"])?;
    let parent = ctx.catalogue.linked(f, "assignment", "ASSIGNMENT", index)?;
    let (kind, id) = recipient(f)?;
    if (kind, id) != recipient(fields_obj(&ctx.catalogue.rows[parent].details)?)? {
        return Err(fault(FaultCode::Identity));
    }
    let observed = optional_date(f, "acknowledged_at")?;
    if observed.as_ref().is_some_and(|at| at.as_str() >= ctx.cutoff.as_str()) {
        return Err(fault(FaultCode::InconsistentCut));
    }
    let review = ctx.review(get(f, "review")?, &[&row.author])?;
    let status = if !ctx.catalogue.current(parent) || assessed[parent].status == "POLICY_REVIEW_REQUIRED" {
        "SUPERSEDED_ASSIGNMENT"
    } else if observed.is_none() {
        "MISSING_ACKNOWLEDGMENT"
    } else if review.status == "REVIEWED_SCOPED" {
        if ctx.catalogue.current(index) {
            acknowledged.insert(parent);
        }
        "ACKNOWLEDGMENT_OBSERVED"
    } else {
        "ACKNOWLEDGMENT_REVIEW_REQUIRED"
    };
    Ok(Projected { status, details: object([
        ("assignment", ctx.catalogue.rows[parent].reference()), ("recipient_kind", text(kind)),
        ("recipient_id", text(id)), ("acknowledged_at", date_value(&observed)), ("review", review.provenance),
    ]) })
}

fn role(ctx: &mut ViewContext<'_>, row: &Row) -> Outcome<Projected> {
    let f = closed(&row.details, &["entity_id", "person_id", "assignment_role", "effective_from",
        "effective_until", "review"])?;
    let person = actor(string(f, "person_id")?)?;
    let entity = local_id(string(f, "entity_id")?)?;
    let role = enum_text(f, "assignment_role", &["RESPONSIBLE", "ACCOUNTABLE", "CONSULTED", "INFORMED"])?;
    let (from, until) = range(f)?;
    let review = ctx.review(get(f, "review")?, &[person, &row.author])?;
    let window = window_state(ctx.cutoff, &from, &until);
    let status = if window != "ACTIVE" { window } else if review.status == "REVIEWED_SCOPED" {
        "REVIEWED_ROLE_REFERENCE"
    } else {
        "ROLE_REVIEW_REQUIRED"
    };
    Ok(Projected { status, details: object([
        ("entity_id", text(entity)), ("person_id", text(person)),
        ("assignment_role", text(role)), ("effective_from", text(from.as_str())),
        ("effective_until", text(until.as_str())), ("review", review.provenance),
    ]) })
}

fn gate(ctx: &mut ViewContext<'_>, row: &Row, index: usize, assessed: &[Projected]) -> Outcome<Projected> {
    let f = closed(&row.details, &["control", "requirement_edition", "review"])?;
    let parent = ctx.catalogue.linked(f, "control", "CONTROL", index)?;
    let edition = local_id(string(f, "requirement_edition")?)?;
    let review = ctx.review(get(f, "review")?, &[&row.author])?;
    let control = assessed[parent].status;
    let status = if !ctx.catalogue.current(parent) {
        "STALE_REQUIREMENT_SCOPE"
    } else if control == "NOT_APPLICABLE_REVIEWED" {
        "NOT_APPLICABLE_REVIEWED"
    } else if control != "APPLICABLE" {
        "REQUIREMENT_SCOPE_REVIEW_REQUIRED"
    } else {
        match review.status {
            "REVIEWED_SCOPED" => "SCOPED_GATE_EVIDENCE",
            "STALE" | "SUPERSEDED" => "STALE_GATE_EVIDENCE",
            "MISSING" => "MISSING_GATE_EVIDENCE",
            _ => "GATE_REVIEW_REQUIRED",
        }
    };
    Ok(Projected { status, details: object([
        ("control", ctx.catalogue.rows[parent].reference()), ("requirement_edition", text(edition)),
        ("review", review.provenance), ("milestone_disposition", text("OWNER_DECISION_PENDING")),
    ]) })
}

fn artifact(ctx: &mut ViewContext<'_>, row: &Row) -> Outcome<Projected> {
    let f = closed(&row.details, &["bundle_sha256", "audience", "review"])?;
    check_audience(ctx, f)?;
    let artifact = pin(f, "bundle_sha256")?;
    let review = ctx.review(get(f, "review")?, &[&row.author])?;
    if review.bundle.is_some_and(|bundle| bundle != artifact) {
        return Err(fault(FaultCode::Identity));
    }
    let status = if review.status == "REVIEWED_SCOPED" { "REVIEWED_ARTIFACT_REFERENCE" } else { "ARTIFACT_REVIEW_REQUIRED" };
    Ok(Projected { status, details: object([
        ("bundle_sha256", text(&hex(artifact))), ("audience", text(ctx.audience.as_str())),
        ("review", review.provenance),
    ]) })
}

fn check_audience(ctx: &ViewContext<'_>, f: &Fields) -> Outcome<()> {
    if Audience::parse(string(f, "audience")?)? != ctx.audience {
        return Err(fault(FaultCode::Scope));
    }
    Ok(())
}

fn access(ctx: &mut ViewContext<'_>, row: &Row, index: usize, assessed: &[Projected]) -> Outcome<Projected> {
    let f = closed(&row.details, &["artifact", "audience", "recipient_id", "effect", "effective_from",
        "effective_until", "revoked_at", "review"])?;
    check_audience(ctx, f)?;
    let parent = ctx.catalogue.linked(f, "artifact", "ARTIFACT", index)?;
    let recipient = actor(string(f, "recipient_id")?)?;
    let (from, until) = range(f)?;
    let revoked = optional_date(f, "revoked_at")?;
    if revoked.as_ref().is_some_and(|at| at.as_str() < from.as_str()) {
        return Err(fault(FaultCode::InconsistentCut));
    }
    let effect = enum_text(f, "effect", &["ALLOW", "DENY"])?;
    let review = ctx.review(get(f, "review")?, &[recipient, &row.author])?;
    let status = if !ctx.catalogue.current(parent) || assessed[parent].status != "REVIEWED_ARTIFACT_REFERENCE" {
        "ARTIFACT_REVIEW_REQUIRED"
    } else if revoked.as_ref().is_some_and(|at| at.as_str() <= ctx.cutoff.as_str()) {
        "ACCESS_REVOKED"
    } else if !active(ctx.cutoff, &from, &until) {
        window_state(ctx.cutoff, &from, &until)
    } else if review.status != "REVIEWED_SCOPED" {
        "ACCESS_DECISION_REVIEW_REQUIRED"
    } else if effect == "DENY" {
        "ACCESS_DENIAL_REFERENCE"
    } else {
        "ACTIVE_ACCESS_REFERENCE"
    };
    Ok(Projected { status, details: object([
        ("artifact", ctx.catalogue.rows[parent].reference()),
        ("audience", text(ctx.audience.as_str())), ("recipient_id", text(recipient)),
        ("recorded_effect", text(effect)), ("effective_from", text(from.as_str())),
        ("effective_until", text(until.as_str())), ("revoked_at", date_value(&revoked)),
        ("review", review.provenance),
    ]) })
}

fn handoff(ctx: &mut ViewContext<'_>, row: &Row, index: usize, assessed: &[Projected]) -> Outcome<Projected> {
    let f = closed(&row.details, &["access", "artifact", "audience", "recipient_id", "question_id"])?;
    check_audience(ctx, f)?;
    let access = ctx.catalogue.linked(f, "access", "ACCESS", index)?;
    let artifact = ctx.catalogue.linked(f, "artifact", "ARTIFACT", index)?;
    let recipient = actor(string(f, "recipient_id")?)?;
    let decision = fields_obj(&ctx.catalogue.rows[access].details)?;
    if recipient != string(decision, "recipient_id")? || ctx.catalogue.linked(decision, "artifact", "ARTIFACT", access)? != artifact {
        return Err(fault(FaultCode::Identity));
    }
    let question = match get(f, "question_id")? {
        Value::Null => Value::Null,
        value => text(local_id(as_text(value)?)?),
    };
    let status = if ctx.catalogue.current(access) && assessed[access].status == "ACTIVE_ACCESS_REFERENCE" {
        "SCOPED_HANDOFF_REFERENCE"
    } else {
        "HANDOFF_WITHHELD"
    };
    Ok(Projected { status, details: object([
        ("access", ctx.catalogue.rows[access].reference()), ("artifact", ctx.catalogue.rows[artifact].reference()),
        ("recipient_id", text(recipient)), ("question_id", question), ("signoff", text("OWNER_DECISION_PENDING")),
    ]) })
}

fn collection(ctx: &mut ViewContext<'_>, row: &Row) -> Outcome<Projected> {
    let f = closed(&row.details, &["source_id", "due_at", "observation", "observed_at",
        "fresh_until", "source_count", "record_count", "review"])?;
    let source = local_id(string(f, "source_id")?)?;
    let due = date(f, "due_at")?;
    let observation = enum_text(f, "observation", &["DUE", "MISSING", "ATTEMPTED", "SUCCESS", "REFUSED"])?;
    let at = optional_date(f, "observed_at")?;
    let fresh = optional_date(f, "fresh_until")?;
    let counts = match (get(f, "source_count")?, get(f, "record_count")?) {
        (Value::Null, Value::Null) if observation != "SUCCESS" => (Value::Null, Value::Null),
        (Value::Integer(sources), Value::Integer(records)) if observation == "SUCCESS"
            && *sources >= 0 && *records >= 0 => (Value::Integer(*sources), Value::Integer(*records)),
        _ => return Err(fault(FaultCode::Shape)),
    };
    if at.is_some() != matches!(observation, "ATTEMPTED" | "SUCCESS" | "REFUSED")
        || fresh.is_some() != (observation == "SUCCESS")
        || at.as_ref().is_some_and(|time| time.as_str() < due.as_str() || time.as_str() >= ctx.cutoff.as_str())
        || at.as_ref().zip(fresh.as_ref()).is_some_and(|(start, end)| start.as_str() >= end.as_str())
    {
        return Err(fault(FaultCode::InconsistentCut));
    }
    let review = ctx.review(get(f, "review")?, &[&row.author])?;
    let status = match observation {
        "DUE" if due.as_str() > ctx.cutoff.as_str() => "SCHEDULED",
        "DUE" => "DUE_UNOBSERVED",
        "MISSING" => "MISSING",
        "ATTEMPTED" => "ATTEMPTED",
        "REFUSED" => "REFUSED",
        "SUCCESS" if fresh.as_ref().is_some_and(|until| until.as_str() <= ctx.cutoff.as_str()) => "STALE_COLLECTION",
        "SUCCESS" if review.status == "REVIEWED_SCOPED" => "SCOPED_COLLECTION_OBSERVED",
        "SUCCESS" => "COLLECTION_REVIEW_REQUIRED",
        _ => unreachable!(),
    };
    Ok(Projected { status, details: object([
        ("source_id", text(source)), ("due_at", text(due.as_str())), ("declared_observation", text(observation)),
        ("observed_at", date_value(&at)), ("fresh_until", date_value(&fresh)),
        ("source_count", counts.0), ("record_count", counts.1), ("review", review.provenance),
    ]) })
}

fn connector(ctx: &mut ViewContext<'_>, row: &Row, index: usize, assessed: &[Projected]) -> Outcome<Projected> {
    let f = closed(&row.details, &["source_id", "available", "activation", "collection", "controls"])?;
    let source = local_id(string(f, "source_id")?)?;
    let available = boolean(f, "available")?;
    let declared = enum_text(f, "activation", &["UNKNOWN", "INACTIVE", "ACTIVE"])?;
    if !available && declared == "ACTIVE" {
        return Err(fault(FaultCode::InconsistentCut));
    }
    let (collection, observed) = if matches!(get(f, "collection")?, Value::Null) {
        (Value::Null, false)
    } else {
        let parent = ctx.catalogue.linked(f, "collection", "COLLECTION", index)?;
        let candidate = &ctx.catalogue.rows[parent];
        if source != string(fields_obj(&candidate.details)?, "source_id")? {
            return Err(fault(FaultCode::Identity));
        }
        (candidate.reference(), ctx.catalogue.current(parent) && assessed[parent].status == "SCOPED_COLLECTION_OBSERVED")
    };
    let mut seen = BTreeSet::new();
    let mut links = Vec::new();
    for reference in array(get(f, "controls")?, 64)? {
        let control = ctx.catalogue.resolve(reference, "CONTROL")?;
        if control >= index || !seen.insert(control) {
            return Err(fault(FaultCode::InconsistentCut));
        }
        links.push(object([
            ("control", ctx.catalogue.rows[control].reference()),
            ("scope_status", text(assessed[control].status)),
            ("current", Value::Bool(ctx.catalogue.current(control))),
        ]));
    }
    Ok(Projected { status: "COVERAGE_REFERENCES_ONLY", details: object([
        ("available", Value::Bool(available)), ("activation_declared", text(declared)),
        ("collection", collection), ("collection_observed", Value::Bool(observed)),
        ("control_references", Value::Array(links)), ("assessment", text("NOT_ASSESSED")),
    ]) })
}

fn timezone(value: &str) -> Outcome<&str> {
    if value == "UTC" {
        return Ok(value);
    }
    let bytes = value.as_bytes();
    if let [b'+' | b'-', h1 @ b'0'..=b'9', h2 @ b'0'..=b'9', b':', m1 @ b'0'..=b'9', m2 @ b'0'..=b'9'] = bytes {
        let hours = (h1 - b'0') * 10 + h2 - b'0';
        let minutes = (m1 - b'0') * 10 + m2 - b'0';
        if minutes < 60 && (hours < 14 || (hours == 14 && minutes == 0)) {
            return Ok(value);
        }
    }
    Err(fault(FaultCode::Shape))
}

fn notice(ctx: &mut ViewContext<'_>, row: &Row) -> Outcome<Projected> {
    let f = closed(&row.details, &["incident", "rule_edition", "audience", "time_basis", "timezone",
        "aware_at", "proposed_disposition", "review"])?;
    check_audience(ctx, f)?;
    let (incident, reported_by) = ctx.incidents.lineage(get(f, "incident")?, ctx.cutoff)?;
    let edition = local_id(string(f, "rule_edition")?)?;
    let zone = timezone(string(f, "timezone")?)?;
    let basis = enum_text(f, "time_basis", &["DECLARED_AWARENESS", "OWNER_CORRECTION"])?;
    let awareness = optional_date(f, "aware_at")?;
    if awareness.as_ref().is_some_and(|at| at.as_str() > ctx.cutoff.as_str()) {
        return Err(fault(FaultCode::InconsistentCut));
    }
    if basis == "OWNER_CORRECTION" {
        let prior = row.previous.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        let old = fields_obj(&ctx.catalogue.rows[prior].details)?;
        let now_pin = pin(fields_obj(get(f, "incident")?)?, "event_sha256")?;
        let old_pin = pin(fields_obj(get(old, "incident")?)?, "event_sha256")?;
        if now_pin == old_pin
            && awareness.as_ref().map(Timestamp::as_str) == optional_date(old, "aware_at")?.as_ref().map(Timestamp::as_str)
            && zone == string(old, "timezone")?
        {
            return Err(fault(FaultCode::InconsistentCut));
        }
    }
    let review = ctx.review(get(f, "review")?, &[&row.author])?;
    let proposed = enum_text(f, "proposed_disposition", &["NOTIFY", "DO_NOT_NOTIFY", "UNDECIDED"])?;
    let status = if awareness.is_none() {
        "MISSING_AWARENESS_TIME"
    } else if proposed == "UNDECIDED" || review.status != "REVIEWED_SCOPED"
        || matches!(&review.provenance, Value::Object(fields) if string(fields, "actor")? == reported_by) {
        "REPORTABILITY_REVIEW_REQUIRED"
    } else {
        "SCOPED_NOTICE_PREPARED"
    };
    Ok(Projected { status, details: object([
        ("incident", incident), ("rule_edition", text(edition)), ("time_basis", text(basis)),
        ("timezone", text(zone)), ("aware_at", date_value(&awareness)),
        ("reviewed_disposition", if status == "SCOPED_NOTICE_PREPARED" { text(proposed) } else { Value::Null }),
        ("audience", text(ctx.audience.as_str())), ("review", review.provenance),
    ]) })
}

fn delivery(ctx: &mut ViewContext<'_>, row: &Row, index: usize, assessed: &[Projected]) -> Outcome<Projected> {
    let f = closed(&row.details, &["notice", "audience", "receipt_id", "status", "occurred_at", "failure_code", "review"])?;
    check_audience(ctx, f)?;
    let parent = ctx.catalogue.linked(f, "notice", "NOTICE", index)?;
    let receipt_id = local_id(string(f, "receipt_id")?)?;
    let result = enum_text(f, "status", &["ATTEMPTED", "DELIVERED", "FAILED"])?;
    let at = date(f, "occurred_at")?;
    if at.as_str() >= ctx.cutoff.as_str() {
        return Err(fault(FaultCode::InconsistentCut));
    }
    let failure = match get(f, "failure_code")? {
        Value::Null if result != "FAILED" => Value::Null,
        Value::Text(value) if result == "FAILED" => text(local_id(value)?),
        _ => return Err(fault(FaultCode::Shape)),
    };
    let notice = fields_obj(&assessed[parent].details)?;
    let review = ctx.review(get(f, "review")?, &[&row.author])?;
    let status = if !ctx.catalogue.current(parent) || assessed[parent].status != "SCOPED_NOTICE_PREPARED"
        || string(notice, "reviewed_disposition")? != "NOTIFY" {
        "DELIVERY_REFERENCE_WITHHELD"
    } else if review.status == "REVIEWED_SCOPED" {
        "SCOPED_DELIVERY_RECEIPT"
    } else {
        "DELIVERY_REVIEW_REQUIRED"
    };
    Ok(Projected { status, details: object([
        ("notice", ctx.catalogue.rows[parent].reference()), ("receipt_id", text(receipt_id)),
        ("asserted_status", text(result)), ("occurred_at", text(at.as_str())),
        ("failure_code", failure), ("review", review.provenance),
    ]) })
}
