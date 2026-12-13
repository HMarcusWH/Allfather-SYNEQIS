"""Fictional, local recipient observations for IP-027–033, IP-035 and IP-036.

The wire layer validates individual fields and pins the prerequisite records.
Comparisons here use their payloads. No handler looks up a supplier, changes an
assignment, publishes a document, advances a gate or sends a notification.
"""
_START = "2026-01-01T00:00:00.000Z"
_SEEN = "2026-02-01T00:00:00.000Z"
_END = "2099-01-01T00:00:00.000Z"
_EDGE = dict(supplier="alias", supplier_version="version", service="alias", service_version="version")
_EXAMPLE_EDGE = dict(supplier="supplier-a", supplier_version=1, service="service-a", service_version=1)

ROUTES = {
    27: ("personnel", "Training assignment applicability", "intake",
         dict(scope="alias", group="alias", population_sha256="sha256",
              assignment="alias", assignment_version="version",
              candidates="count", subject_state=("ACTIVE", "REMOVED", "UNKNOWN"),
              course="alias", course_version="version", assigned_course_version="version",
              expires_at="time"),
         dict(scope="example-scope", group="group-a", population_sha256="a" * 64,
              assignment="assignment-a", assignment_version=1,
              candidates=1, subject_state="ACTIVE", course="course-a", course_version=1,
              assigned_course_version=1, expires_at=_END)),
    28: ("documents", "Document requirement and reviewed revision", "reviewer",
         dict(policy="alias", policy_version="version", population_sha256="sha256",
              requirement="alias", requirement_version="version",
              artifact="alias", required_version="version", observed_version="count", package_sha256="sha256",
              declaration=("MISSING", "LINKED", "FULFILLED", "SNOOZED"), status_until="time"),
         dict(policy="policy-a", policy_version=1, population_sha256="a" * 64,
              requirement="example-requirement", requirement_version=1,
              artifact="document-a", required_version=1, observed_version=1, package_sha256="d" * 64,
              declaration="FULFILLED", status_until=_END)),
    29: ("suppliers", "Supplier and service dependency", "intake",
         dict(_EDGE, dependency="alias", candidates="count", matched_supplier="alias",
              matched_version="version", edge=("CURRENT", "UNKNOWN", "SUPERSEDED"),
              risk="alias", package_sha256="sha256"),
         dict(_EXAMPLE_EDGE, dependency="dependency-a", candidates=1, matched_supplier="supplier-a",
              matched_version=1, edge="CURRENT", risk="risk-a", package_sha256="d" * 64)),
    30: ("supplier-reviews", "Supplier review and lifecycle evidence", "reviewer",
         dict(_EDGE, risk="alias", risk_treatment=("ACCEPTED", "MITIGATED", "UNKNOWN"),
              lifecycle=("PENDING", "APPROVED", "ACTIVE", "OFFBOARDED"), review_cycle="version",
              completed_cycle="count", due_at="time", contract_present="flag", contract_until="time",
              dpa_present="flag", dpa_until="time", questionnaire_version="version",
              received_questionnaire_version="count", package_sha256="sha256"),
         dict(_EXAMPLE_EDGE, risk="risk-a", risk_treatment="MITIGATED", lifecycle="APPROVED",
              review_cycle=1, completed_cycle=1, due_at=_SEEN, contract_present=True, contract_until=_END,
              dpa_present=True, dpa_until=_END, questionnaire_version=1, received_questionnaire_version=1,
              package_sha256="d" * 64)),
    31: ("supplier-changes", "Fictional supplier observations", "intake",
         dict(_EDGE, source_id="alias", source_version="version", scope="alias", baseline_at="time",
              observed_at="time", baseline_sha256="sha256", current_sha256="sha256",
              confidence=("CONFIRMED", "UNCERTAIN")),
         dict(_EXAMPLE_EDGE, source_id="example-source", source_version=1, scope="example-scope",
              baseline_at=_START, observed_at=_SEEN, baseline_sha256="b" * 64, current_sha256="b" * 64,
              confidence="CONFIRMED")),
    32: ("certification-gates", "Technical gate observation", "reviewer",
         dict(control="alias", requirement="alias", requirement_edition="version",
              scope_sha256="sha256", evidence_inventory_sha256="sha256",
              result=("PASS", "FAIL", "MISSING", "NOT_APPLICABLE"), expires_at="time"),
         dict(control="example-control", requirement="requirement-a", requirement_edition=1,
              scope_sha256="a" * 64, evidence_inventory_sha256="b" * 64, result="PASS", expires_at=_END)),
    33: ("disclosures", "Reviewed artifact and fictional access decision", "reviewer",
         dict(artifact="alias", version="version", bundle_sha256="sha256",
              reviewed_artifact="alias", reviewed_version="version",
              reviewed_sha256="sha256", audience="alias", allowed_audience="alias", effect=("ALLOW", "DENY"),
              effective_from="time", effective_until="time", revoked="flag", withdrawn="flag"),
         dict(artifact="report-a", version=1, bundle_sha256="d" * 64, reviewed_artifact="report-a", reviewed_version=1,
              reviewed_sha256="d" * 64, audience="audience-a", allowed_audience="audience-a", effect="ALLOW",
              effective_from=_START, effective_until=_END, revoked=False, withdrawn=False)),
    35: ("connection-coverage", "Connector and collection coverage", "intake",
         dict(scope="alias", source_id="alias", available="flag", activation=("UNKNOWN", "INACTIVE", "ACTIVE"),
              expected_inventory_sha256="sha256", observed_inventory_sha256="sha256"),
         dict(scope="example-scope", source_id="example-source", available=True, activation="ACTIVE",
              expected_inventory_sha256="a" * 64, observed_inventory_sha256="a" * 64)),
    36: ("notification-receipts", "Supplied notification delivery observation", "intake",
         dict(notice="alias", receipt_id="alias", policy_version="version", audience="alias",
              allowed_audience="alias", status=("ATTEMPTED", "DELIVERED", "FAILED"),
              failure_code=("NONE", "UNAVAILABLE", "REJECTED"), occurred_at="time"),
         dict(notice="notice-a", receipt_id="receipt-a", policy_version=1, audience="audience-a",
              allowed_audience="audience-a", status="DELIVERED", failure_code="NONE", occurred_at=_SEEN)),
}


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _match(payload, parent, *names):
    for name in names:
        _require(payload[name] == parent[name], name.upper() + "_MISMATCH")


def _holds(**conditions):
    return [name for name, condition in conditions.items() if condition]


def evaluate(number, payload, parents, now):
    """Compare immutable observations as of the supplied UTC millisecond instant."""
    p = payload
    if number == 27:
        assignment = parents[24]
        _match(p, assignment, "assignment", "assignment_version")
        _match(p, parents[10], "scope")
        _match(p, parents[12], "population_sha256")
        _match(p, parents[15], "scope")
        _require(assignment["task"] == parents[26]["entity"], "TASK_MISMATCH")
        target = p["group"] if assignment["recipient_kind"] == "GROUP" else parents[26]["person"]
        count = p["candidates"]
        _require(count == 1 or p["subject_state"] == "UNKNOWN", "UNRESOLVED_SUBJECT_STATE")
        return dict(candidates=count, personnel_decision="NONE"), _holds(
            EMPTY_SCOPE=count == 0, AMBIGUOUS_IDENTITY=count > 1,
            APPLICABILITY_UNCONFIRMED=parents[10]["decision"] != "APPLICABLE",
            UNRESOLVED_SUBJECT=count == 1 and p["subject_state"] == "UNKNOWN",
            REMOVED_SUBJECT=p["subject_state"] == "REMOVED",
            ASSIGNMENT_MISMATCH=assignment["recipient"] != target,
            COURSE_REVISION_MISMATCH=p["assigned_course_version"] != p["course_version"],
            ASSIGNMENT_EXPIRED=now >= p["expires_at"])

    if number == 28:
        _match(parents[3], parents[9], "control")
        _match(p, parents[22], "policy", "policy_version")
        _match(p, parents[12], "population_sha256")
        _match(p, parents[13], "package_sha256")
        declaration = p["declaration"]
        # The package may document absence. Revision zero means no artifact.
        missing = p["observed_version"] == 0
        _require(declaration == "SNOOZED" or missing == (declaration == "MISSING"), "DOCUMENT_PRESENCE")
        expired = now >= p["status_until"]
        return dict(declaration=declaration, sufficiency="REVIEW_REQUIRED"), _holds(
            MISSING_DOCUMENT=missing,
            ARTIFACT_REVISION_MISMATCH=not missing and p["observed_version"] != p["required_version"],
            EVIDENCE_NOT_CURRENT=parents[14]["state"] != "CURRENT",
            DECLARED_SNOOZED=declaration == "SNOOZED" and not expired,
            SNOOZE_EXPIRED=declaration == "SNOOZED" and expired,
            STATUS_EXPIRED=declaration != "SNOOZED" and expired)

    if number == 29:
        _match(p, parents[19], "risk")
        _match(p, parents[28], "package_sha256")
        _match(parents[28], parents[11], "requirement")
        _match(parents[28], parents[19], "population_sha256")
        _require(parents[28]["requirement_version"] == parents[11]["version"], "REQUIREMENT_REVISION")
        count = p["candidates"]
        matched = (p["supplier"], p["supplier_version"]) == (p["matched_supplier"], p["matched_version"])
        return dict(**{name: p[name] for name in _EDGE}, edge=p["edge"]), _holds(
            SUPPLIER_UNOBSERVED=count == 0, AMBIGUOUS_SUPPLIER=count > 1,
            SUPPLIER_MISMATCH=count == 1 and not matched,
            DEPENDENCY_UNOBSERVED=p["edge"] == "UNKNOWN", SUPERSEDED_DEPENDENCY=p["edge"] == "SUPERSEDED")

    if number == 30:
        _match(p, parents[29], *_EDGE, "risk", "package_sha256")
        _match(p, parents[19], "risk")
        _match(p, parents[28], "package_sha256")
        _match(parents[28], parents[22], "policy", "policy_version")
        _match(parents[28], parents[19], "population_sha256")
        _require(p["completed_cycle"] <= p["review_cycle"], "FUTURE_REVIEW_CYCLE")
        complete = p["completed_cycle"] == p["review_cycle"]
        review = "COMPLETE" if complete else "DUE" if now >= p["due_at"] else "PENDING"
        received = p["received_questionnaire_version"]
        return dict(review=review, declared_lifecycle=p["lifecycle"],
                    declared_treatment=p["risk_treatment"], lifecycle_changed=False), _holds(
            REVIEW_DUE=review == "DUE", REVIEW_PENDING=review == "PENDING",
            CONTRACT_MISSING=not p["contract_present"],
            CONTRACT_EXPIRED=p["contract_present"] and now >= p["contract_until"],
            DPA_MISSING=not p["dpa_present"], DPA_EXPIRED=p["dpa_present"] and now >= p["dpa_until"],
            QUESTIONNAIRE_MISSING=received == 0,
            QUESTIONNAIRE_REVISION_MISMATCH=received > 0 and received != p["questionnaire_version"],
            RISK_TREATMENT_UNKNOWN=p["risk_treatment"] == "UNKNOWN",
            APPROVAL_UNCONFIRMED=parents[18]["decision"] != "APPROVED",
            EVIDENCE_NOT_CURRENT=parents[14]["state"] != "CURRENT")

    if number == 31:
        _match(p, parents[29], *_EDGE)
        _match(p, parents[30], *_EDGE)
        _match(p, parents[15], "source_id", "scope")
        _match(p, parents[4], "scope", "baseline_sha256")
        _match(p, parents[7], "scope")
        _require(p["source_id"] == parents[4]["source"] and p["source_version"] == parents[4]["version"],
                 "SOURCE_REVISION")
        _require(p["baseline_at"] == parents[4]["observed_at"] < p["observed_at"] <= now, "OBSERVATION_ORDER")
        receipt = parents[15]
        if receipt["observation"] == "SUCCESS":
            _match(p, receipt, "observed_at")
        uncertain = (p["confidence"] == "UNCERTAIN" or receipt["observation"] != "SUCCESS"
                     or not receipt["record_count"] or not receipt["source_count"] or now >= receipt["fresh_until"])
        changed = p["baseline_sha256"] != p["current_sha256"]
        comparison = "UNKNOWN" if uncertain else "CHANGED" if changed else "STABLE"
        return dict(comparison=comparison, supplier_changed=False), _holds(
            SOURCE_UNCERTAIN=uncertain, CHANGE_REVIEW_PROPOSED=comparison == "CHANGED")

    if number == 32:
        result = p["result"]
        return dict(declared_result=result, milestone="OWNER_PENDING"), _holds(
            MISSING_EVIDENCE=result == "MISSING", NOT_APPLICABLE=result == "NOT_APPLICABLE",
            STALE_EVIDENCE=result in ("PASS", "FAIL") and now >= p["expires_at"], GATE_FAILED=result == "FAIL")

    if number == 33:
        _require(p["effective_from"] < p["effective_until"], "INVALID_WINDOW")
        return dict(published=False), _holds(
            ARTIFACT_MISMATCH=p["artifact"] != p["reviewed_artifact"],
            ARTIFACT_REVISION_MISMATCH=p["version"] != p["reviewed_version"],
            BUNDLE_MISMATCH=p["bundle_sha256"] != p["reviewed_sha256"],
            AUDIENCE_MISMATCH=p["audience"] != p["allowed_audience"], ACCESS_DENIED=p["effect"] == "DENY",
            ACCESS_NOT_CURRENT=not p["effective_from"] <= now < p["effective_until"],
            ACCESS_REVOKED=p["revoked"], ARTIFACT_WITHDRAWN=p["withdrawn"])

    if number == 35:
        receipt = parents[15]
        _match(p, receipt, "source_id", "scope")
        success = receipt["observation"] == "SUCCESS"
        expected = receipt["expected_sources"]
        observed = receipt["source_count"] if success else None
        records = receipt["record_count"] if success else None
        return dict(available=p["available"], activation=p["activation"], observation=receipt["observation"],
                    expected_sources=expected, observed_sources=observed, records=records), _holds(
            UNAVAILABLE=not p["available"], NOT_ACTIVE=p["activation"] != "ACTIVE",
            COLLECTION_UNCONFIRMED=not success, EMPTY_SCOPE=expected == 0,
            STALE_COLLECTION=success and now >= receipt["fresh_until"],
            SOURCE_COUNT_MISMATCH=success and observed != expected,
            SOURCE_SET_MISMATCH=success and p["expected_inventory_sha256"] != p["observed_inventory_sha256"],
            NO_RECORDS=success and records == 0)

    if number == 36:
        status = p["status"]
        _require((status == "FAILED") == (p["failure_code"] != "NONE"), "FAILURE_STATUS_MISMATCH")
        _require(p["occurred_at"] <= now, "FUTURE_RECEIPT")
        return dict(reported_status=status, failure_code=p["failure_code"], notifications_sent=0), _holds(
            AUDIENCE_MISMATCH=p["audience"] != p["allowed_audience"],
            DELIVERY_UNCONFIRMED=status == "ATTEMPTED", DELIVERY_FAILED=status == "FAILED")

    raise ValueError("Unknown reference domain")
