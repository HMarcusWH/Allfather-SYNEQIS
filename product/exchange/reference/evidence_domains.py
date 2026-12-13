"""Local proposals for evidence, assessment, handoff and identity references.

The ledger checks schemas, scope, history and dependency holds. These rules
compare submitted facts and expose limited conclusions for synthetic review.
Only the governed feed is resolved to source bytes. Other pins are declarations.
"""

from reference_wire import BASE, MINIMUM, TESTS as PREDICATES


EDITION = "AIUC-1-LOCAL-PILOT-1"
CONTROLS = tuple(PREDICATES)
START = "2000-01-01T00:00:00.000Z"
END = "2099-01-01T00:00:00.000Z"
OBSERVED = "2026-01-01T00:00:00.000Z"
REVIEWER = "example-reviewer"
SCOPE = "example-scope"

# Each final dictionary is a fictional, executable example. The first record's
# identifiers are placeholders for a verified local feed and its latest event.
ROUTES = {
    1: ("runtime-evidence", "Governed runtime evidence reference", "intake",
        dict(feed_sha256="sha256", channel="sha256", case="sha256", execution="sha256",
             event_id="sha256", revision="version", expires_at="time",
             local_state=("DELIVERY", "REGISTERED", "REVIEWED", "CHALLENGED", "WITHDRAWN"),
             intake=("RECEIVED", "PENDING"), delivery=("RECEIVED", "REFUSED")),
        dict(feed_sha256="a" * 64, channel="b" * 64, case="c" * 64, execution="d" * 64,
             event_id="e" * 64, revision=1, expires_at=END, local_state="REVIEWED", intake="RECEIVED", delivery="RECEIVED")),
    2: ("control-bindings", "Versioned predicate and review", "reviewer",
        dict(edition=(EDITION,), version="version", control=CONTROLS, predicate=tuple(PREDICATES.values()),
             reviewer="alias", disposition=("SUPPORTED", "ADVERSE", "UNKNOWN")),
        dict(edition=EDITION, version=1, control="B006", predicate=PREDICATES["B006"],
             reviewer=REVIEWER, disposition="SUPPORTED")),
    3: ("evidence-detail", "Evidence lineage and freshness", "reviewer",
        dict(control=CONTROLS, observed_at="time", expires_at="time",
             receipts=("COMPLETE", "PENDING", "MIXED", "REFUSED")),
        dict(control="B006", observed_at=OBSERVED, expires_at=END, receipts="COMPLETE")),
    4: ("posture-history", "Held-out posture comparison", "intake",
        dict(scope="alias", source="alias", version="version", baseline_sha256="sha256",
             holdout_sha256="sha256", frozen_at="time", observed_at="time", total="count",
             baseline_alerts="count", candidate_alerts="count"),
        dict(scope=SCOPE, source="example-source", version=1, baseline_sha256="b" * 64,
             holdout_sha256="c" * 64, frozen_at=START, observed_at=OBSERVED, total=20,
             baseline_alerts=3, candidate_alerts=4)),
    5: ("coverage-calculations", "Frozen supported weight", "reviewer",
        dict(formula=("local-supported-weight/v1",), population_sha256="sha256", edition=(EDITION,),
             version="version", applicable="count", assessed="count", supported="count",
             excluded="count", applicable_weight="count", supported_weight="count"),
        dict(formula="local-supported-weight/v1", population_sha256="a" * 64, edition=EDITION,
             version=1, applicable=7, assessed=5, supported=4, excluded=2,
             applicable_weight=10, supported_weight=6)),
    6: ("experiment-reviews", "Offline experiment disposition", "reviewer",
        dict(protocol_sha256="sha256", baseline_sha256="sha256", candidate_sha256="sha256",
             holdout_sha256="sha256", rollback_sha256="sha256", frozen_at="time", tested_at="time",
             author="alias", evaluator="alias", negative_controls="count", unexpected="count",
             disposition=("RETAIN_BASELINE", "REVIEW_CANDIDATE", "INCONCLUSIVE")),
        dict(protocol_sha256="a" * 64, baseline_sha256="b" * 64, candidate_sha256="c" * 64,
             holdout_sha256="d" * 64, rollback_sha256="b" * 64, frozen_at=START, tested_at=OBSERVED,
             author="example-author", evaluator=REVIEWER, negative_controls=8, unexpected=0,
             disposition="RETAIN_BASELINE")),
    7: ("task-references", "Manual recommendation handoff", "intake",
        dict(scope="alias", source_scope="alias", recommendation_sha256="sha256", task="alias",
             owner="alias", issued_at="time", expires_at="time", revoked="flag"),
        dict(scope=SCOPE, source_scope=SCOPE, recommendation_sha256="c" * 64, task="example-task",
             owner="example-owner", issued_at=START, expires_at=END, revoked=False)),
    8: ("task-outcomes", "Task state and independent outcome", "reviewer",
        dict(task="alias", control=CONTROLS, status=("OPEN", "DONE", "REOPENED"),
             outcome=("UNVERIFIED", "OBSERVED", "DISPUTED"), reviewer="alias"),
        dict(task="example-task", control="B006", status="DONE", outcome="OBSERVED", reviewer=REVIEWER)),
    9: ("evidence-sufficiency", "Per-control witness coverage", "reviewer",
        dict(control=CONTROLS, behavior=("PASS", "FAIL", "UNKNOWN"), required="version",
             verified="count", in_scope="flag"),
        dict(control="B006", behavior="PASS", required=5, verified=5, in_scope=True)),
    10: ("applicability", "Applicability and waiver review", "reviewer",
         dict(scope="alias", control=CONTROLS, version="version", reason="alias",
              requester="alias", reviewer="alias", starts_at="time", expires_at="time",
              decision=("APPLICABLE", "EXCLUDED", "WAIVER", "REVOKED")),
         dict(scope=SCOPE, control="B006", version=1, reason="example-policy",
              requester="example-owner", reviewer=REVIEWER, starts_at=START, expires_at=END,
              decision="APPLICABLE")),
    11: ("framework-links", "Versioned requirement and control link", "reviewer",
         dict(framework="alias", requirement="alias", version="version", edition=(EDITION,),
              control=CONTROLS, crosswalk_sha256="sha256", mapped_version="version",
              relation=("DIRECT", "PARTIAL", "AMBIGUOUS")),
         dict(framework="example-framework", requirement="example-requirement", version=1,
              edition=EDITION, control="B006", crosswalk_sha256="b" * 64, mapped_version=1,
              relation="DIRECT")),
    12: ("report-comparisons", "Frozen control count comparison", "reviewer",
         dict(population_sha256="sha256", edition=(EDITION,), version="version", exported_at="time",
              grain=("APPLICABLE_CONTROL", "ASSESSED_CONTROL"), declared="count", rows="count",
              missing="count", extra="count", duplicates="count", signature_claimed="flag"),
         dict(population_sha256="a" * 64, edition=EDITION, version=1, exported_at=OBSERVED,
              grain="APPLICABLE_CONTROL", declared=7, rows=7, missing=0, extra=0,
              duplicates=0, signature_claimed=False)),
    13: ("auditor-packages", "Scoped package access reference", "reviewer",
         dict(package_sha256="sha256", version="version", audience="alias", recipient="alias",
              custodian="alias", decision=("DISCLOSED", "REFUSED", "REVOKED"), starts_at="time",
              expires_at="time", open_questions="count"),
         dict(package_sha256="d" * 64, version=1, audience="example-audience", recipient="example-auditor",
              custodian="example-custodian", decision="DISCLOSED", starts_at=START, expires_at=END,
              open_questions=0)),
    34: ("runtime-transfers", "Offline transfer and receipt", "intake",
         dict(mode=("MANUAL", "OFFLINE"), control=CONTROLS, package_sha256="sha256",
              acknowledged_sha256="sha256", receipt=("RECEIVED", "PENDING", "REFUSED")),
         dict(mode="MANUAL", control="B006", package_sha256="f" * 64, acknowledged_sha256="f" * 64,
              receipt="RECEIVED")),
    37: ("identity-mappings", "Scoped identity lifecycle reference", "reviewer",
         dict(identity="alias", kind=("SERVICE", "HUMAN"), role=("intake", "reviewer"),
              scope="alias", purpose="alias", lifecycle_sha256="sha256", generation="version",
              state=("ACTIVE", "ROTATED", "RETIRED", "SUSPENDED"), reviewer="alias",
              starts_at="time", expires_at="time"),
         dict(identity="example-service", kind="SERVICE", role="intake", scope=SCOPE,
              purpose="execution-review", lifecycle_sha256="b" * 64, generation=1, state="ACTIVE",
              reviewer=REVIEWER, starts_at=START, expires_at=END)),
}


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _window(start, end, now):
    _require(start < end, "INVALID_WINDOW")
    if now < start:
        return ["NOT_YET_VALID"]
    return ["EXPIRED"] if now >= end else []


def _coverage(p):
    supported, applicable = p["supported"], p["applicable"]
    numerator, denominator = p["supported_weight"], p["applicable_weight"]
    _require(supported <= p["assessed"] <= applicable, "CONTROL_COUNTS")
    # Every applicable row carries positive integer weight, including unresolved rows.
    for rows, weight in ((supported, numerator), (applicable - supported, denominator - numerator)):
        _require(rows <= weight <= rows * 1_000_000, "CONTROL_WEIGHTS")
    ratio = dict(numerator=numerator, denominator=denominator) if denominator else None
    details = dict(ratio=ratio, unresolved=applicable - p["assessed"], excluded=p["excluded"])
    return details, [] if denominator else ["EMPTY_POPULATION"]


def _report(p, score, link, now):
    _require(p["exported_at"] <= now, "FUTURE_EXPORT")
    holds = ["SIGNATURE_UNVERIFIED"] if p["signature_claimed"] else []
    # The payload has aggregate counts. Matching them cannot establish either
    # member identity or independent verification of a declared signature.
    details = dict(comparable=False, members_verified=False, signature_verified=False)
    if (any(score[k] != p[k] for k in ("population_sha256", "version", "edition"))
            or p["edition"] != link["edition"] or p["version"] != link["mapped_version"]):
        return details, ["INCOMPARABLE_SNAPSHOT", *holds]
    expected = score["applicable" if p["grain"] == "APPLICABLE_CONTROL" else "assessed"]
    distinct = expected - p["missing"] + p["extra"]
    _require(p["missing"] <= expected and p["rows"] == distinct + p["duplicates"]
             and (distinct or not p["duplicates"]), "IMPOSSIBLE_ROW_COUNTS")
    discrepancies = []
    if p["declared"] != expected or p["declared"] != p["rows"]:
        discrepancies.append("SUMMARY_MISMATCH")
    if p["missing"] or p["extra"] or p["duplicates"]:
        discrepancies.append("MEMBERSHIP_MISMATCH")
    details.update(comparable=True, expected=expected, distinct=distinct)
    return details, discrepancies + holds


def evaluate(number, payload, parents, now):
    """Return deterministic observations and holds at the ledger's observation time."""
    p = payload
    holds = []
    if number == 1:
        _require(p["revision"] <= 64, "REVISION_LIMIT")
        state = p["local_state"]
        if p["delivery"] == "REFUSED":
            holds.append("DELIVERY_REFUSED")
        if p["intake"] != "RECEIVED":
            _require(state != "REVIEWED", "REVIEW_WITHOUT_INTAKE")
            holds.append("PENDING_INTAKE")
        if state != "REVIEWED":
            holds.append(state if state in ("CHALLENGED", "WITHDRAWN") else "AWAITING_REVIEW")
        if now >= p["expires_at"]:
            holds.append("EXPIRED")
        return dict(event_id=p["event_id"], state=state, revision=p["revision"]), holds
    if number == 2:
        _require(PREDICATES[p["control"]] == p["predicate"], "PREDICATE_MISMATCH")
        if p["disposition"] != "SUPPORTED":
            holds.append(p["disposition"])
        return dict(event_id=parents[1]["event_id"], control=p["control"], version=p["version"]), holds
    if number == 3:
        _require(p["control"] == parents[2]["control"], "CONTROL_MISMATCH")
        end = min(p["expires_at"], parents[1]["expires_at"])
        holds = _window(p["observed_at"], end, now)
        if p["receipts"] != "COMPLETE":
            holds.append("RECEIPTS_" + p["receipts"])
        return dict(event_id=parents[1]["event_id"], revision=parents[1]["revision"],
                    expires_at=end, score_changed=False), holds
    if number == 4:
        _require(p["baseline_sha256"] != p["holdout_sha256"], "REUSED_BASELINE")
        _require(p["frozen_at"] < p["observed_at"] <= now, "OBSERVATION_ORDER")
        _require(max(p["candidate_alerts"], p["baseline_alerts"]) <= p["total"], "ALERT_COUNTS")
        delta = p["candidate_alerts"] - p["baseline_alerts"]
        return dict(alert_rate_delta=dict(numerator=delta, denominator=p["total"]) if p["total"] else None,
                    detector_promoted=False), ([] if p["total"] else ["NO_OBSERVATIONS"])
    if number == 5:
        return _coverage(p)
    if number == 6:
        _require(p["author"] != p["evaluator"], "SELF_REVIEW")
        _require(p["frozen_at"] < p["tested_at"] <= now, "EXPERIMENT_ORDER")
        _require(len({p[k + "_sha256"] for k in ("baseline", "candidate", "holdout", "protocol")}) == 4,
                 "REUSED_EXPERIMENT_PIN")
        _require(p["rollback_sha256"] == p["baseline_sha256"], "ROLLBACK_BASELINE")
        _require(p["unexpected"] <= p["negative_controls"], "NEGATIVE_COUNTS")
        if not p["negative_controls"] or p["unexpected"]:
            holds.append("NEGATIVE_CONTROLS")
        if p["disposition"] == "INCONCLUSIVE":
            holds.append("INCONCLUSIVE")
        return dict(disposition=p["disposition"], activated=False), holds
    if number == 7:
        _require(p["source_scope"] == p["scope"], "FOREIGN_RECOMMENDATION")
        holds = _window(p["issued_at"], p["expires_at"], now)
        if p["revoked"]:
            holds.append("REVOKED_SOURCE")
        return dict(task=p["task"], task_written=False), holds
    if number == 8:
        _require(p["task"] == parents[7]["task"] and p["control"] == parents[9]["control"],
                 "OUTCOME_TARGET")
        _require(p["reviewer"] != parents[7]["owner"], "SELF_REVIEW")
        if p["status"] != "DONE":
            holds.append(p["status"])
        if p["outcome"] != "OBSERVED":
            holds.append(p["outcome"])
        return dict(status=p["status"], outcome=p["outcome"], control_changed=False), holds
    if number == 9:
        _require(p["control"] == parents[2]["control"], "CONTROL_MISMATCH")
        minimum = len(MINIMUM[p["control"]])
        _require(minimum <= p["required"] <= len(BASE | {"review"}) and p["verified"] <= p["required"],
                 "WITNESS_COUNTS")
        missing = p["required"] - p["verified"]
        _require(bool(missing) == (p["behavior"] == "UNKNOWN"), "INCONSISTENT_BEHAVIOR")
        _require(not missing or parents[1]["intake"] == "PENDING", "INCONSISTENT_INTAKE")
        if not p["in_scope"]:
            holds.append("OUT_OF_SCOPE")
        if missing:
            holds.append("INCOMPLETE")
        if p["behavior"] == "FAIL":
            holds.append("ADVERSE")
        return dict(missing=missing, behavior=p["behavior"], in_scope=p["in_scope"]), holds
    if number == 10:
        _require(p["requester"] != p["reviewer"], "SELF_REVIEW")
        holds = _window(p["starts_at"], p["expires_at"], now)
        if p["decision"] == "REVOKED":
            holds.append("REVOKED")
        # A waiver alone never removes a control from the local denominator.
        return dict(in_denominator=bool(holds) or p["decision"] != "EXCLUDED", waiver_applied=False), holds
    if number == 11:
        if p["version"] != p["mapped_version"]:
            holds.append("VERSION_MISMATCH")
        if p["relation"] != "DIRECT":
            holds.append(p["relation"])
        return dict(requirement=p["requirement"], control=p["control"], relation=p["relation"]), holds
    if number == 12:
        return _report(p, parents[5], parents[11], now)
    if number == 13:
        _require(p["custodian"] != p["recipient"], "SELF_DISCLOSURE")
        end = min(p["expires_at"], parents[1]["expires_at"])
        holds = _window(p["starts_at"], end, now)
        if p["decision"] != "DISCLOSED":
            holds.append(p["decision"])
        if p["open_questions"]:
            holds.append("OPEN_QUESTIONS")
        return dict(control=parents[9]["control"], expires_at=end, invited=False, signed_off=False), holds
    if number == 34:
        _require(p["control"] == parents[2]["control"] == parents[9]["control"], "CONTROL_MISMATCH")
        _require(p["package_sha256"] == p["acknowledged_sha256"], "RECEIPT_PACKAGE")
        if p["receipt"] != "RECEIVED":
            holds.append(p["receipt"])
        return dict(event_id=parents[1]["event_id"], receipt=p["receipt"], sdk_called=False), holds
    if number == 37:
        _require(p["identity"] != p["reviewer"], "SELF_REVIEW")
        _require((p["kind"] == "SERVICE") == (p["role"] == "intake"), "ROLE_SUBSTITUTION")
        holds = _window(p["starts_at"], p["expires_at"], now)
        if p["state"] == "ROTATED":
            _require(p["generation"] > 1, "ROTATION_GENERATION")
        elif p["state"] != "ACTIVE":
            holds.append(p["state"])
        return dict(role=p["role"], generation=p["generation"], credential_issued=False), holds
    raise ValueError("UNSUPPORTED_POINT")
