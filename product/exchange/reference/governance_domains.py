"""Synthetic IP-014 through IP-026 observations for the reference recipient.

The ledger validates shapes and pinned parents, and propagates ancestor holds.
Here a contradiction in identity or chronology refuses the record. An adverse
observation stays available for review with its reasons for withholding reliance.
"""

import operator

from evidence_domains import CONTROLS


_START = "2000-01-01T00:00:00.000Z"
_END = "2099-01-01T00:00:00.000Z"
_DECISIONS = ("APPROVED", "PENDING", "REJECTED")
_FINDING = dict(finding="alias", finding_version="version", control=CONTROLS, control_version="version")
_FINDING_EXAMPLE = dict(finding="finding-a", finding_version=1, control="B006", control_version=1)
_RECIPIENT_KINDS = ("PERSON", "GROUP")


ROUTES = {
    14: (
        "evidence-lifecycle", "Evidence lifecycle and reliance", "reviewer",
        dict(control=CONTROLS, state=("CURRENT", "CHALLENGED", "SUPERSEDED", "WITHDRAWN", "REVOKED"),
             effective_from="time", expires_at="time"),
        dict(control="B006", state="CURRENT", effective_from=_START, expires_at=_END),
    ),
    15: (
        "collection-receipts", "Collection scope, counts and freshness", "intake",
        dict(source_id="alias", scope="alias", expected_scope="alias",
             observation=("DUE", "ATTEMPTED", "SUCCESS", "REFUSED", "MISSING"),
             due_at="time", observed_at="time", fresh_until="time",
             expected_sources="count", expected_records="count", source_count="count", record_count="count"),
        dict(source_id="example-source", scope="example-scope", expected_scope="example-scope",
             observation="SUCCESS", due_at=_START, observed_at="2026-02-01T00:00:00.000Z", fresh_until=_END,
             expected_sources=1, expected_records=1, source_count=1, record_count=1),
    ),
    16: (
        "finding-occurrences", "Finding occurrence and case lineage", "intake",
        dict(**_FINDING, case="alias", run="alias", occurrence="alias", resource="alias",
             run_confirmed="flag", lineage="alias"),
        dict(**_FINDING_EXAMPLE, case="case-a", run="run-a", occurrence="occurrence-a",
             resource="resource-a", run_confirmed=True, lineage="lineage-a"),
    ),
    17: (
        "finding-reassessments", "Independent finding reassessment", "reviewer",
        dict(**_FINDING, test_sha256="sha256", test_observed="flag",
             owner="alias", reviewer="alias", expires_at="time",
             disposition=("SUPPORTED_SCOPED", "UNSUPPORTED", "GAP", "INCOMPLETE", "CHALLENGED", "SUPERSEDED")),
        dict(**_FINDING_EXAMPLE, test_sha256="1" * 64, test_observed=True,
             owner="example-owner", reviewer="example-reviewer", expires_at=_END,
             disposition="SUPPORTED_SCOPED"),
    ),
    18: (
        "approval-queue", "Proposal and independent disposition", "reviewer",
        dict(task="alias", audience="alias", proposal_sha256="sha256", proposal_version="version",
             reviewed_sha256="sha256", reviewed_version="version", requester="alias",
             reviewer="alias", reviewer_assigned="flag", decision=_DECISIONS, scope_revoked="flag"),
        dict(task="example-task", audience="example-audience", proposal_sha256="2" * 64,
             proposal_version=1, reviewed_sha256="2" * 64, reviewed_version=1, requester="example-owner",
             reviewer="example-reviewer", reviewer_assigned=True, decision="APPROVED", scope_revoked=False),
    ),
    19: (
        "risk-register", "Tenant risk and treatment comparison", "reviewer",
        dict(population_sha256="sha256", risk="alias", template="alias", template_version="version",
             assumptions="alias", assumptions_version="version", assumptions_observed="flag",
             treatment_sha256="sha256", treatment_observed="flag", formula=("local-risk-grid/v1", "OTHER"),
             inherent_likelihood="count", inherent_impact="count", displayed_inherent="count",
             residual_likelihood="count", residual_impact="count", displayed_residual="count"),
        dict(population_sha256="a" * 64, risk="risk-a", template="template-a", template_version=1,
             assumptions="assumptions-a", assumptions_version=1, assumptions_observed=True,
             treatment_sha256="3" * 64,
             treatment_observed=True, formula="local-risk-grid/v1", inherent_likelihood=4,
             inherent_impact=3, displayed_inherent=12, residual_likelihood=2, residual_impact=3,
             displayed_residual=6),
    ),
    20: (
        "incidents", "Incident and evidence references", "intake",
        dict(incident="alias", finding="alias", finding_version="version", risk="alias",
             case="alias", source_id="alias", evidence_observed="flag",
             status=("OPEN", "CORRECTED", "CLOSURE_REQUESTED")),
        dict(incident="incident-a", finding="finding-a", finding_version=1, risk="risk-a",
             case="case-a", source_id="example-source", evidence_observed=True, status="OPEN"),
    ),
    21: (
        "incident-notices", "Declared awareness and notification review", "reviewer",
        dict(incident="alias", awareness_version="version", rule_edition="alias",
             time_basis=("DECLARED_AWARENESS", "MISSING", "OWNER_CORRECTION"), basis_at="time",
             timezone=("UTC",), proposed_disposition=("NOTIFY", "DO_NOT_NOTIFY", "UNDECIDED"),
             review=_DECISIONS),
        dict(incident="incident-a", awareness_version=1, rule_edition="edition-a",
             time_basis="DECLARED_AWARENESS", basis_at=_START, timezone="UTC",
             proposed_disposition="DO_NOT_NOTIFY", review="APPROVED"),
    ),
    22: (
        "policies", "Policy edition, renewal and observed retention", "reviewer",
        dict(policy="alias", policy_version="version", document_sha256="sha256", scope="alias",
             effective_from="time", effective_until="time", renewal_at="time", approval=_DECISIONS,
             written_retention_days="count", observed_retention=("UNOBSERVED", "OBSERVED"),
             observed_retention_days="count", implementation_sha256="sha256"),
        dict(policy="policy-a", policy_version=1, document_sha256="4" * 64, scope="example-scope",
             effective_from=_START, effective_until=_END, renewal_at="2098-01-01T00:00:00.000Z",
             approval="APPROVED", written_retention_days=7, observed_retention="OBSERVED",
             observed_retention_days=7, implementation_sha256="5" * 64),
    ),
    23: (
        "policy-rule-tests", "Frozen rule and expectation comparison", "reviewer",
        dict(obligation="alias", obligation_version="version", rule="alias", rule_version="version",
             schema=("integer-comparison/v1", "OTHER"), input_basis="alias", input_version="version",
             operator=("AT_MOST", "AT_LEAST", "EQUALS", "OTHER"), bound="count", value="count",
             input_observed="flag", expected=("TRUE", "FALSE", "MISSING"), expectation_reviewed="flag"),
        dict(obligation="example-requirement", obligation_version=1, rule="rule-a", rule_version=1,
             schema="integer-comparison/v1", input_basis="input-a", input_version=1,
             operator="AT_MOST", bound=7, value=7, input_observed=True, expected="TRUE",
             expectation_reviewed=True),
    ),
    24: (
        "policy-acknowledgements", "Assignment and policy acknowledgement", "intake",
        dict(task="alias", assignment="alias", assignment_version="version",
             recipient="alias", recipient_kind=_RECIPIENT_KINDS, policy="alias", policy_version="version",
             status=("ACKNOWLEDGED", "PENDING", "MISSING", "SUPERSEDED"), acknowledged_assignment="alias",
             acknowledged_assignment_version="version", acknowledged_recipient="alias",
             acknowledged_recipient_kind=_RECIPIENT_KINDS, acknowledged_policy="alias",
             acknowledged_policy_version="version"),
        dict(task="example-task", assignment="assignment-a", assignment_version=1, recipient="user-a",
             recipient_kind="PERSON", policy="policy-a", policy_version=1, status="ACKNOWLEDGED",
             acknowledged_assignment="assignment-a", acknowledged_assignment_version=1,
             acknowledged_recipient="user-a", acknowledged_recipient_kind="PERSON",
             acknowledged_policy="policy-a", acknowledged_policy_version=1),
    ),
    25: (
        "policy-exceptions", "Exception scope and compensating evidence", "reviewer",
        dict(policy="alias", policy_version="version", risk="alias", requested_scope="alias",
             reviewed_scope="alias", justification_observed="flag", compensating_sha256="sha256",
             compensating_observed="flag", expires_at="time", disposition=_DECISIONS),
        dict(policy="policy-a", policy_version=1, risk="risk-a", requested_scope="example-scope",
             reviewed_scope="example-scope", justification_observed=True, compensating_sha256="6" * 64,
             compensating_observed=True, expires_at=_END, disposition="APPROVED"),
    ),
    26: (
        "accountability", "Accountability role and disclosure review", "reviewer",
        dict(entity="alias", person="alias", assignment_role=("RESPONSIBLE", "ACCOUNTABLE",
             "CONSULTED", "INFORMED"), author="alias", reviewer="alias", audience="alias",
             disclosure=("REVIEWED", "WITHHELD", "PENDING"), effective_from="time", effective_until="time"),
        dict(entity="example-task", person="user-a", assignment_role="RESPONSIBLE",
             author="example-owner", reviewer="example-reviewer", audience="example-audience",
             disclosure="REVIEWED", effective_from=_START, effective_until=_END),
    ),
}


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _window(start, end, now):
    # The wire enforces a single UTC representation with millisecond precision.
    _require(start < end, "INVALID_WINDOW")
    if now < start:
        return ["NOT_YET_VALID"]
    return ["EXPIRED"] if now >= end else []


def _collection(p, now):
    status = p["observation"]
    details = dict(observation=status, source_id=p["source_id"], due=now >= p["due_at"])
    holds = []
    if p["scope"] != p["expected_scope"]:
        holds.append("SCOPE_MISMATCH")
    if not p["expected_sources"]:
        holds.append("EMPTY_SCOPE")
    _require(p["observed_at"] <= now, "FUTURE_OBSERVATION")
    if status in ("ATTEMPTED", "SUCCESS", "REFUSED"):
        _require(p["observed_at"] >= p["due_at"], "OBSERVATION_BEFORE_DUE")
    if status != "SUCCESS":
        # No measurements exist. Zero counts and a zero-length validity interval
        # make the absent values unambiguous on the fixed-shape wire.
        _require(not (p["source_count"] or p["record_count"]) and
                 p["fresh_until"] == p["observed_at"], "COUNTS_WITHOUT_RECEIPT")
        reason = "SCHEDULED" if status == "DUE" and not details["due"] else status
        return details, holds + ["COLLECTION_" + reason]
    _require(p["source_count"] or not p["record_count"], "RECORDS_WITHOUT_SOURCE")
    holds.extend(_window(p["observed_at"], p["fresh_until"], now))
    for name, expected in (("source", "expected_sources"), ("record", "expected_records")):
        if p[name + "_count"] != p[expected]:
            holds.append(name.upper() + "_COUNT_MISMATCH")
    details.update(source_count=p["source_count"], record_count=p["record_count"],
                   fresh_until=p["fresh_until"])
    return details, holds


def _risk(p, parents):
    _require(p["risk"] != p["template"], "RISK_IS_TEMPLATE")
    _require(p["population_sha256"] == parents[5]["population_sha256"] ==
             parents[12]["population_sha256"], "RISK_POPULATION")
    details = dict(risk=p["risk"], risk_accepted=False)
    holds = []
    comparable = p["formula"] == "local-risk-grid/v1"
    if not comparable:
        holds.append("UNSUPPORTED_FORMULA")
    for stage, role in (("inherent", "assumptions"), ("residual", "treatment")):
        likelihood, impact = p[stage + "_likelihood"], p[stage + "_impact"]
        # Zero is reserved for absence. A partial pair cannot be scored.
        _require(likelihood <= 5 and impact <= 5, "INVALID_RISK_GRID")
        if not likelihood or not impact:
            holds.append("MISSING_" + stage.upper())
            comparable = False
        if not p[role + "_observed"]:
            holds.append(role.upper() + "_UNRESOLVED")
            comparable = False
        # A residual comparison also depends on a supported inherent estimate.
        if comparable:
            score = likelihood * impact
            details[stage] = score
            displayed = p["displayed_" + stage]
            if not displayed:
                holds.append("DISPLAY_UNOBSERVED_" + stage.upper())
            elif score != displayed:
                holds.append("SCORE_MISMATCH_" + stage.upper())
    return details, holds


def _rule(p, parents):
    link = parents[11]
    _require(p["obligation"] == link["requirement"] and p["obligation_version"] == link["version"]
             and link["control"] == parents[9]["control"], "RULE_BINDING")
    operations = {"AT_MOST": operator.le, "AT_LEAST": operator.ge, "EQUALS": operator.eq}
    details = dict(cases_compared=0, activated=False)
    holds = []
    if p["schema"] != "integer-comparison/v1" or p["operator"] not in operations:
        holds.append("UNSUPPORTED_RULE")
    if not p["input_observed"]:
        holds.append("MISSING_INPUT")
    if p["expected"] == "MISSING" or not p["expectation_reviewed"]:
        holds.append("UNREVIEWED_EXPECTATION")
    if not holds:
        observed = operations[p["operator"]](p["value"], p["bound"])
        details.update(observed=observed, cases_compared=1)
        if observed != (p["expected"] == "TRUE"):
            holds.append("PROPERTY_FAILED")
    return details, holds


def evaluate(number, payload, parents, now):
    """Observe one validated synthetic payload at the ledger's evaluation time."""
    p = payload
    holds = []
    if number == 14:
        _require(p["control"] == parents[3]["control"], "LIFECYCLE_CONTROL")
        start = max(p["effective_from"], parents[3]["observed_at"])
        end = min(p["expires_at"], parents[3]["expires_at"])
        holds = _window(start, end, now)
        if p["state"] != "CURRENT":
            holds.append(p["state"])
        return dict(state=p["state"], expires_at=end, renewed=False), holds
    if number == 15:
        return _collection(p, now)
    if number == 16:
        _require(p["case"] != p["finding"], "CASE_IS_FINDING")
        if not p["run_confirmed"]:
            holds.append("UNKNOWN_RUN")
        # The ledger keys occurrences by run and occurrence, never by title.
        return dict(run=p["run"], occurrence=p["occurrence"], lineage=p["lineage"],
                    finding_version=p["finding_version"]), holds
    if number == 17:
        _require(p["owner"] != p["reviewer"], "SELF_REVIEW")
        if not p["test_observed"]:
            holds.append("MISSING_TEST")
        if now >= p["expires_at"]:
            holds.append("EXPIRED")
        if p["disposition"] != "SUPPORTED_SCOPED":
            holds.append(p["disposition"])
        return dict(disposition=p["disposition"], finding_closed=False), holds
    if number == 18:
        _require(p["task"] == parents[7]["task"] and p["audience"] == parents[13]["audience"],
                 "APPROVAL_TARGET")
        if not p["reviewer_assigned"]:
            holds.append("MISSING_REVIEWER")
        else:
            _require(p["reviewer"] not in (p["requester"], parents[7]["owner"]), "SELF_REVIEW")
        if p["proposal_sha256"] != p["reviewed_sha256"] or p["proposal_version"] != p["reviewed_version"]:
            holds.append("PROPOSAL_CHANGED")
        if p["scope_revoked"]:
            holds.append("SCOPE_REVOKED")
        if p["decision"] != "APPROVED":
            holds.append(p["decision"])
        return dict(decision=p["decision"], execution_granted=False), holds
    if number == 19:
        return _risk(p, parents)
    if number == 20:
        finding, reassessment = parents[16], parents[17]
        _require(len({p[k] for k in ("incident", "case", "finding", "risk")}) == 4, "CASE_ID_COLLISION")
        _require(all(p[k] == finding[k] for k in ("case", "finding", "finding_version")), "INCIDENT_TARGET")
        _require(all(finding[k] == reassessment[k] for k in _FINDING), "REASSESSMENT_TARGET")
        _require(p["source_id"] == parents[15]["source_id"], "COLLECTION_SOURCE")
        _require(finding["control"] == parents[14]["control"], "INCIDENT_CONTROL")
        if not p["evidence_observed"] or not parents[15]["record_count"]:
            holds.append("MISSING_EVIDENCE")
        if p["status"] == "CLOSURE_REQUESTED":
            holds.append("OWNER_CLOSURE_REQUIRED")
        return dict(status=p["status"], incident_closed=False), holds
    if number == 21:
        _require(p["incident"] == parents[20]["incident"], "NOTICE_TARGET")
        _require((p["awareness_version"] > 1) == (p["time_basis"] == "OWNER_CORRECTION"),
                 "CORRECTION_VERSION")
        details = dict(time_basis=p["time_basis"], proposed_disposition=p["proposed_disposition"],
                       notice_sent=False)
        _require(p["basis_at"] <= now, "FUTURE_TIME_BASIS")
        if p["time_basis"] == "MISSING":
            # basis_at dates the missing observation, never an inferred awareness.
            holds.append("MISSING_AWARENESS")
        else:
            details["aware_at"] = p["basis_at"]
        if p["proposed_disposition"] == "UNDECIDED" or p["review"] != "APPROVED":
            holds.append("REPORTABILITY_UNRESOLVED")
        return details, holds
    if number == 22:
        _require(parents[2]["control"] == parents[9]["control"] == parents[14]["control"], "POLICY_CONTROL")
        _require(p["effective_from"] < p["renewal_at"] <= p["effective_until"], "RENEWAL_WINDOW")
        holds = _window(p["effective_from"], p["effective_until"], now)
        if now >= p["renewal_at"]:
            holds.append("RENEWAL_DUE")
        if p["approval"] != "APPROVED":
            holds.append(p["approval"])
        details = dict(written_retention_days=p["written_retention_days"],
                       observed_retention=p["observed_retention"])
        if p["observed_retention"] == "UNOBSERVED":
            _require(p["observed_retention_days"] == 0, "RETENTION_WITHOUT_OBSERVATION")
            holds.append("RETENTION_UNOBSERVED")
        else:
            _require(p["implementation_sha256"] != p["document_sha256"], "REUSED_POLICY_DOCUMENT")
            details["observed_retention_days"] = p["observed_retention_days"]
            if p["observed_retention_days"] != p["written_retention_days"]:
                holds.append("RETENTION_DIFFERS")
        return details, holds
    if number == 23:
        return _rule(p, parents)
    if number == 24:
        _require(parents[8]["control"] == parents[14]["control"], "ASSIGNMENT_CONTROL")
        _require(p["task"] == parents[7]["task"] == parents[8]["task"], "ASSIGNMENT_TARGET")
        if p["status"] != "ACKNOWLEDGED":
            holds.append(p["status"])
        else:
            for field in ("assignment", "assignment_version", "recipient", "recipient_kind",
                          "policy", "policy_version"):
                if p[field] != p["acknowledged_" + field]:
                    holds.append(field.upper() + "_MISMATCH")
        return dict(status=p["status"], grant_created=False), holds
    if number == 25:
        _require(p["risk"] == parents[19]["risk"], "EXCEPTION_RISK")
        if not p["requested_scope"] == p["reviewed_scope"] == parents[10]["scope"]:
            holds.append("SCOPE_CHANGED")
        if not p["justification_observed"]:
            holds.append("MISSING_JUSTIFICATION")
        if not p["compensating_observed"]:
            holds.append("MISSING_COMPENSATION")
        if now >= min(p["expires_at"], parents[10]["expires_at"]):
            holds.append("EXPIRED")
        if p["disposition"] != "APPROVED":
            holds.append(p["disposition"])
        return dict(disposition=p["disposition"], exception_applied=False), holds
    if number == 26:
        _require(p["entity"] == parents[7]["task"] == parents[18]["task"], "ROLE_ENTITY")
        _require(p["audience"] == parents[13]["audience"] == parents[18]["audience"], "ROLE_AUDIENCE")
        _require(p["reviewer"] not in (p["author"], p["person"]), "SELF_REVIEW")
        holds = _window(p["effective_from"], p["effective_until"], now)
        if p["disclosure"] != "REVIEWED":
            holds.append("DISCLOSURE_" + p["disclosure"])
        return dict(assignment_role=p["assignment_role"], grant_created=False), holds
    raise ValueError("Unknown governance route")
