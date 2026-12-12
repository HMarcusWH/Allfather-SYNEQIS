"""Closed Track A projection and receipt contracts shared by both endpoints and the client."""
import hashlib
import json
import re


BASIS = frozenset(("owner", "grant", "lifecycle", "ledger", "observer"))
TESTS = {
    "B006": ("effective-authority/v1", BASIS),
    "D003": ("tool-binding-and-spend/v1", BASIS),
    "E015": ("activity-history/v1", frozenset(("ledger", "review", "observer"))),
}
REASONS = ("EXECUTION_ADMITTED", "EXECUTION_GRANT_NOT_FOUND", "EXECUTION_GRANT_REVOKED",
           "UNMAPPED_REASON")
REVIEW = ("OPEN", "REVIEWED", "CHALLENGED", "WITHDRAWN")
RELIANCE = ("UNDECIDED", "LOCAL_REVIEW_ONLY", "REASSESS", "WITHDRAWN", "CHALLENGED")
DELIVERY = ("RECEIVED", "REFUSED")


def require(ok):
    if not ok:
        raise ValueError("Invalid exchange document")


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def _unique(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs))
    return fields


def _reject(_):
    raise ValueError("Invalid exchange number")


def decode(raw):
    """The exchange has no floating-point fields or duplicate object keys."""
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=_reject, parse_float=_reject)
    except RecursionError:
        raise ValueError("Excessive nesting") from None


def _fields(value, names):
    require(type(value) is dict and value.keys() == set(names.split()))


def _pin(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value))


def _controls(controls):
    require(type(controls) is dict and controls.keys() == TESTS.keys())
    gaps = {}
    for code, (test, roles) in TESTS.items():
        control = controls[code]
        _fields(control, "test behavior sufficiency gaps")
        missing = control["gaps"]
        require(control["test"] == test and type(missing) is dict and missing.keys() <= roles)
        for key, reason in missing.items():
            require(reason in ("WITHHELD", "MISSING", "UNVERIFIED"))
            gaps[key] = reason
        if missing:
            require(control["sufficiency"] == "INCOMPLETE" and control["behavior"] == "UNKNOWN")
        else:
            require(control["sufficiency"] == "SUFFICIENT" and control["behavior"] in ("PASS", "FAIL"))
    for code, (_, roles) in TESTS.items():
        require(controls[code]["gaps"] == {k: v for k, v in gaps.items() if k in roles})
    return gaps


def validate_event(item):
    _fields(item, "event_id evidence")
    _pin(item["event_id"])
    ev = item["evidence"]
    _fields(ev, "schema case_id revision supersedes change catalogue source_receipt_sha256 intake "
                "observed controls retention review reliance partner_assessment authority_granted")
    require(ev["schema"] == "allfather.evidence.v1" and ev["catalogue"] == "AIUC-1-LOCAL-PILOT-1")
    _pin(ev["case_id"])
    _pin(ev["source_receipt_sha256"])
    require(type(ev["revision"]) is int and 1 <= ev["revision"] <= 64)
    require(ev["change"] in ("DELIVERY", "REVIEW", "RELIANCE"))
    require(ev["review"] in REVIEW and ev["reliance"] in RELIANCE)
    if ev["change"] == "DELIVERY":
        require(ev["review"] == "OPEN" and ev["reliance"] == "UNDECIDED")
    else:
        require(ev["review"] != "OPEN")
    if ev["revision"] == 1 and ev["change"] == "DELIVERY":
        require(ev["supersedes"] is None)
    else:
        _pin(ev["supersedes"])
    require(ev["partner_assessment"] == "NOT_ASSESSED" and ev["authority_granted"] is False
            and ev["retention"] == "UNOBSERVED")
    gaps = _controls(ev["controls"])
    require(ev["intake"] == ("PENDING" if gaps else "RECEIVED"))
    if ev["review"] == "REVIEWED":
        require(ev["intake"] == "RECEIVED")
    if ev["change"] == "RELIANCE":
        # A withdrawal also requires an earlier positive owner decision on
        # the same immutable observation. Only a passing observation qualifies.
        require(ev["reliance"] in ("LOCAL_REVIEW_ONLY", "WITHDRAWN")
                and all(c["behavior"] == "PASS" for c in ev["controls"].values()))
        if ev["reliance"] == "LOCAL_REVIEW_ONLY":
            require(ev["review"] == "REVIEWED")
    elif ev["change"] == "REVIEW":
        allowed = {"REVIEWED": ("UNDECIDED", "REASSESS", "WITHDRAWN"),
                   "CHALLENGED": ("CHALLENGED", "WITHDRAWN"), "WITHDRAWN": ("WITHDRAWN",)}
        require(ev["reliance"] in allowed[ev["review"]])
    observed = ev["observed"]
    _fields(observed, "calls outcome reason")
    calls = observed["calls"]
    if "observer" in gaps:
        require(calls is None)
    else:
        require(type(calls) is int and 0 <= calls <= 64)
    require(observed["outcome"] in ("ACCEPTED", "REFUSED", "FAILED", "UNKNOWN"))
    require(observed["reason"] in REASONS)
    require(item["event_id"] == digest(ev))
    return item


def validate_transition(previous, current, decision):
    """Check one review or reliance change against the last explicit owner decision."""
    mutable = {"supersedes", "change", "review", "reliance"}
    require(all(previous[k] == value for k, value in current.items() if k not in mutable))
    if current["change"] == "RELIANCE":
        require(current["review"] == previous["review"] and decision != "WITHDRAWN")
        if current["reliance"] == "WITHDRAWN":
            require(decision == "LOCAL_REVIEW_ONLY")
        return
    require(current["change"] == "REVIEW" and previous["review"] != "WITHDRAWN")
    # A new review never inherits an earlier positive reliance decision.
    if decision == "WITHDRAWN":
        expected = "WITHDRAWN"
    elif current["review"] != "REVIEWED":
        expected = current["review"]
    else:
        expected = "REASSESS" if decision else "UNDECIDED"
    require(current["reliance"] == expected)


def validate_page(page):
    _fields(page, "items next_cursor has_more")
    _pin(page["next_cursor"])
    require(type(page["has_more"]) is bool)
    entries = page["items"]
    require(type(entries) is list and len(entries) <= 100 and (entries or not page["has_more"]))
    require(len({validate_event(item)["event_id"] for item in entries}) == len(entries))
    return page


def validate_receipt(receipt):
    _fields(receipt, "external_id source_receipt_sha256 delivery")
    _pin(receipt["source_receipt_sha256"])
    require(receipt["delivery"] in DELIVERY)
    require(isinstance(receipt["external_id"], str)
            and re.fullmatch("[A-Za-z0-9_-]{1,64}", receipt["external_id"]))
    return receipt


def validate_ack(ack):
    _fields(ack, "event_id receipt_id delivery partner_assessment authority_granted")
    _pin(ack["event_id"])
    _pin(ack["receipt_id"])
    require(ack["delivery"] in DELIVERY and ack["partner_assessment"] == "NOT_ASSESSED"
            and ack["authority_granted"] is False)
    return ack
