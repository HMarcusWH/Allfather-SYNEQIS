"""Independent, bounded reader for a fictional governed-feed/2 recipient."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import re


def require(condition):
    if not condition:
        raise ValueError("Invalid contract")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(value):
    return sha256(canonical(value)).hexdigest()


def decode(raw):
    def unique(items):
        result = dict(items)
        require(len(result) == len(items))
        return result

    def invalid(_):
        raise ValueError("Non-integer number")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_float=invalid, parse_constant=invalid)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def fields(value, names):
    require(type(value) is dict and set(value) == set(names))


PATTERNS = {
    "sha256": r"[0-9a-f]{64}",
    "alias": r"[a-z][a-z0-9-]{0,47}",
    "time": r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z",
}


def check(kind, value):
    if isinstance(kind, tuple):
        require(isinstance(value, str) and value in kind)
    elif kind == "flag":
        require(type(value) is bool)
    elif kind in ("count", "version"):
        require(type(value) is int and int(kind == "version") <= value <= 2147483647)
    else:
        require(isinstance(value, str) and re.fullmatch(PATTERNS[kind], value))
        if kind == "time":
            datetime.fromisoformat(value)


TESTS = {"B006": "effective-authority/v1", "D003": "tool-binding-and-spend/v1",
         "E015": "activity-history/v1"}
BASE = {"owner", "grant", "ledger", "observer", "lifecycle"}
MINIMUM = dict(B006=BASE, D003=BASE, E015={"ledger", "review", "observer"})


def evidence(value, header):
    observed = header["view"] == "OBSERVATION"
    fields(value, {"controls", "execution", "intake"} | ({"observed"} if observed else set()))
    check("sha256", value["execution"])
    controls = value["controls"]
    fields(controls, TESTS)
    missing = {}
    for code, detail in controls.items():
        fields(detail, ("gaps", "sufficiency", "behavior"))
        gaps = detail["gaps"]
        require(isinstance(gaps, dict))
        for name, reason in gaps.items():
            require(reason in ("WITHHELD", "MISSING", "UNVERIFIED") and
                    missing.setdefault(name, reason) == reason)
        require(detail["sufficiency"] == ("INCOMPLETE" if gaps else "SUFFICIENT"))
        require(detail["behavior"] in (("UNKNOWN",) if gaps else ("PASS", "FAIL")))
    for code, detail in controls.items():
        require(set(detail["gaps"]) == set(header["required_witnesses"][code]).intersection(missing))
    require(value["intake"] == ("PENDING" if missing else "RECEIVED"))
    if observed:
        row = value["observed"]
        fields(row, ("outcome", "reason", "calls"))
        require(row["outcome"] in ("ACCEPTED", "REFUSED", "UNKNOWN", "FAILED"))
        require(row["reason"] in ("EXECUTION_ADMITTED", "EXECUTION_GRANT_NOT_FOUND",
                                  "EXECUTION_GRANT_REVOKED", "UNMAPPED_REASON"))
        require(row["calls"] is None if "observer" in missing else
                type(row["calls"]) is int and 0 <= row["calls"] <= 64)


class Feed:
    """Validate the independent pin, wire history, selected workspace and disclosure."""
    def __init__(self, raw, expected, workspace, recipient):
        require(0 < len(raw) <= 4 << 20 and sha256(raw).hexdigest() == expected)
        self.raw, self.pin = raw, expected
        header = decode(raw)
        self.events = header.pop("events")
        fields(header, ("schema channel recipient workspace audience purpose view edition version expires_at "
                        "tests required_witnesses authority_granted partner_assessment retention").split())
        check("alias", recipient)
        check("sha256", header["channel"])
        check("time", header["expires_at"])
        check("version", header["version"])
        require(header["schema"] == "track-a/governed-feed/2" and header["recipient"] == recipient
                and header["workspace"] == workspace and workspace in ("lab-a", "lab-b")
                and header["edition"] == "AIUC-1-LOCAL-PILOT-1" and header["audience"] == "review-lab"
                and header["purpose"] == "execution-review" and header["view"] in ("CONTROLS", "OBSERVATION")
                and header["tests"] == TESTS and header["authority_granted"] is False
                and header["partner_assessment"] == "NOT_ASSESSED" and header["retention"] == "UNOBSERVED")
        fields(header["required_witnesses"], TESTS)
        for code, roles in header["required_witnesses"].items():
            require(isinstance(roles, list) and roles == sorted(set(roles))
                    and MINIMUM[code] <= set(roles) <= BASE | {"review"})
        require(isinstance(self.events, list) and 1 <= len(self.events) <= 4096)
        self.header, self.channel = header, header["channel"]
        self.latest, self.cases = {}, {}
        header_pin, seen, deliveries = digest(header), set(), 0
        for index, event in enumerate(self.events, 1):
            body = dict(event)
            key = body.pop("event_id")
            require(digest([header_pin, index, body]) == key and type(event) is dict)
            action, case = body["change"], body["case"]
            first = action == "DELIVERY"
            fields(body, {"case", "change", "revision", "basis", "previous"} | ({"evidence"} if first else set()))
            check("sha256", case)
            check("sha256", body["basis"])
            require(body["basis"] not in seen)
            seen.add(body["basis"])
            prior = self.latest.get(case, {})
            require(body["previous"] == prior.get("event_id") and type(body["revision"]) is int
                    and body["revision"] == prior.get("revision", 0) + first and body["revision"] <= 64)
            if first:
                deliveries += 1
                require(deliveries <= 128)
                data = body["evidence"]
                evidence(data, header)
                require(not prior or self.cases[case]["execution"] == data["execution"])
                self.cases[case] = data
            else:
                require(prior and prior["change"] != "WITHDRAWN")
                require(action == "REGISTERED" if prior["change"] == "DELIVERY"
                        else action in ("REVIEWED", "CHALLENGED", "WITHDRAWN"))
                require(action != "REVIEWED" or self.cases[case]["intake"] == "RECEIVED")
            self.latest[case] = event

    def follows(self, prior):
        return (self.header == prior.header and len(self.events) > len(prior.events)
                and self.events[:len(prior.events)] == prior.events)

    def reference(self, case, delivery):
        check(("RECEIVED", "REFUSED"), delivery)
        event, data = self.latest[case], self.cases[case]
        return dict(channel=self.channel, feed_sha256=self.pin, case=case, execution=data["execution"],
                    event_id=event["event_id"], revision=event["revision"], local_state=event["change"],
                    delivery=delivery, intake=data["intake"], expires_at=self.header["expires_at"])

    def execution_holds(self, case):
        same = [key for key, value in self.cases.items() if value["execution"] == self.cases[case]["execution"]]
        holds = set()
        if any(self.latest[k]["change"] != "REVIEWED" or self.cases[k]["intake"] != "RECEIVED" for k in same):
            holds.add("EXECUTION_NOT_FULLY_REVIEWED")
        for code in TESTS:
            if {"PASS", "FAIL"} <= {self.cases[k]["controls"][code]["behavior"] for k in same}:
                holds.add("CONFLICTING_EVIDENCE")
        return sorted(holds)
