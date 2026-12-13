"""Exercise a separate synthetic recipient using the published 75-operation proposal.

Supply a disposable local service and its two temporary roles. Fresh writes the
reviewed examples and one correction history. All other phases require existing
records. The runner uses only the standard library and the generated JSON files.
"""
import argparse
from contextlib import closing
from datetime import datetime
from hashlib import sha256
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import re
import stat


ASSETS = Path(__file__).resolve().parent / "generated"
ROLES = ("intake", "reviewer")
ADVANCES = {
    "challenged": "cbe75355aa26fa49f95fff7dacf0a1eab05fe2faa35d5b72f59f23b93efe874a",
    "corrected": "47c92a7cbffe4f1630a390e42e73fb0f0340cb8b9b7ff7c360515c250ed2d02a",
}

# Selected domain outcomes for the published inputs. Compare independently of
# the receiver's own evaluators and never infer operational acceptance.
OUTCOMES = {
    "IP-001": dict(state="REVIEWED", revision=1),
    "IP-002": dict(control="B006", version=1),
    "IP-003": dict(score_changed=False),
    "IP-004": dict(alert_rate_delta=dict(numerator=1, denominator=20), detector_promoted=False),
    "IP-005": dict(ratio=dict(numerator=6, denominator=10), unresolved=2, excluded=2),
    "IP-006": dict(activated=False),
    "IP-007": dict(task_written=False),
    "IP-008": dict(control_changed=False),
    "IP-009": dict(missing=0, behavior="PASS"),
    "IP-010": dict(in_denominator=True, waiver_applied=False),
    "IP-011": dict(relation="DIRECT"),
    "IP-012": dict(expected=7, distinct=7, members_verified=False, signature_verified=False),
    "IP-013": dict(invited=False, signed_off=False),
    "IP-014": dict(state="CURRENT", renewed=False),
    "IP-015": dict(observation="SUCCESS", due=True),
    "IP-016": dict(occurrence="occurrence-a", finding_version=1),
    "IP-017": dict(finding_closed=False),
    "IP-018": dict(execution_granted=False),
    "IP-019": dict(risk_accepted=False, inherent=12, residual=6),
    "IP-020": dict(incident_closed=False),
    "IP-021": dict(notice_sent=False),
    "IP-022": dict(written_retention_days=7, observed_retention_days=7),
    "IP-023": dict(cases_compared=1, activated=False),
    "IP-024": dict(grant_created=False),
    "IP-025": dict(exception_applied=False),
    "IP-026": dict(grant_created=False),
    "IP-027": dict(personnel_decision="NONE"),
    "IP-028": dict(sufficiency="REVIEW_REQUIRED"),
    "IP-029": dict(edge="CURRENT"),
    "IP-030": dict(lifecycle_changed=False),
    "IP-031": dict(supplier_changed=False),
    "IP-032": dict(milestone="OWNER_PENDING"),
    "IP-033": dict(published=False),
    "IP-034": dict(sdk_called=False),
    "IP-035": dict(expected_sources=1, observed_sources=1),
    "IP-036": dict(notifications_sent=0),
    "IP-037": dict(credential_issued=False),
}


class Failure(Exception):
    """Messages are local test names, never service responses or role values."""


def check(condition, message):
    if not condition:
        raise Failure(message)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(value):
    return sha256(encode(value)).hexdigest()


def decode(raw):
    def unique(pairs):
        obj = dict(pairs)
        check(len(pairs) == len(obj), "duplicate JSON field")
        return obj

    def invalid(_):
        raise Failure("expected integer JSON numbers")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid, parse_float=invalid)


def is_pin(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value)


def roles(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        check(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077 and info.st_size <= 4096,
              "use a private local role file")
        values = decode(source.read(4097))
    check(isinstance(values, dict) and set(values) == set(ROLES)
          and all(is_pin(v) for v in values.values()) and len(set(values.values())) == 2,
          "expected two distinct disposable role values")
    return values


class Suite:
    def __init__(self):
        self.step = "arguments"
        self.checks = self.held = 0
        self.receipts = {}
        self.heads = set()

    def request(self, path, status, role=None, body=None):
        headers = {}
        if role:
            headers = {"Authorization": "Bearer " + self.tokens[role], "X-Pilot-Channel": self.args.channel,
                       "X-Feed-SHA256": self.args.feed_sha256, "Content-Type": "application/json"}
        raw = None if body is None else encode(body)
        with closing(HTTPConnection("127.0.0.1", self.args.port, timeout=5)) as connection:
            connection.request("GET" if raw is None else "POST", path, raw, headers)
            with connection.getresponse() as response:
                check(response.status == status, f"expected HTTP {status}, received {response.status}")
                check(response.headers.get_content_type() == "application/json", "expected JSON response")
                limit = 65536 if role else 2 << 20
                data = response.read(limit + 1)
                check(len(data) <= limit and response.length in (0, None), "invalid response length")
        reply = decode(data)
        check(type(reply) is dict, "expected object")
        if status >= 400:
            check(set(reply) == {"error"} and isinstance(reply["error"], str), "invalid refusal")
        self.checks += 1
        return reply

    def setup(self, args):
        self.args = args
        self.head = args.expect_head
        check(1 <= args.port <= 65535, "invalid port")
        check((self.head is None or is_pin(self.head)) and (args.phase != "replay" or self.head)
              and (args.phase != "fresh" or self.head is None), "use --expect-head on replay, omit on fresh")
        self.step = "fixtures"
        contract = decode((ASSETS / "SYNEQIS-Reference-OpenAPI.json").read_bytes())
        self.contract_pin = digest(contract)
        cases = decode((ASSETS / "requests.json").read_bytes())
        self.rows = {case["id"]: case for case in cases}
        check(len(cases) == 37 and set(self.rows) == set(OUTCOMES), "expected the 37 published cases")
        source = self.rows["IP-001"]["body"]["payload"]
        check(args.channel == source["channel"]
              and args.feed_sha256 == ADVANCES.get(args.phase, source["feed_sha256"]),
              "phase requires its bundled example and channel")
        self.delivery = dict(schema="track-a/delivery-return/2", channel=args.channel,
                             event_id=source["event_id"], delivery="RECEIVED",
                             authority_granted=False, partner_assessment="NOT_ASSESSED")
        self.ancestors = {}
        for i, row in self.rows.items():
            route = contract["paths"][row["path"]]["post"]
            check(route["tags"] == [i] and route["x-local-role"] == row["role"]
                  and encode(route["requestBody"]["content"]["application/json"]["example"]) == encode(row["body"]),
                  "requests disagree with published contract")
            parents = row["body"]["dependencies"]
            self.ancestors[i] = set(parents).union(*(self.ancestors[p] for p in parents))
            for parent, pin in parents.items():
                check(pin == self.pin(parent, self.rows[parent]["body"]), "inconsistent fixture dependency")
        self.step = "role file"
        self.tokens = roles(args.role_file)
        self.step = "discovery"
        check(digest(self.request("/reference/v1/openapi.json", 200)) == self.contract_pin,
              "incompatible OpenAPI document")

    def pin(self, i, body):
        return digest(["recipient-reference/1", self.args.channel, i, body])

    def expected_holds(self, i):
        if self.args.phase not in ADVANCES:
            return set()
        if i == "IP-001":
            return {"EXECUTION_NOT_FULLY_REVIEWED", "SOURCE_ADVANCED"}
        reasons = {"IP-001_HELD"} if "IP-001" in self.ancestors[i] else set()
        if self.args.phase == "corrected":
            if i == "IP-002":
                reasons.add("SOURCE_DOES_NOT_SUPPORT")
            if "IP-002" in self.ancestors[i]:
                reasons.add("IP-002_HELD")
        return reasons

    def verify_details(self, i, details, held):
        check(type(details) is dict and encode({k: details.get(k) for k in OUTCOMES[i]}) == encode(OUTCOMES[i]),
              "unexpected domain outcome")
        if i == "IP-001":
            check(encode(details.get("delivery_return")) == encode(self.delivery)
                  and details.get("delivery_sha256") == digest(self.delivery), "incorrect delivery return")
        if i == "IP-002":
            if held:
                check("declaration" not in details and "declaration_sha256" not in details, "obsolete declaration")
            else:
                expected = dict(schema="track-a/declared-disposition/2", event_id=self.delivery["event_id"],
                                receipt_sha256=digest(self.delivery), reviewer="example-reviewer",
                                control="B006", disposition="SUPPORTED")
                check(details.get("declaration") == expected and details.get("declaration_sha256") == digest(expected),
                      "incorrect declaration")

    def view(self, i, body, action, extra=()):
        row = self.rows[i]
        self.step = i + " " + action
        pin = self.pin(i, body)
        if action == "read":
            view = self.request(row["path"] + "/" + pin, 200, row["role"])
        else:
            view = self.request(row["path"], 201 if action == "create" else 200, row["role"], body)
        holds = self.expected_holds(i).union(extra)
        expected = dict(integration=i, record=body, receipt_sha256=pin, effect="REFERENCE_ONLY",
                        partner_assessment="NOT_ASSESSED", authority_granted=False,
                        stage="HELD" if holds else "RECORDED", holds=sorted(holds))
        check(set(view) == set(expected) | {"details", "evaluated_at", "journal_sha256"}
              and encode({k: view[k] for k in expected}) == encode(expected), "unexpected receipt or disposition")
        check(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", view["evaluated_at"]),
              "invalid evaluation time")
        datetime.fromisoformat(view["evaluated_at"])
        self.verify_details(i, view["details"], holds)
        head = view["journal_sha256"]
        check(is_pin(head) and head not in self.tokens.values() and head != "0"*64, "invalid journal head")
        if action == "create":
            check(head not in self.heads, "journal did not advance")
        else:
            check(self.head is None or head == self.head, "journal checkpoint mismatch")
        self.head = head
        self.heads.add(head)
        return pin

    def baseline(self):
        for i, row in self.rows.items():
            path, role, body = row["path"], row["role"], row["body"]
            other = "intake" if role == "reviewer" else "reviewer"
            # On a restart read first. Never recreate missing records to make replay pass.
            if self.args.phase != "fresh":
                self.view(i, body, "read")
            self.step = i + " role refusal on write"
            self.request(path, 403, other, body)
            self.step = i + " payload refusal"
            self.request(path, 422, role, dict(body, payload={}))
            if self.args.phase == "fresh":
                self.view(i, body, "create")
            self.step = i + " role refusal on read"
            self.request(path + "/" + self.pin(i, body), 403, other)
            self.view(i, body, "retry")
            self.receipts[i] = self.view(i, body, "read")
            self.held += int(bool(self.expected_holds(i)))

    def correction(self):
        i = "IP-003"
        row = self.rows[i]
        body = dict(row["body"], record_id="conformance-evidence")
        first = dict(body, payload=dict(body["payload"], receipts="PENDING"))
        second = dict(body, previous_sha256=self.pin(i, first), version=2)
        if self.args.phase == "fresh":
            self.view(i, first, "create", ["RECEIPTS_PENDING"])
            self.step = i + " predecessor refusal"
            self.request(row["path"], 409, row["role"], dict(second, previous_sha256=self.receipts[i]))
            self.view(i, first, "read", ["RECEIPTS_PENDING"])
            self.view(i, second, "create")
        elif self.args.phase in ADVANCES:
            self.step = i + " stale dependency refusal"
            self.request(row["path"], 409, row["role"], dict(body, record_id="stale-dependency"))
        history = []
        for entry, extra in ((first, ["RECEIPTS_PENDING", "SUPERSEDED"]), (second, [])):
            history.append(self.view(i, entry, "read", extra))
            self.view(i, entry, "retry", extra)
        return history

    def report(self, args):
        self.setup(args)
        self.baseline()
        history = self.correction()
        current = [dict(integration=i, receipt_sha256=pin) for i, pin in self.receipts.items()]
        current.append(dict(integration="IP-003", receipt_sha256=history[-1]))
        return dict(result="PASS", phase=args.phase, channel=args.channel, feed_sha256=args.feed_sha256,
                    journal_sha256=self.head, contract_sha256=self.contract_pin, current=current,
                    receipts=self.receipts, history=history)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Failure("invalid arguments, see --help")


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--role-file", required=True, type=Path)
    parser.add_argument("--channel", required=True)
    parser.add_argument("--feed-sha256", required=True)
    parser.add_argument("--phase", choices=("fresh", "replay", *ADVANCES), default="fresh")
    parser.add_argument("--expect-head", help="Retained journal_sha256, required for replay")
    suite = Suite()
    try:
        report = suite.report(parser.parse_args())
    except (Failure, HTTPException, OSError, ValueError, TypeError, LookupError, RecursionError) as exc:
        # A peer may include sensitive or misleading content in any error field.
        message = str(exc) if isinstance(exc, Failure) else "unavailable or invalid input"
        report = dict(result="FAIL", failure=dict(step=suite.step, reason=message))
    report.update(scope="LOCAL_SYNTHETIC", authority_granted=False, partner_assessment="NOT_ASSESSED",
                  checks=suite.checks, resources=len(suite.receipts), held=suite.held)
    print(json.dumps(report, sort_keys=True))
    return int(report["result"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
