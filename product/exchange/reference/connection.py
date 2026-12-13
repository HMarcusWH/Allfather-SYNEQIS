"""Set up, check or reconcile one pinned synthetic connection on IPv4 loopback."""
import argparse
from contextlib import closing
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import stat
import sys
from tempfile import NamedTemporaryFile

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from integration_ops import BY_ROLE, LIMIT, OPS, ROLES, items, openapi, read_inventory
from reference_wire import canonical, check, decode, digest, fields, require
from syneqis_sdk import Client, CONTRACT_SHA256, SDKError, VERSION

OFFER = dict(version=VERSION, contract_sha256=CONTRACT_SHA256)
FORMAT = "recipient-reference/connection/1"
COMMON = ("role", "journal_sha256", "evaluated_at", "channel", "feed_sha256", "profile_sha256",
          "profile_version", "authority_granted", "partner_assessment")
STATE = ("ready", "reasons", "slots_left")
EXTRA = {
    "negotiate": ("selected",),
    "ready": STATE,
    "diagnostics": (*STATE, "current", "held", "superseded", "inventory_sha256"),
    "reconcile": (*STATE, "matches", "head_matches", "missing", "unexpected", "held", "inventory_sha256"),
}


def read_json(path, private=False):
    limit = 4096 if private else 1 << 20
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        info = os.fstat(src.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit)
        if private:
            require(not info.st_mode & 0o077 and info.st_uid == os.getuid())
        data = src.read(limit + 1)
        require(len(data) <= limit)
        return decode(data)


def save(path, config):
    """Publish a complete pin set once. Role tokens and mutable heads stay outside it."""
    with NamedTemporaryFile(dir=path.parent) as out:
        out.write(canonical(config) + b"\n")
        out.flush()
        os.fsync(out.fileno())
        os.link(out.name, path)


class Refused(Exception):
    """Only locally constructed diagnostic messages may be printed."""


class Connection:
    def __init__(self, config, role_file):
        fields(config, ("schema", "port", "channel", "feed_sha256", "profile_sha256", "contract"))
        require(config["schema"] == FORMAT and config["contract"] == OFFER)
        if config["profile_sha256"] is not None:
            check("sha256", config["profile_sha256"])
        self.config = config
        self.tokens = read_json(role_file, private=True)
        fields(self.tokens, ROLES)
        self.client = Client(port=config["port"], channel=config["channel"],
                             feed_sha256=config["feed_sha256"], tokens=self.tokens)

    def request(self, name, role=None, body=None):
        headers = {}
        if role:
            headers = {"Authorization": "Bearer " + self.tokens[role], "Content-Type": "application/json",
                       "X-Pilot-Channel": self.config["channel"], "X-Feed-SHA256": self.config["feed_sha256"]}
        with closing(HTTPConnection("127.0.0.1", self.config["port"], timeout=8)) as peer:
            peer.request("GET" if body is None else "POST", OPS + "/" + name,
                         None if body is None else canonical(body), headers)
            with peer.getresponse() as response:
                if response.status != 200:
                    raise Refused(f"{name} returned HTTP {response.status}")
                require(response.headers.get_content_type() == "application/json"
                        and "Content-Encoding" not in response.headers)
                raw = response.read((2 << 20) + 1)
                require(len(raw) <= 2 << 20 and response.length in (None, 0))
                if "Content-Length" in response.headers:
                    require(response.headers.get_all("Content-Length") == [str(len(raw))]
                            and "Transfer-Encoding" not in response.headers)
                data = decode(raw)
        if role:
            fields(data, (*COMMON, *EXTRA[name]))
            check("sha256", data["journal_sha256"])
            check("time", data["evaluated_at"])
            check("count", data["profile_version"])
            require(data["role"] == role and data["authority_granted"] is False
                    and data["partner_assessment"] == "NOT_ASSESSED"
                    and all(data[key] == self.config[key] for key in ("channel", "feed_sha256", "profile_sha256"))
                    and (data["profile_version"] == 0) == (data["profile_sha256"] is None))
            if name != "negotiate":
                check("count", data["slots_left"])
                require(data["ready"] is True and data["reasons"] == [] and 0 < data["slots_left"] <= LIMIT)
        return data

    def inspect(self, expected_head=None):
        """Require a stable journal during both role checks, before returning a usable client."""
        self.client.connect()
        require(self.request("health") == {"status": "UP"})
        require(digest(self.request("openapi.json")) == digest(openapi()))
        offer = dict(offers=[OFFER], profile_sha256=self.config["profile_sha256"])
        snapshots, reports, remaining = set(), {}, set()
        for role in ROLES:
            choice = self.request("negotiate", role, offer)
            require(choice["selected"] == OFFER)
            ready = self.request("ready", role)
            diag = self.request("diagnostics", role)
            for row in (choice, ready, diag):
                snapshots.add((row["journal_sha256"], row["profile_version"]))
            require(ready["slots_left"] == diag["slots_left"])
            remaining.add(diag["slots_left"])
            check("sha256", diag["inventory_sha256"])
            for key in ("current", "held", "superseded"):
                check("count", diag[key])
            require(diag["held"] <= diag["current"] and diag["current"] + diag["superseded"] <= LIMIT)
            reports[role] = {k: diag[k] for k in ("current", "held", "superseded", "inventory_sha256")}
        if len(snapshots) != 1 or len(remaining) != 1:
            raise Refused("Journal changed during setup")
        head, version = snapshots.pop()
        slots = remaining.pop()
        minimum = 1 + int(version > 0) + sum(row["current"] + row["superseded"] for row in reports.values())
        require(minimum <= LIMIT - slots)
        if expected_head is not None and expected_head != head:
            raise Refused("Journal checkpoint mismatch")
        return dict(journal_sha256=head, profile_version=version, slots_left=slots, contract=OFFER, roles=reports)

    def reconcile(self, snapshot, report):
        # A custom peer may supply a minimal retained inventory instead of the bundled report.
        allowed_names = set.union(*BY_ROLE.values())
        inventory = read_inventory(report["current"], allowed_names)
        if set(report) != {"journal_sha256", "current"}:
            require(report["result"] == "PASS" and report["scope"] == "LOCAL_SYNTHETIC"
                    and report["authority_granted"] is False and report["partner_assessment"] == "NOT_ASSESSED"
                    and report["contract_sha256"] == CONTRACT_SHA256
                    and all(report[k] == self.config[k] for k in ("channel", "feed_sha256")))
            fields(report["receipts"], allowed_names)
            history = report["history"]
            require(report["resources"] == len(allowed_names) and type(history) is list and len(history) == 2)
            for pin in history:
                check("sha256", pin)
            baseline = set(report["receipts"].items())
            require(inventory == baseline | {("IP-003", history[-1])}
                    and len(inventory) == len(allowed_names) + 1
                    and history[0] not in {pin for _, pin in inventory})
        head = report["journal_sha256"]
        check("sha256", head)
        exact = True
        for role, diag in snapshot["roles"].items():
            allowed = BY_ROLE[role]
            expected = {row for row in inventory if row[0] in allowed}
            comparison = self.request("reconcile", role, dict(journal_sha256=head, current=items(expected)))
            require(comparison["journal_sha256"] == snapshot["journal_sha256"]
                    and comparison["slots_left"] == snapshot["slots_left"]
                    and comparison["profile_version"] == snapshot["profile_version"])
            missing, unexpected, held = (read_inventory(comparison[k], allowed)
                                         for k in ("missing", "unexpected", "held"))
            require(missing <= expected and not (unexpected & expected))
            actual = (expected - missing) | unexpected
            require(held <= actual and len(held) == diag["held"] and len(actual) == diag["current"])
            require(digest(items(actual)) == diag["inventory_sha256"] == comparison["inventory_sha256"])
            same = head == snapshot["journal_sha256"]
            matches = same and not missing and not unexpected
            require(comparison["head_matches"] is same and comparison["matches"] is matches)
            exact &= matches
            diag.update(missing=items(missing), unexpected=items(unexpected), held_receipts=items(held))
        snapshot.update(matches=exact, head_matches=head == snapshot["journal_sha256"])
        return exact


def open_client(config, role_file, expected_head=None):
    """Recheck a saved connection before obtaining a typed SDK client."""
    connection = Connection(read_json(config), role_file)
    connection.inspect(expected_head)
    return connection.client


def run(args):
    if args.command == "setup":
        config = dict(schema=FORMAT, port=args.port, channel=args.channel, feed_sha256=args.feed_sha256,
                      profile_sha256=args.profile_sha256, contract=OFFER)
    else:
        config = read_json(args.config)
    connection = Connection(config, args.role_file)
    snapshot = connection.inspect(args.expect_head)
    result = "READY"
    if args.command == "setup":
        save(args.config, config)
    if args.command == "reconcile":
        if not connection.reconcile(snapshot, read_json(args.inventory)):
            result = "MISMATCH"
        elif any(r["held"] for r in snapshot["roles"].values()):
            result = "HELD"
        else:
            result = "MATCH"
    return dict(snapshot, result=result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("setup", "check", "reconcile"):
        p = commands.add_parser(command, allow_abbrev=False)
        p.add_argument("--config", type=Path, required=True)
        p.add_argument("--role-file", type=Path, required=True)
        p.add_argument("--expect-head")
        if command == "setup":
            p.add_argument("--port", type=int, required=True)
            p.add_argument("--channel", required=True)
            p.add_argument("--feed-sha256", required=True)
            p.add_argument("--profile-sha256")
        elif command == "reconcile":
            p.add_argument("--inventory", type=Path, required=True)
    try:
        report = run(parser.parse_args())
    except (Refused, SDKError, OSError, HTTPException, ValueError, KeyError, TypeError, RecursionError) as exc:
        reason = str(exc) if isinstance(exc, Refused) else "Check inputs, local state and contract compatibility"
        report = dict(result="REFUSED", reason=reason)
    print(json.dumps(dict(report, authority_granted=False, partner_assessment="NOT_ASSESSED"), sort_keys=True))
    return int(report["result"] not in ("READY", "MATCH"))


if __name__ == "__main__":
    sys.exit(main())
