#!/usr/bin/env python3
"""Rehearse a pinned control and identity mapping against a scoped feed offline."""
import argparse
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
# Reuse exactly the recipient reader, including predecessor and scope checks.
reader = HERE / "syneqis-governed-feed" if HERE.name == "bin" else HERE.parent / "api/governed_feed.py"
wire = SimpleNamespace(**runpy.run_path(str(reader)))
from contract import encode


def binding(feed):
    return {k: feed[k] for k in ("channel", "recipient", "workspace", "audience", "purpose",
                                "view", "edition", "version")}


INTERFACES = ("offline-feed-v2", "loopback-feed-v2")


def example(feed, start, interface=INTERFACES[0]):
    """A fictional mapping for the selected channel. Never a grant."""
    wire.require(wire.timestamp(start) < feed["expires_at"])
    controls = {code: dict(test=test, witnesses=feed["required_witnesses"][code],
                           target="fictional-" + code.lower(), rule_version=1,
                           applicability="IN_SCOPE", exclusion=None)
                for code, test in feed["tests"].items()}
    return dict(schema="track-a/pilot-mapping/1", source=binding(feed),
                target=dict(tenant="example-tenant", workspace="example-workspace",
                            edition="example-edition", interface=interface,
                            submitter="example-service", reviewer="example-reviewer"),
                controls=controls, valid_from=start, valid_until=feed["expires_at"],
                grant_order="UNIQUE_POSITION_THEN_WINDOW_THEN_LATEST",
                incomplete="HOLD", assessment_owner="RECIPIENT")


def validate(plan, feed):
    wire.fields(plan, "schema source target controls valid_from valid_until grant_order incomplete assessment_owner")
    wire.require(plan["schema"] == "track-a/pilot-mapping/1" and
                 encode(plan["source"]) == encode(binding(feed)) and
                 plan["grant_order"] == "UNIQUE_POSITION_THEN_WINDOW_THEN_LATEST" and
                 plan["incomplete"] == "HOLD" and plan["assessment_owner"] == "RECIPIENT")
    wire.require(wire.timestamp(plan["valid_from"]) < wire.timestamp(plan["valid_until"]))
    target = plan["target"]
    wire.fields(target, "tenant workspace edition interface submitter reviewer")
    for value in target.values():
        wire.label(value)
    wire.require(target["interface"] in INTERFACES and target["submitter"] != target["reviewer"])
    controls = plan["controls"]
    wire.fields(controls, "B006 D003 E015")
    for code, row in controls.items():
        wire.fields(row, "test witnesses target rule_version applicability exclusion")
        wire.label(row["target"])
        wire.require(row["test"] == feed["tests"][code] and
                     row["witnesses"] == feed["required_witnesses"][code] and
                     type(row["rule_version"]) is int and 1 <= row["rule_version"] <= 2147483647)
        if row["applicability"] == "EXCLUDED":
            wire.label(row["exclusion"])
        else:
            wire.require(row["applicability"] == "IN_SCOPE" and row["exclusion"] is None)
    wire.require(len({row["target"] for row in controls.values()}) == len(controls))


def comparisons(controls, current, evidence, valid):
    groups = {}
    for case, observation in evidence.items():
        groups.setdefault(observation["execution"], []).append(case)
    for execution, cases in sorted(groups.items()):
        for code, mapping in sorted(controls.items()):
            # Keep all contributing latest records. A complete sibling cannot
            # hide a gap, challenge or withdrawal in another disclosure.
            records = []
            holds = set()
            if not valid:
                holds.add("OUTSIDE_WINDOW")
            if mapping["applicability"] == "EXCLUDED":
                holds.add("EXCLUDED")
            for case in sorted(cases):
                event = current[case]
                state = event["change"]
                detail = evidence[case]["controls"][code]
                records.append(dict(event_id=event["event_id"], revision=event["revision"],
                                    local_state=state, **detail))
                if state != "REVIEWED":
                    holds.add(state if state in ("CHALLENGED", "WITHDRAWN") else "UNREVIEWED")
                if detail["sufficiency"] != "SUFFICIENT":
                    holds.add("INCOMPLETE")
            if {r["behavior"] for r in records} >= {"PASS", "FAIL"}:
                holds.add("CONFLICT")
            yield dict(execution=execution, control=code, target=mapping["target"],
                       rule_version=mapping["rule_version"], exclusion=mapping["exclusion"],
                       records=records, holds=sorted(holds), stage="HELD" if holds else "FOR_RECIPIENT_REVIEW")


def compare_return(reply, result, plan, feed, by_id):
    """Compare recipient-declared decisions with exact imports of the reviewed event set."""
    wire.fields(reply, "schema mapping_sha256 feed_sha256 reviewer decisions")
    wire.require(reply["schema"] == "track-a/pilot-return/1" and
                 reply["mapping_sha256"] == result["mapping_sha256"] and
                 reply["feed_sha256"] == result["feed_sha256"] and
                 reply["reviewer"] == plan["target"]["reviewer"])
    eligible = {(r["execution"], r["target"]): r for r in result["comparisons"] if not r["holds"]}
    items = reply["decisions"]
    wire.require(isinstance(items, list) and 1 <= len(items) <= len(eligible))
    for decision in items:
        wire.fields(decision, "execution target disposition receipts")
        group = eligible.pop((decision["execution"], decision["target"]))
        wire.require(decision["disposition"] in ("SUPPORTED", "ADVERSE", "UNKNOWN"))
        expected = [wire.receipt(feed, by_id[r["event_id"]], "RECEIVED") for r in group["records"]]
        wire.require(encode(decision["receipts"]) == encode(expected))
        group["recipient_declaration"] = decision["disposition"]


def check(args):
    wire.label(args.recipient)
    feed, current, evidence, by_id = wire.read_feed(args)
    if args.command == "example":
        return example(feed, args.valid_from, args.interface)
    plan = wire.read(args.mapping, args.mapping_sha256, 65536)
    validate(plan, feed)
    end = min(plan["valid_until"], feed["expires_at"])
    valid = plan["valid_from"] <= wire.timestamp(args.at) < end
    rows = list(comparisons(plan["controls"], current, evidence, valid))
    result = dict(schema="track-a/pilot-comparison/1", mapping_sha256=args.mapping_sha256,
                  feed_sha256=args.feed_sha256, as_of=args.at, valid_until=end,
                  window="CURRENT" if valid else "OUTSIDE_WINDOW", target=plan["target"],
                  comparisons=rows, executions=len({r["execution"] for r in rows}),
                  held=sum(bool(r["holds"]) for r in rows), authority_granted=False,
                  partner_assessment="NOT_ASSESSED", reviewer_authenticated=False,
                  receipt_custody="UNVERIFIED", return_sha256=args.reply_sha256)
    wire.require((args.reply is None) == (args.reply_sha256 is None))
    if args.reply:
        compare_return(wire.read(args.reply, args.reply_sha256), result, plan, feed, by_id)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for action in ("example", "compare"):
        cmd = sub.add_parser(action)
        cmd.add_argument("--feed", required=True, type=Path)
        cmd.add_argument("--feed-sha256", required=True)
        cmd.add_argument("--recipient", required=True)
        cmd.add_argument("--workspace", choices=wire.TARGETS, required=True)
        cmd.add_argument("--previous", type=Path)
        cmd.add_argument("--previous-sha256")
        if action == "example":
            cmd.add_argument("--valid-from", required=True)
            cmd.add_argument("--interface", choices=INTERFACES, default=INTERFACES[0])
            continue
        cmd.add_argument("--at", required=True)
        cmd.add_argument("--mapping", required=True, type=Path)
        cmd.add_argument("--mapping-sha256", required=True)
        cmd.add_argument("--reply", type=Path)
        cmd.add_argument("--reply-sha256")
    args = parser.parse_args()
    try:
        result = check(args)
        sys.stdout.buffer.write(encode(result) + b"\n")
        return 10 if result.get("held") else 0
    except (TypeError, KeyError, OSError, ValueError, IndexError, OverflowError, RecursionError, AttributeError):
        parser.exit(20, "Check the retained pins, feed, mapping and recipient declaration.\n")


if __name__ == "__main__":
    sys.exit(main())
