"""Check normal forecast scoring, native ordering, and exact calibration."""

import copy
import json

from check_fit_qualification import canonical, digest, execute, require


def observe_forecast(cli, forecast, work):
    work.mkdir()
    reference = work / "reference.json"
    payload = work / "payload.json"
    plan_file = work / "plan.json"
    scope = {"source_system": "demo", "tenant": "synthetic", "workspace": "forecast"}
    plan = {"schema": "syneqis-forecast-evaluation/v1", "scope": scope, "cases": []}
    for event, p, outcome in [("a", [1, 4], 0), ("b", [1, 2], 1), ("c", [3, 4], 1)]:
        case = {"event": event}
        for kind, field, value in [("forecast", "probability", p), ("outcome", "outcome", outcome)]:
            body = {"schema": f"syneqis-binary-{kind}/v1", "event": event, field: value}
            case[kind] = {"ref": {**scope, "kind": "EVIDENCE", "native_id": f"{event}-{kind}", "version": "01"},
                          "payload": body, "payload_sha256": digest(canonical(body))}
        plan["cases"].append(case)

    def populate(database, phases):
        for kind in phases:
            for case in plan["cases"]:
                reference.write_bytes(canonical(case[kind]["ref"]))
                payload.write_bytes(canonical(case[kind]["payload"]))
                execute(cli, ["record-import", "--db", database, "--identity", reference, "--payload", payload])
        result = json.loads(execute(cli, ["record-checkpoint", "--db", database]))
        return result["checkpoint_digest"]["hex"]

    database = work / "ordered.sqlite"
    plan["checkpoint_sha256"] = populate(database, ["forecast", "outcome"])

    def score(data, db=database, expected=0, wrong_pin=False):
        raw = canonical(data)
        plan_file.write_bytes(raw)
        return execute(forecast, ["--db", db, "--plan", plan_file, "--plan-sha256",
                                  "0" * 64 if wrong_pin else digest(raw), "--cli", cli], expected)

    received = score(plan)
    result = json.loads(received)
    require(received == score(plan), "Forecast score changed during exact replay")
    require(result["brier_mean"] == "1/8" and [b["count"] for b in result["calibration"]] == [0, 1, 1, 1]
            and result["calibration"][0]["observed_frequency"] is None
            and result["calibration"][3]["observed_frequency"] == "1", "Exact calibration disagreed with oracle")
    reversed_db = work / "reversed.sqlite"
    score({**plan, "checkpoint_sha256": populate(reversed_db, ["outcome", "forecast"])}, reversed_db, 1)
    score({**plan, "checkpoint_sha256": "0" * 64}, expected=1)
    score(plan, expected=1, wrong_pin=True)
    substituted = copy.deepcopy(plan)
    changed = substituted["cases"][0]["forecast"]
    changed["payload"]["probability"] = [0, 1]
    changed["payload_sha256"] = digest(canonical(changed["payload"]))
    score(substituted, expected=1)
    print("Forecasting: checked pre-outcome chronology, exact Brier and calibration, replay, and substitution refusals.")
