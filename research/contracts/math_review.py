#!/usr/bin/env python3
"""Replay a pinned, local mathematical witness and bind it to a native R00 comparison."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import stat
import subprocess
import sys
import tempfile


INSTALL = Path(__file__).resolve().parents[1]
MIB = 1 << 20
BUDGET = {"steps": 1, "wall_ms": 30000, "output_bytes": MIB, "memory_bytes": 256 * MIB}
# One step represents one invocation of the selected bounded checker.
PROFILES = {
    "affine": ("syneqis-re2-check", ("proof", "goal", "policy"), "planar affine minimum"),
    "rational_add": ("syneqis-re2-check", ("request",), "signed rational addition"),
    "common_channel": ("syneqis-ffbbp-check", ("request",), "finite common-channel bound"),
    "binary_error": ("syneqis-ffbbp-check", ("request",), "binary decision error bound"),
    "residence": ("syneqis-permansson", ("request",), "finite fully observed residence"),
}
RESULT_SCHEMA = "schemas/v1/research-result.schema.json"


def require(test, message):
    if not test:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def unique(pairs):
    require(len(pairs) == len(dict(pairs)), "Duplicate JSON field")
    return dict(pairs)


def take(path, pin, limit=MIB):
    require(isinstance(pin, str) and re.fullmatch("[0-9a-f]{64}", pin), "Invalid SHA-256")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "Expected a regular file")
        data = stream.read(limit + 1)
    require(len(data) <= limit and sha(data) == pin, f"Size or digest mismatch for {path.name}")
    return data


def cap_checker():
    resource.setrlimit(resource.RLIMIT_AS, (BUDGET["memory_bytes"],) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (BUDGET["output_bytes"],) * 2)


def replay(work, source, operation, roles, inputs):
    # Only the fixed, installation-pinned local checker runs. No module or
    # executable path is supplied by the submission.
    checker = work / "checker.py"
    checker.write_bytes(source)
    for name in roles:
        (work / name).write_bytes(inputs[name])
    if operation == "residence":
        (work / "witness").write_bytes(inputs["witness"])
        argv = ["check", "request", "witness"]
    elif operation == "affine":
        argv = list(roles)
    else:
        argv = ["rational-add" if operation == "rational_add" else operation, "request"]
    with tempfile.TemporaryFile(dir=work) as out:
        result = subprocess.run([sys.executable, "-I", "-B", checker, *argv], cwd=work, preexec_fn=cap_checker,
                                stdout=out, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=BUDGET["wall_ms"] / 1000, env={"PATH": os.defpath, "LC_ALL": "C"})
        require(result.returncode == 0, "Mathematical checker refused this witness")
        out.seek(0)
        data = out.read(MIB + 1)
    require(0 < len(data) <= MIB, "Invalid mathematical output size")
    record = json.loads(data, object_pairs_hook=unique)
    if operation == "residence":
        require(record["status"] == "PASS", "Independent Bellman check failed")
    else:
        require(data == inputs["witness"], "Mathematical output differs from retained bytes")
        if operation == "affine":
            require(record["status"] == "established", "Goal was not established")
        elif operation == "rational_add":
            require(isinstance(record, list) and len(record) == 2, "Invalid rational pair")
        else:
            require(record["operation"] == operation and record["result"]["contraction"] is True
                    and (operation != "binary_error" or record["result"]["bound"] is True),
                    "Observation bound was not established")
    return data


def documents(plan, plan_bytes, source, result_schema, checked, manifest_pin):
    """Use a closed integer digest vector for the existing R00 input vocabulary.

    The checker replay above consumed the full retained inputs. A large
    Permansson witness stays with the reviewer, outside the 1 MiB R00 object.
    """
    payloads = {}

    def raw(data):
        pin = sha(data)
        payloads[pin] = data
        return {"algorithm": "sha256", "profile": "sha256-raw-v1", "hex": pin}

    def ref(kind, data, name="math-review", revision="1"):
        return {"format": kind, "source": name, "revision": revision, "digest": raw(data)}

    def wire(value):
        return {"algorithm": "sha256", "profile": "syneqis-wire-v1", "hex": sha(encode(value))}

    op = plan["operation"]
    checker, _, model = PROFILES[op]
    basis = {"profile": "syneqis-math-observation/v1", "operation": op, "model": model,
             "plan_sha256": sha(plan_bytes), "manifest_sha256": manifest_pin, "inputs": plan["inputs"],
             "checked_output_sha256": sha(checked), "checker_source_sha256": sha(source)}
    observation = raw(encode(basis))
    # The question is independent of the witness. Different receipts for
    # identical inputs must leave the declared goal and input unchanged.
    target = ref("json", encode({"operation": op, "context": plan["context"], "question": model,
                                 "goal_sha256": plan["inputs"].get("goal")}))
    sources = {k: v for k, v in plan["inputs"].items() if k != "witness"}
    input_digest = hashlib.sha256(encode(sources)).digest()
    words = {f"w{i}": int.from_bytes(input_digest[4*i:4*i+4], "big") for i in range(8)}
    declared = ref("json", encode(words))
    schema = {"$id": "https://example.invalid/syneqis/math-digest/v1",
              "$schema": "https://json-schema.org/draft/2020-12/schema",
              "type": "object", "additionalProperties": False, "required": sorted(words),
              "properties": {k: {"type": "integer", "minimum": 0, "maximum": 4294967295} for k in words}}
    policy = ref("r00.policy.v1", encode({"type": "r00.policy.v1", "declared_input": declared,
                 "operation_revision": "1", "model": ref("text", model.encode()), "assumptions": []}))
    service = "local-math-review"
    request = {"type": "r00.request.v1", "service": service, "operation": op, "revision": "1",
               "target": target, "input": declared, "policy": policy, "budget": BUDGET}
    checker_source = raw(source)
    catalogue = {"type": "r00.catalogue.v1", "entries": [
        {"operation": op, "operation_revision": "1", "service": service, "service_release": "1",
         "checker": checker, "checker_source": checker_source, "input_schema": raw(encode(schema)),
         "output_schema": raw(result_schema), "eligibility": raw(b"Local synthetic mathematical replay only")}]}
    claim = {"schema": "syneqis-analytical-claim/v1", "claim_id": op,
             "scope": {"domain": "local-math", "context": plan["context"]},
             "statement": f"The {model} checker accepted witness {plan['inputs']['witness']}."}
    output = raw(encode(claim))
    result = {"schema_version": "1.0", "result_id": observation["hex"], "service_id": service,
              "service_release": "1", "operation_id": op, "target_digest": target["digest"],
              "input_digest": declared["digest"], "assumptions": [], "resource_budget": BUDGET,
              "result_status": "CHECKED_SCOPED", "output_ref": "sha256:" + output["hex"],
              "checker_release": checker, "receipt_refs": ["sha256:" + observation["hex"]], "residuals": []}
    report = {"type": "r00.checker-report.v1", "checker": checker, "checker_source": checker_source,
              "catalogue": wire(catalogue), "request": wire(request), "result": wire(result),
              "policy": policy["digest"], "input": declared["digest"], "target": target["digest"],
              "output": output, "observation": observation, "residuals": []}
    receipt = {"input": declared["digest"], "target": target["digest"], "result": report["result"],
               "checker_revision": checker,
               "report": ref("r00.checker-report.v1", encode(report), checker, checker_source["hex"])}
    records = {"request": request, "catalogue": catalogue, "result": result, "report": report, "receipt": receipt}
    return records, payloads, basis


def write(folder, records, payloads):
    folder.mkdir(mode=0o700)
    (folder / "payloads").mkdir()
    for name, value in records.items():
        (folder / f"{name}.json").write_bytes(encode(value))
    for pin, value in payloads.items():
        (folder / "payloads" / pin).write_bytes(value)


def evaluate(args):
    manifest = json.loads(take(INSTALL / "install-manifest.json", args.manifest_sha256), object_pairs_hook=unique)
    require(manifest["schema"] == "syneqis-development-install/v1", "Unknown installation")
    files = manifest["files"]
    plan_bytes = take(args.plan, args.plan_sha256, 16384)
    plan = json.loads(plan_bytes, object_pairs_hook=unique)
    require(isinstance(plan, dict) and set(plan) == {"schema", "operation", "context", "inputs"}
            and plan["schema"] == "syneqis-math-plan/v1" and plan["operation"] in PROFILES
            and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,62}", plan["context"]), "Invalid mathematical plan")
    operation = plan["operation"]
    checker, roles, _ = PROFILES[operation]
    require(isinstance(plan["inputs"], dict) and plan["inputs"].keys() == {*roles, "witness"},
            "Missing or unexpected mathematical inputs")
    inputs = {k: take(args.inputs / f"{k}.json", pin, 8 * MIB if operation == "residence" and k == "witness" else MIB)
              for k, pin in plan["inputs"].items()}
    take(Path(__file__), files["bin/syneqis-math-review"]["sha256"])
    source = take(INSTALL / "bin" / checker, files[f"bin/{checker}"]["sha256"])
    native = INSTALL / "bin/syneqis-research-check"
    take(native, files["bin/syneqis-research-check"]["sha256"], 64 * MIB)
    schema = take(INSTALL / RESULT_SCHEMA, files[RESULT_SCHEMA]["sha256"])
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        checked = replay(work, source, operation, roles, inputs)
        records, payloads, basis = documents(plan, plan_bytes, source, schema, checked, args.manifest_sha256)
        pins = [records["report"]["catalogue"]["hex"], sha(encode(records["report"]))]
        if args.pins:
            require(args.pins == pins, "Detached commitments differ from mathematical replay")
            bundle = args.bundle
        else:
            bundle = work / "bundle"
            write(bundle, records, payloads)
        process = subprocess.run([native, bundle, *pins], capture_output=True, timeout=15, stdin=subprocess.DEVNULL)
        require(not process.returncode and not process.stderr, "Native R00 comparison refused")
        receipt = json.loads(process.stdout, object_pairs_hook=unique)
        require(receipt["status"] == "CHECKED_SCOPED" and receipt["residuals_wire"] == []
                and [receipt["catalogue_wire"], receipt["report_raw"]] == pins, "Unexpected R00 comparison")
        if not args.pins:
            write(args.bundle, records, payloads)
            return {"status": "PREPARED", "catalogue_wire": pins[0], "report_raw": pins[1]}
        if args.withdrawn:
            return {"status": "WITHDRAWN", "report_raw": pins[1]}
        return {"schema": "syneqis-math-review/v1", "status": "CHECKED_SCOPED",
                "basis": basis, "comparison": receipt, "authority": "NONE"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-sha256", required=True, help="independently retained installation manifest pin")
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--pins", nargs=2, metavar=("CATALOGUE_WIRE", "REPORT_RAW"),
                        help="review existing bundle with independent pins, otherwise prepare a new one")
    parser.add_argument("--withdrawn", action="store_true", help="exclude this historical receipt from review")
    args = parser.parse_args()
    if args.withdrawn and not args.pins:
        parser.error("Withdrawal applies to an existing review")
    try:
        result = evaluate(args)
    except (OSError, KeyError, TypeError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        parser.exit(20, f"Mathematical review refused: {error}\n")
    sys.stdout.buffer.write(encode(result) + b"\n")
    return 10 if args.withdrawn else 0


if __name__ == "__main__":
    sys.exit(main())
