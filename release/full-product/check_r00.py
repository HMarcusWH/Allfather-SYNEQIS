#!/usr/bin/env python3
"""Exercise both externally supplied R00 vectors against an exact completed release."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import build
from reconcile import fields, pin, require, unique
import replay_public_baseline as replay


CASES = ("frozen_general_profile_v1", "cli_compares_public_case_and_both_frozen_cases")
CHECKER = "syneqis-research-check"
SCHEMA = "schemas/v1/research-result.schema.json"
BASE = {"synthetic.json", "reviewer-pins.json", "expected.json", "request.canonical.json",
        "catalogue.canonical.json", "result.canonical.json", "checker-report.canonical.json"}
LIMIT = 16 << 20


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def checked_json(path, digest):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "Expected unaliased file")
        raw = stream.read(LIMIT + 1)
    require(len(raw) <= LIMIT and sha(raw) == pin(digest), "Input size or pin")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(type(value) is dict, "Expected JSON object")
    return raw, value


def vectors(root, inventory, inventory_pin, dest):
    """Copy only the exact authenticated bytes. The two cases have nine preimages in total."""
    require(not root.is_symlink() and root.is_dir(), "Missing vector root")
    require(not inventory.resolve().is_relative_to(root.resolve()), "Keep the inventory detached")
    _, record = checked_json(inventory, inventory_pin)
    fields(record, "schema", "files_sha256")
    require(record["schema"] == "syneqis-r00-vector-inventory/v1", "Unknown inventory")
    hashes = record["files_sha256"]
    required = BASE | {"covered/" + f for f in BASE}
    require(type(hashes) is dict and hashes.keys() >= required and len(hashes) == len(required) + 1
            and (hashes.keys() - required) <= {"residual.canonical.json", "covered/residual.canonical.json"},
            "Incomplete vector inventory")
    for prefix in ("", "covered/"):
        directory = root / prefix
        require(not directory.is_symlink() and directory.is_dir(), "Missing vector case")
        names = {n.removeprefix(prefix) for n in hashes if n.startswith(prefix)
                 and "/" not in n.removeprefix(prefix)}
        require({f.name for f in directory.iterdir()} == names | (set() if prefix else {"covered"}),
                "Unlisted or missing vector member")
        (dest / prefix).mkdir(mode=0o700)
        for name in sorted(names):
            raw, value = checked_json(directory / name, hashes[prefix + name])
            if name == "expected.json":
                residuals = value["residuals"]
                require(type(residuals) is list and len(residuals) == int("residual.canonical.json" in names),
                        "Residual inventory mismatch")
            (dest / prefix / name).write_bytes(raw)


def release(args):
    build.checked_source(args.revision)
    checked_json(args.out / "build-complete.json", args.completion_sha256)
    completion = build.verify_completion(args.out, args.revision, args.completion_sha256)
    files = completion["files_sha256"]
    name = "syneqis-product/install-manifest.json"
    _, manifest = checked_json(args.out / name, files[name])
    expected_wire = json.loads(replay.git(build.ROOT, "show", args.revision + ":build/packet-index.json"))
    require(manifest["wire_archive_sha256"] == expected_wire["v2_2_archive_sha256"], "Wire archive mismatch")
    schema_pin = manifest["files"][SCHEMA]["sha256"]
    schema, _ = checked_json(args.out / "syneqis-product" / SCHEMA, schema_pin)
    source = replay.source_record(args.revision)
    require(source["tree"] == completion["tree"], "Wrong release tree")
    pins = json.loads(replay.git(build.ROOT, "show", args.revision + ":build/declaration-pins.json"))
    receipt = args.out / "product-build-receipt.json"
    checked_json(receipt, files[receipt.name])
    observed = replay.read_receipt(receipt, source, pins, replay.product_artifacts(args.revision),
                                   replay.PRODUCT_FORMAT)[0]
    require(observed["artifacts_sha256"][CHECKER] == manifest["files"]["bin/" + CHECKER]["sha256"],
            "Native checker identity mismatch")
    return schema, observed, completion["tree"]


def verify_run(stdout, code, observed, binary):
    require(code == 0, "Cargo did not finish successfully")
    rows = re.findall(rb"^test (\S+) \.\.\. (\S+)$", stdout, re.M)
    require(sorted(rows) == sorted((name.encode(), b"ok") for name in CASES), "Missing or incorrect test")
    summaries = re.findall(rb"^test result: (.+)$", stdout, re.M)
    require(len(summaries) == 2 and all(row.startswith(b"ok. 1 passed; 0 failed; 0 ignored;")
                                        for row in summaries), "Missing summary")
    require(sha(binary.read_bytes()) == observed["artifacts_sha256"][CHECKER], "Checker differs from release")


def run(args, evidence):
    evidence["stage"] = "release"
    require("GITHUB_ACTIONS" not in os.environ, "Controlled vectors must stay outside public CI")
    for path in (args.inventory, args.vectors, args.evidence, args.out):
        require(not path.resolve().is_relative_to(build.ROOT), "Use external paths")
    args.evidence.mkdir(mode=0o700)
    schema, observed, tree = release(args)
    evidence.update(tree=tree, result_schema_sha256=sha(schema),
                    checker_sha256=observed["artifacts_sha256"][CHECKER], stage="inventory")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        vectors(args.vectors, args.inventory, args.inventory_sha256, root / "vectors")
        (root / "schema.json").write_bytes(schema)
        evidence["stage"] = "toolchain"
        checkout = root / "checkout"
        checkout.mkdir()
        replay.git(checkout, "init", "-q")
        replay.git(checkout, "fetch", "--quiet", "--no-tags", build.ROOT.as_uri(), args.revision)
        replay.git(checkout, "checkout", "--detach", "-q", "FETCH_HEAD")
        require(replay.git(checkout, "rev-parse", "HEAD").decode().strip() == args.revision, "Checkout mismatch")
        env = {key: os.environ[key] for key in ("HOME", "PATH", "RUSTUP_HOME", "LD_LIBRARY_PATH")
               if key in os.environ}
        env.update(LC_ALL="C", CARGO_HOME=str(root / "cargo"), CARGO_NET_OFFLINE="true",
                   CARGO_TARGET_DIR=str(root / "target"), RUSTFLAGS=f"--remap-path-prefix={checkout}=/syneqis-core")
        for program, version in (("cargo", "-V"), ("rustc", "-vV")):
            actual = subprocess.check_output([program, version], cwd=checkout, env=env, text=True).strip()
            require(actual == observed[program], "Toolchain mismatch")
        env.update(SYNEQIS_R00_VECTORS=str(root / "vectors"), SYNEQIS_RESULT_SCHEMA=str(root / "schema.json"))
        target = observed["target"]
        cmd = ["cargo", "test", "--frozen", "--offline", "--release", "--target", target,
               "-p", "syneqis-research-contracts", "--test", "cli", "--test", "frozen_vectors",
               "--no-fail-fast", "--", "--ignored", "--color", "never"]
        evidence.update(stage="cargo", command=cmd)
        with (args.evidence / "stdout.log").open("xb") as out, (args.evidence / "stderr.log").open("xb") as err:
            result = subprocess.run(cmd, cwd=checkout, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
        stdout = (args.evidence / "stdout.log").read_bytes()
        evidence.update(cargo_exit=result.returncode, stdout_sha256=sha(stdout),
                        stderr_sha256=sha((args.evidence / "stderr.log").read_bytes()))
        verify_run(stdout, result.returncode, observed, root / "target" / target / "release" / CHECKER)
        evidence["stage"] = "recheck"
        require(release(args) == (schema, observed, tree), "Release changed during replay")
    evidence.update(status="PASSED", stage="complete", passed=list(CASES))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("out", "vectors", "inventory", "evidence"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("revision", "completion-sha256", "inventory-sha256"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    evidence = {"schema": "syneqis-r00-replay/v1", "qualification": "OPEN", "authority_granted": False,
                "status": "BLOCKED", "revision": args.revision, "inventory_sha256": args.inventory_sha256,
                "completion_sha256": args.completion_sha256, "passed": []}
    try:
        run(args, evidence)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError):
        if evidence.get("stage") == "cargo":
            evidence["status"] = "FAILED"
    print(json.dumps(evidence, sort_keys=True))
    return {"PASSED": 0, "FAILED": 1, "BLOCKED": 2}[evidence["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
