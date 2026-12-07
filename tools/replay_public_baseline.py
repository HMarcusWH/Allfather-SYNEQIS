#!/usr/bin/env python3
"""Inventory a public Git revision and reproduce its release from two fresh checkouts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
BASELINE = "e282b0fc3cebb0c30a1c1f8854a9f8af4c7c4dd0"
FORMAT = "syneqis-public-build-lineage/v1"
ARTIFACTS = ("syneqis-cli", "syneqis-verifier", "libsyneqis_cli.rlib",
             "libsyneqis_export.rlib", "libsyneqis_recipient.rlib", "libsyneqis_source.rlib",
             "libsyneqis_verifier.rlib", "libsyneqis_wire.rlib")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git(repo, *args):
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), *args], env=env)


def source_record(revision):
    require(re.fullmatch("[0-9a-f]{40}", revision), "Supply a full lowercase public commit SHA")
    require(git(ROOT, "cat-file", "-t", revision).strip() == b"commit", "Expected a commit")
    git(ROOT, "merge-base", "--is-ancestor", revision, "HEAD")
    tree = git(ROOT, "rev-parse", revision + "^{tree}").decode().strip()
    files = []
    for entry in git(ROOT, "ls-tree", "-r", "-z", tree).split(b"\0"):
        if not entry:
            continue
        meta, path = entry.split(b"\t", 1)
        mode, kind, oid = meta.decode("ascii").split()
        require(kind == "blob", f"Unsupported object type at {path!r}")
        blob = git(ROOT, "cat-file", "blob", oid)
        files.append({"path": path.decode("utf-8"), "mode": mode, "git_blob": oid,
                      "sha256": hashlib.sha256(blob).hexdigest()})
    return {"commit": revision, "tree": tree, "files": files}


def check_toolchain(compiler, cargo, pins):
    expected = {f"release: {pins['toolchain']}", f"commit-hash: {pins['rustc_commit']}",
                f"host: {pins['target']}"}
    require(isinstance(compiler, str) and expected.issubset(compiler.splitlines()),
            "Rust compiler differs from the public pin")
    require(isinstance(cargo, str) and cargo.split()[:2] == ["cargo", pins["toolchain"]],
            "Cargo version differs from the public pin")


def read_receipt(path, source, pins):
    receipt = json.loads(path.read_bytes())
    require(isinstance(receipt, dict) and receipt.get("schema") == FORMAT, "Unknown receipt format")
    require(receipt.get("source") == source, "Receipt source differs from the selected Git revision")
    builds = receipt.get("builds")
    require(isinstance(builds, list) and len(builds) == 2, "Expected two build observations")
    for build in builds:
        require(isinstance(build, dict), "Invalid build observation")
        check_toolchain(build.get("rustc"), build.get("cargo"), pins)
        require(build.get("target") == pins["target"] and build.get("profile") == "release",
                "Wrong build target or profile")
        passed = build.get("cargo_test_passed")
        require(type(passed) is int and passed >= 0, "Invalid Cargo test count")
        artifacts = build.get("artifacts_sha256")
        require(isinstance(artifacts, dict) and set(artifacts) == set(ARTIFACTS),
                "Expected exactly eight named release artifacts")
        require(all(isinstance(d, str) and re.fullmatch("[0-9a-f]{64}", d) for d in artifacts.values()),
                "Invalid release artifact SHA-256")
    require(builds[0] == builds[1], "Recorded builds differ")
    return builds


def build_once(root, revision, pins):
    checkout = root / "checkout"
    checkout.mkdir(parents=True)
    git(checkout, "init", "-q")
    git(checkout, "fetch", "--quiet", "--no-tags", ROOT.as_uri(), revision)
    git(checkout, "checkout", "-q", "--detach", "FETCH_HEAD")
    require(git(checkout, "rev-parse", "HEAD").decode().strip() == revision,
            "Fresh checkout resolved to another commit")
    target_dir = root / "target"
    env = {key: os.environ[key] for key in ("PATH", "HOME", "LD_LIBRARY_PATH", "RUSTUP_HOME")
           if key in os.environ}
    env.update(LC_ALL="C", CARGO_HOME=str(root / "cargo-home"), CARGO_NET_OFFLINE="true",
               CARGO_TARGET_DIR=str(target_dir),
               RUSTFLAGS=f"--remap-path-prefix={checkout}=/syneqis-core")
    target = pins["target"]

    def command(*args):
        try:
            return subprocess.check_output(args, cwd=checkout, env=env, text=True)
        except subprocess.CalledProcessError as exc:
            sys.stderr.write(exc.output or "")
            raise

    compiler = command("rustc", "-vV").strip()
    cargo = command("cargo", "-V").strip()
    check_toolchain(compiler, cargo, pins)
    common = ("--workspace", "--frozen", "--offline", "--target", target)
    command("cargo", "build", "--release", *common)
    output = command("cargo", "test", *common)
    counts = re.findall(r"^test result: ok\. (\d+) passed;", output, re.MULTILINE)
    require(counts, "Cargo reported no test harness summaries")
    release = target_dir / target / "release"
    artifacts = {name: hashlib.sha256((release / name).read_bytes()).hexdigest() for name in ARTIFACTS}
    require(not git(checkout, "status", "--porcelain"), "Build changed the checkout")
    return {"rustc": compiler, "cargo": cargo, "target": target, "profile": "release",
            "cargo_test_passed": sum(map(int, counts)), "artifacts_sha256": artifacts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", nargs="?", default=BASELINE, help="full SHA (default: pinned baseline)")
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument("--check-source", type=Path, metavar="RECEIPT",
                        help="verify the source inventory and receipt structure without running Rust")
    checks.add_argument("--check-build", type=Path, metavar="RECEIPT",
                        help="also reproduce both builds and compare with the recorded distribution")
    args = parser.parse_args()
    source = source_record(args.revision)
    pins = json.loads(git(ROOT, "show", args.revision + ":build/declaration-pins.json"))
    if args.check_source or args.check_build:
        recorded = read_receipt(args.check_source or args.check_build, source, pins)
    if args.check_source:
        print(f"Verified {len(source['files'])} tracked entries at {args.revision}")
        return
    with tempfile.TemporaryDirectory(prefix="syneqis-public-build-") as temp:
        builds = [build_once(Path(temp) / run, args.revision, pins) for run in ("first", "second")]
    if builds[0] != builds[1]:
        raise ValueError("Clean build observations differed:\n" + json.dumps(builds, indent=2))
    if args.check_build:
        if builds != recorded:
            raise ValueError("Fresh builds differ from the receipt:\n" + json.dumps(builds, indent=2))
        print(f"Reproduced both recorded release builds at {args.revision}")
        return
    json.dump({"schema": FORMAT, "source": source, "builds": builds}, sys.stdout,
              sort_keys=True, indent=2)
    print()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
