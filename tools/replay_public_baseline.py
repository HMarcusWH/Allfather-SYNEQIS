#!/usr/bin/env python3
"""Inventory a public Git revision and reproduce its release from two fresh checkouts."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
BASELINE = "e282b0fc3cebb0c30a1c1f8854a9f8af4c7c4dd0"
FORMAT = "syneqis-public-build-lineage/v1"
PRODUCT_FORMAT = "syneqis-product-build-lineage/v1"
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


def product_artifacts(revision):
    manifest = json.loads(git(ROOT, "show", revision + ":build/product-workspace-v1.json"))
    require(manifest.get("schema") == "syneqis-product-workspace/v1", "Unknown product workspace")
    names = manifest.get("release_artifacts")
    require(isinstance(names, list) and names and all(isinstance(name, str) and
            re.fullmatch(r"[a-z][a-z0-9_-]*(?:\.rlib)?", name) for name in names),
            "Invalid product release artifact names")
    require(len(set(names)) == len(names), "Duplicate product release artifact")
    return tuple(sorted(names))


def product_source_assets(revision):
    manifest = json.loads(git(ROOT, "show", revision + ":build/product-workspace-v1.json"))
    assets = manifest.get("source_assets", {})
    require(isinstance(assets, dict), "Invalid source asset inventory")
    used = {("lib/" if n.endswith(".rlib") else "bin/") + n for n in product_artifacts(revision)}
    for dest, src in assets.items():
        for name in (dest, src):
            require(isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9_./-]+", name),
                    "Invalid source asset path")
            path = PurePosixPath(name)
            require(path.parts and not path.is_absolute() and ".." not in path.parts
                    and str(path) == name, "Invalid source asset path")
        path = PurePosixPath(dest)
        require(len(path.parts) >= 2 and path.parts[0] in {"bin", "share"}, "Invalid asset destination")
        require(dest not in used, "Duplicate asset destination")
        used.add(dest)
    require(not any(str(p) in used for name in used for p in PurePosixPath(name).parents),
            "Overlapping asset destinations")
    return assets


def source_asset_hashes(source):
    inventory = {f["path"]: f for f in source["files"]}
    hashes = {}
    for dest, src in product_source_assets(source["commit"]).items():
        entry = inventory.get(src)
        require(entry and entry["mode"] in {"100644", "100755"}, f"Missing regular source asset: {src}")
        hashes[dest] = entry["sha256"]
    return hashes


def read_receipt(path, source, pins, names=ARTIFACTS, schema=FORMAT):
    receipt = json.loads(path.read_bytes())
    require(isinstance(receipt, dict) and receipt.get("schema") == schema, "Unknown receipt format")
    require(receipt.get("source") == source, "Receipt source differs from the selected Git revision")
    builds = receipt.get("builds")
    require(isinstance(builds, list) and len(builds) == 2, "Expected two build observations")
    expected_assets = source_asset_hashes(source) if schema == PRODUCT_FORMAT else {}
    for build in builds:
        require(isinstance(build, dict), "Invalid build observation")
        check_toolchain(build.get("rustc"), build.get("cargo"), pins)
        require(build.get("target") == pins["target"] and build.get("profile") == "release",
                "Wrong build target or profile")
        passed = build.get("cargo_test_passed")
        require(type(passed) is int and passed >= 0, "Invalid Cargo test count")
        if schema == PRODUCT_FORMAT:
            require(build.get("source_assets_sha256", {}) == expected_assets, "Product source asset SHA-256 mismatch")
        artifacts = build.get("artifacts_sha256")
        require(isinstance(artifacts, dict) and set(artifacts) == set(names),
                "Expected all named release artifacts")
        require(all(isinstance(d, str) and re.fullmatch("[0-9a-f]{64}", d) for d in artifacts.values()),
                "Invalid release artifact SHA-256")
    require(builds[0] == builds[1], "Recorded builds differ")
    return builds


def build_once(root, revision, pins, names=ARTIFACTS, product=False):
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
    if product:
        # A fresh target directory contains only this build's outputs. Exclude
        # Cargo dependency files and its lock, and account for every distributable.
        actual = {f.name for f in release.iterdir() if f.is_file() and
                  f.name != ".cargo-lock" and f.suffix != ".d"}
        require(actual == set(names), f"Release artifact inventory differs: {sorted(actual ^ set(names))}")
    artifacts = {name: hashlib.sha256((release / name).read_bytes()).hexdigest() for name in names}
    require(not git(checkout, "status", "--porcelain"), "Build changed the checkout")
    result = {"rustc": compiler, "cargo": cargo, "target": target, "profile": "release",
              "cargo_test_passed": sum(map(int, counts)), "artifacts_sha256": artifacts}
    if product:
        result["source_assets_sha256"] = {}
        for dest, src in product_source_assets(revision).items():
            path = checkout / src
            require(path.resolve() == path and path.is_file(), f"Missing regular source asset: {src}")
            result["source_assets_sha256"][dest] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", nargs="?", help="full SHA (default: pinned D0 baseline)")
    parser.add_argument("--product", action="store_true", help="replay the complete versioned product release")
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument("--check-source", type=Path, metavar="RECEIPT",
                        help="verify the source inventory and receipt structure without running Rust")
    checks.add_argument("--check-build", type=Path, metavar="RECEIPT",
                        help="also reproduce both builds and compare with the recorded distribution")
    args = parser.parse_args()
    if args.product and args.revision is None:
        parser.error("--product requires a full product revision")
    args.revision = args.revision or BASELINE
    source = source_record(args.revision)
    names = product_artifacts(args.revision) if args.product else ARTIFACTS
    schema = PRODUCT_FORMAT if args.product else FORMAT
    pins = json.loads(git(ROOT, "show", args.revision + ":build/declaration-pins.json"))
    if args.check_source or args.check_build:
        recorded = read_receipt(args.check_source or args.check_build, source, pins, names, schema)
    if args.check_source:
        print(f"Verified {len(source['files'])} tracked entries at {args.revision}")
        return
    with tempfile.TemporaryDirectory(prefix="syneqis-public-build-") as temp:
        builds = [build_once(Path(temp) / run, args.revision, pins, names, args.product) for run in ("first", "second")]
    if builds[0] != builds[1]:
        raise ValueError("Clean build observations differed:\n" + json.dumps(builds, indent=2))
    if args.check_build:
        if builds != recorded:
            raise ValueError("Fresh builds differ from the receipt:\n" + json.dumps(builds, indent=2))
        print(f"Reproduced both recorded release builds at {args.revision}")
        return
    json.dump({"schema": schema, "source": source, "builds": builds}, sys.stdout,
              sort_keys=True, indent=2)
    print()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
