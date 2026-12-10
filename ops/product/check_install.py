#!/usr/bin/env python3
"""Check a staged SYNEQIS installation and optionally replay offline recovery."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from zipfile import BadZipFile


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import replay_public_baseline as replay
import stage_wire_schemas as wire
from stage_product import INVENTORY, NOTICES


RECEIPT_NAME = "product-build-receipt.json"
REPLAY_SOURCES = ("test_public_record_trace.py", "test_native_record_store.py")
RECOVERY_CASES = (
    "test_public_record_trace.PublicRecordTrace.test_refused_request_survives_export_and_inspection",
    "test_public_record_trace.PublicRecordTrace.test_disclosure_profile_compares_independent_inputs_offline",
    "test_native_record_store.NativeRecordProcessTest.test_retry_conflict_and_read_only_backup",
)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def expected_manifest(revision, receipt_path, wire_archive):
    source = replay.source_record(revision)
    pins = json.loads(replay.git(ROOT, "show", revision + ":build/declaration-pins.json"))
    names = replay.product_artifacts(revision)
    receipt_bytes = receipt_path.read_bytes()
    with tempfile.TemporaryDirectory(prefix="syneqis-install-receipt-") as temporary:
        receipt_copy = Path(temporary) / RECEIPT_NAME
        receipt_copy.write_bytes(receipt_bytes)
        builds = replay.read_receipt(receipt_copy, source, pins, names, replay.PRODUCT_FORMAT)

    hashes = dict(builds[0]["source_assets_sha256"])
    for name in names:
        path = ("lib/" if name.endswith(".rlib") else "bin/") + name
        hashes[path] = builds[0]["artifacts_sha256"][name]
    notices = next((entry for entry in source["files"] if entry["path"] == NOTICES), None)
    replay.require(notices and notices["mode"] in {"100644", "100755"}, "Missing source notices")
    hashes[NOTICES] = notices["sha256"]

    manifest = {
        "schema": "syneqis-development-install/v1",
        "commit": revision,
        "tree": source["tree"],
        "receipt_sha256": sha256(receipt_bytes),
        "files": {},
    }
    if wire_archive is not None:
        catalogue = json.loads(replay.git(ROOT, "show", revision + ":build/packet-index.json"))
        archive_hash, schema_names = wire.release_inputs(catalogue)
        schemas = wire.read_schemas(wire_archive, archive_hash, schema_names)
        wire.verify_references(schemas)
        hashes.update({"schemas/v1/" + name: sha256(data) for name, data in schemas.items()})
        manifest["wire_archive_sha256"] = archive_hash
    manifest["files"] = {
        path: {"sha256": digest, "mode": "0755" if path.startswith("bin/") else "0644"}
        for path, digest in hashes.items()
    }
    return manifest


def file_inventory(root):
    replay.require(stat.S_ISDIR(root.lstat().st_mode), "Install root is not a real directory")
    directories = set()
    files = set()
    pending = [root]
    while pending:
        for path in pending.pop().iterdir():
            mode = path.lstat().st_mode
            name = path.relative_to(root).as_posix()
            if stat.S_ISDIR(mode):
                directories.add(name)
                pending.append(path)
            else:
                replay.require(stat.S_ISREG(mode), f"Nonregular install member: {name}")
                files.add(name)
    return files, directories


def check_tree(install, manifest):
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    expected = {**manifest["files"], INVENTORY: {"sha256": sha256(manifest_bytes), "mode": "0644"}}
    actual, directories = file_inventory(install)
    if RECEIPT_NAME in actual:
        expected[RECEIPT_NAME] = {"sha256": manifest["receipt_sha256"], "mode": "0644"}
    missing, extra = expected.keys() - actual, actual - expected.keys()
    replay.require(not missing and not extra,
                   f"Install inventory differs (missing: {sorted(missing)}, extra: {sorted(extra)})")
    expected_directories = {parent.as_posix() for name in expected for parent in Path(name).parents
                            if parent != Path(".")}
    replay.require(directories == expected_directories, "Unexpected install directory")
    for name, pin in sorted(expected.items()):
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        with os.fdopen(os.open(install / name, flags), "rb") as stream:
            details = os.fstat(stream.fileno())
            replay.require(stat.S_ISREG(details.st_mode) and details.st_nlink == 1,
                           f"Aliased or nonregular install file: {name}")
            replay.require(stat.S_IMODE(details.st_mode) == int(pin["mode"], 8),
                           f"Install file mode differs: {name}")
            replay.require(hashlib.file_digest(stream, "sha256").hexdigest() == pin["sha256"],
                           f"Install file SHA-256 differs: {name}")
    return len(expected)


def run_recovery(install, revision):
    with tempfile.TemporaryDirectory(prefix="syneqis-install-recovery-") as temporary:
        work = Path(temporary)
        for name in REPLAY_SOURCES:
            (work / name).write_bytes(replay.git(ROOT, "show", f"{revision}:tests/{name}"))
        environment = {
            "HOME": temporary,
            "LC_ALL": "C",
            "PATH": os.defpath,
            "SYNEQIS_BIN_DIR": str(install / "bin"),
            "TMPDIR": temporary,
        }
        result = subprocess.run([sys.executable, "-B", "-m", "unittest", "-q", *RECOVERY_CASES],
                                cwd=work, env=environment, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=180, check=False)
        replay.require(result.returncode == 0, "Installed recovery replay failed:\n" + result.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True, help="full commit SHA from the development receipt")
    parser.add_argument("--receipt", required=True, type=Path, help="independently retained two-build receipt")
    parser.add_argument("--install", required=True, type=Path, help="read-only staged distribution directory")
    parser.add_argument("--wire-archive", type=Path, help="pinned build archive when the install includes wire schemas")
    parser.add_argument("--replay", action="store_true", help="run the exact revision's installed recovery cases")
    args = parser.parse_args()
    try:
        install = args.install.absolute()
        manifest = expected_manifest(args.revision, args.receipt, args.wire_archive)
        count = check_tree(install, manifest)
        if args.replay:
            run_recovery(install, args.revision)
            check_tree(install, manifest)
    except (OSError, ValueError, BadZipFile, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps({
        "schema": "syneqis-install-observation/v1",
        "commit": manifest["commit"],
        "tree": manifest["tree"],
        "receipt_sha256": manifest["receipt_sha256"],
        "verified_files": count,
        "replayed_cases": list(RECOVERY_CASES) if args.replay else [],
    }, sort_keys=True))


if __name__ == "__main__":
    main()
