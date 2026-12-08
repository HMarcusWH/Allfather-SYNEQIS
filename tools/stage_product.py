#!/usr/bin/env python3
"""Stage a development distribution from a product revision and its two-build receipt."""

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

import replay_public_baseline as replay
import stage_wire_schemas as wire
from stage_wire_schemas import publish_directory


INVENTORY = "install-manifest.json"
NOTICES = "THIRD_PARTY_NOTICES.md"


def write_artifact(source, destination, expected):
    digest = hashlib.sha256()
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(source, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError(f"Release artifact is not a regular file: {source.name}")
        with destination.open("xb") as output:
            while block := stream.read(1024 * 1024):
                digest.update(block)
                output.write(block)
    if digest.hexdigest() != expected:
        raise ValueError(f"Release artifact SHA-256 differs: {source.name}")


def install(revision, receipt_path, release, destination, wire_archive=None):
    if os.path.lexists(destination):
        raise FileExistsError(f"Installation destination already exists: {destination}")
    source = replay.source_record(revision)
    names = replay.product_artifacts(revision)
    pins = json.loads(replay.git(replay.ROOT, "show", revision + ":build/declaration-pins.json"))
    records = {row["path"]: row for row in source["files"]}
    artifact_paths = {("lib/" if name.endswith(".rlib") else "bin/") + name: name for name in names}
    assets = replay.product_source_assets(revision)
    # The replay validator restricts asset destinations to bin/ or share/ and
    # rejects aliases and path collisions with the native artifact inventory.
    if NOTICES in assets or INVENTORY in assets:
        raise ValueError("Asset conflicts with a reserved installation path")
    assets = {**assets, NOTICES: NOTICES}

    with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
        temp = Path(temporary)
        receipt = temp / "receipt.json"
        receipt_bytes = receipt_path.read_bytes()
        receipt.write_bytes(receipt_bytes)
        builds = replay.read_receipt(receipt, source, pins, names, replay.PRODUCT_FORMAT)
        hashes = builds[0]["artifacts_sha256"]
        stage = temp / "product"
        stage.mkdir()
        files = {}
        for rel in sorted(set(artifact_paths) | set(assets)):
            target = stage / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            if rel in artifact_paths:
                name = artifact_paths[rel]
                expected = hashes[name]
                write_artifact(release / name, target, expected)
            else:
                source_path = assets[rel]
                row = records.get(source_path)
                if row is None or row["mode"] not in {"100644", "100755"}:
                    raise ValueError(f"Expected a tracked regular file: {source_path}")
                data = replay.git(replay.ROOT, "cat-file", "blob", row["git_blob"])
                expected = row["sha256"]
                if hashlib.sha256(data).hexdigest() != expected:
                    raise ValueError(f"Source asset SHA-256 differs: {source_path}")
                target.write_bytes(data)
            mode = 0o755 if rel.startswith("bin/") else 0o644
            target.chmod(mode)
            files[rel] = {"sha256": expected, "mode": format(mode, "04o")}
        inventory = {
            "schema": "syneqis-development-install/v1", "commit": revision, "tree": source["tree"],
            "receipt_sha256": hashlib.sha256(receipt_bytes).hexdigest(), "files": files,
        }
        if wire_archive is not None:
            catalogue = json.loads(replay.git(replay.ROOT, "show", revision + ":build/packet-index.json"))
            schema_root = stage / "schemas" / "v1"
            schema_root.parent.mkdir()
            staged = wire.install(wire_archive, schema_root, *wire.release_inputs(catalogue))
            inventory["wire_archive_sha256"] = staged["archive_sha256"]
            for name, digest in staged["files"].items():
                target = schema_root / name
                target.chmod(0o644)
                files[target.relative_to(stage).as_posix()] = {"sha256": digest, "mode": "0644"}
        manifest = stage / INVENTORY
        manifest.write_text(json.dumps(inventory, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        manifest.chmod(0o644)
        for parent in [stage, *(path for path in stage.rglob("*") if path.is_dir())]:
            parent.chmod(0o755)
        publish_directory(stage, destination)
    return inventory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True, help="full product commit SHA")
    parser.add_argument("--receipt", required=True, type=Path, help="retained two-build product receipt")
    parser.add_argument("--release-dir", required=True, type=Path, help="Cargo release artifact directory")
    parser.add_argument("--output", required=True, type=Path, help="new install directory under an existing parent")
    parser.add_argument("--wire-archive", type=Path, help="owner-supplied v2.2 archive for the pinned v1 wire schemas")
    args = parser.parse_args()
    try:
        result = install(args.revision, args.receipt, args.release_dir, args.output, args.wire_archive)
    except (OSError, ValueError, BadZipFile, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
