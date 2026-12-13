#!/usr/bin/env python3
"""Retain or privately recheck one exact standalone build in a deterministic USTAR file."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile

import build
from reconcile import pin, require, unique


MARKER = "build-complete.json"
MEMBERS = {"distribution/archive.sha256", "product-build-receipt.json", "host-observation.json",
           "install-observation.json", "syneqis-product/install-manifest.json", "installed.log",
           "two-build.log", "core-replay.json", "rfsa-review-input.json"}
LIMIT = 512 << 20
BLOCK = tarfile.BLOCKSIZE


def external(path):
    require(path.absolute() == path.resolve() and not path.resolve().is_relative_to(build.ROOT),
            "Use a direct path outside the checkout")


def private(directory):
    external(directory)
    info = directory.stat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
            "Use a private, owner-only directory")


def checked_tree(revision):
    build.checked_source(revision)
    return subprocess.check_output(["git", "--no-replace-objects", "rev-parse", "HEAD^{tree}"],
                                   text=True, cwd=build.ROOT).strip()


def inventory(raw, args, tree):
    require(hashlib.sha256(raw).hexdigest() == pin(args.completion_sha256), "Completion pin mismatch")
    record = json.loads(raw.decode(), object_pairs_hook=unique)
    require(record["revision"] == args.revision and record["tree"] == tree, "Wrong revision or tree")
    archive = record["archive"]
    require(archive in ("syneqis-dev-linux-x86_64.tar.gz",
                        f"SYNEQIS-development-{args.revision[:8]}-linux-x86_64.tar.gz"), "Archive name")
    files = record["files_sha256"]
    require(type(files) is dict and set(files) == MEMBERS | {"distribution/" + archive}, "Wrong inventory")
    require(files["distribution/" + archive] == pin(args.archive_sha256), "Archive pin mismatch")
    for digest in files.values():
        pin(digest)
    return files


def source_file(directory, name):
    """Only fixed relative paths, opened below an anchored directory without following links."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    parent = os.open(directory, flags | os.O_DIRECTORY)
    try:
        parts = name.split("/")
        if len(parts) == 2:
            child = os.open(parts[0], flags | os.O_DIRECTORY, dir_fd=parent)
            os.close(parent)
            parent = child
        stream = os.fdopen(os.open(parts[-1], flags, dir_fd=parent), "rb")
    finally:
        os.close(parent)
    info = os.fstat(stream.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > LIMIT:
        stream.close()
        raise ValueError("Expected a bounded, unaliased regular file")
    return stream


def header(name, size):
    entry = tarfile.TarInfo(name)
    entry.mode = 0o600
    entry.size = size
    return entry


def pack(path, args, tree):
    private(args.out)
    with source_file(args.out, MARKER) as marker:
        raw = marker.read(65537)
    require(len(raw) <= 65536, "Completion marker too large")
    files = inventory(raw, args, tree)
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as writer:
            for name in [MARKER, *sorted(files)]:
                with source_file(args.out, name) as member:
                    size = os.fstat(member.fileno()).st_size
                    require(stream.tell() + size <= LIMIT, "Carrier too large")
                    writer.addfile(header(name, size), member)
        stream.flush()
        os.fsync(stream.fileno())


def read_member(stream, name, stage):
    # Compare every header byte before reading a body. No member path comes from a tar decoder.
    data = stream.read(BLOCK)
    require(len(data) == BLOCK, "Missing member")
    size = int(data[124:135], 8)
    maximum = 65536 if name == MARKER else (16 << 20) if name.endswith(".json") else LIMIT
    require(0 <= size <= maximum and data == header(name, size).tobuf(tarfile.USTAR_FORMAT),
            "Unexpected member, size, link or metadata")
    path = stage / name
    path.parent.mkdir(exist_ok=True, mode=0o700)
    with path.open("xb") as dest:
        os.fchmod(dest.fileno(), 0o600)
        remaining = size
        while remaining:
            part = stream.read(min(remaining, 1 << 20))
            require(part, "Truncated member")
            dest.write(part)
            remaining -= len(part)
        dest.flush()
        os.fsync(dest.fileno())
    padding = -size % BLOCK
    require(stream.read(padding) == bytes(padding), "Unexpected member padding")
    return path


def recheck(path, stage, args, tree):
    stage.mkdir(mode=0o700)
    with source_file(path.parent, path.name) as stream:
        before = os.fstat(stream.fileno())
        marker = read_member(stream, MARKER, stage)
        files = inventory(marker.read_bytes(), args, tree)
        for name in sorted(files):
            item = read_member(stream, name, stage)
            if name.endswith(".json"):
                json.loads(item.read_bytes().decode(), object_pairs_hook=unique)
        tail = 2 * BLOCK
        tail += -(stream.tell() + tail) % tarfile.RECORDSIZE
        require(stream.read(tail + 1) == bytes(tail), "Unexpected trailing bytes or truncated carrier")
        stream.seek(0)
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(stream.fileno())
        require(os.path.samestat(after, path.lstat()) and
                (before.st_size, before.st_ctime_ns) == (after.st_size, after.st_ctime_ns),
                "Carrier changed during verification")
    build.verify_completion(stage, args.revision, args.completion_sha256)
    return digest


def retain(args):
    require("GITHUB_ACTIONS" not in os.environ, "Run privately outside hosted CI")
    require(not (args.out and args.restore), "Restore is only available during verification")
    external(args.carrier)
    private(args.carrier.parent)
    if args.restore:
        external(args.restore)
        private(args.restore.parent)
    tree = checked_tree(args.revision)
    parent = (args.restore or args.carrier).parent
    with tempfile.TemporaryDirectory(dir=parent) as temporary:
        stage = Path(temporary) / "evidence"
        carrier = args.carrier
        if args.out:
            carrier = Path(temporary) / "carrier.tar"
            pack(carrier, args, tree)
        digest = recheck(carrier, stage, args, tree)
        require(checked_tree(args.revision) == tree, "Source changed during retention")
        if args.restore:
            for directory in (stage / "distribution", stage / "syneqis-product", stage):
                build.sync_directory(directory)
            build.publish_directory(stage, args.restore)
        if args.out:
            build.publish_directory(carrier, args.carrier)
        if args.out or args.restore:
            build.sync_directory(parent)
    return {"schema": "syneqis-release-retention/v1", "revision": args.revision, "tree": tree,
            "completion_sha256": args.completion_sha256, "archive_sha256": args.archive_sha256,
            "carrier_sha256": digest, "qualification": "OPEN", "authority_granted": False,
            "status": "RETAINED" if args.out else "RESTORED" if args.restore else "VERIFIED"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path, help="read a completed build directory and create a fresh carrier")
    mode.add_argument("--verify", action="store_true", help="recheck an existing carrier")
    parser.add_argument("--restore", type=Path, help="publish verified evidence to a fresh directory")
    parser.add_argument("--carrier", type=Path, required=True)
    for name in ("revision", "completion-sha256", "archive-sha256"):
        parser.add_argument("--" + name, required=True)
    try:
        print(json.dumps(retain(parser.parse_args()), sort_keys=True))
    except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError,
            tarfile.TarError) as error:
        parser.exit(1, f"Release retention failed: {error}\n")


if __name__ == "__main__":
    main()
