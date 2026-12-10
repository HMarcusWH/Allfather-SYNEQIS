#!/usr/bin/env python3
"""Build and exercise an exact standalone SYNEQIS Linux development revision."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
TARGET = "x86_64-unknown-linux-gnu"


def command(log, args, *, environment=None, output=None):
    with log.open("wb") as diagnostics:
        if output is None:
            subprocess.run(args, cwd=ROOT, env=environment, stdout=diagnostics,
                           stderr=subprocess.STDOUT, check=True)
        else:
            with output.open("xb") as result:
                subprocess.run(args, cwd=ROOT, env=environment, stdout=result,
                               stderr=diagnostics, check=True)


def checked_source(revision):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Supply the complete Git commit SHA-1.")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    changes = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT)
    if head != revision or changes:
        raise ValueError("Use a clean checkout of the exact source revision.")


def pack(output, archive, environment):
    with (output / "archive.log").open("wb") as diagnostics, archive.open("xb") as stream:
        arguments = ["tar", "--sort=name", "--mtime=@0", "--owner=0", "--group=0", "--numeric-owner",
                     "-C", output, "-cf", "-", "syneqis-product"]
        with subprocess.Popen(arguments, cwd=ROOT, env=environment, stdout=subprocess.PIPE, stderr=diagnostics) as source:
            with source.stdout:
                subprocess.run(["gzip", "-n", "-6"], env=environment, stdin=source.stdout, stdout=stream,
                               stderr=diagnostics, check=True)
            status = source.wait()
            if status:
                raise subprocess.CalledProcessError(status, arguments)


def verify_and_publish(output, staged, receipt, revision, wire_args):
    archive = output / f"SYNEQIS-development-{revision[:8]}-linux-x86_64.tar.gz"
    environment = {**os.environ, "LC_ALL": "C"}
    for key in ("GZIP", "TAR_OPTIONS"):
        environment.pop(key, None)
    with tempfile.TemporaryDirectory(prefix=".syneqis-archive-", dir=output) as directory:
        pending = Path(directory) / archive.name
        extracted = Path(directory) / "extracted"
        extracted.mkdir()
        pack(output, pending, environment)
        command(output / "extraction.log", ["tar", "--same-permissions", "--no-same-owner", "-xzf",
                                           pending, "-C", extracted], environment=environment)
        command(output / "recovery.log", [sys.executable, "-B", "ops/product/check_install.py",
                                          "--revision", revision, "--receipt", receipt,
                                          "--install", extracted / staged.name, "--replay", *wire_args],
                output=output / "install-observation.json")
        checked_source(revision)
        with pending.open("rb") as bytes_file:
            archive_pin = hashlib.file_digest(bytes_file, "sha256").hexdigest()
        checksum = Path(directory) / "archive.sha256"
        checksum.write_text(f"{archive_pin}  {archive.name}\n", encoding="ascii")
        checksum.rename(output / checksum.name)
        pending.rename(archive)
    return archive, archive_pin


def build(revision, output, wire):
    checked_source(revision)
    output = output.parent.resolve(strict=True) / output.name
    if output.is_relative_to(ROOT):
        raise ValueError("Put the release evidence in a fresh directory outside the source checkout.")
    output.mkdir(mode=0o700)
    python = [sys.executable, "-B"]
    receipt = output / "product-build-receipt.json"
    staged = output / "syneqis-product"
    wire_args = [] if wire is None else ["--wire-archive", wire.resolve(strict=True)]
    command(output / "bootstrap.log", [*python, "tools/check_public_bootstrap.py", "--workspace"])
    command(output / "two-build.log", [*python, "tools/replay_public_baseline.py", "--product", revision], output=receipt)
    command(output / "source-verification.log",
            [*python, "tools/replay_public_baseline.py", "--product", revision, "--check-source", receipt])
    with tempfile.TemporaryDirectory(prefix=".syneqis-release-target-", dir=output) as cache:
        environment = dict(os.environ)
        for key in ("CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
            environment.pop(key, None)
        environment.update({"CARGO_TARGET_DIR": cache, "CARGO_NET_OFFLINE": "true", "LC_ALL": "C",
                            "RUSTFLAGS": f"--remap-path-prefix={ROOT}=/syneqis-core"})
        command(output / "release.log", ["cargo", "build", "--workspace", "--release", "--frozen", "--offline",
                                         "--target", TARGET], environment=environment)
        command(output / "staging.log", [*python, "tools/stage_product.py", "--revision", revision, "--receipt", receipt,
                                         "--release-dir", Path(cache) / TARGET / "release", "--output", staged,
                                         *wire_args])

    command(output / "installed.log", [*python, "tools/check_installed_research.py", staged])
    staged_receipt = staged / receipt.name
    shutil.copyfile(receipt, staged_receipt)
    staged_receipt.chmod(0o644)
    archive, archive_pin = verify_and_publish(output, staged, receipt, revision, wire_args)
    print(json.dumps({"revision": revision, "archive": str(archive), "sha256": archive_pin}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True, help="complete commit SHA at the clean checkout HEAD")
    parser.add_argument("--out", required=True, type=Path, help="fresh evidence directory outside the source checkout")
    parser.add_argument("--wire-archive", type=Path, help="retained archive for the optional pinned wire schemas")
    args = parser.parse_args()
    try:
        build(args.revision, args.out, args.wire_archive)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\nCheck the build output directory for retained command logs.\n")


if __name__ == "__main__":
    main()
