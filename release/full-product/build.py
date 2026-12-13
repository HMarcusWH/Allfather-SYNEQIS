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
sys.path.insert(0, str(ROOT / "tools"))
from atomic_publish import publish_directory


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


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def verify_and_publish(output, staged, receipt, revision, wire_args, ci_name=False):
    distribution = output / "distribution"
    archive = distribution / ("syneqis-dev-linux-x86_64.tar.gz" if ci_name else
                              f"SYNEQIS-development-{revision[:8]}-linux-x86_64.tar.gz")
    environment = {**os.environ, "LC_ALL": "C"}
    for key in ("GZIP", "TAR_OPTIONS"):
        environment.pop(key, None)
    with tempfile.TemporaryDirectory(prefix=".syneqis-archive-", dir=output) as directory:
        pair = Path(directory) / "publish"
        pair.mkdir()
        pending = pair / archive.name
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
        checksum = pair / "archive.sha256"
        checksum.write_text(f"{archive_pin}  {archive.name}\n", encoding="ascii")
        # A concurrent reader can never see a checksum without its archive.
        for member in (pending, checksum):
            with member.open("rb") as stream:
                os.fsync(stream.fileno())
        sync_directory(pair)
        publish_directory(pair, distribution)
        sync_directory(output)
    return archive, archive_pin


def completion(output, revision, archive):
    """Construct the exact local handoff after publication has been synchronized."""
    artifacts = [archive, archive.parent / "archive.sha256", output / "product-build-receipt.json",
                 output / "host-observation.json", output / "install-observation.json",
                 output / "syneqis-product/install-manifest.json", output / "installed.log",
                 output / "two-build.log", output / "core-replay.json", output / "rfsa-review-input.json"]
    hashes = {}
    for path in artifacts:
        with path.open("rb") as stream:
            hashes[path.relative_to(output).as_posix()] = hashlib.file_digest(stream, "sha256").hexdigest()
    manifest = json.loads((output / "syneqis-product/install-manifest.json").read_bytes())
    installed = json.loads((output / "install-observation.json").read_bytes())
    core = json.loads((output / "core-replay.json").read_bytes())
    review = json.loads((output / "rfsa-review-input.json").read_bytes())
    build = json.loads((output / "product-build-receipt.json").read_bytes())
    if (any(record["commit"] != revision or record["tree"] != manifest["tree"]
            for record in (manifest, installed, core, build["source"]))
            or core["manifest_sha256"] != hashes["syneqis-product/install-manifest.json"]
            or review["witness"]["revision"] != revision
            or review["witness"]["install_manifest_sha256"] != core["manifest_sha256"]
            or review["status"] != "REVIEW_INPUT_ONLY"
            or installed["receipt_sha256"] != manifest["receipt_sha256"]
            or manifest["receipt_sha256"] != hashes["product-build-receipt.json"]
            or (archive.parent / "archive.sha256").read_text() !=
            f"{hashes['distribution/' + archive.name]}  {archive.name}\n"):
        raise ValueError("Mismatched release observations")
    return {"schema": "syneqis-build-completion/v1", "revision": revision, "tree": manifest["tree"],
            "archive": archive.name, "files_sha256": hashes, "qualification": "OPEN",
            "authority_granted": False}


def retain_completion(output, revision, archive):
    record = completion(output, revision, archive)
    raw = (json.dumps(record, sort_keys=True, indent=2) + "\n").encode()
    with (output / "build-complete.json").open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(output)
    return hashlib.sha256(raw).hexdigest()


def verify_completion(output, revision, pin):
    raw = (output / "build-complete.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("Completion pin mismatch")
    record = json.loads(raw)
    if record["archive"] not in ("syneqis-dev-linux-x86_64.tar.gz",
                                  f"SYNEQIS-development-{revision[:8]}-linux-x86_64.tar.gz"):
        raise ValueError("Unexpected distribution name")
    if record != completion(output, revision, output / "distribution" / record["archive"]):
        raise ValueError("Release changed after completion")
    return record


def build(revision, output, wire, ci_name=False):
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
    command(output / "host.log", [*python, "ops/product/check_host.py", "--directory", output],
            output=output / "host-observation.json")
    with tempfile.TemporaryDirectory(prefix=".syneqis-release-target-", dir=output) as cache:
        release = Path(cache) / "release"
        command(output / "two-build.log", [*python, "tools/replay_public_baseline.py", "--product", revision,
                                           "--retain-release", release], output=receipt)
        command(output / "source-verification.log",
                [*python, "tools/replay_public_baseline.py", "--product", revision, "--check-source", receipt])
        command(output / "staging.log", [*python, "tools/stage_product.py", "--revision", revision,
                                         "--receipt", receipt, "--release-dir", release, "--output", staged,
                                         *wire_args])
    command(output / "installed.log", [*python, "tools/check_installed_research.py", staged,
                                       "--retain-review-input", output / "rfsa-review-input.json",
                                       *(["--require-schemas"] if wire is not None else [])])
    staged_receipt = staged / receipt.name
    shutil.copyfile(receipt, staged_receipt)
    staged_receipt.chmod(0o644)
    manifest_pin = hashlib.sha256((staged / "install-manifest.json").read_bytes()).hexdigest()
    command(output / "core-replay.log", [staged / "bin/syneqis-core-replay", "--install", staged,
                                         "--manifest-sha256", manifest_pin], output=output / "core-replay.json")
    archive, archive_pin = verify_and_publish(output, staged, receipt, revision, wire_args, ci_name)
    checked_source(revision)
    pin = retain_completion(output, revision, archive)
    print(json.dumps({"revision": revision, "archive": str(archive), "sha256": archive_pin,
                      "completion_sha256": pin}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True, help="complete commit SHA at the clean checkout HEAD")
    parser.add_argument("--out", required=True, type=Path, help="fresh evidence directory outside the source checkout")
    parser.add_argument("--wire-archive", type=Path, help="retained archive for the optional pinned wire schemas")
    parser.add_argument("--ci-archive-name", action="store_true", help="use the fixed archive name for CI downloads")
    parser.add_argument("--verify-completion", metavar="SHA256",
                        help="verify a successful attempt's independently retained completion pin instead of building")
    args = parser.parse_args()
    try:
        if args.verify_completion is not None:
            checked_source(args.revision)
            print(json.dumps(verify_completion(args.out.resolve(), args.revision, args.verify_completion)))
        else:
            build(args.revision, args.out, args.wire_archive, args.ci_archive_name)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\nCheck the build output directory for retained command logs.\n")


if __name__ == "__main__":
    main()
