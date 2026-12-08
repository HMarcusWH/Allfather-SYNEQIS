#!/usr/bin/env python3
"""Replay installed mathematical receipts and follow the exact bytes through N04 and N05."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile


def require(test, message):
    if not test:
        raise ValueError(message)


def run(*args):
    return subprocess.run(args, stdout=subprocess.PIPE, check=True).stdout


def review_receipt(cli, receipt, directory):
    original = receipt.read_bytes()
    pin = hashlib.sha256(original).hexdigest()
    review = json.loads(run(cli, "adjudication-demo", "--out", directory,
                            "--evidence", receipt, "--evidence-sha256", pin))
    require(review["evidence_sha256"] == pin, "CLI lost the receipt identity")
    database = (directory / review["database"]).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(database, uri=True)) as db:
        rows = db.execute("""
            SELECT v.verdict, v.next_stage, e.payload, e.payload_digest,
                   v.council_digest, f.envelope, c.payload_digest
              FROM adjudication_verdicts v JOIN adjudication_results f USING(proposal_id)
              JOIN decision_citations c USING(proposal_id)
              JOIN decision_evidence e ON e.reference=c.reference
             ORDER BY v.verdict
        """).fetchall()
        require([(row[0], row[1]) for row in rows] == [
            ("BLOCK", "NO_PROGRESSION"), ("REQUIRE_HUMAN_APPROVAL", "M09_APPROVAL_REQUEST_CREATION")],
            "unexpected adjudication or duplicate verdict")
        for _, _, payload, payload_pin, council_pin, envelope, citation_pin in rows:
            require(payload == original and payload_pin.hex() == pin and citation_pin == payload_pin,
                    "receipt changed between the checker and the decision")
            require(council_pin == hashlib.sha256(envelope).digest(), "verdict cites a different council result")
        require(db.execute("PRAGMA foreign_key_check").fetchall() == [], "invalid audit references")


def check(install, tmp):
    binaries = install / "bin"
    assets = install / "share/syneqis"
    cli = binaries / "syneqis-cli"
    re2 = binaries / "syneqis-re2-check"
    affine = assets / "encabulator/affine"
    certificate = tmp / "affine.json"
    certificate.write_bytes(run(re2, affine / "proof.json", affine / "goal.json", affine / "policy.json"))
    established = json.loads(certificate.read_bytes())
    require(established["status"] == "established" and established["statement"]["value"] == "-9/2",
            "unexpected affine result")
    review_receipt(cli, certificate, tmp / "affine-review")

    operands = assets / "encabulator/rational.json"
    answer = run(re2, "rational-add", operands)
    require(json.loads(answer) == ["7", "30"], "incorrect rational sum")
    # The rational API returns a pair. Retain the original input and output commitments together.
    arithmetic = tmp / "rational-evidence.json"
    arithmetic.write_text(json.dumps({
        "operation": "rational_add", "input_sha256": hashlib.sha256(operands.read_bytes()).hexdigest(),
        "output_sha256": hashlib.sha256(answer).hexdigest(), "value": json.loads(answer),
    }, sort_keys=True))
    review_receipt(cli, arithmetic, tmp / "rational-review")

    ff = binaries / "syneqis-ffbbp-check"
    perm = binaries / "syneqis-permansson"
    fixture = assets / "ffbbp/erasing-channel.json"
    # Exercise both installed FFBBP operations on the same shared channel.
    common = json.loads(fixture.read_bytes())
    del common["labels"]
    common_file = tmp / "common.json"
    common_file.write_text(json.dumps(common))
    common_receipt = tmp / "common-receipt.json"
    common_receipt.write_bytes(run(ff, "common_channel", common_file))
    require(json.loads(run(ff, "common_channel", common_file, "--check", common_receipt))["result"]["output_tv"] == ["0", "1"],
            "shared erasing channel preserved distinguishability")
    review_receipt(cli, common_receipt, tmp / "common-review")
    ff_receipt = tmp / "binary.json"
    ff_receipt.write_bytes(run(ff, "binary_error", fixture))
    result = json.loads(run(ff, "binary_error", fixture, "--check", ff_receipt))["result"]
    require(result["error_left"] == result["error_right"] == ["1", "2"], "incorrect binary error")
    review_receipt(cli, ff_receipt, tmp / "ffbbp-review")

    residence = assets / "permansson/residence.json"
    perm_receipt = tmp / "residence-receipt.json"
    perm_receipt.write_bytes(run(perm, "solve", residence))
    checked = json.loads(run(perm, "check", residence, perm_receipt))
    require(checked["status"] == "PASS" and json.loads(perm_receipt.read_bytes())["optimal_success_probability"] == "1/2",
            "incorrect finite residence result")
    review_receipt(cli, perm_receipt, tmp / "permansson-review")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("install", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        check(args.install.resolve(), Path(temp))
    print("Five installed mathematical operations verified through five independent council databases.")
