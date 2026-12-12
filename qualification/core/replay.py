#!/usr/bin/env python3
"""Replay public execution cases from an independently pinned local installation."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "share/syneqis/ops" if HERE.name == "bin" else HERE.parents[1] / "ops/product"))
from install_audit import check_tree, require, sha256


# Separate public observations, intentionally independent of the pilot runner's summary.
EXPECTED = {"allow": (1, 1, "ACCEPTED"), "refuse": (0, 0, "REFUSED"),
            "revoked": (0, 0, "REFUSED"), "in-flight": (1, 1, "REFUSED"),
            "missing-review": (1, 1, "ACCEPTED")}


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")


def replay(install, manifest_pin):
    raw = (install / "install-manifest.json").read_bytes()
    require(sha256(raw) == manifest_pin, "installation pin mismatch")
    manifest = json.loads(raw)
    check_tree(install, manifest)
    cli = install / "bin/syneqis-track-a"
    checker = install / "bin/syneqis-track-a-check"
    with tempfile.TemporaryDirectory() as work:
        root = Path(work) / "pilot"
        subprocess.run([cli, "demo", "--work", root], stdout=subprocess.DEVNULL, check=True, timeout=160)
        rows = json.loads(subprocess.check_output([cli, "status", "--work", root], timeout=30))
        require(len(rows) == len(EXPECTED) and {r["id"] for r in rows} == EXPECTED.keys(), "wrong cases")
        observations = []
        for row in rows:
            label, rec = row["id"], row["receipt"]
            obs = rec["observation"]
            require((obs["calls"], obs["spent"], obs["outcome"]) == EXPECTED[label], "effect disagreement")
            expected = {"B006": "PASS", "D003": "PASS", "E015": "UNKNOWN" if label == "missing-review" else "PASS"}
            require({k:v["behavior"] for k,v in rec["controls"].items()} == expected, "control disagreement")
            require(row["review"] == "OPEN" and rec["partner_assessment"] == "NOT_ASSESSED"
                    and rec["authority_granted"] is False, "decision boundary changed")
            packet = root / label / "packet-1.json"
            anchor = root / label / "anchors.json"
            profile = json.loads((install / "share/syneqis/track-a/profile.json").read_bytes())
            profile_digest = hashlib.sha256(json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            verify = [checker, "--anchors", anchor, "--anchor-sha256", sha256(anchor.read_bytes()),
                      "--profile-sha256", profile_digest, "--packet"]
            replayed = subprocess.run([*verify, packet], capture_output=True, timeout=30)
            require(replayed.returncode == (10 if label == "missing-review" else 0)
                    and json.loads(replayed.stdout) == rec, "detached replay disagreement")
            # Hold the original anchors fixed first. Then change exactly one
            # synthetic anchor so the second probe reaches the request check.
            altered = packet.with_name("changed.json")
            value = json.loads(packet.read_bytes())
            value["request"]["configuration"] = "different"
            altered.write_bytes(canonical(value))
            changed = json.loads(anchor.read_bytes())
            changed["request"] = sha256(canonical(value["request"]))
            repinned = anchor.with_name("changed-anchors.json")
            repinned.write_bytes(canonical(changed))
            refusals = []
            for pins, reason in ((anchor, "ANCHOR"), (repinned, "REQUEST_BINDING")):
                refused = subprocess.run([checker, "--anchors", pins, "--anchor-sha256",
                                          sha256(pins.read_bytes()), "--profile-sha256", profile_digest,
                                          "--packet", altered], capture_output=True, timeout=30)
                require(refused.returncode == 20 and json.loads(refused.stdout) ==
                        {"integrity": "REJECTED", "code": reason}, f"{label} expected {reason}")
                refusals.append({"code": reason, "exit": refused.returncode,
                                 "anchors_sha256": sha256(pins.read_bytes())})
            observations.append({"id":label, "receipt_sha256":row["receipt_sha256"], "expected":expected,
                                 "ack_sha256":row["ack_sha256"], "detached_exit":replayed.returncode,
                                 "refusals": refusals})
    check_tree(install, manifest)
    return {"schema":"track-a/public-replay/1", "commit":manifest["commit"], "tree":manifest["tree"],
            "manifest_sha256":manifest_pin, "observations":observations, "altered_packet":"REJECTED",
            "qualification":"OPEN", "private_campaign":"NOT_RUN", "partner_assessment":"NOT_ASSESSED"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(replay(args.install.resolve(), args.manifest_sha256), sort_keys=True))
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(20, f"Replay failed: {error}\n")
