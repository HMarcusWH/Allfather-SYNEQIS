#!/usr/bin/env python3
"""Retain independently committed scoped claims about the same R00 observation."""

import argparse
import json
from pathlib import Path
import subprocess
import sys


SCRIPT = Path(__file__)
HERE = SCRIPT.resolve().parent
SHARED = HERE.parent / "share/syneqis/analysis" if HERE.name == "bin" else HERE.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(SHARED))
from checked_claims import checker_argument, digest, load_claim


def project(checker, observation, submissions):
    observation = digest(observation)
    if not 2 <= len(submissions) <= 64:
        raise ValueError("Expected two to 64 scoped claims")
    claims = []
    scopes = set()
    for submission in submissions:
        claim = load_claim(checker, *submission)
        if claim["observation_raw"] != observation:
            raise ValueError("Claim refers to a different R00 observation")
        claim_scope = claim["scope"]["domain"], claim["scope"]["context"]
        if claim_scope in scopes:
            raise ValueError("Multiple claims use the same observation scope")
        scopes.add(claim_scope)
        claims.append(claim)
    return {"schema": "syneqis-ool-projection/v1", "observation_raw": observation,
            "claims": sorted(claims, key=lambda claim: (claim["scope"]["domain"], claim["scope"]["context"]))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    checker_argument(parser, SCRIPT)
    parser.add_argument("--observation", required=True, metavar="SHA256")
    parser.add_argument("--claim", action="append", nargs=3, default=[], metavar=("BUNDLE", "CATALOGUE_WIRE", "REPORT_RAW"))
    args = parser.parse_args()
    try:
        print(json.dumps(project(args.checker, args.observation, args.claim), sort_keys=True))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
