"""Exercise two distinct native R00 checker commitments and preserve their bounds."""

import argparse
import hashlib
from pathlib import Path
import sys
import tempfile


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "analysis/epistemic-compiler"))
from test_claims import canonical, claim_bundle, run


def check(command, schema, root):
    raw = b"A synthetic observation shared by two finite checks."
    observation_pin = hashlib.sha256(raw).hexdigest()
    established = [{"id": "bounded-sample", "statement": "The count uses the closed synthetic sample.",
                    "status": "ESTABLISHED", "evidence_ref": "sha256:" + observation_pin}]
    separate = [{"id": "continuous-time", "statement": "The continuous-time hypothesis is outside this finite check.",
                 "status": "NOT_APPLICABLE", "evidence_ref": None}]
    statement = "The observation is inside the finite domain."

    def bundle(folder, checker, statement, assumptions, *, count=2, context="shared", source=None):
        return claim_bundle(root / folder, schema, "finite-claim", context, statement, checker, raw,
                            input_count=count, assumptions=assumptions, checker_source=source)[0]

    first = bundle("first", "length-checker", statement, established)
    second = bundle("second", "iteration-checker", statement, separate, count=3)
    different = bundle("different", "iteration-checker", "The observation exceeds the finite domain.", established)
    other_scope = bundle("other-scope", "iteration-checker", statement, separate, context="other")
    revised_checker = bundle("revised-checker", "length-checker", statement, established,
                             source=b"A revised public finite-count checker")
    args = ["--scope", "finite-count", "shared", "--claim-id", "finite-claim", "--observation", observation_pin,
            "--check", *first]
    result = run(command, *args, "--check", *second)
    assert result["same_statement"] and not result["same_input"] and not result["same_assumptions"]
    assert result["observation_raw"] == observation_pin
    assert result["relation"] == "INCOMPARABLE" and result["different_basis"] == ["input", "assumptions"]
    left, right = result["checks"]
    for row, count, assumptions in ((left, 2, established), (right, 3, separate)):
        input_pin = hashlib.sha256(canonical({"count": count})).hexdigest()
        assert row["input"]["digest"]["hex"] == row["input_raw"] == input_pin
        assert row["assumptions"] == assumptions
        assert row["claim"]["observation_raw"] == observation_pin
    assert left["claim"]["checker_source_raw"] != right["claim"]["checker_source_raw"]
    result = run(command, *args, "--check", *different)
    assert not result["same_statement"] and result["same_input"] and result["same_assumptions"]
    assert result["relation"] == "DISAGREE"
    for field, change in (("target", b"Different target"), ("model", b"Different model"),
                          ("operation_revision", "2"), (None, None)):
        other = claim_bundle(root / str(field), schema, "finite-claim", "shared", statement, "iteration-checker",
                             raw, assumptions=established, **({field: change} if field else {}))[0]
        comparison = run(command, *args, "--check", *other)
        assert comparison["same_statement"] and comparison["independent_custody"] == "NOT_VERIFIED"
        assert comparison["different_basis"] == ([field] if field else [])
        assert comparison["relation"] == ("INCOMPARABLE" if field else "AGREE")
    run(command, *args, "--check", *first, error="same committed checker source")
    run(command, *args, "--check", *revised_checker, error="identify the same checker")
    run(command, *args, "--check", *other_scope, error="different scope, identity or observation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schema", required=True, type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--checker", type=Path)
    group.add_argument("--install", type=Path)
    args = parser.parse_args()
    if args.install:
        command = [args.install.resolve() / "bin/syneqis-opica-compare"]
    else:
        command = [sys.executable, "-B", HERE / "compare.py", "--checker", args.checker.resolve()]
    with tempfile.TemporaryDirectory() as path:
        check(command, args.schema.read_bytes(), Path(path))
    print("R03 OPICA retained distinct checked inputs and assumptions, and recorded agreement and disagreement.")


if __name__ == "__main__":
    main()
