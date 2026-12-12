"""Exercise all installed mathematical profiles through R00 and a scripted synthetic council."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*args, expected=0):
    p = subprocess.run(args, capture_output=True, timeout=40)
    assert p.returncode == expected, (args, p.returncode, p.stderr)
    if expected == 20:
        assert not p.stdout
        return None
    assert not p.stderr
    return json.loads(p.stdout)


def fixtures(install):
    assets = install / "share/syneqis"
    binaries = install / "bin"
    folder = assets / "encabulator/affine"
    proof = {key: (folder / f"{key}.json").read_bytes() for key in ("proof", "goal", "policy")}
    re2 = binaries / "syneqis-re2-check"
    yield "affine", proof, [re2, *proof]
    yield "rational_add", {"request": (assets / "encabulator/rational.json").read_bytes()}, [re2, "rational-add", "request"]
    binary = (assets / "ffbbp/erasing-channel.json").read_bytes()
    common = json.loads(binary)
    del common["labels"]
    for op, raw in (("common_channel", json.dumps(common).encode()), ("binary_error", binary)):
        yield op, {"request": raw}, [binaries / "syneqis-ffbbp-check", op, "request"]
    yield "residence", {"request": (assets / "permansson/residence.json").read_bytes()}, [
        binaries / "syneqis-permansson", "solve", "request"]


def check(install, schema, root):
    assert sha(schema) == sha(install / "schemas/v1/research-result.schema.json")
    binaries = install / "bin"
    manifest = sha(install / "install-manifest.json")
    for op, inputs, command in fixtures(install):
        case = root / op
        case.mkdir()
        paths = {k: case / f"{k}.json" for k in inputs}
        for name, value in inputs.items():
            paths[name].write_bytes(value)
        witness = paths["witness"] = case / "witness.json"
        witness.write_bytes(subprocess.check_output([paths.get(k, k) for k in command], timeout=30))
        plan = case / "plan.json"
        obj = {"schema": "syneqis-math-plan/v1", "operation": op, "context": "synthetic",
               "inputs": {name: sha(path) for name, path in paths.items()}}
        plan.write_text(json.dumps(obj))
        bundle = case / "bundle"
        cmd = [binaries / "syneqis-math-review", "--manifest-sha256", manifest, "--inputs", case,
               "--bundle", bundle, "--plan", plan, "--plan-sha256", sha(plan)]
        generated = run(*cmd)
        assert generated["status"] == "PREPARED"
        # This synthetic process holds both sides. A real reviewer would obtain
        # retained catalogue and report commitments from separate custody.
        pins = [generated["catalogue_wire"], generated["report_raw"]]
        result = run(*cmd, "--pins", *pins)
        assert result["comparison"]["status"] == result["status"] == "CHECKED_SCOPED"
        assert result["basis"]["operation"] == op and result["basis"]["inputs"] == obj["inputs"]
        assert result["authority"] == "NONE"
        evidence = case / "evidence.json"
        evidence.write_text(json.dumps(result, sort_keys=True))
        review = run(binaries / "syneqis-cli", "adjudication-demo", "--out", case / "council",
                     "--evidence", evidence, "--evidence-sha256", sha(evidence))
        assert review["evidence_sha256"] == sha(evidence)
        withdrawn = run(*cmd, "--pins", *pins, "--withdrawn", expected=10)
        assert withdrawn == {"status": "WITHDRAWN", "report_raw": pins[1]}
        run(*cmd, "--pins", pins[0], "0" * 64, expected=20)
        prior = witness.read_bytes()
        witness.unlink()
        run(*cmd, "--pins", *pins, expected=20)
        witness.write_bytes(b"{}")
        run(*cmd, "--pins", *pins, expected=20)
        obj["inputs"]["witness"] = sha(witness)
        plan.write_text(json.dumps(obj))
        changed = [*cmd[:-1], sha(plan)]
        changed[changed.index(bundle)] = case / "would-accept"
        run(*changed, expected=20)
        assert not (case / "would-accept").exists()
        witness.write_bytes(prior)
        obj["inputs"]["witness"] = sha(witness)
        plan.write_text(json.dumps(obj))
        if op == "residence":
            with witness.open("wb") as stream:
                stream.truncate(8 * (1 << 20) + 1)
            obj["inputs"]["witness"] = sha(witness)
            plan.write_text(json.dumps(obj))
            run(*changed[:-1], sha(plan), expected=20)
        else:
            report = bundle / "report.json"
            report.write_bytes(report.read_bytes() + b"\n")
            run(*cmd, "--pins", *pins, expected=20)
    print("Five typed math reviews replayed through native R00 and scripted council with scope and refusal checks.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", type=Path, required=True)
    parser.add_argument("--schema", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        check(args.install.resolve(), args.schema.resolve(), Path(temp))
