"""Run the native checker as a separate process on synthetic and bound local cases."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))
from finite_count import canonical, digest, example, write_bundle


def run(root, pins, error=None):
    result = subprocess.run([sys.argv[1], root, *pins], capture_output=True, text=True, timeout=5)
    if error is not None:
        assert (result.returncode, result.stderr.strip(), result.stdout) == (1, error, ""), result
        return None
    assert result.returncode == 0 and result.stderr == "", result
    return json.loads(result.stdout)


def public(root):
    docs, blobs, pins = example(b"public placeholder for the externally staged result schema")
    write_bundle(root, docs, blobs)
    run(root, pins, "UNSUPPORTED_SCHEMA")
    run(root, ("0"*64, pins[1]), "CATALOGUE_MISMATCH")
    run(root, (pins[0], "0"*64), "CHECKER_MISMATCH")
    report = root / "report.json"
    original = report.read_bytes()
    report.write_bytes(original + b"\n")
    run(root, pins, "CHECKER_MISMATCH")
    new_raw = digest(report.read_bytes(), "sha256-raw-v1")["hex"]
    run(root, (pins[0], new_raw), "CHECKER_MISMATCH")
    report.write_bytes(original)
    root.joinpath("request.json").unlink()
    root.joinpath("request.json").symlink_to("result.json")
    run(root, pins, "INVALID_FILE")
    root.joinpath("request.json").unlink()
    with root.joinpath("request.json").open("wb") as f:
        f.truncate(1_048_577)
    run(root, pins, "LIMIT")
    root.joinpath("request.json").unlink()
    os.mkfifo(root / "request.json")
    run(root, pins, "INVALID_FILE")


def full(root):
    schema = Path(os.environ["SYNEQIS_RESULT_SCHEMA"]).read_bytes()
    cases = [(b"2\n", "CHECKED_SCOPED", None), (b"2 \n", "CHECKED_SCOPED", "OUTPUT_BUDGET_EXCEEDED")]
    cases.extend((b"2 \n", status, None) for status in ("INVALID", "EXHAUSTED", "INCOMPLETE", "UNVERIFIED"))
    for index, (output, status, error) in enumerate(cases):
        docs, blobs, pins = example(schema, output_bytes=2, output_value=output, status=status)
        case = root / f"budget-{index}"
        write_bundle(case, docs, blobs)
        receipt = run(case, pins, error)
        if error is None:
            assert receipt["status"] == status and receipt["result_wire"] == digest(canonical(docs['result']), 'syneqis-wire-v1')['hex']
    vectors = Path(os.environ["SYNEQIS_R00_VECTORS"])
    for index, folder in enumerate((vectors, vectors / 'covered')):
        synthetic = json.loads((folder/'synthetic.json').read_bytes())
        owner_pins = json.loads((folder/'reviewer-pins.json').read_bytes())
        expected = json.loads((folder/'expected.json').read_bytes())
        blobs = {k:bytes.fromhex(v) for k,v in synthetic.pop('blobs').items()}
        case = root / str(index)
        write_bundle(case, synthetic, blobs)
        answer = run(case, (owner_pins['catalogue']['hex'], owner_pins['report']['hex']))
        assert answer == {'status':expected['status'], 'catalogue_wire':expected['catalogue']['hex'], 'request_wire':expected['request']['hex'], 'result_wire':expected['result']['hex'], 'report_raw':expected['checker_report']['hex'], 'residuals_wire':[r['hex'] for r in expected['residuals']]}


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        if sys.argv[2] == 'public':
            public(Path(tmp)/'example')
        else:
            full(Path(tmp))
