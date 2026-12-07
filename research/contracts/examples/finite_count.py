"""Make a local, synthetic R00 case from the staged ResearchResult schema."""
import argparse
import hashlib
import json
from pathlib import Path


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(raw, profile):
    return {"algorithm": "sha256", "profile": profile, "hex": hashlib.sha256(raw).hexdigest()}


def wire(value):
    return digest(canonical(value), "syneqis-wire-v1")


def example(result_schema, *, output_bytes=128, output_value=b"2", status="CHECKED_SCOPED"):
    payloads = {}

    def raw(data):
        pin = digest(data, "sha256-raw-v1")
        payloads[pin["hex"]] = data
        return pin

    def descriptor(kind, data, source="example", revision="1"):
        return {"format": kind, "source": source, "revision": revision, "digest": raw(data)}

    input_ = descriptor("json", canonical({"count": 2}))
    target = descriptor("text", b"Return the declared finite count")
    model = descriptor("text", b"Natural numbers up to four")
    policy = descriptor("r00.policy.v1", canonical({
        "type": "r00.policy.v1", "declared_input": input_, "operation_revision": "1",
        "model": model, "assumptions": [],
    }))
    budget = {"steps": 4, "wall_ms": 100, "output_bytes": output_bytes, "memory_bytes": 4096}
    request = {"type": "r00.request.v1", "service": "example-count", "operation": "count",
               "revision": "1", "budget": budget, "policy": policy, "target": target, "input": input_}
    schema = {"$id": "https://example.invalid/count/v1", "$schema": "https://json-schema.org/draft/2020-12/schema",
              "type": "object", "additionalProperties": False, "properties": {
                  "count": {"type": "integer", "minimum": 0, "maximum": 4}}, "required": ["count"]}
    checker = "count-checker-v1"
    source = raw(b"Synthetic finite count comparison")
    op = {"operation": "count", "operation_revision": "1", "service": "example-count", "service_release": "1",
          "checker": checker, "checker_source": source, "eligibility": raw(b"Synthetic example scope"),
          "input_schema": raw(canonical(schema)), "output_schema": raw(result_schema)}
    catalogue = {"type": "r00.catalogue.v1", "entries": [op]}
    observation = raw(b"The independently counted value was two")
    output = raw(output_value)
    result = {"schema_version": "1.0", "result_id": "finite-count-example", "service_id": "example-count",
              "service_release": "1", "operation_id": "count", "target_digest": target["digest"],
              "input_digest": input_["digest"], "assumptions": [], "resource_budget": budget,
              "result_status": status, "output_ref": "sha256:" + output["hex"], "checker_release": checker,
              "receipt_refs": ["sha256:" + observation["hex"]], "residuals": []}
    report = {"type": "r00.checker-report.v1", "checker": checker, "checker_source": source,
              "catalogue": wire(catalogue), "request": wire(request), "result": wire(result), "policy": policy["digest"],
              "input": input_["digest"], "target": target["digest"], "output": output, "observation": observation, "residuals": []}
    report_pin = descriptor("r00.checker-report.v1", canonical(report), checker, source["hex"])
    receipt = {"input": input_["digest"], "target": target["digest"], "result": wire(result),
               "checker_revision": checker, "report": report_pin}
    docs = {"request": request, "catalogue": catalogue, "result": result, "report": report, "receipt": receipt}
    return docs, payloads, (wire(catalogue)["hex"], report_pin["digest"]["hex"])


def write_bundle(directory, docs, payloads):
    directory.mkdir()
    (directory / "payloads").mkdir()
    for name, obj in docs.items():
        (directory / (name + ".json")).write_bytes(canonical(obj))
    for name, data in payloads.items():
        (directory / "payloads" / name).write_bytes(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result_schema", type=Path, help="staged v1 research-result.schema.json")
    parser.add_argument("directory", type=Path, help="fresh output directory")
    args = parser.parse_args()
    docs, payloads, pins = example(args.result_schema.read_bytes())
    write_bundle(args.directory, docs, payloads)
    print(*pins)
