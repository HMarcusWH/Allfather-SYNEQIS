"""Exercise the installed P03 fit evaluator against immutable public fixture records."""

from hashlib import sha256
import json
import subprocess


SCOPE = {"source_system": "demo", "tenant": "synthetic", "workspace": "council-lab"}
VALID = {"valid_from": "2030-01-01T00:00:00.000Z", "valid_until": "2030-01-03T00:00:00.000Z"}


def canonical(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")


def digest(value):
    return sha256(value).hexdigest()


def execute(cli, args, expected=0, diagnostic=None):
    run = subprocess.run([cli, *args], capture_output=True, timeout=60, check=False)
    if run.returncode != expected or (diagnostic is not None and run.stderr.strip() != diagnostic):
        raise ValueError(f"{args[0]} returned {run.returncode}: {run.stderr!r}")
    return run.stdout


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def observe_qualification(cli, directory):
    directory.mkdir()
    database = directory / "native-evidence.sqlite"

    def record(name, body, scope=SCOPE):
        reference = {**scope, "kind": "EVIDENCE", "native_id": name, "version": "01"}
        data = canonical(body)
        (directory / (name + "-id.json")).write_bytes(canonical(reference))
        (directory / (name + "-data.json")).write_bytes(data)
        execute(cli, ["record-import", "--db", database, "--identity", directory / (name + "-id.json"),
                      "--payload", directory / (name + "-data.json")])
        return {"ref": reference, "payload_sha256": digest(data)}

    offer = record("offer", {
        **VALID, "schema": "syneqis-fit-offer/v1", "catalogue_status": "ACTIVE",
        "offer_status": "ACTIVE", "terms": ["cloud", "storage", "migration", "support"],
    })
    signal = {
        **VALID, "schema": "syneqis-fit-signal/v1", "release_status": "RELEASED",
        "terms": ["cloud", "migration", "storage", "manufacturing", "nordic", "signal", "filter"],
        "company_size_band": "mid_market",
    }
    active = record("signal", signal)
    empty = record("empty", {**signal, "terms": []})
    unfit = record("unfit", {**signal, "terms": ["other"]})
    held = record("held", {**signal, "release_status": "DRAFT"})
    foreign = record("foreign", signal, {**SCOPE, "workspace": "different"})
    profile = {
        **VALID, "schema": "syneqis-icp/v1", "status": "ACTIVE",
        "industries": [["manufacturing"]], "geographies": [["nordic"]],
        "company_size_band": "mid_market", "buyer_role_classes": [["procurement"]],
        "excluded_segments": [["consumer", "retail"]],
    }
    icp = record("profile", profile)
    excluded = record("excluded", {**profile, "excluded_segments": [["signal", "filter"]]})

    request = {
        "schema": "syneqis-fit-request/v1", "scope": SCOPE,
        "as_of": "2030-01-02T00:00:00.000Z", "offer": offer, "signal": active, "icp": icp,
    }
    request_path = directory / "request.json"

    def qualify(changes, expected=0, diagnostic=None):
        data = canonical({**request, **changes})
        request_path.write_bytes(data)
        output = execute(cli, ["qualify-prospect", "--db", database, "--request", request_path,
                               "--request-sha256", digest(data)], expected, diagnostic)
        return (output, json.loads(output)) if expected == 0 else None

    before = digest(database.read_bytes())
    raw, result = qualify({})
    require(raw == qualify({})[0], "Exact repeated request changed the qualification observation.")
    require(result["reason"] == "REASON_TO_INVESTIGATE" and result["disposition"] == "REVIEW_REQUIRED"
            and result["fit"] == {"band": "STRONG", "matching_terms": ["cloud", "migration", "storage"],
                                  "offer_term_count": 4, "overlap": 3}
            and result["icp"]["score"] == 65, "Offer fit and separate ICP attribution diverged.")
    check = qualify({"icp": excluded})[1]
    require(check["reason"] == "ICP_EXCLUDED_SEGMENT" and check["disposition"] == "HOLD"
            and check["icp"]["score"] == 30, "Whole-segment exclusion was ignored.")
    require(qualify({"signal": empty})[1]["fit"] is None
            and qualify({"signal": unfit})[1]["fit"]["band"] == "UNFIT",
            "Missing evidence and a measured negative had the same status.")
    qualify({"signal": held}, 20, b"MISSING_PREREQUISITE")
    qualify({"signal": foreign}, 20, b"SCOPE")
    qualify({"signal": {**active, "payload_sha256": "0" * 64}}, 20, b"IDENTITY")
    qualify({"as_of": VALID["valid_until"]}, 20, b"MISSING_PREREQUISITE")
    require(digest(database.read_bytes()) == before, "Qualification modified source history.")
    observation = directory / "qualification.json"
    observation.write_bytes(raw)
    execute(cli, ["adjudication-demo", "--out", directory / "native-review", "--evidence",
                  observation, "--evidence-sha256", digest(raw)])
    print("P03 fit: pinned native sources, exact coverage, separate ICP and exclusion, scope, freshness and native review passed.")
