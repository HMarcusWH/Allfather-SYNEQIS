"""Versioned, proposed interface. Nothing here is an official vendor route."""
from pathlib import Path
import evidence_domains
import governance_domains
import supplier_domains
from reference_wire import Feed, PATTERNS, check, digest, fields, require

ROOT = "/reference/v1"
MODULES = (evidence_domains, governance_domains, supplier_domains)
HANDLERS = {n: mod.evaluate for mod in MODULES for n in mod.ROUTES}
ROUTES = {n: mod.ROUTES[n] for mod in MODULES for n in mod.ROUTES}
require(set(ROUTES) == set(range(1, 38)) and sum(len(m.ROUTES) for m in MODULES) == 37)
PATHS = {ROOT + "/" + ROUTES[n][0]: n for n in sorted(ROUTES)}
require(len(PATHS) == 37)
DEPS = {
    2: (1,), 3: (1, 2), 8: (7, 9), 9: (1, 2), 12: (5, 11), 13: (1, 9),
    14: (3,), 18: (7, 9, 13), 19: (5, 11, 12), 20: (14, 15, 16, 17), 21: (20,),
    22: (1, 2, 9, 14), 23: (9, 11, 12, 18), 24: (7, 8, 14), 25: (10, 18, 19),
    26: (7, 13, 18), 27: (10, 12, 15, 24, 26), 28: (3, 9, 12, 13, 14, 22),
    29: (11, 19, 28), 30: (14, 18, 19, 22, 28, 29), 31: (4, 7, 15, 29, 30),
    34: (1, 2, 9), 35: (15,),
}
PINS = {
    "reviewed": "04dce7d5fec515bca21f7f54822b913592475268fa82f594e2e99a4450309bf8",
    "challenged": "cbe75355aa26fa49f95fff7dacf0a1eab05fe2faa35d5b72f59f23b93efe874a",
    "corrected": "47c92a7cbffe4f1630a390e42e73fb0f0340cb8b9b7ff7c360515c250ed2d02a",
}


def sample(name="reviewed"):
    data = Path(__file__).with_name("examples").joinpath(name + ".json").read_bytes()
    return Feed(data, PINS[name], "lab-a", "peer-a")


def label(n):
    return f"IP-{n:03}"


def receipt(channel, n, entry):
    return digest(["recipient-reference/1", channel, label(n), entry])


def validate(n, row):
    fields(row, ("record_id", "version", "previous_sha256", "dependencies", "payload"))
    check("alias", row["record_id"])
    check("version", row["version"])
    if row["version"] == 1:
        require(row["previous_sha256"] is None)
    else:
        check("sha256", row["previous_sha256"])
    fields(row["dependencies"], map(label, DEPS.get(n, ())))
    for pin in row["dependencies"].values():
        check("sha256", pin)
    specs = ROUTES[n][3]
    fields(row["payload"], specs)
    for name, kind in specs.items():
        check(kind, row["payload"][name])


def examples():
    feed = sample()
    result, pins = {}, {}
    while len(result) < len(ROUTES):
        ready = [n for n in sorted(ROUTES) if n not in result and set(DEPS.get(n, ())) <= pins.keys()]
        require(ready)
        for n in ready:
            p = dict(ROUTES[n][4]) if n != 1 else feed.reference(next(iter(feed.latest)), "RECEIVED")
            deps = {label(k): pins[k] for k in DEPS.get(n, ())}
            row = dict(record_id=f"example-{n:03}", version=1, previous_sha256=None, dependencies=deps, payload=p)
            validate(n, row)
            result[n] = row
            pins[n] = receipt(feed.channel, n, row)
    return result


def schema(kind):
    if isinstance(kind, tuple):
        return {"type": "string", "enum": list(kind)}
    if kind == "flag":
        return {"type": "boolean"}
    if kind in ("count", "version"):
        return {"type": "integer", "minimum": int(kind == "version"), "maximum": 2147483647}
    result = {"type": "string", "pattern": "^" + PATTERNS[kind] + "(?![\\s\\S])"}
    if kind == "time":
        result["format"] = "date-time"
    return result


def closed(**props):
    result = {"type": "object", "additionalProperties": False, "properties": props}
    if props:
        result["required"] = list(props)
    return result


def content(model, example=None):
    value = {"schema": model}
    if example is not None:
        value["example"] = example
    return {"application/json": value}


def openapi():
    paths, models = {}, {}
    paths[ROOT + "/openapi.json"] = {"get": {"operationId": "discover",
        "summary": "Proposed interface for offline synthetic use",
        "responses": {"200": {"description": "OpenAPI document", "content": content({"type": "object"})}}}}
    sha = schema("sha256")
    parameters = [{"in": "header", "name": key, "required": True, "schema": sha}
                  for key in ("X-Feed-SHA256", "X-Pilot-Channel")]
    errors = {str(k): {"description": value, "content": content(closed(error={"type": "string"}))}
              for k, value in {400: "Invalid request", 401: "Missing local token", 403: "Wrong role or scope",
                               404: "Unknown reference", 409: "Pin, history or dependency conflict",
                               413: "Body too large", 415: "JSON required", 422: "Invalid observation",
                               503: "Journal or clock unavailable"}.items()}
    samples = examples()
    for path, n in PATHS.items():
        _, title, role, kinds, _ = ROUTES[n]
        key = f"IP{n:03}"
        body = closed(record_id=schema("alias"), version=schema("version"),
                      previous_sha256={"oneOf": [sha, {"type": "null"}]},
                      dependencies=closed(**{label(k): sha for k in DEPS.get(n, ())}),
                      payload=closed(**{k: schema(v) for k, v in kinds.items()}))
        body["if"] = {"properties": {"version": {"const": 1}}}
        body["then"] = {"properties": {"previous_sha256": {"type": "null"}}}
        body["else"] = {"properties": {"previous_sha256": sha}}
        models[key + "Request"] = body
        request = {"$ref": "#/components/schemas/" + key + "Request"}
        models[key + "View"] = closed(
            integration={"const": label(n)}, receipt_sha256=sha, record=request,
            stage=schema(("RECORDED", "HELD")), holds={"type": "array", "items": {"type": "string"}},
            evaluated_at=schema("time"), details={"type": "object"}, journal_sha256=sha,
            effect={"const": "REFERENCE_ONLY"}, authority_granted={"const": False},
            partner_assessment={"const": "NOT_ASSESSED"})
        response = content({"$ref": "#/components/schemas/" + key + "View"})
        common = {"tags": [label(n)], "security": [{role: []}], "x-local-role": role,
                  "x-depends-on": [label(k) for k in DEPS.get(n, ())]}
        paths[path] = {"post": {**common, "operationId": "record" + key, "summary": title,
            "parameters": parameters, "requestBody": {"required": True, "content": content(request, samples[n])},
            "responses": {**errors, "200": {"description": "Exact replay", "content": response},
                          "201": {"description": "Recorded locally, check holds", "content": response}}}}
        paths[path + "/{receipt_sha256}"] = {"get": {**common, "operationId": "read" + key,
            "summary": "Re-evaluate " + title, "parameters": parameters + [
                {"in": "path", "name": "receipt_sha256", "required": True, "schema": sha}],
            "responses": {**errors, "200": {"description": "Current view", "content": response}}}}
    schemes = {role: {"type": "http", "scheme": "bearer", "description": "Temporary local " + role + " token"}
               for role in ("intake", "reviewer")}
    return {"openapi": "3.1.0", "info": {"title": "SYNEQIS recipient reference • proposed", "version": "1.0.0",
            "description": "Synthetic observations only. Integer JSON tokens only. Cross-record and temporal "
                           "rules run in the service. No partner decisions, operations or grants."},
            "servers": [{"url": "http://127.0.0.1:8765"}], "paths": paths,
            "components": {"securitySchemes": schemes, "schemas": models}}
