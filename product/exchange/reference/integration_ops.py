"""Read-only local integration checks. Keep the 75 recipient operations independent."""
import json
from pathlib import Path
import re
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from reference_contract import ROUTES, closed, content, label, schema
from reference_journal import LIMIT
from reference_wire import check, digest, fields, require

OPS = "/integration/v1"
ROLES = ("intake", "reviewer")
BY_ROLE = {role: {label(n) for n, route in ROUTES.items() if route[2] == role} for role in ROLES}
VERSION = r"(?:0|[1-9][0-9]{0,5})"
SEMVER = r"\.".join([VERSION] * 3)
# POSTs only compare inputs. Neither advances the recipient journal.
METHODS = {"negotiate": "POST", "reconcile": "POST", "ready": "GET", "diagnostics": "GET"}


def items(inventory):
    return [dict(integration=name, receipt_sha256=pin) for name, pin in sorted(inventory)]


def read_inventory(rows, allowed):
    require(type(rows) is list and len(rows) <= LIMIT)
    pins, entries = set(), set()
    for row in rows:
        fields(row, ("integration", "receipt_sha256"))
        name, pin = row["integration"], row["receipt_sha256"]
        check("sha256", pin)
        require(type(name) is str and name in allowed and pin not in pins)
        pins.add(pin)
        entries.add((name, pin))
    return entries


def compare(journal, role, at):
    current, held = set(), set()
    for (n, _), pin in journal.heads.items():
        if ROUTES[n][2] == role:
            key = (label(n), pin)
            current.add(key)
            if journal.view(n, pin, at)["stage"] == "HELD":
                held.add(key)
    return current, held


def operate(name, journal, service, role, body):
    journal.check_tip()
    at = journal.instant()
    profile = journal.profile
    pin = profile.pin if profile else None
    common = dict(role=role, journal_sha256=journal.tip, evaluated_at=at,
                  channel=journal.feed.channel, feed_sha256=journal.feed.pin,
                  profile_sha256=pin, profile_version=profile.version if profile else 0,
                  authority_granted=False, partner_assessment="NOT_ASSESSED")
    if name == "negotiate":
        fields(body, ("offers", "profile_sha256"))
        if body["profile_sha256"] is not None:
            check("sha256", body["profile_sha256"])
        if body["profile_sha256"] != pin:
            return 409, dict(error="PROFILE_CONFLICT")
        offers = body["offers"]
        require(type(offers) is list and 1 <= len(offers) <= 8)
        versions = set()
        for offer in offers:
            fields(offer, ("version", "contract_sha256"))
            v = offer["version"]
            require(type(v) is str and re.fullmatch(SEMVER, v) and v not in versions)
            versions.add(v)
            check("sha256", offer["contract_sha256"])
        if service not in offers:
            return 409, dict(error="NO_COMPATIBLE_CONTRACT")
        return 200, dict(common, selected=service)

    reasons = []
    if journal.size >= LIMIT:
        reasons.append("JOURNAL_FULL")
    if at >= journal.feed.header["expires_at"]:
        reasons.append("FEED_EXPIRED")
    state = dict(common, ready=not reasons, reasons=reasons, slots_left=max(0, LIMIT - journal.size))
    if name == "ready":
        return (503 if reasons else 200), state

    if name == "reconcile":
        fields(body, ("journal_sha256", "current"))
        check("sha256", body["journal_sha256"])
        expected = read_inventory(body["current"], BY_ROLE[role])
    current, held = compare(journal, role, at)
    if name == "diagnostics":
        total = sum(ROUTES[row.number][2] == role for row in journal.rows.values())
        return 200, dict(state, current=len(current), held=len(held), superseded=total - len(current),
                         inventory_sha256=digest(items(current)))
    require(name == "reconcile")
    same = body["journal_sha256"] == journal.tip
    exact = same and expected == current
    return 200, dict(state, head_matches=same, missing=items(expected - current),
                     unexpected=items(current - expected), held=items(held),
                     inventory_sha256=digest(items(current)), matches=exact)


def openapi():
    sha = schema("sha256")
    profile = {"oneOf": [sha, {"type": "null"}]}
    offer = closed(version={"type": "string", "pattern": "^" + SEMVER + r"(?![\s\S])"}, contract_sha256=sha)
    inventory = {"type": "array", "uniqueItems": True, "maxItems": LIMIT,
                 "items": closed(integration=schema(tuple(sorted(set.union(*BY_ROLE.values())))), receipt_sha256=sha)}
    count = {"type": "integer", "minimum": 0, "maximum": LIMIT}
    common = dict(role=schema(ROLES), journal_sha256=sha, evaluated_at=schema("time"),
                  channel=sha, feed_sha256=sha, profile_sha256=profile, profile_version=schema("count"),
                  authority_granted={"const": False}, partner_assessment={"const": "NOT_ASSESSED"})
    state = dict(common, ready=schema("flag"), slots_left=count,
                 reasons={"type": "array", "uniqueItems": True, "items": schema(("JOURNAL_FULL", "FEED_EXPIRED"))})
    models = {
        "Offer": offer, "Inventory": inventory,
        "Negotiate": closed(offers={"type": "array", "minItems": 1, "maxItems": 8, "uniqueItems": True,
                                    "items": {"$ref": "#/components/schemas/Offer"}}, profile_sha256=profile),
        "Reconcile": closed(journal_sha256=sha, current={"$ref": "#/components/schemas/Inventory"}),
        "Selected": closed(**common, selected={"$ref": "#/components/schemas/Offer"}),
        "Ready": closed(**state),
        "Diagnostics": closed(**state, current=count, held=count, superseded=count, inventory_sha256=sha),
        "Comparison": closed(**state, head_matches=schema("flag"), matches=schema("flag"), inventory_sha256=sha,
                             **{k: {"$ref": "#/components/schemas/Inventory"} for k in ("held", "missing", "unexpected")}),
        "Error": closed(error={"type": "string"}),
    }

    def ref(key):
        return {"$ref": "#/components/schemas/" + key}

    def reply(description, model):
        return {"description": description, "content": content(model)}

    params = [{"in": "header", "name": k, "required": True, "schema": sha}
              for k in ("X-Feed-SHA256", "X-Pilot-Channel")]
    paths = {
        OPS + "/openapi.json": {"get": {"operationId": "integrationContract", "responses": {
            "200": reply("Operational OpenAPI document", {"type": "object"})}}},
        OPS + "/health": {"get": {"operationId": "integrationHealth", "responses": {
            "200": reply("Process alive", closed(status={"const": "UP"}))}}},
    }
    outputs = dict(ready="Ready", negotiate="Selected", reconcile="Comparison", diagnostics="Diagnostics")
    for name, method in METHODS.items():
        responses = {"200": reply(outputs[name], ref(outputs[name]))}
        for code in ("400", "401", "403", "409", "413", "415", "422", "503"):
            model = ref("Error")
            if name == "ready" and code == "503":
                model = {"oneOf": [model, ref("Ready")]}
            responses[code] = reply("Unavailable" if code == "503" else "Refused", model)
        op = {"operationId": "integration" + name.title(), "parameters": params, "responses": responses,
              "security": [{role: []} for role in ROLES]}
        if method == "POST":
            op["requestBody"] = {"required": True, "content": content(ref(name.title()))}
        paths[OPS + "/" + name] = {method.lower(): op}
    return {"openapi": "3.1.0", "info": {"title": "Synthetic recipient operations", "version": "1.0.0"},
            "paths": paths, "components": {"schemas": models, "securitySchemes": {
                key: {"type": "http", "scheme": "bearer"} for key in ROLES}}}


if __name__ == "__main__":
    print(json.dumps(openapi(), indent=2, sort_keys=True))
