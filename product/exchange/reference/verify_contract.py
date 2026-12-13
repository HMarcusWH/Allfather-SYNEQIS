"""Optional JSON Schema 2020-12 checks on actual HTTP requests and responses."""
import sys
from pathlib import Path
from jsonschema import Draft202012Validator as Validator, FormatChecker

sys.dont_write_bytecode = True
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from demo import session, verify
from reference_contract import ROOT, ROUTES, examples, openapi
from reference_wire import require


def verify_shapes():
    contract = openapi()
    for definition in contract["components"]["schemas"].values():
        Validator.check_schema(definition)
    with session(":memory:") as server:
        require(verify(server, 200) == contract)
        for n, row in examples().items():
            slug = ROOT + "/" + ROUTES[n][0]
            post = contract["paths"][slug]["post"]
            read = contract["paths"][slug + "/{receipt_sha256}"]["get"]

            def checker(content):
                schema = content["content"]["application/json"]["schema"]
                root = dict(schema, components=contract["components"])
                return Validator(root, format_checker=FormatChecker())

            request = checker(post["requestBody"])
            request.validate(row)
            require(not request.is_valid(dict(row, payload={})))
            require(not request.is_valid(dict(row, version=2)))
            invalid = verify(server, 422, n=n, entry=dict(row, payload={}))
            checker(post["responses"]["422"]).validate(invalid)
            created = verify(server, 201, n=n, entry=row)
            checker(post["responses"]["201"]).validate(created)
            replay = verify(server, 200, n=n, entry=row)
            checker(post["responses"]["200"]).validate(replay)
            fetched = verify(server, 200, n=n, pin=created["receipt_sha256"])
            checker(read["responses"]["200"]).validate(fetched)
    print("Verified 74 schemas, 37 example requests, 74 shape refusals and 148 HTTP response bodies.")


if __name__ == "__main__":
    verify_shapes()
