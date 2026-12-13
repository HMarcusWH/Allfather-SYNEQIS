"""Build a shareable offline route catalogue and a deterministic OpenAPI snapshot."""
import sys
import argparse
import csv
import json
from pathlib import Path

sys.dont_write_bytecode = True
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from reference_contract import DEPS, ROOT, ROUTES, examples, label, openapi, sample
from reference_journal import Journal
from reference_wire import require


def generate(out):
    here = Path(__file__).resolve().parent
    out.mkdir(exist_ok=True)
    scope = (here / "scope.txt").read_text(encoding="utf8").splitlines()
    require(len(scope) == len(ROUTES))
    spec = openapi()
    source = sample()
    rows = examples()
    local = Journal(":memory:", source, clock=lambda: "2030-01-02T00:00:00.000Z")
    responses = {n: local.submit(n, body)[1] for n, body in rows.items()}
    local.close()
    items, linked = [], set()
    for n in rows:
        if n == 1 or linked.intersection(DEPS.get(n, ())):
            linked.add(n)
    for n in sorted(ROUTES):
        slug, title, role, kinds, _ = ROUTES[n]
        path = ROOT + "/" + slug
        deps = [label(k) for k in DEPS.get(n, ())]
        item = dict(id=label(n), title=title, path=path, role=role, deps=deps, note=scope[n-1],
                    linked=n in linked, request=rows[n], example=responses[n], kinds=kinds)
        items.append(item)
    with (out / "routes.csv").open("w", newline="", encoding="utf8") as dest:
        writer = csv.writer(dest, lineterminator="\n")
        writer.writerow(["Register ID", "Proposed resource", "Local role", "POST", "GET",
                         "Dependencies", "Uses Track A", "Scope"])
        for row in items:
            writer.writerow([row["id"], row["title"], row["role"], row["path"],
                             row["path"] + "/{receipt_sha256}", " ".join(row["deps"]), row["linked"], row["note"]])
    def render(obj):
        return json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
    (out / "SYNEQIS-Reference-OpenAPI.json").write_text(render(spec), encoding="utf8")
    (out / "requests.json").write_text(render([dict(id=label(n), role=ROUTES[n][2],
        path=ROOT+"/"+ROUTES[n][0], body=row) for n, row in rows.items()]), encoding="utf8")
    html = (here / "catalogue.template.html").read_text(encoding="utf8")
    html = html.replace("__DATA__", render(items).replace("<", "\\u003c"))
    (out / "SYNEQIS-Endpoint-Catalogue.html").write_text(html, encoding="utf8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    generate(parser.parse_args().folder)
