"""Drive every proposed endpoint over a disposable loopback connection."""
import sys
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import json


sys.dont_write_bytecode = True
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from reference_contract import DEPS, ROOT, ROUTES, examples, label, sample
from reference_journal import Journal
from reference_service import Server
from reference_wire import canonical, decode, require


@contextmanager
def session(path, source="reviewed", checkpoint=None):
    with closing(Journal(path, sample(source), checkpoint)) as journal, Server(journal) as server:
        thread = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def call(server, n=0, entry=None, pin=None, role=None, headers=None):
    feed = server.journal.feed
    path, data = ROOT + "/openapi.json", {}
    if n:
        slug, _, correct_role, _, _ = ROUTES[n]
        path = ROOT + "/" + slug + ("/" + pin if pin else "")
        data = {"X-Pilot-Channel": feed.channel, "X-Feed-SHA256": feed.pin,
                "Authorization": "Bearer " + server.tokens[role or correct_role],
                "Content-Type": "application/json"}
    raw = entry if isinstance(entry, bytes) or entry is None else canonical(entry)
    with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as client:
        client.request("GET" if entry is None else "POST", path, raw, {**data, **(headers or {})})
        response = client.getresponse()
        return response.status, decode(response.read())


def verify(server, expected, **kw):
    status, data = call(server, **kw)
    if status != expected:
        raise ValueError(f"IP-{kw.get('n',0)} expected {expected}, got {status} {data.get('error')}")
    if "stage" in data:
        require(data["authority_granted"] is False and data["partner_assessment"] == "NOT_ASSESSED"
                and data["effect"] == "REFERENCE_ONLY")
    return data


def exercise():
    results, pins, affected = [], {}, set()
    entries = examples()
    with TemporaryDirectory() as tmp:
        db = Path(tmp) / "demo.sqlite"
        with session(db) as server:
            contract = verify(server, 200)
            for n, entry in entries.items():
                slug, _, role, _, _ = ROUTES[n]
                path = ROOT + "/" + slug
                require(contract["paths"][path]["post"]["requestBody"]["content"]["application/json"]
                        ["example"] == entry)
                other = "intake" if role == "reviewer" else "reviewer"
                verify(server, 403, n=n, entry=entry, role=other)
                verify(server, 422, n=n, entry=dict(entry, payload={}))
                record = verify(server, 201, n=n, entry=entry)
                require(record["record"] == entry and record["stage"] == "RECORDED" and not record["holds"])
                pins[n] = record["receipt_sha256"]
                verify(server, 403, n=n, pin=pins[n], role=other)
                for action in (dict(pin=pins[n]), dict(entry=entry)):
                    check = verify(server, 200, n=n, **action)
                    require(check["receipt_sha256"] == pins[n] and check["journal_sha256"] == record["journal_sha256"]
                            and check["record"] == entry and check["stage"] == "RECORDED")
                if n == 1 or affected.intersection(DEPS.get(n, ())):
                    affected.add(n)
                results.append(dict(id=label(n), path=path, role=role, receipt_sha256=pins[n],
                                    post=201, replay=200, get=200, wrong_role_post=403, wrong_role_get=403,
                                    empty_payload=422, depends_on_feed=n in affected))
            require(server.journal.size == len(entries) + 1)
            tip = server.journal.tip
        for name in ("reviewed", "challenged", "corrected"):
            with session(db, name, tip) as server:
                for number, key in pins.items():
                    out = verify(server, 200, n=number, pin=key)
                    require((out["stage"] == "HELD") == (name != "reviewed" and number in affected))
                if name != "reviewed":
                    feed = server.journal.feed
                    ref = feed.reference(next(iter(feed.latest)), "REFUSED" if name == "corrected" else "RECEIVED")
                    change = dict(entries[1], payload=ref, previous_sha256=pins[1], version=2 if name == "challenged" else 3)
                    held = verify(server, 201, n=1, entry=change)
                    require(held["stage"] == "HELD")
                    pins[1] = held["receipt_sha256"]
                    if name == "corrected":
                        require({"PENDING_INTAKE", "DELIVERY_REFUSED"} <= set(held["holds"]))
                        verify(server, 409, n=2, entry=dict(entries[2], record_id="stale-binding"))
                tip = server.journal.tip
    return dict(scope="LOCAL_SYNTHETIC", post_routes=len(results), read_routes=len(results),
                checks_per_route=6, readbacks_after_restart=3 * len(results),
                held_after_challenge=len(affected), unaffected=len(entries)-len(affected),
                correction_intake="PENDING", stale_dependency="REJECTED", routes=results)


if __name__ == "__main__":
    print(json.dumps(exercise(), indent=2))
