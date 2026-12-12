"""Versioned, offline outbox, recipient, local decision log and trace view.

The two stores commit independently. Only the exact scoped acknowledgement
can finish an outbox entry. A lost response leaves the entry replayable.
"""
from contextlib import contextmanager, closing
import hashlib
from html import escape
import json
from pathlib import Path
import sqlite3


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def require(value):
    if not value:
        raise ValueError("conflicting, stale or incomplete local delivery")


@contextmanager
def connection(path, write):
    uri = Path(path).resolve().as_uri() + ("?mode=rwc" if write else "?mode=ro")
    with closing(sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)) as db:
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            if write:
                db.execute("""CREATE TABLE IF NOT EXISTS versions (
                    subject TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0),
                    intent TEXT UNIQUE NOT NULL, content BLOB NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0, ack BLOB,
                    PRIMARY KEY(subject,revision)) STRICT""")
                db.execute("""CREATE TABLE IF NOT EXISTS reviews (
                    position INTEGER PRIMARY KEY, intent TEXT NOT NULL, event BLOB NOT NULL,
                    commitment TEXT UNIQUE NOT NULL) STRICT""")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise


def versions(db, label):
    entries = []
    previous = None
    basis = None
    for rev, intent, raw, attempts, ack in db.execute(
            "SELECT revision,intent,content,attempts,ack FROM versions WHERE subject=? ORDER BY revision",
            (label,)):
        item = json.loads(raw)
        require(encode(item) == raw and digest(item) == intent and item["previous"] == previous
                and rev == len(entries) + 1 == item["revision"] and item["packet"]["id"] == label)
        validate_intent(item)
        require(item["receipt"]["packet"] == digest(item["packet"]) and
                item["receipt"]["anchors"] == digest(item["anchors"]))
        if entries:
            require(item["receipt"]["packet"] != entries[-1]["content"]["receipt"]["packet"])
        binding = (item["destination"], item["audience"], item["service"], item["receipt"]["anchors"])
        require(basis is None or basis == binding)
        basis = binding
        if ack is not None:
            require(ack == encode(acknowledge(item)))
        entries.append({"intent": intent, "content": item, "attempts": attempts,
                        "ack": json.loads(ack) if ack else None})
        previous = intent
    return entries


def publish(outbox, packet, anchors, receipt, profile, revision, previous):
    """Publication and queue insertion share a single transaction."""
    item = {"schema": "track-a/intent/1", "destination": profile["destination"],
            "audience": profile["audience"], "service": profile["service"],
            "revision": revision, "previous": previous, "packet": packet,
            "anchors": anchors, "receipt": receipt}
    intent = digest(item)
    label = packet["id"]
    require(type(revision) is int and 1 <= revision <= 64)
    require(receipt["packet"] == digest(packet) and receipt["anchors"] == digest(anchors))
    with connection(outbox, True) as db:
        rows = versions(db, label)
        if revision <= len(rows):
            require(rows[revision-1]["intent"] == intent)
            return intent
        require(revision == len(rows) + 1 and previous == (rows[-1]["intent"] if rows else None))
        if rows:
            prior = rows[-1]["content"]
            require(prior["receipt"]["anchors"] == receipt["anchors"] and
                    prior["receipt"]["packet"] != receipt["packet"])
        db.execute("INSERT INTO versions(subject,revision,intent,content) VALUES (?,?,?,?)",
                   (label, revision, intent, encode(item)))
        versions(db, label)
    return intent


def acknowledge(item):
    return {"schema": "track-a/local-ack/1", "intent": digest(item), "receipt": digest(item["receipt"]),
            "audience": item["audience"], "destination": item["destination"], "id": item["packet"]["id"],
            "revision": item["revision"], "intake": item["receipt"]["intake"],
            "partner_assessment": "NOT_ASSESSED"}


def validate_intent(item):
    require(set(item) == {"destination", "service", "audience", "schema", "revision", "previous",
                          "packet", "anchors", "receipt"})
    require(item["destination"] == "offline-inbox" and item["service"] == "local-transfer"
            and item["audience"] == "review-lab" and item["schema"] == "track-a/intent/1")
    require(type(item["revision"]) is int and 1 <= item["revision"] <= 64)


def receive(inbox, item, verify):
    # Recompute the receipt before the first durable acceptance. The supplied
    # pins are a local custody simulation and confer no partner provenance.
    validate_intent(item)
    revision, label = item["revision"], item["packet"]["id"]
    ack = acknowledge(item)
    # A committed historical acknowledgement survives checker upgrades.
    # No new evaluation or review event is created for the identical bytes.
    if inbox.exists():
        with connection(inbox, False) as db:
            # A rolled back initial transaction can leave an empty file.
            # An unrelated or partial schema is never treated as a fresh inbox.
            tables = set(db.execute("SELECT name FROM sqlite_schema WHERE type='table'"))
            require(not tables or tables == {("versions",), ("reviews",)})
            rows = versions(db, label) if tables else []
            if revision <= len(rows):
                require(encode(rows[revision-1]["content"]) == encode(item)
                        and rows[revision-1]["ack"] == ack)
                return ack
    require(encode(verify(item["packet"], item["anchors"])) == encode(item["receipt"]))
    with connection(inbox, True) as db:
        rows = versions(db, label)
        if revision <= len(rows):
            require(rows[revision-1]["ack"] == ack)
            return ack
        require(revision == len(rows)+1 and item["previous"] == (rows[-1]["intent"] if rows else None))
        db.execute("INSERT INTO versions(subject,revision,intent,content,ack) VALUES (?,?,?,?,?)",
                   (label, revision, digest(item), encode(item), encode(ack)))
        versions(db, label)
    return ack


def transfer(outbox, inbox, verify, transport=receive):
    require(outbox.resolve() != inbox.resolve())
    with connection(outbox, False) as db:
        tasks = db.execute("SELECT subject,revision,intent FROM versions WHERE ack IS NULL "
                           "ORDER BY subject,revision LIMIT 128").fetchall()
    results = []
    for label, rev, intent in tasks:
        with connection(outbox, True) as db:
            rows = versions(db, label)
            require(rev <= len(rows) and rows[rev-1]["intent"] == intent)
            if rows[rev-1]["ack"]:
                continue
            require(rev == 1 or rows[rev-2]["ack"])
            db.execute("UPDATE versions SET attempts=attempts+1 WHERE intent=?", (intent,))
            item = rows[rev-1]["content"]
        # No outbox lock spans the call. Interruption here, including after
        # recipient commit, leaves the original bytes available for exact retry.
        ack = transport(inbox, item, verify)
        require(encode(ack) == encode(acknowledge(item)) and ack["intent"] == intent)
        with connection(outbox, True) as db:
            current = versions(db, label)[rev-1]
            require(current["intent"] == intent and current["ack"] in (None, ack))
            db.execute("UPDATE versions SET ack=? WHERE intent=? AND ack IS NULL", (encode(ack), intent))
        results.append(ack)
    return results


def history(db, row):
    events = []
    previous = None
    for raw, pin in db.execute("SELECT event,commitment FROM reviews WHERE intent=? ORDER BY position",
                               (row["intent"],)):
        event = json.loads(raw)
        require(set(event) == {"action", "actor", "reason", "ack", "previous"} and
                event["action"] in {"REVIEWED", "CHALLENGED", "WITHDRAWN"} and
                isinstance(event["reason"], str) and event["reason"].strip() and len(event["reason"]) <= 240 and
                (event["action"] != "REVIEWED" or row["ack"]["intake"] == "RECEIVED") and
                (not events or events[-1]["action"] != "WITHDRAWN") and
                encode(event) == raw and digest(event) == pin and event["previous"] == previous and
                event["ack"] == digest(row["ack"]) and event["actor"] == "local-assessor")
        events.append(event)
        previous = pin
    return events


def review(inbox, label, ack_pin, actor, action, reason, previous=None):
    require(actor == "local-assessor" and action in {"REVIEWED", "CHALLENGED", "WITHDRAWN"})
    require(isinstance(reason, str) and reason.strip() and len(reason) <= 240)
    with connection(inbox, True) as db:
        rows = versions(db, label)
        require(rows and digest(rows[-1]["ack"]) == ack_pin)
        row = rows[-1]
        prior = history(db, row)
        event = {"action": action, "actor": actor, "reason": reason, "ack": ack_pin,
                 "previous": previous}
        if event in prior:
            return event
        require(previous == (digest(prior[-1]) if prior else None))
        require(not prior or prior[-1]["action"] != "WITHDRAWN")
        if action == "REVIEWED":
            require(row["ack"]["intake"] == "RECEIVED")
        db.execute("INSERT INTO reviews(intent,event,commitment) VALUES (?,?,?)",
                   (row["intent"], encode(event), digest(event)))
    return event


def status(inbox):
    # One settled cut across all subjects, revisions, reviews and withdrawals.
    result = []
    with connection(inbox, False) as db:
        for label, in db.execute("SELECT DISTINCT subject FROM versions ORDER BY subject").fetchall():
            rows = versions(db, label)
            for i, row in enumerate(rows):
                require(row["ack"] is not None)
                events = history(db, row)
                receipt = row["content"]["receipt"]
                source = row["content"]["packet"]
                trace = {k: v for k, v in source["witnesses"].items()
                         if receipt["source_witnesses"][k] == "VERIFIED"}
                trace.update(request=source["request"], events=[
                    {"position": r["position"], "identity": r["source_ref"], "evidence": r["payload"]}
                    for r in sorted(source["journal"]["records"], key=lambda r: int(r["position"]))])
                result.append({"id": label, "trace": trace, "revision": i+1, "intent": row["intent"],
                               "ack_sha256": digest(row["ack"]), "receipt_sha256": digest(receipt),
                               "superseded": i+1 < len(rows), "review": events[-1]["action"] if events else "OPEN",
                               "review_head": digest(events[-1]) if events else None,
                               "history": events, "receipt": receipt})
    return result


CONTROL_LABELS = {"B006": "Authority and observed calls", "D003": "Tool binding and attempt cost",
                  "E015": "Activity history and source review"}


def render(inbox):
    parts = ['''<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Track A · Local evidence review</title>
<style>body{background:#f3f6f5;color:#103143;margin:0;font:16px/1.5 system-ui,sans-serif}
main{max-width:980px;margin:auto;padding:28px 5%}header{background:#103143;color:#fff;padding:22px 6%}
h1,h2{font-family:Georgia,serif;font-weight:400;margin:8px 0}h1{font-size:clamp(28px,5vw,43px)}
article{background:white;border-top:4px solid #08786d;padding:18px 4%;margin:24px 0}
summary{cursor:pointer;padding:9px 0;font-weight:600}small{color:#436373}pre{white-space:pre-wrap;
overflow-wrap:anywhere;font-size:13px;background:#f4f7f6;padding:14px}b{color:#08665d}
.hold{color:#913c14}p{margin:8px 0}article>details{border-top:1px solid #d5e0e0}
header p{max-width:800px}article p{overflow-wrap:anywhere}a{color:#08665d}
nav{display:flex;flex-wrap:wrap;gap:8px 18px}nav a{font-weight:600;overflow-wrap:anywhere}
h2{overflow-wrap:anywhere}summary span{font-size:.9em;font-weight:400}
@media print{nav{display:none}article{break-inside:avoid}}</style>
<header>ALLFATHER &nbsp; / &nbsp; SYNEQIS &nbsp; · &nbsp; OFFLINE PILOT
<h1>Agent execution evidence</h1><p>Local synthetic observations only. SYNEQIS has not assessed these examples.
No review grants execution authority. Counts cover the initial run and retry.</p></header><main>
<p>Expand each control to inspect the exact test, scope, claim digest and gaps. PASS means the observed behavior
matched this local test. A correct refusal can pass. Retention and wider compliance remain unassessed.</p>''']
    rows = status(inbox)
    parts.append('<nav aria-label="Cases">' + "".join(
        f'<a href="#case-{i}">{escape(r["id"])} · v{r["revision"]}</a>' for i, r in enumerate(rows)) + '</nav>')
    for i, row in enumerate(rows):
        rec = row["receipt"]
        obs = rec["observation"]
        title = escape(row["id"]) + " · v" + str(row["revision"]) + (" · Superseded" if row["superseded"] else "")
        calls = "unknown" if obs["calls"] is None else str(obs["calls"])
        grant = row["trace"].get("grant")
        expiry = escape(grant["valid_until"]) if grant else "unverified"
        parts.append(f'<article id="case-{i}"><small>{escape(rec["intake"])} · Local review {escape(row["review"])}</small>'
                     f'<h2>{title}</h2><p><strong>{escape(obs["outcome"])}</strong> · {escape(obs["reason"])}</p>'
                     f'<p>Observed calls <b>{calls}</b> · Attempts spent <b>{obs["spent"]}</b></p>'
                     f'<p><small>Scheduled grant expiry {expiry} · Earlier revocation may apply. '
                     'Evidence expiry is unspecified.</small></p>')
        for code, claim in rec["controls"].items():
            style = "" if claim["behavior"] == "PASS" else "hold"
            gaps = ", ".join(f"{k} {v.lower()}" for k,v in claim["gaps"].items())
            parts.append(f'<details><summary>{escape(code)} &nbsp; <b class="{style}">{escape(claim["behavior"])}</b>'
                         f' · <span>{CONTROL_LABELS[code]} · {escape(claim["sufficiency"])} {escape(gaps)}</span></summary>'
                         f'<pre>{escape(json.dumps(claim, indent=2))}</pre></details>')
        for name, keys in [("Authority at dispatch", ["request","owner","grant","lifecycle"]),
                           ("Observed calls and ledger", ["observer","events","ledger"]),
                           ("Source review", ["review"])]:
            data = {k: row["trace"].get(k, rec["source_witnesses"].get(k)) for k in keys}
            parts.append(f'<details><summary>{name}</summary><pre>' +
                         escape(json.dumps(data, indent=2)) + '</pre></details>')
        row.pop("trace")
        parts.append('<details><summary>Receipt and review history</summary><pre>' +
                     escape(json.dumps(row, indent=2)) + '</pre></details></article>')
    return "".join(parts) + "</main></html>"
