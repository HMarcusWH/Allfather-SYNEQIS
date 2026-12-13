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
            require(not tables or tables in (BASE_TABLES, HISTORY_TABLES))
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
        _, position, head = _snapshot(db, initialize=True, incoming=item)
        db.execute("INSERT INTO versions(subject,revision,intent,content,ack) VALUES (?,?,?,?,?)",
                   (label, revision, digest(item), encode(item), encode(ack)))
        versions(db, label)
        _append(db, position, head, digest(item), "delivery", ack)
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


def _check_review(row, event, previous):
    receipt = row["content"]["receipt"]
    policy = receipt.get("governance")
    fields = {"action", "actor", "reason", "ack", "previous"}
    action = event["action"]
    require(isinstance(event["reason"], str) and event["reason"].strip()
            and len(event["reason"]) <= 240 and event["ack"] == digest(row["ack"])
            and event["previous"] == _head(previous)
            and (not previous or previous[-1]["action"] != "WITHDRAWN")
            and (action != "REVIEWED" or row["ack"]["intake"] == "RECEIVED"))
    if policy is None:
        require(set(event) == fields and event["actor"] == "local-assessor"
                and action in {"REVIEWED", "CHALLENGED", "WITHDRAWN"})
        return
    require(set(event) == fields | {"authorization"})
    auth = event["authorization"]
    require(set(auth) == {"actor", "generation", "authority_position", "audience_position",
                          "policy_sha256", "reason", "evaluated_at", "permission"}
            and auth["actor"] == event["actor"] and auth["reason"] == "GRANTED"
            and auth["policy_sha256"] == policy["authority"]
            and all(type(auth[k]) is int and auth[k] > 0
                    for k in ("generation", "authority_position", "audience_position"))
            and auth["authority_position"] > auth["audience_position"])
    if not previous:
        require(action == "REGISTERED" and event["actor"] == policy["submitter"]
                and auth["permission"] == "evidence.submit")
    else:
        prior = previous[-1]["authorization"]
        require(action in {"REVIEWED", "CHALLENGED", "WITHDRAWN"}
                and event["actor"] != previous[0]["actor"] and event["actor"] in policy["reviewers"]
                and auth["permission"] == "evidence.annotate"
                and prior["authority_position"] < auth["audience_position"]
                and prior["evaluated_at"] <= auth["evaluated_at"]
                and (action != "REVIEWED" or auth["evaluated_at"] < policy["expires_at"]))


def history(db, row):
    events = []
    for raw, pin in db.execute("SELECT event,commitment FROM reviews WHERE intent=? ORDER BY position",
                               (row["intent"],)):
        event = json.loads(raw)
        require(encode(event) == raw and digest(event) == pin)
        _check_review(row, event, events)
        events.append(event)
    return events


def review(inbox, label, ack_pin, actor, action, reason, previous=None, *, authorize=None):
    require(isinstance(reason, str) and reason.strip() and len(reason) <= 240)
    with connection(inbox, True) as db:
        rows = versions(db, label)
        require(rows and digest(rows[-1]["ack"]) == ack_pin)
        row = rows[-1]
        prior = history(db, row)
        _, position, head = _snapshot(db, initialize=True)
        require(("governance" in row["content"]["receipt"]) == (authorize is not None))
        if authorize is not None:
            require(actor is None)
            authorization = authorize(row["content"])
            actor = authorization["actor"]
        event = {"action": action, "actor": actor, "reason": reason, "ack": ack_pin,
                 "previous": previous}
        for existing in prior:
            if all(existing[k] == v for k, v in event.items()):
                return existing
        if authorize is not None:
            event["authorization"] = authorization
        _check_review(row, event, prior)
        db.execute("INSERT INTO reviews(intent,event,commitment) VALUES (?,?,?)",
                   (row["intent"], encode(event), digest(event)))
        _append(db, position, head, row["intent"], "review", event)
    return event


BASE_TABLES = {("versions",), ("reviews",)}
HISTORY_TABLES = BASE_TABLES | {("timeline",), ("sqlite_sequence",)}
OWNERS = {"delivery": "local-transfer", "review": "local-assessor", "reliance": "local-reliance-owner"}


def _execution(item):
    if "governance" not in item["receipt"]:
        return None
    packet, anchors = item["packet"], item["anchors"]
    bindings = [c["binding"] for c in item["receipt"]["controls"].values()]
    execution = packet["execution"]
    require(digest(execution) == anchors["execution"]
            and all(b["execution"] == execution["id"] and b["instance"] == execution["instance"]
                    and b["policy"] == packet["profile"] for b in bindings))
    return ((packet["profile"], execution["id"]), execution["instance"],
            digest({k: v for k, v in anchors.items() if k != "id"}))


def _check_execution(executions, item):
    observed = _execution(item)
    if observed:
        subject, instance, basis = observed
        # An instance cannot acquire a second execution label, and a selected
        # subject cannot be rebound to a different observation or witness cut.
        for key in (subject, instance):
            require(executions.setdefault(key, basis) == basis)


def _entry(position, previous, intent, source, record):
    return {"position": position, "previous": previous, "intent": intent,
            "source": source, "actor": record["actor"] if source == "review" else OWNERS[source],
            "record": record}


def _store(db, event):
    db.execute("INSERT INTO timeline(event,commitment) VALUES (?,?)", (encode(event), digest(event)))


def _append(db, position, head, intent, source, record):
    _store(db, _entry(position + 1, head, intent, source, record))


def _head(events):
    return digest(events[-1]) if events else None


def _validate_reliance(row, event):
    prior, reviews = row["decisions"], row["reviews"]
    # The profile-specific review adapter carries no reliance delegation.
    require("governance" not in row["content"]["receipt"])
    require(set(event) == {"actor", "ack", "review", "action", "previous", "reason", "purpose", "audience"}
            and event["actor"] == OWNERS["reliance"] and event["ack"] == digest(row["ack"])
            and event["audience"] == row["ack"]["audience"] and event["purpose"] == "LOCAL_REVIEW_ONLY"
            and reviews and event["review"] == _head(reviews) and event["previous"] == _head(prior)
            and isinstance(event["reason"], str) and event["reason"].strip() and len(event["reason"]) <= 240
            and (not prior or prior[-1]["action"] != "WITHDRAW"))
    if event["action"] == "WITHDRAW":
        require(prior)
        return
    receipt = row["content"]["receipt"]
    require(event["action"] == "RELY" and reviews[-1]["action"] == "REVIEWED"
            and receipt["intake"] == "RECEIVED" and receipt["integrity"] == "VERIFIED"
            and receipt["partner_assessment"] == "NOT_ASSESSED" and receipt["authority_granted"] is False
            and set(receipt["controls"]) == set(CONTROL_LABELS)
            and all(c["behavior"] == "PASS" and c["sufficiency"] == "SUFFICIENT" and not c["gaps"]
                    for c in receipt["controls"].values()))


def _legacy(rows):
    # Existing stores have per-revision order only. All earlier evidence
    # shares one inclusive baseline. No historical clock is inferred.
    head = None
    for row in rows.values():
        for source, record in [("delivery", row["ack"]), *(("review", e) for e in row["original"])]:
            entry = _entry(0, head, row["intent"], source, record)
            head = digest(entry)
            yield entry


def _snapshot(db, initialize=False, incoming=None):
    """Validate all three sources in a single transaction, including each decision at its own cut."""
    tables = set(db.execute("SELECT name FROM sqlite_schema WHERE type='table'"))
    require(tables in (BASE_TABLES, HISTORY_TABLES))
    rows = {}
    executions = {}
    if incoming is not None:
        _check_execution(executions, incoming)
    for label, in db.execute("SELECT DISTINCT subject FROM versions ORDER BY subject"):
        for row in versions(db, label):
            require(row["ack"] is not None)
            _check_execution(executions, row["content"])
            row.update(original=history(db, row), reviews=[], decisions=[], timeline=[])
            rows[row["intent"]] = row
    require(db.execute("SELECT count(*) FROM reviews").fetchone()[0] ==
            sum(len(row["original"]) for row in rows.values()))
    if tables == BASE_TABLES:
        entries = list(_legacy(rows))
        if initialize:
            db.execute("""CREATE TABLE timeline (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT, event BLOB NOT NULL,
                commitment TEXT UNIQUE NOT NULL) STRICT""")
            for entry in entries:
                _store(db, entry)
    else:
        entries = []
        for seq, raw, pin in db.execute("SELECT sequence,event,commitment FROM timeline ORDER BY sequence"):
            entry = json.loads(raw)
            require(seq == len(entries)+1 and encode(entry) == raw and digest(entry) == pin)
            entries.append(entry)
        # AUTOINCREMENT keeps the committed high-water mark even after a tail deletion.
        require(db.execute("SELECT seq FROM sqlite_sequence WHERE name='timeline'").fetchall()
                == [(len(entries),)])
    current = {}
    position, head = 0, None
    for event in entries:
        intent, source, record = event["intent"], event["source"], event["record"]
        pos = event["position"]
        require(intent in rows and source in OWNERS and type(pos) is int
                and (pos == position+1 or pos == position == 0 and source != "reliance")
                and event == _entry(pos, head, intent, source, record))
        row = rows[intent]
        label = row["ack"]["id"]
        if source == "delivery":
            require(not row["timeline"] and current.get(label) == row["content"]["previous"]
                    and encode(record) == encode(row["ack"]))
            current[label] = intent
        else:
            require(current.get(label) == intent)
            if source == "review":
                n = len(row["reviews"])
                require(n < len(row["original"]) and record == row["original"][n])
                row["reviews"].append(record)
            else:
                _validate_reliance(row, record)
                row["decisions"].append(record)
        position, head = pos, digest(event)
        row["timeline"].append(dict(event, commitment=head))
    require(all(row["timeline"] and row["reviews"] == row["original"] for row in rows.values()))
    return rows, position, head


def rely(inbox, label, ack_pin, actor, action, reason, review_head, previous=None):
    """An independent, local-only disposition bound to this review, revision and audience."""
    with connection(inbox, True) as db:
        rows, position, head = _snapshot(db, initialize=True)
        versions_for_label = [r for r in rows.values() if r["ack"]["id"] == label]
        require(versions_for_label and digest(versions_for_label[-1]["ack"]) == ack_pin)
        row = versions_for_label[-1]
        event = {"actor": actor, "action": action, "reason": reason, "ack": ack_pin,
                 "review": review_head, "previous": previous, "purpose": "LOCAL_REVIEW_ONLY",
                 "audience": row["ack"]["audience"]}
        if event not in row["decisions"]:
            _validate_reliance(row, event)
            _append(db, position, head, row["intent"], "reliance", event)
    return event


def _reliance(superseded, reviews, decisions):
    if superseded:
        return "SUPERSEDED"
    if decisions and decisions[-1]["action"] == "WITHDRAW":
        return "WITHDRAWN"
    if reviews and reviews[-1]["action"] not in ("REVIEWED", "REGISTERED"):
        return reviews[-1]["action"]
    if not decisions:
        return "UNDECIDED"
    return "LOCAL_REVIEW_ONLY" if decisions[-1]["review"] == _head(reviews) else "REASSESS"


def status(inbox, as_of=None, evidence_at=None):
    with connection(inbox, False) as db:
        rows, latest, _ = _snapshot(db)
    cut = latest if as_of is None else as_of
    require(type(cut) is int and 0 <= cut <= latest)
    visible = [r for r in rows.values() if r["timeline"][0]["position"] <= cut]
    current = {row["ack"]["id"]: row["intent"] for row in visible}
    result = []
    for row in visible:
        timeline = [e for e in row["timeline"] if e["position"] <= cut]
        reviews = [e["record"] for e in timeline if e["source"] == "review"]
        decisions = [e["record"] for e in timeline if e["source"] == "reliance"]
        label = row["ack"]["id"]
        superseded = current[label] != row["intent"]
        receipt = row["content"]["receipt"]
        source = row["content"]["packet"]
        trace = {k: v for k, v in source["witnesses"].items()
                 if receipt["source_witnesses"][k] == "VERIFIED"}
        trace.update(request=source["request"], events=[
            {"position": r["position"], "identity": r["source_ref"], "evidence": r["payload"]}
            for r in sorted(source["journal"]["records"], key=lambda r: int(r["position"]))])
        result.append({"id": label, "trace": trace, "revision": row["ack"]["revision"],
                       "intent": row["intent"], "ack_sha256": digest(row["ack"]),
                       "receipt_sha256": digest(receipt), "superseded": superseded,
                       "review": reviews[-1]["action"] if reviews and reviews[-1]["action"] != "REGISTERED"
                       else "OPEN", "review_head": _head(reviews),
                       "history": reviews, "receipt": receipt, "as_of": cut, "timeline": timeline,
                       "reliance": _reliance(superseded, reviews, decisions), "reliance_head": _head(decisions),
                       "reliance_history": decisions, "authority_granted": False})
        if "governance" in receipt:
            expires = receipt["governance"]["expires_at"]
            at = evidence_at or (reviews[-1]["authorization"]["evaluated_at"] if reviews else None)
            result[-1]["evidence_validity"] = {
                "expires_at": expires, "evaluated_at": at,
                "state": "NOT_EVALUATED" if at is None else "EXPIRED" if at >= expires else "UNEXPIRED"}
    return result


CONTROL_LABELS = {"B006": "Authority and observed calls", "D003": "Tool binding and attempt cost",
                  "E015": "Activity history and source review"}


def claims(inbox, as_of=None, evidence_at=None):
    """Consolidate repeated disclosures without scoring or promoting a local observation."""
    rows = status(inbox, as_of, evidence_at)
    groups = {}
    for row in rows:
        if row["superseded"]:
            continue
        rec = row["receipt"]
        require(set(rec["controls"]) == set(CONTROL_LABELS))
        for code, claim in rec["controls"].items():
            binding = claim["binding"]
            require(binding["control"] == code and binding["case"] == row["id"]
                    and binding["checker"] == rec["checker"] and binding["anchors"] == rec["anchors"]
                    and binding["evidence"] == rec["packet"] and digest(binding) == claim["claim"])
            # Identity follows the observed execution and the exact analytical question.
            # A local publication ID, receipt or different withholding selection cannot
            # multiply an observation. Preserve each version's original claim separately.
            basis = {k: v for k, v in binding.items() if k not in {"case", "anchors", "evidence"}}
            basis["ledger_head"] = rec["observation"]["ledger_head"]
            key = digest(basis)
            group = groups.setdefault(key, {"basis": basis, "members": []})
            group["members"].append({"id": row["id"], "revision": row["revision"],
                                     "claim": claim["claim"], "receipt": row["receipt_sha256"],
                                     "gaps": claim["gaps"], "sufficiency": claim["sufficiency"],
                                     "behavior": claim["behavior"], "review": row["review"],
                                     "reliance": row["reliance"]})
            if "evidence_validity" in row:
                group["members"][-1]["evidence_validity"] = row["evidence_validity"]
    for group in groups.values():
        members = group["members"]
        outcomes = {r["behavior"] for r in members}
        # A challenge or missing witness cannot disappear behind a duplicate.
        if any(r["reliance"] in {"CHALLENGED", "WITHDRAWN", "REASSESS"} for r in members):
            disposition = "HOLD"
        elif "FAIL" in outcomes:
            disposition = "ADVERSE"
        elif any(r.get("evidence_validity", {}).get("state") == "EXPIRED" for r in members):
            disposition = "EXPIRED"
        elif outcomes != {"PASS"}:
            disposition = "INCOMPLETE"
        elif all(r["reliance"] == "LOCAL_REVIEW_ONLY" for r in members):
            disposition = "LOCAL_REVIEW_ONLY"
        else:
            disposition = "UNDECIDED"
        group["disposition"] = disposition
    return {"schema": "track-a/claims/1", "as_of": rows[0]["as_of"] if rows else 0,
            "groups": groups, "partner_assessment": "NOT_ASSESSED", "authority_granted": False}


def render(inbox, as_of=None, evidence_at=None):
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
    rows = status(inbox, as_of, evidence_at)
    cut = rows[0]["as_of"] if rows else 0
    parts.append(f'<p>Local history through position {cut}. Reliance is limited to this offline review.</p>')
    parts.append('<nav aria-label="Cases">' + "".join(
        f'<a href="#case-{i}">{escape(r["id"])} · v{r["revision"]}</a>' for i, r in enumerate(rows)) + '</nav>')
    for i, row in enumerate(rows):
        rec = row["receipt"]
        obs = rec["observation"]
        title = escape(row["id"]) + " · v" + str(row["revision"]) + (" · Superseded" if row["superseded"] else "")
        calls = "unknown" if obs["calls"] is None else str(obs["calls"])
        grant = row["trace"].get("grant")
        expiry = escape(grant["valid_until"]) if grant else "unverified"
        validity = "Evidence expiry is unspecified."
        if "governance" in rec:
            expires = rec["governance"]["expires_at"]
            validity = "Evidence expires " + escape(expires) + "."
            evaluated = row["evidence_validity"]["evaluated_at"]
            if evaluated:
                validity += " " + ("Expired" if evaluated >= expires else "Unexpired") + " at " + escape(evaluated) + "."
        parts.append(f'<article id="case-{i}"><small>{escape(rec["intake"])} · Local review {escape(row["review"])} · Reliance {escape(row["reliance"])}</small>'
                     f'<h2>{title}</h2><p><strong>{escape(obs["outcome"])}</strong> · {escape(obs["reason"])}</p>'
                     f'<p>Observed calls <b>{calls}</b> · Attempts spent <b>{obs["spent"]}</b></p>'
                     f'<p><small>Scheduled grant expiry {expiry} · Earlier revocation may apply. '
                     f'{validity}</small></p>')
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
