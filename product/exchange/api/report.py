"""Private operator view of one connection's latest delivery and complete local history."""
from datetime import datetime, timezone
from html import escape
import os
import time

import store
from contract import decode, digest, validate_receipt


def stamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _row(conn, row, latest):
    item = store._item(conn, row)
    ev = item["evidence"]
    label = ev["case_id"][:10]
    observed = ev["observed"]
    calls = observed["calls"] if observed["calls"] is not None else "Unknown"
    tests = []
    detail = []
    for key in ("B006","D003","E015"):
        control = ev["controls"][key]
        behavior = control["behavior"]
        tests.append(f'<td class="v{behavior}">{behavior}</td>')
        for role, gap in control["gaps"].items():
            detail.append(f"{key} · {role} {gap.lower()}")
    ack = "PENDING"
    if row["response"] is not None:
        body = validate_receipt(decode(row["response"]))
        store.check(row["receipt_id"]==digest([conn["connection_id"],item["event_id"],body]) and
                    body["source_receipt_sha256"]==ev["source_receipt_sha256"],"Invalid receipt")
        ack = body["delivery"]
    fields = [stamp(row["created"]), "Event " + item["event_id"],
              "Source receipt " + ev["source_receipt_sha256"], "Observation " + observed["reason"]]
    if row["receipt_id"]:
        fields.append("Delivery receipt " + row["receipt_id"])
    if ev["supersedes"]:
        fields.append("Predecessor " + ev["supersedes"])
    notes = "".join(f"<div>{escape(x)}</div>" for x in detail)
    links = "".join(f"<div>{escape(x)}</div>" for x in fields)
    state = "Latest" if latest else "Earlier"
    return f"""<tr><td>#{row['position']} · {state}<br><code>{label}</code> · v{ev['revision']}
        <br>{ev['change'].title()}</td><td>{observed['outcome']}<br>Calls {calls}</td>
        {''.join(tests)}<td>{ev['intake']}</td><td>{ack}</td>
        <td>{ev['review']}<br>{ev['reliance']}</td></tr>
        <tr><td colspan="8">{notes}<details><summary>Commitments and observation</summary>
        <code>{links}</code></details></td></tr>"""


def render(state, name, target, receipt_alert=None):
    store.slug(name)
    now = int(time.time())
    with store.transaction(state) as db:
        conn = db.execute("SELECT * FROM connections WHERE connection_id=?", (name,)).fetchone()
        store.check(conn, "Unknown connection")
        access = "Revoked" if conn["revoked"] else "Expired" if conn["expires_at"]<=now else "Active"
        try:
            snapshot = store.snapshot(db, True, now, receipt_alert)
        except ValueError as error:
            raise ValueError(f"Exchange report refused: {error}") from error
        totals = next(row for row in snapshot["connections"] if row["connection"] == name)
        total = totals["published"]
        expiry = stamp(conn["expires_at"])
        source_states = []
        for source in db.execute("""SELECT g.source, g.processed, s.* FROM grants g
              LEFT JOIN sources s ON g.source=s.name WHERE g.connection_id=? ORDER BY g.source""",(name,)):
            if source["checked"] is None:
                health = "Awaiting sync"
            elif source["held"] or source["processed"]!=source["size"]:
                health = "Held for reconciliation"
            elif conn["max_age"] and source["checked"]+conn["max_age"]<=now:
                health = "Refresh required"
            else:
                health = "Checked " + stamp(source["checked"])
            source_states.append(escape(source["source"]) + " · " + health)
        # Keep the display bounded. Older events remain available in the feed.
        rows = list(db.execute("""SELECT e.*, r.receipt_id, r.body AS response FROM events e
            LEFT JOIN receipts r USING(connection_id,event_id)
            WHERE e.connection_id=? ORDER BY position DESC LIMIT 200""",(name,)))
        seen = set()
        parts = []
        for index,row in enumerate(rows):
            store.check(row["position"]==total-index, "Feed gap")
            case = decode(row["body"])["evidence"]["case_id"]
            parts.append(_row(conn,row,case not in seen))
            seen.add(case)
        store.check(len(rows)==min(200,total), "Feed gap")
        pending = totals["pending"]
        age = totals["oldest_pending_seconds"]
        age_label = "No pending deliveries" if age is None else f"Oldest pending delivery is {age} seconds old"
        if totals["receipt_alert"]:
            age_label += " · Receipt alert"
        longest = totals["max_receipt_seconds"]
        latency = "" if longest is None else f" · Longest time to receipt was {longest} seconds"
    html = """<!doctype html><html lang="en"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
    <title>Allfather · Exchange history</title><style>
    body{margin:0;color:#16333b;background:#f5f7f6;font:16px/1.5 system-ui,sans-serif}
    main,header{padding:24px max(4%,(100vw - 1200px)/2)}header{color:white;background:#143641;border-top:6px solid #65c6aa}
    h1{font:normal clamp(27px,4vw,47px) Georgia,serif;margin:12px 0}
    p{max-width:950px}article{overflow:auto}table{width:100%;border-collapse:collapse;font-size:14px;text-align:left;background:white}
    td,th{padding:12px;vertical-align:top}th{background:#dce9e7}tr:nth-child(even) td{padding-top:0;border-bottom:1px solid #bccfcd}
    .vPASS{color:#106447}.vUNKNOWN,.vFAIL{color:#9e3e12}code{overflow-wrap:anywhere}summary{cursor:pointer;color:#166954}
    </style>"""
    html += f"""<header>ALLFATHER &nbsp; / &nbsp; LOCAL EXCHANGE
        <h1>Delivery history · {escape(name)}</h1>{stamp(now)} · {total} events · {totals['received']} received · {totals['refused']} refused · {pending} awaiting a receipt
        <p>{age_label}{latency}</p></header>
        <main><strong>{access} connection · token expiry {expiry}</strong>
        <p>{'<br>'.join(source_states)}</p>
        <p>These are local AIUC-1 pilot observations. A receipt records delivery only. The partner assessment
        remains open. Evidence expiry is unspecified and retention is unobserved.</p>
        <p>Newest {len(rows)} events first. Each revision or review can update a case without another invocation.</p>
        <article><table><thead><tr><th>Case</th><th>Execution</th><th>B006</th><th>D003</th><th>E015</th>
        <th>Intake</th><th>Delivery</th><th>Review / reliance</th></tr></thead><tbody>
        {''.join(parts)}</tbody></table></article></main></html>"""
    with os.fdopen(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600),"wb") as file:
        file.write(html.encode())
    return {**totals, "events":total, "shown":len(rows), "awaiting_receipt":pending, "access":access,
            "verified": True, "audit_head": snapshot["audit_head"]}
