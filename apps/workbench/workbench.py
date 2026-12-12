#!/usr/bin/env python3
"""Serve locally selected SYNEQIS read models and retain their observations."""

import argparse
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
import getpass
import hashlib
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
from urllib.parse import parse_qsl


MAX_OBJECT = 2 * 1024 * 1024
HISTORY_ID = 0x53595742
HEX = re.compile(r"[0-9a-f]{64}")
SLUG = re.compile(r"[a-z][a-z0-9-]{0,62}")
SCRIPT = Path(__file__).resolve()
ASSETS = SCRIPT.parent
if not (ASSETS / "workbench.css").is_file():
    ASSETS = SCRIPT.parent.parent / "share/syneqis/workbench"
    sys.path.insert(0, str(ASSETS))
CSS = ASSETS / "workbench.css"
# Keep the verified installation inventory unchanged when loading its helpers.
sys.dont_write_bytecode = True
from approval import (
    APPROVAL_ACTIONS, MAX_LEDGER_POSITION, Approval, ApprovalQueueView, ApprovalView,
)
from governance import ACTIONS, CASE_ID, DISPOSITIONS, EvidenceDiscoveryView, Governance, GovernanceView, Refusal

MAX_FORM = 8192
CASE_MODELS = {"governance": "Governed evidence case", "approval": "Synthetic approval case"}
DISCOVERY_MODELS = {"approval-queue": "Pending approvals", "evidence-discovery": "Governed evidence"}
DISCOVERY_ROUTE = r"find/([a-z][a-z0-9-]{0,62})"
DISCOVERY_SELECTOR = r"([0-9a-f]{2,256}(?:-[0-9a-f]{64})?)"
READ_MODELS = {
    "record": ("Native record", "syneqis-cli", "record-inspect", ("db", "identity"), ("db", "identity")),
    "access": (
        "Historical access", "syneqis-cli", "inspect-access",
        ("db", "identity", "source-system", "tenant", "workspace", "operator", "as-of", "snapshot-sha256"),
        ("db", "identity"),
    ),
    "effect": (
        "Decision and effect", "syneqis-effect-check", None,
        ("snapshot", "snapshot-sha256", "source-system", "tenant", "workspace", "request-sha256", "sequence", "tip-sha256"),
        ("snapshot",),
    ),
}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def read_bounded(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_OBJECT + 1)
    if len(raw) > MAX_OBJECT:
        raise ValueError("File exceeds the workbench read limit.")
    return raw


def resolved_file(value, directory):
    candidate = (directory / value).resolve(strict=True)
    if not candidate.is_file():
        raise ValueError("An input must name a regular local file.")
    return candidate


@dataclass(frozen=True)
class View:
    id: str
    title: str
    model: str
    argv: tuple
    program_pin: str
    view_pin: str
    identity: Path | None
    identity_pin: str | None
    evidence: Path | None
    evidence_pin: str | None

    @classmethod
    def load(cls, raw, directory, bin_dir):
        if set(raw) - {"id", "title", "model", "arguments", "evidence"}:
            raise ValueError("Unknown workbench view field.")
        view_id, title, model, arguments = (raw[name] for name in ("id", "title", "model", "arguments"))
        if not SLUG.fullmatch(view_id) or not isinstance(title, str) or not 1 <= len(title) <= 100:
            raise ValueError("View IDs and titles are required and bounded.")
        if model == "governance":
            return GovernanceView.load(view_id, title, raw, directory)
        if model == "approval":
            return ApprovalView.load(view_id, title, raw, directory)
        if model == "approval-queue":
            return ApprovalQueueView.load(view_id, title, raw, directory)
        if model == "evidence-discovery":
            return EvidenceDiscoveryView.load(view_id, title, raw, directory)
        _, program, verb, flags, paths = READ_MODELS[model]
        if set(arguments) != set(flags):
            raise ValueError(f"View {view_id} must supply the exact native arguments.")
        binary = resolved_file(program, bin_dir)
        argv = [str(binary)]
        identity_path, identity_pin = None, None
        if verb is not None:
            argv.append(verb)
        for flag in flags:
            value = arguments[flag]
            if not isinstance(value, str) or not 1 <= len(value) <= 4096 or "\0" in value:
                raise ValueError(f"Invalid argument for {view_id}.")
            if flag.endswith("-sha256") and not HEX.fullmatch(value):
                raise ValueError(f"Expected a SHA-256 pin in {view_id}.")
            if flag in paths:
                target = resolved_file(value, directory)
                if flag == "identity":
                    identity_path, identity_pin = target, digest(read_bounded(target))
                value = str(target)
            argv.extend((f"--{flag}", value))
        evidence_path, evidence_pin = None, None
        if "evidence" in raw:
            evidence = raw["evidence"]
            if set(evidence) != {"path", "sha256"} or not HEX.fullmatch(evidence["sha256"]):
                raise ValueError(f"Invalid evidence pin in {view_id}.")
            evidence_path, evidence_pin = resolved_file(evidence["path"], directory), evidence["sha256"]
        # Bind the actual selected command, including resolved local inputs.
        view_pin = digest(canonical({"view": raw, "argv": argv, "identity_sha256": identity_pin}))
        return cls(view_id, title, model, tuple(argv), file_digest(binary), view_pin,
                   identity_path, identity_pin, evidence_path, evidence_pin)


def load_views(path, bin_dir):
    config = json.loads(read_bounded(path))
    if set(config) != {"version", "views"} or config["version"] != 1 or not isinstance(config["views"], list):
        raise ValueError("Unsupported workbench view configuration.")
    if not 1 <= len(config["views"]) <= 64:
        raise ValueError("Select between one and 64 workbench views.")
    views = [View.load(entry, path.parent, bin_dir) for entry in config["views"]]
    result = {view.id: view for view in views}
    if len(result) != len(views):
        raise ValueError("Duplicate workbench view ID.")
    return result


def open_history(path):
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_history(path):
    with closing(open_history(path)) as db, db:
        app_id = db.execute("PRAGMA application_id").fetchone()[0]
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if app_id == HISTORY_ID and version == 1:
            return
        if app_id or version or db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone() is not None:
            raise ValueError("History path does not contain a workbench history database.")
        db.executescript(f"""
            BEGIN IMMEDIATE;
            CREATE TABLE observations (
                id INTEGER PRIMARY KEY, view_id TEXT NOT NULL, title TEXT NOT NULL,
                model TEXT NOT NULL, recorded_at TEXT NOT NULL, view_pin TEXT NOT NULL,
                program_pin TEXT NOT NULL, basis_pin TEXT NOT NULL, stdout BLOB NOT NULL,
                exit_code INTEGER NOT NULL, diagnostic TEXT, evidence_pin TEXT
            ) STRICT;
            CREATE TRIGGER observations_no_update BEFORE UPDATE ON observations
            BEGIN SELECT RAISE(ABORT, 'Observation history is append-only'); END;
            CREATE TRIGGER observations_no_delete BEFORE DELETE ON observations
            BEGIN SELECT RAISE(ABORT, 'Observation history is append-only'); END;
            PRAGMA application_id={HISTORY_ID};
            PRAGMA user_version=1;
            COMMIT;
        """)


def evidence_binding(view, result):
    if view.evidence_pin is None:
        return None
    if view.model == "record":
        payload = result.get("payload_digest", {})
        pins = [payload.get("hex")] if payload.get("profile") == "sha256-raw-v1" else []
    elif view.model == "access":
        pins = [result.get("snapshot_sha256")] if result.get("finding") == "MATCHED" else []
    else:
        pins = [*result.get("evidence_sha256", []), result.get("effect_sha256")]
    return view.evidence_pin if view.evidence_pin in pins else None


def run_native(view):
    if view.identity is None:
        return subprocess.run(view.argv, check=False, capture_output=True, timeout=30)
    identity = read_bounded(view.identity)
    if digest(identity) != view.identity_pin:
        raise ValueError("Native identity changed since startup. Reopen the workbench.")
    with tempfile.TemporaryDirectory(prefix="syneqis-workbench-") as directory:
        captured = Path(directory) / "identity.json"
        captured.write_bytes(identity)
        argv = list(view.argv)
        argv[argv.index("--identity") + 1] = str(captured)
        return subprocess.run(argv, check=False, capture_output=True, timeout=30)


def observe(view, history):
    if file_digest(Path(view.argv[0])) != view.program_pin:
        raise ValueError("Native executable changed since startup. Reopen the workbench.")
    result = run_native(view)
    if len(result.stdout) > MAX_OBJECT:
        raise ValueError("Native observation exceeded the workbench read limit.")
    response = json.loads(result.stdout) if result.returncode == 0 else {}
    if not isinstance(response, dict):
        raise ValueError("Native reader returned an invalid observation.")
    evidence_pin = evidence_binding(view, response)
    diagnostic = result.stderr.decode("utf-8", errors="replace").strip()
    diagnostic = diagnostic if re.fullmatch(r"[A-Z_]{1,60}", diagnostic) else None
    basis = digest(canonical({
        "schema": "syneqis-workbench-observation/v1", "view_sha256": view.view_pin,
        "program_sha256": view.program_pin, "stdout_sha256": digest(result.stdout),
        "exit_code": result.returncode, "diagnostic": diagnostic, "evidence_sha256": evidence_pin,
    }))
    with closing(open_history(history)) as db, db:
        row = db.execute("""
            INSERT INTO observations (view_id, title, model, recorded_at, view_pin, program_pin,
                basis_pin, stdout, exit_code, diagnostic, evidence_pin)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (view.id, view.title, view.model, datetime.now(timezone.utc).isoformat(timespec="seconds"),
              view.view_pin, view.program_pin, basis, result.stdout, result.returncode, diagnostic, evidence_pin))
        return row.lastrowid


def outcome(row):
    if row["exit_code"]:
        return "Refused"
    result = json.loads(row["stdout"])
    if row["model"] == "access":
        return {"MATCHED": "Matched", "DENIED": "Denied"}.get(result.get("finding"), "Observed")
    return "Observed"


def page(prefix, title, body):
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} · SYNEQIS</title><link rel="stylesheet" href="{prefix}/workbench.css"></head><body>
<header><a href="{prefix}/">SYNEQIS <span>Workbench</span></a><span>Local observations</span></header>
<main><h1>{escape(title)}</h1>{body}</main></body></html>'''


def dashboard(prefix, views, history):
    items = []
    for view in views.values():
        if view.model in DISCOVERY_MODELS:
            label = DISCOVERY_MODELS[view.model]
            items.append(f'''<li><div><h3>{escape(view.title)}</h3><span>{label}</span></div>
<a href="{prefix}/find/{view.id}">Open {label.lower()}</a></li>''')
            continue
        if view.model in CASE_MODELS:
            items.append(f'''<li><div><h3>{escape(view.title)}</h3><span>{CASE_MODELS[view.model]}</span></div>
<a href="{prefix}/case/{view.id}">Open case</a></li>''')
            continue
        label = READ_MODELS[view.model][0]
        items.append(f'''<li><div><h3>{escape(view.title)}</h3><span>{label}</span></div>
<form method="post" action="{prefix}/observe/{view.id}"><button>Inspect</button></form></li>''')
    view_pins = [view.view_pin for view in views.values()]
    placeholders = ", ".join("?" for _ in view_pins)
    with closing(open_history(history)) as db:
        rows = db.execute(
            f"SELECT * FROM observations WHERE view_pin IN ({placeholders}) ORDER BY id DESC LIMIT 50",
            view_pins,
        ).fetchall()
    entries = []
    for row in rows:
        status = outcome(row)
        entries.append(f'''<li><div><a href="{prefix}/history/{row['id']}">{escape(row['title'])}</a>
<time>{escape(row['recorded_at'])}</time></div><span class="status {status.lower()}">{status}</span></li>''')
    past = f'<ul>{"".join(entries)}</ul>' if entries else '<p class="empty">No inspections have been recorded.</p>'
    return page(prefix, "Evidence workbench", f'''<div class="workspace">
<section><h2>Selected views</h2><ul>{"".join(items)}</ul></section>
<section><h2>Inspection history</h2>{past}</section></div>''')


def observed_page(prefix, row, view):
    status = outcome(row)
    fields = [
        ("Recorded", row["recorded_at"]), ("Native exit status", str(row["exit_code"])),
        ("View SHA-256", row["view_pin"]), ("Native executable SHA-256", row["program_pin"]),
        ("Output SHA-256", digest(row["stdout"])), ("Observation basis SHA-256", row["basis_pin"]),
    ]
    if row["diagnostic"]:
        fields.append(("Diagnostic", row["diagnostic"]))
    evidence = ""
    if row["evidence_pin"] and view is not None and row["view_pin"] == view.view_pin:
        evidence = f'<p><a href="{prefix}/evidence/{row["id"]}">Open pinned evidence bytes</a></p>'
    output = row["stdout"].decode("utf-8", errors="replace") if row["stdout"] else "No native output was returned."
    return page(prefix, row["title"], f'''<p class="status {status.lower()}">{status}</p>
{facts(fields)}<section><h2>Native output</h2><pre>{escape(output)}</pre>{evidence}</section>''')


def facts(fields):
    return "<dl>" + "".join(f"<dt>{escape(label)}</dt><dd>{escape(str(value))}</dd>"
                             for label, value in fields) + "</dl>"


def case_target(prefix, view):
    return f"{prefix}/{view.route or f'case/{view.id}'}"


def discovery_page(prefix, view, rows, after):
    base = f"{prefix}/find/{view.id}"
    entries = []
    for row in rows:
        if view.model == "approval-queue":
            label = row["proposal_id"]
            selector = row["request_sha256"]
            detail = f"Expires at {row['case']['expires_at']}"
            state = "Pending"
        else:
            label = row["case_id"]
            selector = f"{label.encode('ascii').hex()}-{row['receipt_sha256']}"
            detail = f"Revision {row['revision']} · {row['receipt_sha256']}"
            state = row["state"].replace("_", " ").capitalize() + (" · Expired" if row["expired"] else "")
        entries.append(f'''<li><div><a href="{base}/case/{selector}">{escape(label)}</a>
<p>{escape(detail)}</p></div><span>{escape(state)}</span></li>''')
    heading = facts((("Scope", " / ".join(view.scope[key] for key in ("source_system", "tenant", "workspace"))),))
    if view.model == "evidence-discovery":
        heading += facts((("Audience", view.audience),))
    page_rows = f'<ul>{"".join(entries)}</ul>' if entries else '<p class="empty">No matching cases on this page.</p>'
    cursor = after if isinstance(after, int) else after.encode("ascii").hex() if after is not None else None
    more = f'<p><a href="{base}?after={cursor}">Next page</a></p>' if cursor is not None else ""
    return page(prefix, view.title, f'''{heading}<section><h2>{DISCOVERY_MODELS[view.model]}</h2>
{page_rows}{more}</section>''')


def case_page(prefix, view, current, events, governance):
    head = current["head"]
    if head is None:
        return page(prefix, view.title, "<p>Native I01 has no registered revision for this case.</p>")
    case = case_target(prefix, view)
    evidence = head["evidence"]
    scope = " / ".join(view.scope.values())
    state = head["state"].replace("_", " ").capitalize()
    basis = escape(governance.sign(governance.basis(view, head)))
    head_details = facts((
        ("Scope", scope), ("Audience", view.audience), ("Case", view.case_id),
        ("Status", state), ("Position", head["position"]), ("Revision", evidence["revision"]),
        ("Receipt SHA-256", evidence["receipt_sha256"]), ("Evidence binding", evidence["binding_id"]),
        ("Evidence lifetime", "Expired" if current["expired"] else "Current at native read"),
    ))
    delivery = facts(governance.delivery(view, head, current["expired"]).items())
    receipt = escape(json.dumps(evidence["receipt"], indent=2, sort_keys=True, ensure_ascii=False))
    summary = f"<details><summary>Pinned native receipt</summary><pre>{receipt}</pre></details>"
    actions = ""
    if head["state"] != "WITHDRAWN":
        forms = []
        for action, label in ACTIONS.items():
            if (action == "REVIEW" and head["state"] == "REVIEWED") or (
                    action == "CHALLENGE" and head["state"] == "CHALLENGED"):
                continue
            lower = action.lower()
            options = ""
            if action == "REVIEW":
                choices = "".join(
                    f'<option value="{code}">{label}</option>' for code, label in DISPOSITIONS.items()
                )
                options = f'''<label for="disposition">Disposition</label>
<select id="disposition" name="disposition" required><option value="">Select</option>{choices}</select>'''
            forms.append(f'''<section><h2>{label}</h2><form class="case-action" method="post" action="{case}/prepare">
<input type="hidden" name="basis" value="{basis}"><input type="hidden" name="action" value="{action}">
{options}<label for="{lower}-reason">Reason</label><textarea id="{lower}-reason" name="reason" maxlength="1024" required></textarea>
<button>Preview {lower}</button></form></section>''')
        actions = f'<div class="workspace case-actions">{"".join(forms)}</div>'
    rows = []
    for event in events:
        rows.append(f'''<li><div><strong>{escape(event["action"])} · {event["position"]}</strong>
<time>{escape(event["evaluated_at"])} · {escape(event["actor"])}</time><p>{escape(event["reason"])}</p></div>
<span>{escape(event["disposition"] or event["state"])}</span></li>''')
    more = ""
    if events and events[-1]["position"] < head["position"]:
        more = f'<p><a href="{case}?after={events[-1]["position"]}">Next history page</a></p>'
    history = f'<ul>{"".join(rows)}</ul>' if rows else '<p class="empty">No events on this history page.</p>'
    return page(prefix, view.title, f'''{head_details}
<section><h2>Local delivery and reliance</h2>{delivery}
<p>Independent observations at their recorded cuts. This queue grants no execution authority.</p></section>
{summary}{actions}
<section><h2>Native case history</h2>{history}{more}</section>''')


def confirmation_page(prefix, view, command, governance):
    basis = command["basis"]
    case = case_target(prefix, view)
    details = facts((
        ("Case", view.case_id), ("Audience", view.audience),
        ("Action", ACTIONS[command["action"]]), ("Disposition", DISPOSITIONS.get(command["details"], "—")),
        ("Reason", command["reason"]), ("Prior position", basis["position"]), ("Revision", basis["revision"]),
        ("Receipt SHA-256", basis["receipt_sha256"]), ("Evidence binding", basis["binding_id"]),
    ))
    return page(prefix, "Confirm evidence action", f'''{details}
<form class="confirmation" method="post" action="{case}/confirm">
<input type="hidden" name="confirmation" value="{escape(governance.sign(command))}">
<button>Confirm and record</button><a href="{case}">Cancel</a></form>''')


def result_page(prefix, view, event, replay):
    details = facts((
        ("Native event", event["position"]), ("Action", ACTIONS[event["action"]]), ("Actor", event["actor"]),
        ("Disposition", DISPOSITIONS.get(event["disposition"], "—")), ("Prior position", event["predecessor"]),
        ("Receipt SHA-256", event["evidence"]["receipt_sha256"]),
    ))
    return page(prefix, "Existing action read back" if replay else "Evidence action recorded",
                f'{details}<p><a href="{case_target(prefix, view)}">Return to case</a></p>')


def approval_artifact(view, adapter):
    scope = " / ".join(view.scope[key] for key in ("source_system", "tenant", "workspace"))
    details = facts((
        ("Scope", scope), ("Local operation", "APPEND_SYNTHETIC_RECORD"), ("Proposal", view.binding["proposal_id"]),
        ("Proposal SHA-256", view.binding["proposal_sha256"]), ("Verdict SHA-256", view.binding["verdict_sha256"]),
        ("Action SHA-256", view.binding["action_sha256"]), ("Request SHA-256", view.binding["request_sha256"]),
    ))
    representation, raw = adapter.action_text(view)
    citations = ""
    if view.citations:
        citations = "<section><h2>Exact proposal citations</h2>" + facts(
            (f"{reference} · {version}", evidence) for reference, version, evidence in view.citations
        ) + "</section>"
    return f'{details}<details open><summary>Exact action bytes · {representation}</summary><pre>{escape(raw)}</pre></details>{citations}'


def approval_page(prefix, view, case, adapter):
    details = facts((
        ("State", case["state"]), ("Expires at", case["expires_at"]),
        ("Request ledger SHA-256", case["request_entry_sha256"]), ("Verified ledger sequence", case["sequence"]),
        ("Verified ledger SHA-256", case["entry_sha256"]), ("Event actor", case["entry"]["actor"]),
    ))
    actions = ""
    if case["state"] == "APPROVAL_REQUESTED" and not case["expired"]:
        basis = escape(adapter.sign(adapter.basis(view, case)))
        target = case_target(prefix, view)
        actions = "".join(f'''<form method="post" action="{target}/prepare">
<input type="hidden" name="basis" value="{basis}"><input type="hidden" name="action" value="{action}">
<button>Preview {label.lower()}</button></form>''' for action, label in APPROVAL_ACTIONS.items())
    receipt = escape(json.dumps(case["entry"], indent=2, sort_keys=True))
    return page(prefix, view.title, f'''{details}{approval_artifact(view, adapter)}
<div class="confirmation">{actions}</div><details><summary>Verified native ledger entry</summary><pre>{receipt}</pre></details>''')


def approval_confirmation(prefix, view, command, adapter):
    action = APPROVAL_ACTIONS[command["action"]]
    basis = command["basis"]
    target = case_target(prefix, view)
    details = facts((("Decision", action), ("Request ledger sequence", basis["sequence"]),
                     ("Request ledger SHA-256", basis["request_entry_sha256"])))
    token = escape(adapter.sign(command))
    return page(prefix, f"Confirm {action.lower()}", f'''{details}{approval_artifact(view, adapter)}
<form class="confirmation" method="post" action="{target}/confirm">
<input type="hidden" name="confirmation" value="{token}">
<button>Confirm and record decision</button><a href="{target}">Cancel</a></form>''')


def approval_result(prefix, view, case, reason):
    details = facts((
        ("Decision", case["state"]), ("Native actor", case["entry"]["actor"]),
        ("Request SHA-256", view.binding["request_sha256"]), ("Verified ledger sequence", case["sequence"]),
        ("Verified ledger SHA-256", case["entry_sha256"]),
    ))
    title = "Existing decision read back" if reason == "ALREADY_RECORDED" else "Approval decision recorded"
    return page(prefix, title, f'{details}<p><a href="{case_target(prefix, view)}">Return to case</a></p>')


class Workbench(ThreadingHTTPServer):
    def __init__(self, port, views, history, governance=None, approval=None):
        super().__init__(("127.0.0.1", port), Handler)
        self.views = views
        self.history = history
        self.governance = governance
        self.approval = approval
        self.prefix = "/" + secrets.token_urlsafe(24)
        self.host = f"127.0.0.1:{self.server_port}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, _format, *args):
        # Request targets contain the local session URL.
        return

    def send(self, code, body, content_type="text/html; charset=utf-8", *, form_page=False):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        # HTML form posts need the actual same-origin value in their Origin header.
        self.send_header("Referrer-Policy", "same-origin" if form_page else "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(raw)

    def problem(self, code, message):
        self.send(code, page(self.server.prefix, message, ""))

    def route(self):
        prefix = self.server.prefix + "/"
        if self.headers.get("Host") == self.server.host and self.path.startswith(prefix):
            return self.path[len(prefix):]
        self.send(404, "Workbench view not found.", "text/plain; charset=utf-8")
        return None

    def do_GET(self):
        route = self.route()
        if route is None:
            return
        if route == "":
            self.send(200, dashboard(self.server.prefix, self.server.views, self.server.history), form_page=True)
            return
        if route == "workbench.css":
            self.send(200, CSS.read_bytes(), "text/css; charset=utf-8")
            return
        case = re.fullmatch(r"case/([a-z][a-z0-9-]{0,62})(?:\?after=([0-9]{1,18}))?", route)
        if case is not None:
            return self.get_case(case[1], int(case[2] or 0))
        case = re.fullmatch(DISCOVERY_ROUTE + "/case/" + DISCOVERY_SELECTOR + r"(?:\?after=([0-9]{1,18}))?", route)
        if case is not None:
            return self.get_case(case[1], int(case[3] or 0), case[2])
        discovery = re.fullmatch(DISCOVERY_ROUTE + r"(?:\?after=([0-9a-f]{1,256}))?", route)
        if discovery is not None:
            return self.get_discovery(discovery[1], discovery[2])
        match = re.fullmatch(r"(history|evidence)/([1-9][0-9]{0,17})", route)
        if match is None:
            self.problem(404, "Workbench view not found.")
            return
        with closing(open_history(self.server.history)) as db:
            row = db.execute("SELECT * FROM observations WHERE id=?", (int(match[2]),)).fetchone()
        if row is None:
            self.problem(404, "Observation not found.")
            return
        view = self.server.views.get(row["view_id"])
        if view is None or view.view_pin != row["view_pin"]:
            self.problem(404, "Observation not found.")
            return
        if match[1] == "history":
            self.send(200, observed_page(self.server.prefix, row, view))
            return
        self.evidence(row, view)

    def case_view(self, view_id):
        view = self.server.views.get(view_id)
        if view is None or view.model not in CASE_MODELS:
            raise Refusal(404, "Workbench case not found.")
        return view

    def discovery_view(self, view_id):
        view = self.server.views.get(view_id)
        if view is None or view.model not in DISCOVERY_MODELS:
            raise Refusal(404, "Workbench discovery view not found.")
        return view

    @staticmethod
    def decode_case(value):
        try:
            decoded = bytes.fromhex(value).decode("ascii")
        except (UnicodeError, ValueError) as error:
            raise Refusal(404, "Evidence case not found.") from error
        if not CASE_ID.fullmatch(decoded):
            raise Refusal(404, "Evidence case not found.")
        return decoded

    def get_discovery(self, view_id, cursor):
        try:
            view = self.discovery_view(view_id)
            if view.model == "approval-queue":
                if cursor is not None and (not re.fullmatch(r"[0-9]{1,16}", cursor)
                                           or int(cursor) > MAX_LEDGER_POSITION):
                    raise Refusal(404, "Approval queue page not found.")
                rows, next_page = self.server.approval.queue(view, "LIST", after=int(cursor or 0), limit=8)
            else:
                after = self.decode_case(cursor) if cursor is not None else None
                rows, next_page = self.server.governance.discover(view, after)
            self.send(200, discovery_page(self.server.prefix, view, rows, next_page))
        except Refusal as error:
            self.problem(error.status, str(error))

    def selected_case(self, view_id, selector):
        if selector is None:
            return self.case_view(view_id), None
        view = self.discovery_view(view_id)
        if view.model == "approval-queue" and HEX.fullmatch(selector):
            return self.server.approval.queue(view, "CASE", request_sha256=selector)
        if view.model == "evidence-discovery" and "-" in selector:
            case, receipt = selector.split("-", 1)
            return view.selected(self.decode_case(case), receipt), None
        raise Refusal(404, "Workbench case not found.")

    def get_case(self, view_id, after, selector=None):
        try:
            view, discovered = self.selected_case(view_id, selector)
            if view.model == "approval":
                approval = self.server.approval
                current = discovered if discovered is not None else approval.call(view, "INSPECT")[0]
                self.send(200, approval_page(self.server.prefix, view, current, approval), form_page=True)
                return
            governance = self.server.governance
            current, events = governance.case(view, after)
            self.send(200, case_page(self.server.prefix, view, current, events, governance), form_page=True)
        except Refusal as error:
            self.problem(error.status, str(error))

    def form(self):
        length = self.headers.get("Content-Length", "")
        if (self.headers.get("Transfer-Encoding") is not None or not re.fullmatch(r"[0-9]{1,4}", length)
                or not 1 <= int(length) <= MAX_FORM
                or self.headers.get_content_type() != "application/x-www-form-urlencoded"):
            raise Refusal(400, "Invalid action form.")
        try:
            fields = parse_qsl(self.rfile.read(int(length)).decode("ascii"), keep_blank_values=True,
                               strict_parsing=True, errors="strict", max_num_fields=4)
        except (UnicodeError, ValueError) as error:
            raise Refusal(400, "Invalid action form.") from error
        if len(dict(fields)) != len(fields):
            raise Refusal(400, "Duplicate action form field.")
        return dict(fields)

    def post_case(self, view_id, step, selector=None):
        try:
            if selector is not None and self.headers.get("Origin") != f"http://{self.server.host}":
                raise Refusal(403, "Case request refused.")
            view, _ = self.selected_case(view_id, selector)
            if view.model == "approval":
                if self.headers.get("Origin") != f"http://{self.server.host}":
                    raise Refusal(403, "Approval request refused.")
                return self.post_approval(view, step)
            governance = self.server.governance
            form = self.form()
            if step == "prepare":
                command = governance.prepare(view, form)
                self.send(200, confirmation_page(self.server.prefix, view, command, governance), form_page=True)
            else:
                if set(form) != {"confirmation"}:
                    raise Refusal(400, "Use the case confirmation form.")
                event, replay = governance.confirm(view, form["confirmation"])
                self.send(200, result_page(self.server.prefix, view, event, replay))
        except Refusal as error:
            self.problem(error.status, str(error))

    def post_approval(self, view, step):
        approval = self.server.approval
        form = self.form()
        if step == "prepare":
            command = approval.prepare(view, form)
            self.send(200, approval_confirmation(self.server.prefix, view, command, approval), form_page=True)
            return
        if set(form) != {"confirmation"}:
            raise Refusal(400, "Use the approval confirmation form.")
        case, reason = approval.confirm(view, form["confirmation"])
        self.send(200, approval_result(self.server.prefix, view, case, reason))

    def evidence(self, row, view):
        if view is None or row["view_pin"] != view.view_pin or not row["evidence_pin"]:
            self.problem(404, "Pinned evidence is unavailable.")
            return
        try:
            raw = read_bounded(view.evidence)
            if digest(raw) != row["evidence_pin"]:
                raise ValueError("Evidence changed.")
        except (OSError, ValueError):
            self.problem(409, "Evidence bytes differ from the recorded observation.")
            return
        try:
            rendered = raw.decode("utf-8")
        except UnicodeDecodeError:
            rendered = raw.hex(" ")
        label = f"{len(raw)} bytes · SHA-256 {row['evidence_pin']}"
        self.send(200, page(self.server.prefix, "Pinned evidence", f"<p>{label}</p><pre>{escape(rendered)}</pre>"))

    def do_POST(self):
        route = self.route()
        if route is None:
            return
        if self.headers.get("Origin", f"http://{self.server.host}") != f"http://{self.server.host}":
            self.problem(403, "Inspection request refused.")
            return
        case = re.fullmatch(r"case/([a-z][a-z0-9-]{0,62})/(prepare|confirm)", route)
        if case is not None:
            return self.post_case(case[1], case[2])
        case = re.fullmatch(DISCOVERY_ROUTE + "/case/" + DISCOVERY_SELECTOR + r"/(prepare|confirm)", route)
        if case is not None:
            return self.post_case(case[1], case[3], case[2])
        if self.headers.get("Content-Length", "0") != "0":
            self.problem(403, "Inspection request refused.")
            return
        match = re.fullmatch(r"observe/([a-z][a-z0-9-]{0,62})", route)
        view = self.server.views.get(match[1]) if match is not None else None
        if view is None or view.model in CASE_MODELS or view.model in DISCOVERY_MODELS:
            self.problem(404, "Workbench view not found.")
            return
        try:
            observation = observe(view, self.server.history)
        except (OSError, ValueError, sqlite3.Error, subprocess.TimeoutExpired):
            self.problem(503, "The inspection could not be recorded.")
            return
        self.send_response(303)
        self.send_header("Location", f"{self.server.prefix}/history/{observation}")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=SCRIPT.parent)
    parser.add_argument("--views", type=Path, required=True)
    parser.add_argument("--history", type=Path, required=True)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--reliance-as-of", help="synthetic N10 clock, reads a second session from standard input")
    parser.add_argument("--governance-session-stdin", action="store_true",
                        help="read the current N03 credential on the local console before serving governed views")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    os.umask(0o077)
    try:
        if args.history.is_symlink():
            raise ValueError("The workbench needs a regular history path.")
        views = load_views(args.views.resolve(), args.bin_dir.resolve())
        governance, approval = None, None
        models = {view.model for view in views.values()}
        if models.intersection(CASE_MODELS) or models.intersection(DISCOVERY_MODELS):
            if not args.governance_session_stdin:
                raise ValueError("Governed views require --governance-session-stdin.")
            if sys.stdin.isatty():
                session = getpass.getpass("N03 session: ")
            else:
                session = sys.stdin.buffer.readline(66).decode("ascii").removesuffix("\n")
            if not HEX.fullmatch(session):
                raise ValueError("Expected one current N03 session credential.")
            if models.intersection({"governance", "evidence-discovery"}):
                reliance_session = None
                if args.reliance_as_of:
                    stores = {view.paths[2] for view in views.values()
                              if isinstance(view, GovernanceView) and view.audience == "review-full"}
                    if len(stores) != 1:
                        raise ValueError("Select exactly one full-audience inbox for reliance inspection.")
                    reliance_session = (getpass.getpass("N10 session: ") if sys.stdin.isatty() else
                                        sys.stdin.buffer.readline(66).decode("ascii").removesuffix("\n"))
                    if not HEX.fullmatch(reliance_session):
                        raise ValueError("Expected one dedicated N10 credential.")
                governance = Governance(resolved_file("syneqis-evidence-governance", args.bin_dir.resolve()),
                                        session, reliance_session, args.reliance_as_of)
            if models.intersection({"approval", "approval-queue"}):
                approval = Approval(resolved_file("syneqis-cli", args.bin_dir.resolve()), session)
        initialize_history(args.history)
        with Workbench(args.port, views, args.history, governance, approval) as server:
            print(f"http://{server.host}{server.prefix}/", flush=True)
            server.serve_forever()
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
        parser.exit(2, f"Workbench startup failed. {error}\n")
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
