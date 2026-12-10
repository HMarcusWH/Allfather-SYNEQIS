#!/usr/bin/env python3
"""Serve locally selected SYNEQIS read models and retain their observations."""

import argparse
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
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


MAX_OBJECT = 2 * 1024 * 1024
HISTORY_ID = 0x53595742
HEX = re.compile(r"[0-9a-f]{64}")
SLUG = re.compile(r"[a-z][a-z0-9-]{0,62}")
SCRIPT = Path(__file__).resolve()
CSS = SCRIPT.with_name("workbench.css")
if not CSS.is_file():
    CSS = SCRIPT.parent.parent / "share/syneqis/workbench/workbench.css"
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
    details = "".join(f"<dt>{label}</dt><dd>{escape(value)}</dd>" for label, value in fields)
    evidence = ""
    if row["evidence_pin"] and view is not None and row["view_pin"] == view.view_pin:
        evidence = f'<p><a href="{prefix}/evidence/{row["id"]}">Open pinned evidence bytes</a></p>'
    output = row["stdout"].decode("utf-8", errors="replace") if row["stdout"] else "No native output was returned."
    return page(prefix, row["title"], f'''<p class="status {status.lower()}">{status}</p>
<dl>{details}</dl><section><h2>Native output</h2><pre>{escape(output)}</pre>{evidence}</section>''')


class Workbench(ThreadingHTTPServer):
    def __init__(self, port, views, history):
        super().__init__(("127.0.0.1", port), Handler)
        self.views = views
        self.history = history
        self.prefix = "/" + secrets.token_urlsafe(24)
        self.host = f"127.0.0.1:{self.server_port}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, _format, *args):
        # Request targets contain the local session URL.
        return

    def send(self, code, body, content_type="text/html; charset=utf-8"):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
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
            self.send(200, dashboard(self.server.prefix, self.server.views, self.server.history))
            return
        if route == "workbench.css":
            self.send(200, CSS.read_bytes(), "text/css; charset=utf-8")
            return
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
        if self.headers.get("Origin", f"http://{self.server.host}") != f"http://{self.server.host}" or self.headers.get("Content-Length", "0") != "0":
            self.problem(403, "Inspection request refused.")
            return
        match = re.fullmatch(r"observe/([a-z][a-z0-9-]{0,62})", route)
        view = self.server.views.get(match[1]) if match is not None else None
        if view is None:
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
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    os.umask(0o077)
    try:
        if args.history.is_symlink():
            raise ValueError("The workbench needs a regular history path.")
        views = load_views(args.views.resolve(), args.bin_dir.resolve())
        initialize_history(args.history)
        with Workbench(args.port, views, args.history) as server:
            print(f"http://{server.host}{server.prefix}/", flush=True)
            server.serve_forever()
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
        parser.exit(2, f"Workbench startup failed. {error}\n")
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
