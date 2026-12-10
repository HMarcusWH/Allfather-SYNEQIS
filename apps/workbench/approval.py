"""Local web adapter for exact synthetic N06 approval cases."""

from contextlib import contextmanager
from dataclasses import dataclass
import json
from pathlib import Path
import re
import subprocess
import tempfile
from typing import ClassVar

from governance import NativeSession, Refusal, encoded, identity, pin


APPROVAL_ACTIONS = {"APPROVE": "Approve", "DENY": "Deny"}
TARGETS = {"APPROVE": "APPROVED", "DENY": "DENIED"}
STATES = {"APPROVAL_REQUESTED", *TARGETS.values(), "APPROVAL_REVOKED", "LOCAL_RECORD_WRITTEN"}
PINS = {"proposal_sha256", "verdict_sha256", "action_sha256", "request_sha256"}
SCOPE = {"source_system", "tenant", "workspace"}
HEX = re.compile(r"[0-9a-f]{64}")
MAX_ACTION_BYTES = 65536
MAX_LEDGER_POSITION = 9_007_199_254_740_991


@dataclass(frozen=True)
class ApprovalView:
    id: str
    title: str
    paths: tuple[Path, Path]
    scope: dict
    binding: dict
    view_pin: str
    store_ids: tuple
    route: str | None = None
    exact_action: bytes | None = None
    citations: tuple = ()
    model: ClassVar[str] = "approval"

    @classmethod
    def load(cls, view_id, title, raw, directory):
        args = raw["arguments"]
        if (set(raw) != {"id", "title", "model", "arguments"} or
                set(args) != {"database", "action", "scope", "proposal_id", *PINS}):
            raise ValueError(f"View {view_id} must name the exact N06 scope, artifacts, and local paths.")
        binding = {key: args[key] for key in ("proposal_id", *PINS)}
        scope = args["scope"]
        if not isinstance(scope, dict) or set(scope) != SCOPE:
            raise ValueError(f"View {view_id} requires an exact N06 workspace scope.")
        values = [args["database"], args["action"], *scope.values(), *binding.values()]
        if any(not isinstance(value, str) or not 1 <= len(value) <= 4096 or "\0" in value for value in values):
            raise ValueError(f"Invalid N06 view argument in {view_id}.")
        if any(not HEX.fullmatch(binding[key]) for key in PINS):
            raise ValueError(f"Expected exact N06 pins in {view_id}.")
        paths = tuple((directory / args[key]).resolve(strict=True) for key in ("database", "action"))
        if not all(path.is_file() for path in paths):
            raise ValueError(f"View {view_id} requires regular N06 files.")
        store_ids = tuple(identity(path) for path in paths)
        if store_ids[0] == store_ids[1]:
            raise ValueError(f"View {view_id} requires separate N06 database and action files.")
        bound = {"view": raw, "files": [str(path) for path in paths], "store_ids": store_ids}
        return cls(view_id, title, paths, scope, binding, pin(encoded(bound)), store_ids)


@dataclass(frozen=True)
class ApprovalQueueView:
    id: str
    title: str
    paths: tuple[Path]
    scope: dict
    view_pin: str
    store_ids: tuple
    model: ClassVar[str] = "approval-queue"

    @classmethod
    def load(cls, view_id, title, raw, directory):
        args = raw["arguments"]
        if set(raw) != {"id", "title", "model", "arguments"} or set(args) != {"database", "scope"}:
            raise ValueError(f"View {view_id} must name one scoped N06 approval store.")
        scope = args["scope"]
        if not isinstance(scope, dict) or set(scope) != SCOPE:
            raise ValueError(f"View {view_id} requires an exact N06 workspace scope.")
        if any(not isinstance(value, str) or not 1 <= len(value) <= 4096 or "\0" in value
               for value in (args["database"], *scope.values())):
            raise ValueError(f"Invalid N06 queue argument in {view_id}.")
        database = (directory / args["database"]).resolve(strict=True)
        if not database.is_file():
            raise ValueError(f"View {view_id} requires a regular N06 authority store.")
        files = (identity(database),)
        return cls(view_id, title, (database,), scope, pin(encoded({"view": raw, "store": str(database), "id": files})), files)

    def selected(self, row, selector):
        binding = {key: row[key] for key in ("proposal_id", *PINS)}
        if binding["request_sha256"] != selector:
            raise ValueError("N06 selected request differs")
        chunks = row["action_hex_chunks"]
        if (not isinstance(chunks, list) or not 1 <= len(chunks) <= 16
                or any(not re.fullmatch(r"(?:[0-9a-f]{2}){1,4096}", chunk) for chunk in chunks)):
            raise ValueError("N06 selected action encoding differs")
        raw = bytes.fromhex("".join(chunks))
        if not 1 <= len(raw) <= MAX_ACTION_BYTES or pin(raw) != binding["action_sha256"]:
            raise ValueError("N06 selected action differs")
        if not isinstance(row["evidence"], list) or len(row["evidence"]) > 16:
            raise ValueError("N06 selected evidence differs")
        citations = []
        for citation in row["evidence"]:
            reference = citation["reference"]
            if (not HEX.fullmatch(citation["payload_sha256"]) or reference["kind"] != "EVIDENCE"
                    or any(reference.get(key) != value for key, value in self.scope.items())):
                raise ValueError("N06 selected evidence scope differs")
            citations.append((reference["native_id"], reference["version"], citation["payload_sha256"]))
        view_pin = pin(encoded({"queue": self.view_pin, "case": binding}))
        route = f"find/{self.id}/case/{selector}"
        return ApprovalView(self.id, f"Review {binding['proposal_id']}", self.paths, self.scope,
                            binding, view_pin, self.store_ids, route, raw, tuple(citations))


class Approval(NativeSession):
    def queue(self, view, operation, **fields):
        packet = {"schema": "syneqis-approval-queue/v1", "session": self.session,
                  "scope": view.scope, "operation": operation, **fields}
        try:
            self.check_selection(view)
            reply = subprocess.run([self.binary, "approval-queue", "--db", view.paths[0]],
                                   input=encoded(packet), check=False, capture_output=True, timeout=30)
            if len(reply.stdout) > 512 * 1024:
                raise ValueError("Oversize N06 queue reply")
            data = json.loads(reply.stdout)
            if data["schema"] != "syneqis-approval-queue-result/v1" or data["operation"] != operation:
                raise ValueError("Unexpected N06 queue reply")
            rows, after = data["cases"], data["after"]
            if reply.returncode == 20 and rows == [] and after is None:
                if data["reason"] == "CASE_NOT_FOUND":
                    raise Refusal(404, "No matching independent approval case was found.")
                raise Refusal(403, "Native N06 refused the current actor or scope.")
            if (reply.returncode != 0 or data["reason"] != "OBSERVED" or not isinstance(rows, list) or len(rows) > 8
                    or (after is not None and (type(after) is not int
                                               or not fields.get("after", 0) < after <= MAX_LEDGER_POSITION))):
                raise ValueError("Unexpected N06 queue status")
            for row in rows:
                if (any(not HEX.fullmatch(row[key]) for key in PINS)
                        or not isinstance(row["proposal_id"], str)):
                    raise ValueError("Unexpected N06 queue binding")
                self.check_case(row["case"], view.scope, row["request_sha256"])
            if operation == "CASE":
                if len(rows) != 1 or after is not None:
                    raise ValueError("Unexpected case selection")
                return view.selected(rows[0], fields["request_sha256"]), rows[0]["case"]
            if any(row["action_hex_chunks"] is not None or row["evidence"] is not None
                   or row["case"]["state"] != "APPROVAL_REQUESTED" or row["case"]["expired"] for row in rows):
                raise ValueError("Unexpected pending request case")
            return rows, after
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
            raise Refusal(503, "Native N06 did not return a readable exact queue.") from error

    def check_selection(self, view):
        if self.current_binary_pin() != self.binary_pin:
            raise Refusal(503, "The native N06 executable changed. Reopen the workbench.")
        if tuple(identity(path) for path in view.paths) != view.store_ids:
            raise Refusal(503, "A configured N06 file was replaced. Reopen the workbench.")

    @staticmethod
    def check_case(case, scope, request):
        entry = case["entry"]
        if (case["state"] not in STATES or type(case["expired"]) is not bool
                or not HEX.fullmatch(case["request_entry_sha256"])
                or case["sequence"] != entry["seq"] or case["state"] != entry["event"]
                or pin(encoded(entry)) != case["entry_sha256"] or entry["request_sha256"] != request
                or any(entry[key] != scope[key] for key in SCOPE)):
            raise ValueError("N06 receipt binding differs")

    @contextmanager
    def action_path(self, view):
        if view.exact_action is None:
            yield view.paths[1]
            return
        with tempfile.TemporaryDirectory(prefix="syneqis-workbench-action-") as temporary:
            captured = Path(temporary) / "exact-action"
            captured.write_bytes(view.exact_action)
            yield captured

    def action_text(self, view):
        raw = view.exact_action
        if raw is None:
            try:
                with view.paths[1].open("rb") as stream:
                    raw = stream.read(MAX_ACTION_BYTES + 1)
            except OSError as error:
                raise Refusal(503, "The configured synthetic action is unavailable.") from error
        if not 1 <= len(raw) <= MAX_ACTION_BYTES or pin(raw) != view.binding["action_sha256"]:
            raise Refusal(409, "The configured synthetic action bytes no longer match their SHA-256.")
        if all(byte in (9, 10, 13) or 32 <= byte <= 126 for byte in raw):
            return "Text", raw.decode("ascii")
        return "Hexadecimal bytes", raw.hex(" ", 1)

    def call(self, view, operation, **fields):
        packet = {"schema": "syneqis-approval-case/v1", "session": self.session,
                  "scope": view.scope, "operation": operation, **view.binding, **fields}
        try:
            self.check_selection(view)
            with self.action_path(view) as action:
                executable = [self.binary, "approval-case", "--db", view.paths[0], "--action", action]
                reply = subprocess.run(executable, input=encoded(packet), check=False, capture_output=True, timeout=30)
            if len(reply.stdout) > 65536:
                raise ValueError("Oversize N06 reply")
            decoded = json.loads(reply.stdout)
            if (decoded["schema"] != "syneqis-approval-case-result/v1" or decoded["operation"] != operation
                    or not isinstance(decoded["reason"], str)):
                raise ValueError("Unexpected N06 reply")
            reason, case = decoded["reason"], decoded["case"]
            if reply.returncode == 20 and case is None:
                if reason.startswith(("SESSION_", "SCOPE_", "TENANT_", "WORKSPACE_", "IDENTITY_", "PERMISSION_")) or reason in {
                    "APPROVER_NOT_INDEPENDENT", "AUTHENTICATION_FAILED", "ROLE_ASSIGNMENT_NOT_ACTIVE",
                }:
                    raise Refusal(403, f"Native N06 refused the actor or scope ({reason}).")
                raise Refusal(409, f"Native N06 refused the exact case ({reason}). Reopen the case to check its current state.")
            allowed = {"OBSERVED"} if operation == "INSPECT" else {TARGETS[operation], "ALREADY_RECORDED"}
            if reply.returncode != 0 or reason not in allowed:
                raise ValueError("Unexpected N06 status")
            self.check_case(case, view.scope, view.binding["request_sha256"])
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
            raise Refusal(503, "Native N06 did not return a readable exact receipt. Reopen the case to check its status.") from error
        return case, reason

    @staticmethod
    def basis(view, case):
        return {"view": view.view_pin, "request_entry_sha256": case["request_entry_sha256"],
                "entry_sha256": case["entry_sha256"], "sequence": case["sequence"]}

    def prepare(self, view, form):
        if set(form) != {"action", "basis"} or form["action"] not in APPROVAL_ACTIONS:
            raise Refusal(400, "Select an available N06 decision.")
        shown = self.open(form["basis"])
        current, _ = self.call(view, "INSPECT")
        if shown != self.basis(view, current) or current["state"] != "APPROVAL_REQUESTED" or current["expired"]:
            raise Refusal(409, "The displayed N06 request is no longer pending. Reopen the case.")
        return {"basis": shown, "action": form["action"]}

    def confirm(self, view, token):
        command = self.open(token)
        if (set(command) != {"basis", "action"} or command["basis"]["view"] != view.view_pin
                or command["action"] not in APPROVAL_ACTIONS):
            raise Refusal(403, "The confirmation does not match this N06 case and decision.")
        action = command["action"]
        request_entry = command["basis"]["request_entry_sha256"]
        case, reason = self.call(view, action, request_entry_sha256=request_entry)
        if (case["request_entry_sha256"] != request_entry or case["state"] != TARGETS[action]
                or case["entry"]["effect_sha256"] is not None
                or case["sequence"] <= command["basis"]["sequence"]):
            raise Refusal(503, "The N06 result and verified receipt differ. Reopen the case to check its status.")
        return case, reason
