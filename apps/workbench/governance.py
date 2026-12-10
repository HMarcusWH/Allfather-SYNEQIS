"""A session-bound web adapter for the native I01 case service."""

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import subprocess
from typing import ClassVar


REQUEST_SCHEMA = "syneqis-i01-local-request/v1"
REPLY_SCHEMA = "syneqis-i01-local-reply/v1"
AUDIENCES = {"review-full", "review-limited"}
DISPOSITIONS = {
    "SUPPORTED_SCOPED": "Supported within scope",
    "GAP": "Evidence gap",
    "REVIEW_REQUIRED": "Further review required",
}
ACTIONS = {"REVIEW": "Record review", "CHALLENGE": "Challenge evidence"}
FIELDS = {"history", "authority", "inbox", "source-system", "tenant", "workspace", "audience", "case-id"}


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def pin(value):
    return hashlib.sha256(value).hexdigest()


def identity(path):
    observed = path.stat()
    return observed.st_dev, observed.st_ino


class Refusal(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class GovernanceView:
    id: str
    title: str
    paths: tuple[Path, Path, Path]
    scope: dict
    audience: str
    case_id: str
    view_pin: str
    store_ids: tuple
    model: ClassVar[str] = "governance"

    @classmethod
    def load(cls, view_id, title, raw, directory):
        args = raw["arguments"]
        if set(raw) != {"id", "title", "model", "arguments"} or set(args) != FIELDS:
            raise ValueError(f"View {view_id} must name the exact I01 case and stores.")
        if any(not isinstance(value, str) or not 1 <= len(value) <= 4096 or "\0" in value
               for value in args.values()):
            raise ValueError(f"Invalid I01 view argument in {view_id}.")
        paths = tuple((directory / args[key]).resolve(strict=True) for key in ("history", "authority", "inbox"))
        if not all(path.is_file() for path in paths) or args["audience"] not in AUDIENCES:
            raise ValueError(f"View {view_id} requires existing stores and a known audience.")
        scope = {"source_system": args["source-system"], "tenant": args["tenant"], "workspace": args["workspace"]}
        store_ids = tuple(identity(path) for path in paths)
        bound = {"view": raw, "stores": [str(path) for path in paths], "store_ids": store_ids}
        return cls(view_id, title, paths, scope, args["audience"], args["case-id"], pin(encoded(bound)), store_ids)


class NativeSession:
    def __init__(self, binary, session):
        self.binary = binary
        self.session = session
        self.key = secrets.token_bytes(32)
        self.binary_pin = self.current_binary_pin()

    def current_binary_pin(self):
        with self.binary.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()

    def sign(self, value):
        raw = encoded(value)
        signature = hmac.digest(self.key, raw, "sha256")
        return base64.urlsafe_b64encode(signature + raw).decode("ascii")

    def open(self, token):
        try:
            sealed = base64.b64decode(token, altchars=b"-_", validate=True)
            signature, raw = sealed[:32], sealed[32:]
            if not hmac.compare_digest(signature, hmac.digest(self.key, raw, "sha256")):
                raise ValueError("Signature mismatch")
            return json.loads(raw)
        except ValueError as error:
            raise Refusal(403, "The confirmation has changed or belongs to a previous workbench session.") from error


class Governance(NativeSession):
    def call(self, view, action, **fields):
        packet = {"schema": REQUEST_SCHEMA, "session": self.session, "scope": view.scope,
                  "audience": view.audience, "case_id": view.case_id, "action": action, **fields}
        try:
            if self.current_binary_pin() != self.binary_pin:
                raise Refusal(503, "The native I01 executable changed. Reopen the workbench.")
            if tuple(identity(path) for path in view.paths) != view.store_ids:
                raise Refusal(503, "A configured I01 store was replaced. Reopen the workbench.")
            reply = subprocess.run([self.binary, *view.paths], input=encoded(packet), check=False,
                                   capture_output=True, timeout=30)
            if len(reply.stdout) > 2 * 1024 * 1024:
                raise ValueError("Oversize I01 reply")
            decoded = json.loads(reply.stdout)
            if decoded["schema"] != REPLY_SCHEMA or not isinstance(decoded["result"], dict):
                raise ValueError("Unexpected I01 reply")
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
            raise Refusal(503, "The native I01 service did not return a readable outcome.") from error
        result = decoded["result"]
        if reply.returncode == 0:
            return result
        error = result.get("error")
        if error == "SCOPE":
            raise Refusal(403, "Native I01 refused this actor or scope.")
        if error in ("CONFLICT", "INVALID_TRANSITION"):
            raise Refusal(409, "Native I01 refused this case transition. Reopen the case to check its current head.")
        if error in ("STORAGE", "BUSY", "IO"):
            raise Refusal(503, "The native I01 store is unavailable. Reopen the case to check its history.")
        raise Refusal(422, "Native I01 refused the request.")

    def case(self, view, after):
        current = self.call(view, "INSPECT")
        events = self.call(view, "HISTORY", after=after, limit=8)["events"] if current["head"] else []
        return current, events

    def basis(self, view, head):
        evidence = head["evidence"]
        return {"view": view.view_pin, "position": head["position"], "revision": evidence["revision"],
                "receipt_sha256": evidence["receipt_sha256"], "binding_id": evidence["binding_id"],
                "intent_id": evidence["intent_id"]}

    def prepare(self, view, form):
        action = form.get("action")
        if action not in ACTIONS:
            raise Refusal(400, "Select an available action.")
        expected = {"action", "reason", "basis"}
        if action == "REVIEW":
            expected.add("disposition")
        if set(form) != expected or (action == "REVIEW" and form["disposition"] not in DISPOSITIONS):
            raise Refusal(400, "Select a review disposition and supply the reason.")
        reason = form["reason"].strip()
        if not reason or len(reason.encode("utf-8")) > 1024:
            raise Refusal(400, "Give a reason of at most 1,024 UTF-8 bytes.")
        basis = self.open(form["basis"])
        head = self.call(view, "INSPECT")["head"]
        if head is None or basis != self.basis(view, head):
            raise Refusal(409, "The selected case revision has changed. Reopen its current head.")
        return {"basis": basis, "action": action, "reason": reason,
                "details": form.get("disposition"), "command_id": "workbench-" + secrets.token_hex(16)}

    def confirm(self, view, token):
        command = self.open(token)
        if (set(command) != {"basis", "action", "reason", "details", "command_id"}
                or command["basis"]["view"] != view.view_pin or command["action"] not in ACTIONS):
            raise Refusal(403, "The confirmation does not match this case and action.")
        basis = command["basis"]
        result = self.call(view, command["action"], predecessor=basis["position"],
                           command_id=command["command_id"], reason=command["reason"], details=command["details"])
        position = result["event_position"]
        try:
            [event] = self.call(view, "HISTORY", after=position - 1, limit=1)["events"]
            evidence = event["evidence"]
            matches = (event["position"] == position and event["predecessor"] == basis["position"]
                       and event["command_id"] == command["command_id"] and event["action"] == command["action"]
                       and event["reason"] == command["reason"] and event["disposition"] == command["details"]
                       and all(evidence[key] == basis[key] for key in ("revision", "receipt_sha256", "binding_id", "intent_id")))
            if not matches:
                raise ValueError("I01 event binding differs")
        except (Refusal, ValueError, KeyError, TypeError) as error:
            raise Refusal(503, f"Native I01 returned event {position}, but readback did not match. Check its history.") from error
        return event, result["replay"]
