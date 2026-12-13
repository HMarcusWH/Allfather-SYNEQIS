"""Portable loopback SDK. Copy this module and syneqis_models.py together.

A client takes disposable synthetic role tokens. Call connect() to check the
pinned proposal before submitting. On uncertain delivery, resubmit the same
proposal unchanged. Read the resulting receipt again for current holds.
"""
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from http.client import HTTPConnection, HTTPException
import json
import re
from typing import Any, Generic, Literal, Mapping, TypedDict, TypeVar, cast, get_args, get_origin, overload

from syneqis_models import (CONTRACT_SHA256, PATTERNS, RESOURCES, ROOT, VERSION,
                            Alias, Digest, Proposal, Resource, Revision, Timestamp)

P = TypeVar("P")
Stage = Literal["RECORDED", "HELD"]


class SDKError(Exception):
    """Base class for local validation, compatibility and exchange failures."""


class Invalid(SDKError):
    """An input or peer reply failed validation."""


class Incompatible(SDKError):
    """No compatible contract has been confirmed."""


class Unavailable(SDKError):
    """The outcome can be unknown. Preserve the exact request for recovery."""


class Rejected(SDKError):
    def __init__(self, status: int, code: str):
        super().__init__(f"Reference request refused (HTTP {status})")
        self.status, self.code = status, code


class View(TypedDict, Generic[P]):
    integration: str
    receipt_sha256: Digest
    record: Proposal[P]
    stage: Stage
    holds: list[str]
    evaluated_at: Timestamp
    details: dict[str, Any]
    journal_sha256: Digest
    effect: Literal["REFERENCE_ONLY"]
    authority_granted: Literal[False]
    partner_assessment: Literal["NOT_ASSESSED"]


@dataclass(frozen=True)
class Receipt(Generic[P]):
    status: int
    data: View[P]

    @property
    def record(self) -> Proposal[P]:
        return self.data["record"]

    @property
    def receipt_sha256(self) -> str:
        return self.data["receipt_sha256"]

    @property
    def journal_sha256(self) -> str:
        return self.data["journal_sha256"]

    @property
    def stage(self) -> Stage:
        return self.data["stage"]

    @property
    def holds(self) -> list[str]:
        return self.data["holds"]


def _require(ok: object) -> None:
    if not ok:
        raise Invalid("Invalid local argument or reference message")


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    except (ValueError, TypeError, RecursionError):
        raise Invalid("Invalid reference JSON") from None


def _digest(value: Any) -> str:
    return sha256(_canonical(value)).hexdigest()


def _decode(raw: bytes) -> dict:
    def unique(pairs):
        obj = dict(pairs)
        _require(len(obj) == len(pairs))
        return obj

    def reject(_):
        raise Invalid("Expected integer JSON")

    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_float=reject,
                            parse_constant=reject)
    except (ValueError, RecursionError):
        raise Invalid("Malformed reference reply") from None
    _require(type(result) is dict)
    return result


def _check(annotation: Any, value: Any) -> None:
    """Validate the exact scalar types emitted by generate_models.py."""
    if annotation is bool:
        _require(type(value) is bool)
    elif get_origin(annotation) is Literal:
        _require(type(value) is str and value in get_args(annotation))
    else:
        base, kind = get_args(annotation)
        _require(type(value) is base)
        if base is int:
            _require(int(kind == "version") <= value <= 2147483647)
        else:
            _require(re.fullmatch(PATTERNS[kind], value))
            if kind == "time":
                try:
                    datetime.fromisoformat(value)
                except ValueError:
                    raise Invalid("Invalid calendar date") from None


def _resource(key: int | Resource[Any]) -> Resource[Any]:
    number = key.number if isinstance(key, Resource) else key
    _require(type(number) is int and number in RESOURCES)
    route = RESOURCES[number]
    _require(type(key) is int or key is route)
    return route


def _validate(route: Resource[Any], entry: Any) -> None:
    _require(type(entry) is dict and entry.keys() == Proposal.__required_keys__)
    _check(Alias, entry["record_id"])
    _check(Revision, entry["version"])
    if entry["version"] == 1:
        _require(entry["previous_sha256"] is None)
    else:
        _check(Digest, entry["previous_sha256"])
    deps = entry["dependencies"]
    _require(type(deps) is dict and deps.keys() == set(route.dependencies))
    for pin in deps.values():
        _check(Digest, pin)
    model = route.model.__annotations__
    payload = entry["payload"]
    _require(type(payload) is dict and payload.keys() == model.keys())
    for field, annotation in model.items():
        _check(annotation, payload[field])


class Client:
    def __init__(self, *, port: int, channel: str, feed_sha256: str, tokens: Mapping[str, str],
                 contract_sha256: str = CONTRACT_SHA256):
        _require(type(port) is int and 1 <= port <= 65535)
        _check(Digest, channel)
        _check(Digest, feed_sha256)
        if contract_sha256 != CONTRACT_SHA256:
            raise Incompatible("Install models matching the selected contract")
        _require(isinstance(tokens, Mapping) and tokens and set(tokens) <= {"intake", "reviewer"})
        for token in tokens.values():
            _check(Digest, token)
        _require(len(set(tokens.values())) == len(tokens))
        self._port, self._channel, self._feed = port, channel, feed_sha256
        self._tokens = dict(tokens)
        self._connected = False

    def _exchange(self, path: str, headers: dict, body: bytes | None, limit: int) -> tuple[int, dict]:
        try:
            with closing(HTTPConnection("127.0.0.1", self._port, timeout=5)) as conn:
                conn.request("GET" if body is None else "POST", ROOT + path, body, headers)
                response = conn.getresponse()
                if response.status == 503:
                    raise Unavailable("Reference service unavailable")
                _require(response.headers.get_content_type() == "application/json")
                _require("Content-Encoding" not in response.headers)
                raw = response.read(limit + 1)
                _require(len(raw) <= limit)
                if "Content-Length" in response.headers:
                    _require(response.headers.get_all("Content-Length") == [str(len(raw))]
                             and "Transfer-Encoding" not in response.headers)
                return response.status, _decode(raw)
        except (OSError, HTTPException):
            raise Unavailable("Loopback exchange interrupted") from None

    def connect(self) -> "Client":
        self._connected = False
        status, contract = self._exchange("/openapi.json", {}, None, 2 << 20)
        if (status != 200 or _digest(contract) != CONTRACT_SHA256
                or contract["info"]["version"] != VERSION):
            raise Incompatible("Reference discovery differs from installed models")
        self._connected = True
        return self

    def _view(self, route: Resource[Any], pin: str, body: bytes | None) -> Receipt[Any]:
        if not self._connected:
            raise Incompatible("Call connect() before requests")
        if route.role not in self._tokens:
            raise Invalid("Missing local role")
        headers = {"Authorization": "Bearer " + self._tokens[route.role],
                   "X-Pilot-Channel": self._channel, "X-Feed-SHA256": self._feed,
                   "Content-Type": "application/json"}
        path = "/" + route.slug + ("/" + pin if body is None else "")
        status, view = self._exchange(path, headers, body, 65536)
        if status in (400, 401, 403, 404, 409, 413, 415, 422):
            _require(view.keys() == {"error"} and isinstance(view["error"], str)
                     and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", view["error"]))
            raise Rejected(status, view["error"])
        _require(status == 200 or (body is not None and status == 201))
        _require(view.keys() == View.__required_keys__ and view["integration"] == route.label)
        _require(view["authority_granted"] is False and view["effect"] == "REFERENCE_ONLY"
                 and view["partner_assessment"] == "NOT_ASSESSED")
        _check(Digest, view["journal_sha256"])
        _check(Timestamp, view["evaluated_at"])
        holds = view["holds"]
        _require(isinstance(view["details"], dict) and type(holds) is list
                 and all(isinstance(reason, str) and reason for reason in holds)
                 and view["stage"] == ("HELD" if holds else "RECORDED"))
        record = view["record"]
        _validate(route, record)
        _require(body is None or _canonical(record) == body)
        _require(pin == view["receipt_sha256"] == self._receipt(route, record))
        return Receipt(status, cast(View[Any], view))

    def _receipt(self, route: Resource[Any], entry: dict) -> str:
        if route.number == 1:
            _require(entry["payload"]["channel"] == self._channel)
        return _digest(["recipient-reference/1", self._channel, route.label, entry])

    @overload
    def submit(self, resource: Resource[P], entry: Proposal[P]) -> Receipt[P]: ...

    @overload
    def submit(self, resource: int, entry: dict) -> Receipt[Any]: ...

    def submit(self, resource: int | Resource[Any], entry: Any) -> Receipt[Any]:
        """A 201 records a new proposal. A 200 returns the current view of an exact replay."""
        route = _resource(resource)
        _validate(route, entry)
        if route.number == 1:
            _require(entry["payload"]["feed_sha256"] == self._feed)
        body = _canonical(entry)
        _require(len(body) <= 16384)
        return self._view(route, self._receipt(route, entry), body)

    @overload
    def read(self, resource: Resource[P], pin: str) -> Receipt[P]: ...

    @overload
    def read(self, resource: int, pin: str) -> Receipt[Any]: ...

    def read(self, resource: int | Resource[Any], pin: str) -> Receipt[Any]:
        """Read a current or historical receipt. Historical evidence can predate the active feed."""
        _check(Digest, pin)
        return self._view(_resource(resource), pin, None)
