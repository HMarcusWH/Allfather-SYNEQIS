"""Read scoped claims only after the installed native R00 comparison accepts them."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess


IDENTIFIER = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}\Z")
SHA256 = re.compile(r"[a-f0-9]{64}\Z")
OBJECT_LIMIT = 1_048_576
CLAIM_SCHEMA = "syneqis-analytical-claim/v1"


def identifier(value):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise ValueError("Invalid analytical identifier")
    return value


def digest(value):
    if not isinstance(value, str) or not SHA256.fullmatch(value):
        raise ValueError("Invalid SHA-256")
    return value


def closed(value, names):
    if not isinstance(value, dict) or set(value) != set(names):
        raise ValueError("Unexpected analytical fields")
    return value


def unique_object(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return value


def parse(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)


def read(path, expected=None):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > OBJECT_LIMIT:
            raise ValueError("Invalid analytical object")
        raw = file.read(OBJECT_LIMIT + 1)
    if len(raw) != info.st_size:
        raise ValueError("Analytical object changed")
    if expected is not None and hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("Analytical object does not match the R00 receipt")
    return parse(raw)


def scope(value):
    return {name: identifier(item) for name, item in closed(value, ("domain", "context")).items()}


def raw_digest(value):
    value = closed(value, ("algorithm", "profile", "hex"))
    if (value["algorithm"], value["profile"]) != ("sha256", "sha256-raw-v1"):
        raise ValueError("Unexpected R00 digest profile")
    return digest(value["hex"])


class RejectedClaim(ValueError):
    """The trusted native comparison did not support an analytical claim."""


def load_claim(checker, bundle, catalogue_pin, report_pin):
    bundle = Path(bundle)
    catalogue_pin, report_pin = digest(catalogue_pin), digest(report_pin)
    result = subprocess.run([checker, bundle, catalogue_pin, report_pin], capture_output=True, timeout=15)
    if result.returncode or result.stderr:
        raise RejectedClaim("R00_REJECTED")
    comparison = closed(parse(result.stdout), ("status", "catalogue_wire", "report_raw", "request_wire",
                                               "result_wire", "residuals_wire"))
    if comparison["status"] != "CHECKED_SCOPED" or comparison["residuals_wire"] != []:
        raise RejectedClaim("R00_NOT_CHECKED_SCOPED")
    if (comparison["catalogue_wire"], comparison["report_raw"]) != (catalogue_pin, report_pin):
        raise ValueError("R00 comparison returned different commitments")
    report = read(bundle / "report.json", report_pin)
    if report["output"] is None:
        raise RejectedClaim("R00_CLAIM_OUTPUT_MISSING")
    output_pin = raw_digest(report["output"])
    claim = closed(read(bundle / "payloads" / output_pin, output_pin), ("schema", "claim_id", "scope", "statement"))
    statement = claim["statement"]
    if (claim["schema"] != CLAIM_SCHEMA or not isinstance(statement, str) or not 1 <= len(statement) <= 240
            or statement.strip() != statement or not all(char.isprintable() for char in statement)):
        raise ValueError("Invalid R00 analytical claim")
    return {
        "claim_id": identifier(claim["claim_id"]), "scope": scope(claim["scope"]), "statement": statement,
        "observation_raw": raw_digest(report["observation"]), "output_raw": output_pin,
        "catalogue_wire": catalogue_pin, "report_raw": report_pin,
        "request_wire": digest(comparison["request_wire"]), "result_wire": digest(comparison["result_wire"]),
        "checker_source_raw": raw_digest(report["checker_source"]),
    }


def checker_argument(parser, script):
    parser.add_argument("--checker", type=Path, default=script.resolve().with_name("syneqis-research-check"),
                        help="trusted native R00 executable, defaults to the installed sibling")
