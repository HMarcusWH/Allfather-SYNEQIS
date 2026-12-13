"""Independent selection of bounded synthetic Track A expectations."""
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re

PILOT = "cdba36a0ce7db24eb76167081093da6a813d0b924270bb03f2ee4eb12bfedc88"
LABEL = re.compile(r"[a-z][a-z0-9-]{0,47}")
HASH = re.compile(r"[a-f0-9]{64}")
ALL_EVENTS = ["REQUEST", "CHECKPOINT", "DISPATCH_CLAIM", "ATTEMPT_RESERVATION",
              "MOCK_OBSERVATION", "OUTCOME"]
REFUSAL = ["REQUEST", "CHECKPOINT", "OUTCOME"]


def require(ok):
    if not ok:
        raise ValueError("PROFILE")


def digest(value):
    data = json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("ascii")
    return hashlib.sha256(data).hexdigest()


def _read(path):
    def unique(pairs):
        require(len(dict(pairs)) == len(pairs))
        return dict(pairs)
    with path.open("rb") as file:
        data = file.read(32769)
    require(len(data) <= 32768)
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def timestamp(value):
    require(isinstance(value, str) and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", value))
    datetime.fromisoformat(value)
    return value


def load(path=None, pin=None, issuer=None):
    """Neither a packet nor its adjacent anchors select the approved profile."""
    pilot = _read(Path(__file__).with_name("profile.json"))
    require(digest(pilot) == PILOT)
    if path is None:
        require(issuer is None and pin in (None, PILOT))
        return pilot
    profile = _read(path)
    require(digest(profile) == pin and profile["schema"] == "track-a/expectations/2")
    selection = profile["selection"]
    require(set(selection) == {"issuer", "version", "subjects", "events", "evidence_expires_at",
                               "submitter", "reviewers", "authorities"})
    require(selection["issuer"] == issuer and type(selection["version"]) is int
            and 1 <= selection["version"] <= 2147483647)
    # Keep the native fixture, scope, policy and supported predicates exact.
    # Approved revisions may add obligations, never drop a required witness.
    fixed = {k: v for k, v in profile.items() if k != "selection"}
    for key in ("schema", "owner", "source_reviewer", "controls"):
        fixed[key] = pilot[key]
    require(digest(fixed) == PILOT and set(profile["controls"]) == set(pilot["controls"]))
    for code, rule in profile["controls"].items():
        original = pilot["controls"][code]
        roles = rule["requires"]
        require(isinstance(roles, list) and len(roles) == len(set(roles))
                and set(original["requires"]) <= set(roles) <= {
                    "owner", "grant", "lifecycle", "ledger", "observer", "review"}
                and dict(rule, requires=original["requires"]) == original)
    reviewers = selection["reviewers"]
    require(isinstance(reviewers, list) and 1 <= len(reviewers) <= 16)
    actors = [issuer, profile["owner"], profile["source_reviewer"], selection["submitter"], *reviewers]
    require(all(LABEL.fullmatch(a) for a in actors) and len(set(actors)) == len(actors)
            and not set(actors) & {profile["service"], profile["reviewer"], "local-reliance-owner"})
    timestamp(selection["evidence_expires_at"])
    events = selection["events"]
    require(events == {name: ALL_EVENTS if case["calls"] else REFUSAL
                       for name, case in pilot["cases"].items()})
    subjects = selection["subjects"]
    require(isinstance(subjects, dict) and 1 <= len(subjects) <= 128)
    required = set()
    for label, spec in subjects.items():
        require(LABEL.fullmatch(label) and set(spec) == {"execution", "scenario"}
                and spec["scenario"] in events and subjects[spec["execution"]] == spec)
        required.add(pilot["cases"][spec["scenario"]]["workspace"])
    authorities = selection["authorities"]
    require(isinstance(authorities, dict) and set(authorities) == required
            and all(HASH.fullmatch(pin) for pin in authorities.values()))
    return profile


def execution(profile, label, scenario):
    if "selection" not in profile:
        return label
    spec = profile["selection"]["subjects"].get(label)
    require(spec is not None and spec["scenario"] == scenario)
    return spec["execution"]
