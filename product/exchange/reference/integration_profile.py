"""Pinned, declarative mappings for a single synthetic recipient and feed header."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from types import MappingProxyType

from reference_wire import check, decode, fields, require


MAX_BYTES = 16384
HEADER = ("workspace", "recipient", "channel", "audience", "purpose", "view", "edition", "version")
ALIASES = ("scope", "reviewer", "intake", "auditor", "audience", "disclosure_audience", "framework")
MAPPINGS = ("requirement", "certification_control", "certification_requirement")


@dataclass(frozen=True)
class Profile:
    raw: bytes
    pin: str
    version: int
    mapping: MappingProxyType

    def extends(self, previous):
        """A migration may add review targets or enable more known controls."""
        new, old = self.mapping, previous.mapping
        return (self.version == previous.version + 1
                and all(new[k] == v for k, v in old.items() if k not in ("version", "review_targets", "controls"))
                and set(old["review_targets"]) <= set(new["review_targets"])
                and all(new["controls"].get(k) == v for k, v in old["controls"].items()))

    def validate(self, number, payload):
        """Apply configurable restrictions after the common wire type checks."""
        cfg, p = self.mapping, payload
        version = cfg["feed"]["version"]
        for key in ("scope", "source_scope", "expected_scope", "requested_scope", "reviewed_scope"):
            if key in p:
                require(p[key] == cfg["scope"])
        for key in ("reviewer", "evaluator"):
            if key in p:
                require(p[key] == cfg["reviewer"])
        if "audience" in p:
            audience = cfg["disclosure_audience" if number in (33, 36) else "audience"]
            require(p["audience"] == audience and p.get("allowed_audience", audience) == audience)
        if number == 13:
            require(p["recipient"] == cfg["auditor"])
        if number == 37:
            require(p["purpose"] == cfg["feed"]["purpose"])
            require(p["identity"] == cfg["intake"] if p["role"] == "intake"
                    else p["identity"] in cfg["review_targets"])
        if number in (2, 5, 10, 12):
            require(p["version"] == version)
        if "control_version" in p:
            require(p["control_version"] == version)
        controls = cfg["controls"]
        if number == 32:
            require(p["scope_sha256"] == cfg["scope_sha256"] and p["requirement_edition"] == version)
            require(any((p["control"], p["requirement"]) ==
                        (c["certification_control"], c["certification_requirement"]) for c in controls.values()))
        elif "control" in p:
            require(p["control"] in controls)
            if number == 11:
                require(p["requirement"] == controls[p["control"]]["requirement"]
                        and p["mapped_version"] == version and p["framework"] == cfg["framework"]
                        and p["crosswalk_sha256"] == cfg["crosswalk_sha256"])


def parse_profile(raw, expected_sha256, feed):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES and sha256(raw).hexdigest() == expected_sha256)
    cfg = decode(raw)
    fields(cfg, (*ALIASES, "schema", "version", "feed", "scope_sha256", "review_targets",
                 "crosswalk_sha256", "controls"))
    require(cfg["schema"] == "recipient-reference/profile/1")
    check("version", cfg["version"])
    fields(cfg["feed"], HEADER)
    check("version", cfg["feed"]["version"])
    require(cfg["feed"] == {k: feed.header[k] for k in HEADER})
    for name in ALIASES:
        check("alias", cfg[name])
    for name in ("scope_sha256", "crosswalk_sha256"):
        check("sha256", cfg[name])
    targets = cfg["review_targets"]
    require(type(targets) is list and len(targets) <= 64)
    for target in targets:
        check("alias", target)
    require(len({cfg["intake"], cfg["reviewer"], cfg["auditor"], *targets}) == len(targets) + 3)
    controls = cfg["controls"]
    require(type(controls) is dict and controls and controls.keys() <= feed.header["tests"].keys())
    for code, binding in controls.items():
        fields(binding, (*MAPPINGS, "predicate", "required_witnesses"))
        # The recipient may restrict the supported set. Never reinterpret
        # evidence under a different predicate or a weaker witness list.
        require(binding["predicate"] == feed.header["tests"][code]
                and binding["required_witnesses"] == feed.header["required_witnesses"][code])
        for name in MAPPINGS:
            check("alias", binding[name])
        binding["required_witnesses"] = tuple(binding["required_witnesses"])
        controls[code] = MappingProxyType(binding)
    for name in MAPPINGS:
        require(len({b[name] for b in controls.values()}) == len(controls))
    cfg.update(controls=MappingProxyType(controls), feed=MappingProxyType(cfg["feed"]),
               review_targets=tuple(targets))
    return Profile(raw, expected_sha256, cfg["version"], MappingProxyType(cfg))


def load_profile(path, expected_sha256, feed):
    with Path(path).open("rb") as stream:
        return parse_profile(stream.read(MAX_BYTES + 1), expected_sha256, feed)
