#!/usr/bin/env python3
"""Run the public Python suites in isolated processes against an exact installation."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
# unittest discovery runs in separate interpreters because modules such as
# test_comparison have the same basename and local import paths differ.
GROUPS = (
    "tests", "analysis/artificial-life", "analysis/forecasting", "analysis/strategic-core",
    "formal/rfsa", "math/encabulator", "math/ffbbp", "math/permansson",
    "modules/assurance/replay", "modules/evolution", "modules/intelligence/feedback",
    "ops/product", "release/full-product", "research/experiments",
)
# These scripts take special arguments or run against staged resources in
# tools/check_installed_research.py. The optional gates emit their own result.
INSTALLED = {
    "analysis/entity-operating-model/test_eom.py": "installed",
    "analysis/epistemic-compiler/test_claims.py": "wire-schemas",
    "analysis/mcm-hmwh/test_diagnostic.py": "wire-schemas",
    "apps/workbench/test_approval.py": "installed",
    "apps/workbench/test_browser.py": "chromium",
    "apps/workbench/test_governance.py": "installed",
    "apps/workbench/test_workbench.py": "installed",
    "modules/intelligence/distribution/test_distribution.py": "installed",
    "ops/product/test_authority_recovery.py": "installed",
    "research/opica/test_comparison.py": "wire-schemas",
}
REFERENCES = ("SYNEQIS_FFBBP_CHECKOUT", "SYNEQIS_PERM_REFERENCE",
              "SYNEQIS_RE2_ADD_REFERENCE", "SYNEQIS_RE2_REFERENCE")


def inventory(paths):
    tests = {str(p) for p in paths if p.match("test_*.py")}
    routes = dict(INSTALLED)
    groups = set()
    for path in sorted(tests - routes.keys()):
        parent = str(Path(path).parent)
        if parent not in GROUPS:
            raise ValueError(f"No public test route for {path}")
        routes[path] = "unittest"
        groups.add(parent)
    if missing := sorted(routes.keys() - tests):
        raise ValueError(f"Missing installed tests: {missing}")
    if missing := sorted(set(GROUPS) - groups):
        raise ValueError(f"Empty public test groups: {missing}")
    return routes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", type=Path, required=True, help="fully exercised installation for this commit")
    parser.add_argument("--require-references", action="store_true", help="private run with all four comparison inputs")
    args = parser.parse_args()
    install = args.install.resolve(strict=True)
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if json.loads((install / "install-manifest.json").read_bytes())["commit"] != revision:
        parser.error("Use an installation of the checkout revision")
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
    routes = inventory(Path(f.decode()) for f in tracked.split(b"\0") if f)
    for path, route in sorted(routes.items()):
        if not (ROOT / path).is_file():
            parser.error(f"Missing routed test {path}")
        print(route, path, flush=True)
    env = dict(os.environ, SYNEQIS_BIN_DIR=str(install / "bin"), SYNEQIS_INSTALL=str(install))
    if args.require_references:
        if env.get("GITHUB_ACTIONS"):
            parser.error("External comparison inputs are outside public CI")
        if missing := [key for key in REFERENCES if not env.get(key)]:
            parser.error(f"Missing reference inputs: {missing}")
    else:
        for key in REFERENCES:
            env.pop(key, None)
    for group in GROUPS:
        print("RUN", group, flush=True)
        subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-v",
                        "-s", group, "-p", "test_*.py"], cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    main()
