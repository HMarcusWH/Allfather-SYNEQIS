#!/usr/bin/env python3
"""Public bootstrap checks; not an authority or product qualification mechanism."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]

def require(ok, why):
    if not ok:
        raise SystemExit(why)

def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])

def load(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))

def check_graph(metadata, members, root):
    packages = metadata["packages"]
    require(set(metadata["workspace_members"]) == {p["id"] for p in packages}, "non-member dependency")
    require(len(packages) == len(members) and {p["name"] for p in packages} == set(members),
            "unexpected workspace packages")
    require(members["syneqis-wire"]["requires"] == [] and
            members["syneqis-verifier"]["requires"] == ["syneqis-wire"],
            "independent verifier may depend only on wire")
    locations = {}
    for name, member in members.items():
        path = PurePosixPath(member["path"])
        require(path.parts and not path.is_absolute() and ".." not in path.parts
                and path.as_posix() == member["path"], "invalid member path: " + name)
        locations[name] = root / path
        require(locations[name].resolve() == locations[name], "symlink in member path: " + name)
    require(len(set(locations.values())) == len(members), "duplicate member path")
    for package in packages:
        name = package["name"]
        require(package["source"] is None and
                Path(package["manifest_path"]) == locations[name] / "Cargo.toml",
                "unexpected package source or path: " + name)
        actual = []
        for dep in package["dependencies"]:
            target = dep["name"]
            require(target in locations and dep["source"] is None and dep.get("path") is not None and
                    Path(dep["path"]) == locations[target], "external or unexpected dependency: " + target)
            actual.append(target)
        require(sorted(actual) == sorted(members[name]["requires"]), "dependency graph changed: " + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--declarations", action="store_true", help="require exact v2.2 declaration bytes")
    parser.add_argument("--workspace", action="store_true", help="require the materialized workspace and frozen local graph")
    args = parser.parse_args()
    plan, pins = load("build/packet-index.json"), load("build/declaration-pins.json")
    packets = plan["packets"]
    order = ["01-baseline", "02-wire-values", "03-wire-records", "04-read-verify", "05-local-producer", "06-export", "07-handoff"]
    edges = [[], [order[0]], [order[1]], [order[2]], [order[2]], [order[4]], [order[3], order[5]]]
    require(plan["schema"] == "syneqis-public-packet-projection/v1", "unknown public index")
    require([p["id"] for p in packets] == order, "unexpected packet list")
    require([p["after"] for p in packets] == edges, "packet dependencies changed")
    require(plan["live_grants"] == 0 and plan["product_qualification"] == "OPEN", "public index cannot issue grants or qualify product")
    for p in packets:
        require(p["writer_role"] != p["reviewer_role"] and not p["live_grant"], "invalid public role/grant")
        require(len(set(p["write_paths"])) == len(p["write_paths"]), "duplicate write path")
        for path in p["write_paths"] + p["read_paths"] + p["protected_paths"] + p.get("additional_read_paths", []):
            v = PurePosixPath(path)
            require(not v.is_absolute() and v.as_posix() == path and ".." not in v.parts, "invalid packet path")
        require(not set(p["write_paths"]) & set(p["protected_paths"]), "writer may not change reviewer inputs")
    require(not set(packets[3]["write_paths"]) & (set(packets[4]["write_paths"]) | set(packets[5]["write_paths"])), "parallel writer conflict")
    require(len({x for p in packets for x in p["acceptance_ids"]}) == 15, "unexpected scoped qualification inventory")
    require(pins["source_zip_sha256"] == plan["v2_2_archive_sha256"] and len(pins["files"]) == 15, "declaration source mismatch")
    paths = [p.decode("utf-8", "strict") for p in git("ls-files", "-z").split(b"\0") if p]
    forbidden_roots = {"inputs", "private", "ledger", "evidence", "reviewer-private", "mirror"}
    forbidden_suffixes = (".zip", ".tar", ".tar.gz", ".7z", ".pdf", ".docx", ".xlsx", ".eml", ".sqlite", ".sqlite3", ".sqlite-wal", ".sqlite-shm", ".sqlite3-wal", ".sqlite3-shm", ".db", ".db-wal", ".db-shm", ".pem", ".key", ".p12", ".pfx")
    for path in paths:
        obj = PurePosixPath(path); name = obj.name.lower()
        require(obj.parts[0] not in forbidden_roots and not name.endswith(forbidden_suffixes) and not (name == ".env" or name.startswith(".env.")), "private/excluded tracked path: " + path)
    exists = (ROOT / "Cargo.toml").is_file()
    if not exists:
        require(not (args.workspace or args.declarations), "workspace missing")
        require(not any(p in paths for p in pins["files"]), "partial bootstrap tree")
        require(not git("log", "--format=%H", "HEAD", "--", "Cargo.toml").strip(), "workspace removed from history")
        print("CONTROL_ONLY: declaration workspace not materialized; no product qualification")
        return
    for path, digest in pins["files"].items():
        f = ROOT / path
        require(f.is_file() and not f.is_symlink() and path in paths, "missing declaration/build path: " + path)
        if args.declarations:
            require(hashlib.sha256(f.read_bytes()).hexdigest() == digest, "declaration bytes differ: " + path)
    if args.workspace or args.declarations:
        require(sys.version_info >= (3, 11), "Python 3.11+ required")
        require((ROOT / "rust-toolchain.toml").read_text() == '[toolchain]\nchannel = "1.85.1"\nprofile = "minimal"\n', "toolchain pin changed")
        compiler = subprocess.check_output(["rustc", "+1.85.1", "-Vv"], cwd=ROOT, text=True)
        require("release: 1.85.1\n" in compiler and "commit-hash: " + pins["rustc_commit"] + "\n" in compiler and "host: " + pins["target"] + "\n" in compiler, "unexpected compiler identity")
        metadata = json.loads(subprocess.check_output(["cargo", "+1.85.1", "metadata", "--format-version", "1", "--frozen"], cwd=ROOT))
        if args.declarations:
            members = {
                "syneqis-" + name: {"path": "crates/" + name, "requires": ["syneqis-" + d for d in deps]}
                for name, deps in pins["dependency_graph"].items()
            }
            profile = "D0 declaration"
        else:
            product = load("build/product-workspace-v1.json")
            require(product["schema"] == "syneqis-product-workspace/v1", "unknown product workspace manifest")
            git("merge-base", "--is-ancestor", product["base_commit"], "HEAD")
            members = product["members"]
            profile = "product v1"
        check_graph(metadata, members, ROOT)
        edge_count = sum(len(member["requires"]) for member in members.values())
        print(compiler.rstrip())
        print(f"{profile}: {len(members)} members, {edge_count} local dependency edges verified")
    print("PUBLIC_CONTROL_PASS; " + ("15 pinned declaration files verified" if args.declarations else "no original-byte claim") + "; product qualification OPEN")

if __name__ == "__main__":
    main()
