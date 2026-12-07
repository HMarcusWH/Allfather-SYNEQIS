"""Controls for the versioned product Cargo graph."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("bootstrap", ROOT / "tools/check_public_bootstrap.py")
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)


class WorkspaceGraphTest(unittest.TestCase):
    def setUp(self):
        self.members = {
            "syneqis-verifier": {"path": "crates/verifier", "requires": ["syneqis-wire"]},
            "syneqis-wire": {"path": "crates/wire", "requires": []},
        }
        self.packages = [
            {"name": name, "source": None, "id": name,
             "manifest_path": str(ROOT / member["path"] / "Cargo.toml"),
             "dependencies": [{"name": dep, "source": None, "path": str(ROOT / self.members[dep]["path"])}
                              for dep in member["requires"]]}
            for name, member in self.members.items()
        ]

    def check(self, packages):
        bootstrap.check_graph({"packages": packages, "workspace_members": list(self.members)}, self.members, ROOT)

    def test_local_verifier_and_wire(self):
        self.check(self.packages)

    def test_source_path_and_edge_substitution(self):
        for patch in ({"source": "registry"}, {"path": str(ROOT.parent / "external")}, {"name": "other"}):
            with self.subTest(patch=patch), self.assertRaises(SystemExit):
                packages = deepcopy(self.packages)
                packages[0]["dependencies"][0].update(patch)
                self.check(packages)
        self.packages[0]["dependencies"] = []
        with self.assertRaises(SystemExit):
            self.check(self.packages)

    def test_verifier_boundary_is_enforced_even_if_manifest_changes(self):
        self.members["syneqis-wire"]["requires"].append("syneqis-verifier")
        with self.assertRaisesRegex(SystemExit, "independent verifier"):
            self.check(self.packages)

    def test_relocated_or_unlisted_member(self):
        with self.assertRaises(SystemExit):
            self.check(self.packages[:-1])
        self.packages[0]["manifest_path"] = str(ROOT / "unexpected/Cargo.toml")
        with self.assertRaises(SystemExit):
            self.check(self.packages)


if __name__ == "__main__":
    unittest.main()
