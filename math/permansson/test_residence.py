import copy
import hashlib
import json
import os
import stat
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import residence as r


HERE = Path(__file__).resolve().parent
EXAMPLE = HERE / "examples" / "residence.json"
REFERENCE = os.environ.get("SYNEQIS_PERM_REFERENCE")
REFERENCE_SRC_TREE = "9ebbaa4fefeb827add463e7e65dc0e3801dfc375"


def reference_tree(path):
    """Hash every source entry as Git does, including names and executable bits."""
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise ValueError("expected a regular donor source directory")
    entries = []
    for child in path.iterdir():
        mode = child.lstat().st_mode
        name = os.fsencode(child.name)
        if stat.S_ISDIR(mode):
            kind = b"40000"
            object_id = reference_tree(child)
            order = name + b"/"
        elif stat.S_ISREG(mode):
            kind = b"100755" if mode & stat.S_IXUSR else b"100644"
            data = child.read_bytes()
            object_id = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).digest()
            order = name
        else:
            raise ValueError("unexpected donor source entry")
        entries.append((order, kind + b" " + name + b"\0" + object_id))
    data = b"".join(value for _, value in sorted(entries))
    return hashlib.sha1(b"tree " + str(len(data)).encode() + b"\0" + data).digest()


def sample():
    return json.loads(EXAMPLE.read_bytes())


def path_request():
    # The cart first reaches a target bay, departs too soon, then parks in a second target bay.
    route = {"gate": "test", "test": "turn", "turn": "park", "park": "park"}
    worlds = list(route)
    model = {"format": r.MODEL, "states": {"strategic": ["cart"], "world": worlds, "actions": ["roll"]},
             "feasible": [], "alpha": [], "P": [], "U": []}
    for x, dest in route.items():
        state = {"s": "cart", "x": x}
        model["feasible"].append({**state, "actions": ["roll"]})
        model["alpha"].append({**state, "weights": {"roll": "1"}})
        move = {**state, "a": "roll"}
        model["P"].append({**move, "weights": {y: str(int(y == dest)) for y in worlds}})
        model["U"].extend({**move, "xp": y, "weights": {"cart": "1"}} for y in worlds)
    return {"format": r.REQUEST, "model": model, "target": [
        {"strategic": "cart", "world": y} for y in ("test", "park")], "danger": [],
        "mode": "retryable", "deadline": 3, "deadline_semantics": "entry_by", "dwell_transitions": 1,
        "initial_law": [{"state": ["cart", x], "mass": str(int(x == "gate"))} for x in worlds]}


def avoid(raw, world):
    return {**raw, "mode": "avoid", "deadline_semantics": "completion_by", "deadline": 4,
            "danger": [{"strategic": "cart", "world": world}]}


class ResidenceTest(unittest.TestCase):
    def test_physical_factorization_and_state_dependent_control(self):
        raw = sample()
        cert = r.solve(raw)
        self.assertEqual(cert[r.TOTAL], "1/2")  # P(window|sample) × U(ready|window,sample)
        self.assertEqual(cert[r.CHOICES][0][0][0], "sample")
        self.assertEqual(raw["model"]["alpha"][0]["weights"]["sample"], "0")
        self.assertEqual(cert[r.TIES][0][3][0], ["wait"])  # only feasible control here
        self.assertEqual(r.check(raw, cert)["status"], "PASS")

    def test_checker_visits_each_successor_once_per_nonterminal_monitor_and_time(self):
        from unittest.mock import patch
        for request in (sample(), path_request(), avoid(path_request(), "turn")):
            witness = r.solve(request)
            p = r.parse(request)
            with patch.object(r.Problem, "advance", autospec=True, side_effect=r.Problem.advance) as move:
                self.assertEqual(r.check(request, witness)["status"], "PASS")
                self.assertEqual(move.call_count, len(p.states) * (1 + p.horizon * (len(p.statuses) - 2)))

    def test_path_semantics_and_inclusive_endpoints(self):
        raw = path_request()
        cases = [
            (raw, "1"), ({**raw, "mode": "first_entry"}, "0"),
            ({**raw, "deadline_semantics": "completion_by"}, "0"),
            (avoid(raw, "park"), "0"), (avoid(raw, "turn"), "0"),
            ({**raw, "deadline": 0, "target": [{"strategic": "cart", "world": "gate"}],
              "dwell_transitions": 0}, "1"),
            ({**raw, "deadline": 1, "deadline_semantics": "completion_by", "dwell_transitions": 0,
              "target": [{"strategic": "cart", "world": "test"}]}, "1"),
            ({**raw, "deadline": 0, "dwell_transitions": 0}, "0"),
        ]
        for req, expected in cases:
            with self.subTest(mode=req["mode"], due=req["deadline"], dwell=req["dwell_transitions"]):
                cert = r.solve(req)
                self.assertEqual(cert[r.TOTAL], expected)
                self.assertEqual(r.check(req, cert)["receipt_sha256"], hashlib.sha256(r.canonical(cert)).hexdigest())
        after = avoid(raw, "park")
        after["dwell_transitions"] = 0
        self.assertEqual(r.solve(after)[r.TOTAL], "1")   # later danger cannot undo an earlier success

    def test_all_ties_are_reported_and_any_optimizer_may_be_selected(self):
        raw = sample()
        for name in ("P", "U"):
            for row in raw["model"][name]:
                if row["a"] == "sample":
                    copy_from = next(other for other in raw["model"][name]
                                     if other["a"] == "wait" and all(row.get(k) == other.get(k) for k in ("s", "x", "xp")))
                    row["weights"] = copy_from["weights"].copy()
        cert = r.solve(raw)
        self.assertEqual(cert[r.TOTAL], "1/6")
        self.assertEqual(cert[r.TIES][0][0][0], ["wait", "sample"])
        cert[r.CHOICES][0][0][0] = "sample"
        self.assertEqual(r.check(raw, cert)["status"], "PASS")
        cert[r.TIES][0][0][0] = ["sample"]
        with self.assertRaises(r.Rejected):
            r.check(raw, cert)

    def test_model_normalization_and_problem_identity(self):
        raw = sample()
        equivalent = copy.deepcopy(raw)
        for name in ("feasible", "alpha", "P", "U"):
            equivalent["model"][name].reverse()
        equivalent["model"]["P"][0]["weights"]["dark"] = "2/4"
        self.assertEqual(r.solve(raw), r.solve(equivalent))
        equivalent["initial_law"][0]["mass"] = "2/2"
        self.assertNotEqual(r.solve(raw)["problem_semantic_identity"], r.solve(equivalent)["problem_semantic_identity"])

    def test_invalid_inputs_and_bounds(self):
        raw = sample()
        variants = [{**raw, "deadline": False}, {**raw, "dwell_transitions": 5}, {**raw, "deadline": 9},
                    {**raw, "mode": "avoid"}, {**raw, "deadline_semantics": "completion_by", "dwell_transitions": 2},
                    {**raw, "initial_law": list(reversed(raw["initial_law"]))}, {**raw, "target": raw["target"] * 2}]
        for transform in (
            lambda m: m["P"].pop(), lambda m: m["U"].append(m["U"][0]), lambda m: m["alpha"][0]["weights"].update(wait="0"),
            lambda m: m["alpha"][-1]["weights"].update(wait="0", sample="1"),
            lambda m: m["U"][0]["weights"].update(ready="1/0"),
            lambda m: m["P"][0]["weights"].update(window=f"1/{2**256}"),
        ):
            case = copy.deepcopy(raw)
            transform(case["model"])
            variants.append(case)
        for case in variants:
            with self.assertRaises(r.Rejected):
                r.solve(case)

    def test_checker_rejects_changed_basis_boundaries_and_policy(self):
        raw = sample()
        receipt = r.solve(raw)
        mutations = [
            lambda d: d.update(deadline=True), lambda d: d.update(scientific_claims_verified=0),
            lambda d: d.update(lean_status="PROVED"), lambda d: d["target_indices"].clear(),
            lambda d: d[r.VALUES][-1][-1].__setitem__(-1, "0"),
            lambda d: d[r.VALUES][0][0].__setitem__(0, "1"),
            lambda d: d[r.VALUES][0][0].__setitem__(0, "2/4"),
            lambda d: d[r.CHOICES][0][0].__setitem__(0, "wait"),
            lambda d: d[r.BY_START].pop(), lambda d: d.update(optimal_success_probability="0"),
            lambda d: d[r.TIES].pop(), lambda d: d.update(extra={}),
        ]
        for mutate in mutations:
            witness = copy.deepcopy(receipt)
            mutate(witness)
            with self.assertRaises(r.Rejected):
                r.check(raw, witness)
        altered = copy.deepcopy(raw)
        altered["model"]["alpha"][0]["weights"] = {"wait": "0", "sample": "1"}
        with self.assertRaises(r.Rejected):
            r.check(altered, receipt)

    def test_cli_round_trip_and_duplicate_key(self):
        cli = [sys.executable, "-B", str(HERE / "residence.py")]
        with tempfile.TemporaryDirectory() as d:
            receipt = Path(d) / "receipt.json"
            receipt.write_bytes(subprocess.check_output([*cli, "solve", str(EXAMPLE)]))
            result = subprocess.check_output([*cli, "check", str(EXAMPLE), str(receipt)])
            self.assertEqual(json.loads(result)["status"], "PASS")
            receipt.write_bytes(b'{"format": 0, "format": 1}')
            refused = subprocess.run([*cli, "check", str(EXAMPLE), str(receipt)], capture_output=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertFalse(refused.stdout)
            self.assertIn(b"duplicate JSON key", refused.stderr)

    @unittest.skipUnless(REFERENCE, "requires an owner-supplied pinned application-successor checkout")
    def test_pinned_solver_and_checker(self):
        root = Path(REFERENCE) / "src"
        self.assertEqual(reference_tree(root).hex(), REFERENCE_SRC_TREE,
                         "expected the clean pinned application-successor/src tree")
        sys.path.insert(0, str(root))
        self.addCleanup(sys.path.remove, str(root))
        from permansson_app.engines.residence import solve_residence
        from permansson_app.receipts.residence import check_residence
        from permansson_app.errors import AppError
        frozen = json.loads((root / "permansson_app/data/examples/residence.v1.json").read_bytes())
        cases = [frozen, sample(), path_request(), avoid(path_request(), "park")]
        for mode in ("retryable", "first_entry"):
            for semantics in ("entry_by", "completion_by"):
                for dwell in (0, 1, 2):
                    cases.append({**frozen, "mode": mode, "deadline_semantics": semantics, "dwell_transitions": dwell})
        for req in cases:
            native, donor = r.solve(req), solve_residence(req)
            self.assertEqual(native, donor)
            self.assertEqual(r.check(req, donor), check_residence(req, native))
        for bad in ({**frozen, "deadline": True}, {**frozen, "mode": "avoid"},
                    {**frozen, "target": []}, {**frozen, "initial_law": []}):
            with self.assertRaises(AppError):
                solve_residence(bad)
            with self.assertRaises(r.Rejected):
                r.solve(bad)
        forged = r.solve(frozen)
        forged[r.VALUES][-1][0][-1] = "0"
        with self.assertRaises(AppError):
            check_residence(frozen, forged)
        with self.assertRaises(r.Rejected):
            r.check(frozen, forged)


if __name__ == "__main__":
    unittest.main()
