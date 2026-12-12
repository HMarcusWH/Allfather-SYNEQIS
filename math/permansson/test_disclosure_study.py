"""Compare exact path probabilities with FFBBP finite observation classes."""

import unittest

from disclosure_study import compare, histories
from test_residence import sample, path_request, avoid


class DisclosureStudy(unittest.TestCase):
    def test_partial_full_and_missing_observations(self):
        request = sample()
        p, paths = histories(request, ["sample"])
        self.assertEqual(len(paths), 3)
        visible = {state: state[1] for state in p.states}
        full = {state: "-".join(state) for state in p.states}
        window, dark = ("dark", "window"), ("dark", "dark")
        partial = compare(request, ["sample"], visible, [window])
        self.assertEqual(partial, {"status": "AMBIGUOUS", "probability": "3/4", "answer": None, "compatible": 2})
        self.assertEqual(compare(request, ["sample"], visible, [window, window]), partial)
        self.assertEqual(compare(request, ["sample"], visible, [dark])["answer"], "failure")
        self.assertEqual(compare(request, ["sample"], full, [("idle-dark", "ready-window")])["answer"], "success")
        self.assertEqual(compare(request, ["sample"], visible, [])["status"], "UNOBSERVED")
        self.assertEqual(compare(request, ["sample"], visible, [dark, window])["status"], "INCONSISTENT")
        self.assertEqual(compare(request, ["sample"], visible, [("window", "window")])["status"], "INCONSISTENT")
        with self.assertRaisesRegex(ValueError, "One observation"):
            compare(request, ["sample"], {}, [window])

    def test_policy_must_work_in_every_reachable_state(self):
        with self.assertRaisesRegex(ValueError, "unavailable"):
            histories({**sample(), "deadline": 2}, ["sample", "sample"])
        with self.assertRaisesRegex(ValueError, "bound exceeded"):
            histories({**sample(), "deadline": 8}, ["wait"] * 8)

    def test_same_visible_path_different_monitor_questions(self):
        request = path_request()
        for case, answer in ((request, "success"), ({**request, "mode": "first_entry"}, "failure"),
                             (avoid(request, "turn"), "failure")):
            p, _ = histories(case, ["roll"] * 4)
            redacted = {state: "hidden" for state in p.states}
            result = compare(case, ["roll"] * 4, redacted, [("hidden",) * 5])
            self.assertEqual(result["answer"], answer)


class ComparisonMatrix(unittest.TestCase):
    def test_reference_equivalence(self):
        from compare_finite import calls
        rows = list(calls())
        self.assertEqual(len(rows), 12)
        for label, (direct, candidate) in rows:
            with self.subTest(case=label):
                self.assertEqual(direct(), candidate())
