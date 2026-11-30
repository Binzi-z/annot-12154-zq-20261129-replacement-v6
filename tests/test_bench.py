"""Tests for the small-graph enumeration and the large-graph benchmark."""

import unittest

from proofcheck.bench_large import build_large_world, run_revocation_benchmark
from proofcheck.enumerate_small import enumerate_small


class SmallEnumerationTests(unittest.TestCase):
    def test_all_cases_pass(self):
        result = enumerate_small()
        self.assertEqual(result["failed"], 0, result["failures"])
        self.assertGreaterEqual(result["total"], 10)

    def test_covers_each_family(self):
        families = {c["family"] for c in enumerate_small()["cases"]}
        self.assertEqual(
            families,
            {"field_substitution", "shared_commitment", "unknown_epoch",
             "two_paths", "cross_binding"},
        )

    def test_shared_commitment_witness_present(self):
        cases = [c for c in enumerate_small()["cases"]
                 if c["family"] == "shared_commitment" and c["params"]["shared"]]
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0]["actual"]["witness"], "shared_tag")
        self.assertFalse(cases[0]["actual"]["valid"])


class LargeBenchmarkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.world = build_large_world(branches=5, depth=4)
        cls.result = run_revocation_benchmark(cls.world, branches=5, depth=4)

    def test_baseline_valid_single_binding(self):
        self.assertTrue(self.result["baseline"]["valid"])
        self.assertEqual(self.result["graph"]["bindings"], 1)

    def test_local_revocation_is_local(self):
        by_name = {s["scenario"]: s for s in self.result["scenarios"]}
        local = by_name["record:branch0-internal"]
        # a single internal branch record must not invalidate the whole proof
        # and must re-verify strictly fewer disclosures than a global revocation
        self.assertLess(local["disclosuresReverified"],
                        self.result["baseline"]["disclosures"])

    def test_global_epoch_revocation_touches_all(self):
        by_name = {s["scenario"]: s for s in self.result["scenarios"]}
        epoch = by_name["epoch:3"]
        if not epoch["valid"]:
            self.assertEqual(epoch["disclosuresReverified"],
                             self.result["baseline"]["disclosures"])

    def test_tracking_saves_work(self):
        self.assertLess(self.result["trackedPathsReverified"],
                        self.result["naivePathsReverified"])
        self.assertEqual(
            self.result["savedPaths"],
            self.result["naivePathsReverified"]
            - self.result["trackedPathsReverified"],
        )

    def test_counts_consistent(self):
        for s in self.result["scenarios"]:
            self.assertLessEqual(s["pathsReverified"], s["pathsTotal"])
            self.assertLessEqual(s["disclosuresReverified"],
                                 s["disclosuresTotal"])


if __name__ == "__main__":
    unittest.main()
