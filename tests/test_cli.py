"""CLI tests exercising each subcommand end-to-end."""

import json
import subprocess
import sys
import unittest


def run(*args):
    return subprocess.run(
        [sys.executable, "-m", "proofcheck", *args],
        capture_output=True, text=True, encoding="utf-8",
    )


class CliTests(unittest.TestCase):
    def test_verify_valid(self):
        proc = run("verify", "examples/valid_necessary.json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["valid"])
        self.assertEqual(out["classification"], "necessary")

    def test_verify_invalid_nonzero(self):
        proc = run("verify", "examples/invalid_mixed.json")
        self.assertEqual(proc.returncode, 1)
        out = json.loads(proc.stdout)
        self.assertFalse(out["valid"])
        self.assertEqual(out["witness"]["kind"], "cross_binding")

    def test_enumerate_all_pass(self):
        proc = run("enumerate")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["failed"], 0)

    def test_bench_runs(self):
        proc = run("bench", "--branches", "4", "--depth", "3")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["graph"]["bindings"], 1)

    def test_compact(self):
        proc = run("compact", "fixture.json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["valid"])

    def test_cert(self):
        proc = run("cert", "examples/valid_necessary.json",
                   "--claim", "tenant", "--record", "r2")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["independentVerification"]["ok"])


if __name__ == "__main__":
    unittest.main()
