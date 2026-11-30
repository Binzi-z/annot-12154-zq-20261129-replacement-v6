"""Tests for the rich-world loader and the compact skeleton expansion."""

import json
import unittest
from pathlib import Path

from proofcheck.loader import expand_compact, load_world, load_world_file


EXAMPLES = Path("examples")


class LoaderTests(unittest.TestCase):
    def test_compact_expansion_shape(self):
        data = json.loads(Path("fixture.json").read_text(encoding="utf-8"))
        world = expand_compact(data)
        self.assertEqual(len(world.records), 3)
        self.assertEqual(len(world.edges), 3)
        self.assertEqual(len(world.disclosures), 1)
        # every record carries all three claims
        for rec in world.records.values():
            self.assertEqual(set(rec.claims), set(data["claims"]))

    def test_rich_world_hidden_gets_tag(self):
        world = load_world_file(EXAMPLES / "valid_necessary.json")
        r0 = world.records["r0"]
        self.assertTrue(r0.claims["purpose"].tag)
        self.assertFalse(r0.claims["purpose"].disclosed)

    def test_shared_hidden_tag_matches_across_subjects(self):
        world = load_world_file(EXAMPLES / "invalid_shared_commitment.json")
        tag_a = world.records["r1"].claims["device"].tag
        tag_b = world.records["rx"].claims["device"].tag
        self.assertEqual(tag_a, tag_b)

    def test_bind_subject_hidden_tag_differs(self):
        data = {
            "trustedEpochs": [1],
            "records": [
                {"id": "a", "epoch": 1, "subject": "DEV-A",
                 "claims": {"device": {"sourceEpoch": 1, "hidden": "o"}}},
                {"id": "b", "epoch": 1, "subject": "DEV-B",
                 "claims": {"device": {"sourceEpoch": 1, "hidden": "o"}}},
            ],
            "bindings": [], "edges": [], "disclosures": [],
        }
        world = load_world(data)
        self.assertNotEqual(
            world.records["a"].claims["device"].tag,
            world.records["b"].claims["device"].tag,
        )

    def test_seal_signs_everything(self):
        world = load_world_file(EXAMPLES / "valid_necessary.json")
        for rec in world.records.values():
            self.assertTrue(rec.signature)
        for edge in world.edges:
            self.assertTrue(edge.signature)
        for binding in world.bindings.values():
            self.assertTrue(binding.signature)


if __name__ == "__main__":
    unittest.main()
