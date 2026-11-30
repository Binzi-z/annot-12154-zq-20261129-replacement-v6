"""Verifier semantics tests: binding, paths, ambiguity, mixing witnesses."""

import unittest
from pathlib import Path

from proofcheck.loader import load_world_file, load_world
from proofcheck.verifier import verify_world


EXAMPLES = Path("examples")


class ExampleVerdicts(unittest.TestCase):
    def _v(self, name):
        return verify_world(load_world_file(EXAMPLES / name))

    def test_necessary_valid(self):
        v = self._v("valid_necessary.json")
        self.assertTrue(v.valid)
        self.assertEqual(v.classification, "necessary")
        self.assertIsNotNone(v.common_binding)
        self.assertIsNone(v.witness)

    def test_ambiguous_valid_single_binding(self):
        v = self._v("valid_ambiguous.json")
        self.assertTrue(v.valid)
        self.assertEqual(v.classification, "ambiguous")
        # two legal paths per disclosure, still one binding
        for vd in v.disclosures:
            self.assertEqual(vd.path_count, 2)
            self.assertEqual(len(vd.binding_ids), 1)

    def test_cross_binding_invalid_with_witness(self):
        v = self._v("invalid_mixed.json")
        self.assertFalse(v.valid)
        self.assertEqual(v.witness.kind, "cross_binding")
        self.assertEqual(v.witness.size, 2)

    def test_field_substitution_unbound(self):
        v = self._v("invalid_substitution.json")
        self.assertFalse(v.valid)
        self.assertEqual(v.witness.kind, "unbound")
        self.assertEqual(v.disclosures[0].status, "unbound")

    def test_unknown_epoch(self):
        v = self._v("invalid_unknown_epoch.json")
        self.assertFalse(v.valid)
        self.assertEqual(v.disclosures[0].status, "unknown_epoch")
        self.assertTrue(any("generation" in e for e in v.errors))

    def test_shared_commitment_is_mixing_witness(self):
        v = self._v("invalid_shared_commitment.json")
        self.assertFalse(v.valid)
        self.assertEqual(v.witness.kind, "shared_tag")
        self.assertIn("DEV-B", v.witness.detail["owners"])


class PathRules(unittest.TestCase):
    def _chain(self, mid_epoch=2, mid_value="DEV-A", hide=False):
        data = {
            "trustedEpochs": [1, 2, 3],
            "authorizedClaims": ["device"],
            "records": [
                {"id": "r0", "epoch": 1, "subject": "DEV-A",
                 "claims": {"device": {"sourceEpoch": 1, "value": "DEV-A"}}},
                {"id": "r1", "epoch": mid_epoch, "subject": mid_value,
                 "claims": {"device": (
                     {"sourceEpoch": 1, "hidden": "o"} if hide
                     else {"sourceEpoch": 1, "value": mid_value})}},
                {"id": "r2", "epoch": 3, "subject": "DEV-A",
                 "claims": {"device": {"sourceEpoch": 1, "value": "DEV-A"}}},
            ],
            "edges": [
                {"src": "r0", "dst": "r1", "epoch": 2,
                 "carry": ["device"], "hide": ["device"] if hide else []},
                {"src": "r1", "dst": "r2", "epoch": 3,
                 "carry": ["device"], "reveal": ["device"] if hide else []},
            ],
            "bindings": [
                {"id": "b0", "record": "r0", "subject": "DEV-A", "epoch": 1,
                 "sourceEpochs": {"device": 1}, "authorized": ["device"]}
            ],
            "disclosures": [{"claim": "device", "record": "r2"}],
        }
        return load_world(data)

    def test_clean_plaintext_chain(self):
        v = verify_world(self._chain())
        self.assertTrue(v.valid)
        self.assertEqual(v.classification, "necessary")

    def test_hide_then_reveal_chain(self):
        v = verify_world(self._chain(hide=True))
        self.assertTrue(v.valid)

    def test_value_substitution_breaks_chain(self):
        v = verify_world(self._chain(mid_value="DEV-B"))
        self.assertFalse(v.valid)

    def test_source_epoch_mismatch(self):
        w = self._chain()
        # stamp the middle claim with a different source generation
        w.records["r1"].claims["device"].source_epoch = 2
        w._invalidate()
        v = verify_world(w)
        self.assertFalse(v.valid)

    def test_replacement_mapping_carries_old_commitment(self):
        from proofcheck.verifier import _hop_transition
        from proofcheck.model import Claim, Edge

        src = Claim(source_epoch=1, tag="c_old")
        dst = Claim(source_epoch=1, tag="c_new")
        edge = Edge("a", "b", 2, hide=frozenset({"device"}),
                    replacements={"c_old": "c_new"})
        # mapping admits the takeover
        self.assertIsNotNone(_hop_transition(src, dst, edge, "device", None))
        # without the mapping the takeover is rejected
        bare = Edge("a", "b", 2, hide=frozenset({"device"}))
        self.assertIsNone(_hop_transition(src, dst, bare, "device", None))
        # a mapping to a different tag is also rejected
        wrong = Edge("a", "b", 2, hide=frozenset({"device"}),
                     replacements={"c_old": "c_other"})
        self.assertIsNone(_hop_transition(src, dst, wrong, "device", None))


class RevocationTests(unittest.TestCase):
    def test_revoked_record_breaks_support(self):
        world = load_world_file(EXAMPLES / "valid_necessary.json")
        world.revoked_records.add("r1")
        v = verify_world(world)
        self.assertFalse(v.valid)

    def test_revoked_epoch_breaks_support(self):
        world = load_world_file(EXAMPLES / "valid_necessary.json")
        world.revoked_epochs.add(2)
        v = verify_world(world)
        self.assertFalse(v.valid)

    def test_revoked_edge_breaks_support(self):
        world = load_world_file(EXAMPLES / "valid_necessary.json")
        world.revoked_edges.add(0)
        v = verify_world(world)
        self.assertFalse(v.valid)


if __name__ == "__main__":
    unittest.main()
