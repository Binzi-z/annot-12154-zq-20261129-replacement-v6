"""Tests for independently verifiable source certificates."""

import copy
import unittest
from pathlib import Path

from proofcheck.certificates import (
    build_certificate,
    certificate_for_disclosure,
    verify_certificate,
)
from proofcheck.loader import load_world_file
from proofcheck.verifier import verify_world


EXAMPLES = Path("examples")


class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.world = load_world_file(EXAMPLES / "valid_necessary.json")

    def test_certificate_verifies_independently(self):
        cert = certificate_for_disclosure(self.world, "tenant", "r2")
        self.assertIsNotNone(cert)
        ok, errs = verify_certificate(cert)
        self.assertTrue(ok, errs)
        self.assertEqual(errs, [])

    def test_certificate_has_witnesses(self):
        cert = certificate_for_disclosure(self.world, "device", "r2")
        self.assertTrue(cert["records"])
        self.assertTrue(cert["hops"])
        self.assertEqual(cert["subject"], "DEV-A")

    def test_tampered_target_rejected(self):
        cert = certificate_for_disclosure(self.world, "tenant", "r2")
        bad = copy.deepcopy(cert)
        bad["target"] = "r0"
        ok, errs = verify_certificate(bad)
        self.assertFalse(ok)

    def test_tampered_record_value_rejected(self):
        cert = certificate_for_disclosure(self.world, "device", "r2")
        bad = copy.deepcopy(cert)
        bad["records"][0]["claims"]["device"]["value"] = "DEV-X"
        ok, errs = verify_certificate(bad)
        self.assertFalse(ok)
        self.assertTrue(any("bad signature" in e for e in errs))

    def test_tampered_hop_signature_rejected(self):
        cert = certificate_for_disclosure(self.world, "tenant", "r2")
        bad = copy.deepcopy(cert)
        bad["hops"][0]["signature"] = "sig_forged"
        ok, errs = verify_certificate(bad)
        self.assertFalse(ok)

    def test_tampered_binding_subject_rejected(self):
        cert = certificate_for_disclosure(self.world, "tenant", "r2")
        bad = copy.deepcopy(cert)
        bad["binding"]["subject"] = "DEV-Z"
        ok, errs = verify_certificate(bad)
        self.assertFalse(ok)

    def test_untrusted_generation_rejected(self):
        cert = certificate_for_disclosure(self.world, "tenant", "r2")
        bad = copy.deepcopy(cert)
        bad["trustedEpochs"] = [1]  # drop generation 2 and 3
        ok, errs = verify_certificate(bad)
        self.assertFalse(ok)

    def test_certificate_matches_best_path(self):
        verdict = verify_world(self.world)
        for vd in verdict.disclosures:
            cert = certificate_for_disclosure(
                self.world, vd.disclosure.claim, vd.disclosure.record
            )
            ok, errs = verify_certificate(cert)
            self.assertTrue(ok, errs)


if __name__ == "__main__":
    unittest.main()
