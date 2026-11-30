"""Tests for the synthetic crypto layer."""

import unittest

from proofcheck import crypto
from proofcheck.model import Claim, Record


class CryptoDeterminismTests(unittest.TestCase):
    def test_device_number_stable_and_device_specific(self):
        self.assertEqual(crypto.device_number("A"), crypto.device_number("A"))
        self.assertNotEqual(crypto.device_number("A"), crypto.device_number("B"))
        self.assertEqual(crypto.device_number("A").count("-"), 3)

    def test_commitment_binds_subject(self):
        bound_a = crypto.commitment_tag("DEV-A", "device", "o", 1)
        bound_b = crypto.commitment_tag("DEV-B", "device", "o", 1)
        self.assertNotEqual(bound_a, bound_b)

    def test_shared_commitment_is_subject_agnostic(self):
        a = crypto.commitment_tag("DEV-A", "device", "o", 1, bind_subject=False)
        b = crypto.commitment_tag("DEV-B", "device", "o", 1, bind_subject=False)
        self.assertEqual(a, b)

    def test_commitment_binds_source_epoch(self):
        self.assertNotEqual(
            crypto.commitment_tag("DEV-A", "device", "o", 1),
            crypto.commitment_tag("DEV-A", "device", "o", 2),
        )

    def test_signature_round_trip_and_tamper(self):
        rec = Record("r0", 1, "DEV-A", {"device": Claim(1, value="DEV-A")})
        rec.sign()
        self.assertEqual(crypto.sign_record(rec), rec.signature)
        rec.subject = "DEV-B"
        self.assertNotEqual(crypto.sign_record(rec), rec.signature)


if __name__ == "__main__":
    unittest.main()
