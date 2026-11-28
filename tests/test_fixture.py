import json
from pathlib import Path
import unittest


class PublicInputTests(unittest.TestCase):
    def test_fixture_schema(self):
        sample = json.loads(Path("fixture.json").read_text(encoding="utf-8"))
        self.assertTrue(Path("task/PROMPT.txt").read_bytes())
        self.assertEqual(len(sample['issuerEpochs']), 3)
        self.assertEqual(len(sample['claims']), 3)
        self.assertEqual(len(sample['links']), 3)
        self.assertEqual(len(sample['roots']), 3)
