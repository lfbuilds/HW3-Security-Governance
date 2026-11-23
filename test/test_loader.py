
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "script"))

from LOADER import ValidationError, load_network, validate_network


class TestLoader(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(ROOT / "data" / "network.json", encoding="utf-8") as f:
            cls.original = json.load(f)

    def test_valid_configuration(self):
        _, summary = load_network(ROOT / "data" / "network.json")
        self.assertEqual(summary["hosts"], 27)
        self.assertEqual(summary["zones"], 7)
        self.assertEqual(summary["unique_cves"], 22)

    def test_unknown_zone(self):
        data = copy.deepcopy(self.original)
        data["network"]["hosts"][0]["zone"] = "unknown-zone"

        with self.assertRaisesRegex(ValidationError, "Unknown zone"):
            validate_network(data)

    def test_duplicate_host(self):
        data = copy.deepcopy(self.original)
        data["network"]["hosts"][1]["id"] = "H01"

        with self.assertRaisesRegex(ValidationError, "Duplicate host"):
            validate_network(data)

    def test_invalid_firewall_port(self):
        data = copy.deepcopy(self.original)
        data["network"]["firewall_rules"][0]["ports"] = [99999]

        with self.assertRaisesRegex(ValidationError, "invalid port number"):
            validate_network(data)

    def test_unknown_trust_host(self):
        data = copy.deepcopy(self.original)
        data["network"]["trust_relations"][0]["to_host"] = "H99"

        with self.assertRaisesRegex(ValidationError, "unknown host"):
            validate_network(data)


if __name__ == "__main__":
    unittest.main()
