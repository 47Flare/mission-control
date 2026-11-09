import json
from pathlib import Path
import unittest

from core.composition_parity import compare_auth_evidence


FIXTURES = Path(__file__).parent / "fixtures"


class G50AuthParityTests(unittest.TestCase):
    def load(self, name):
        return json.loads((FIXTURES / name).read_text(encoding="utf-8"))

    def test_synthetic_auth_journeys_keep_dimensions_separate(self):
        result = compare_auth_evidence(self.load("g50_auth_legacy.json"),
                                       self.load("g50_auth_modular.json"))
        self.assertEqual(result["summary"], {"unchanged": 5})
        row = next(row for row in result["cases"] if row["journey"] == "logout")
        self.assertEqual(row["route_presence"], "present_both")
        self.assertEqual(row["csrf_result"], {"legacy": "accepted", "modular": "accepted"})
        self.assertEqual(row["authorization_result"], {"legacy": "allow", "modular": "allow"})
        self.assertEqual(row["session_result"]["modular"], "anonymous")
        self.assertEqual(row["effects_result"]["modular"], ["session-invalidated"])

    def test_missing_auth_blueprint_and_missing_account_port_are_not_masked(self):
        legacy = self.load("g50_auth_legacy.json")
        modular = self.load("g50_auth_modular.json")
        modular["cases"] = [case for case in modular["cases"]
                            if case["journey"] not in {"admin_start", "callback", "client_select"}]
        result = compare_auth_evidence(legacy, modular)
        missing = {row["journey"]: row for row in result["cases"]
                   if row["result"] == "not_verified"}
        self.assertEqual(set(missing), {"admin_start", "callback", "client_select"})
        self.assertEqual(missing["client_select"]["route_presence"], "missing_modular")

    def test_duplicate_journey_key_is_rejected(self):
        duplicate = self.load("g50_auth_legacy.json")
        duplicate["cases"].append(dict(duplicate["cases"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate auth evidence"):
            compare_auth_evidence(duplicate, self.load("g50_auth_modular.json"))


if __name__ == "__main__":
    unittest.main()
