import unittest

from maily.services.quota_units import GIBIBYTE, MEBIBYTE, format_binary_bytes, parse_quota_form


class QuotaUnitTests(unittest.TestCase):
    def test_binary_mib_and_gib_conversion(self):
        self.assertEqual(parse_quota_form({"quota_value": "512", "quota_unit": "MiB"}), 512 * MEBIBYTE)
        self.assertEqual(parse_quota_form({"quota_value": "1", "quota_unit": "GiB"}), GIBIBYTE)
        self.assertEqual(format_binary_bytes(2 * GIBIBYTE), "2 GiB")
        self.assertEqual(format_binary_bytes(512 * MEBIBYTE), "512 MiB")
        self.assertEqual(format_binary_bytes(5 * GIBIBYTE // 2), "2.5 GiB")
        self.assertEqual(format_binary_bytes(5 * GIBIBYTE // 2, decimal_separator=","), "2,5 GiB")
        self.assertEqual(format_binary_bytes(9 * GIBIBYTE // 4, decimal_separator=","), "2,3 GiB")

    def test_legacy_byte_field_remains_compatible(self):
        self.assertEqual(parse_quota_form({"quota_bytes": str(512 * MEBIBYTE)}), 512 * MEBIBYTE)

    def test_rejects_invalid_values_and_units(self):
        for form in ({"quota_value": "", "quota_unit": "MiB"},
                     {"quota_value": "1.5", "quota_unit": "GiB"},
                     {"quota_value": "1", "quota_unit": "MB"},
                     {"quota_bytes": "not-bytes"}):
            with self.subTest(form=form), self.assertRaises(ValueError):
                parse_quota_form(form)

    def test_rejects_quota_above_available_or_contract_maximum(self):
        with self.assertRaises(ValueError):
            parse_quota_form({"quota_value": "2", "quota_unit": "GiB"}, max_bytes=GIBIBYTE)
        with self.assertRaises(ValueError):
            parse_quota_form({"quota_value": "1", "quota_unit": "MiB"}, minimum_bytes=2 * MEBIBYTE)


if __name__ == "__main__":
    unittest.main()
