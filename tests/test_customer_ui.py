from datetime import datetime, timezone
from pathlib import Path
import unittest

from core.customer_ui import (customer_status_label, format_customer_datetime,
                              format_storage_bytes)
from tool_catalog import visible_tools


class CustomerUiPresentationTests(unittest.TestCase):
    def test_storage_uses_iec_units_and_local_decimal_separator(self):
        self.assertEqual(format_storage_bytes(0), "0 B")
        self.assertEqual(format_storage_bytes(1536), "1,5 KiB")
        self.assertEqual(format_storage_bytes(1536, language="en"), "1.5 KiB")
        self.assertEqual(format_storage_bytes(None), "—")
        self.assertEqual(format_storage_bytes(-1), "—")

    def test_datetime_converts_to_customer_timezone_and_handles_invalid_values(self):
        value = datetime(2026, 12, 15, 12, 30, tzinfo=timezone.utc)
        self.assertEqual(format_customer_datetime(value), "15/12/2026, 12:30")
        self.assertEqual(format_customer_datetime(
            "2026-12-15T12:30:00Z", language="en"), "Dec 15, 2026, 12:30")
        self.assertEqual(format_customer_datetime("not a timestamp"), "—")

    def test_statuses_never_echo_unknown_internal_codes(self):
        self.assertEqual(customer_status_label("active"), "Ativo")
        self.assertEqual(customer_status_label("expired", language="en"), "Verification expired")
        self.assertEqual(customer_status_label("plugin_unavailable"), "Por confirmar")
        self.assertEqual(customer_status_label("unknown", language="en"), "Not confirmed")

    def test_customer_tool_descriptions_use_product_language(self):
        paths = {"/dashboard/client/hosting", "/dashboard/client/php",
                 "/dashboard/client/resources", "/dashboard/client/domains",
                 "/dashboard/client/history", "/dashboard/client/databases",
                 "/dashboard/client/email", "/dashboard/tickets",
                 "/dashboard/client/servers"}
        rows = visible_tools(False, paths)
        self.assertTrue(rows)
        text = " ".join(" ".join((*row["name"], *row["description"], *row["category"]))
                        for row in rows).casefold()
        for internal in ("plugin", "entitlement", "worker", "sql operations",
                         "inventory interface", "remote inventory"):
            self.assertNotIn(internal, text)

    def test_open_navigation_has_backdrop_and_keyboard_dismissal(self):
        source = (Path(__file__).resolve().parents[1] / "templates" / "_nav.html").read_text(
            encoding="utf-8-sig")
        self.assertIn("body:has(.dock details[open])::after", source)
        self.assertIn("dock.addEventListener('click'", source)
        self.assertIn("document.addEventListener('keydown'", source)
        self.assertIn("event.key==='Escape'", source)


if __name__ == "__main__":
    unittest.main()
