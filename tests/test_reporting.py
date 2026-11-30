"""Affichage console, extraits bornés et résultats du flux inchangés."""

import unittest

from log_engine.models import ParseStats
from log_engine.pipeline import run_pipeline
from log_engine.reporting import (
    explain_alert, format_preview, format_table, render_report,
    safe_text, top_counts,
)
from log_engine.transformation import transform_records
from tests.helpers import line


class ReportingTests(unittest.TestCase):
    def test_rankings_are_limited_with_deterministic_ties(self):
        counts = {"Zoe": 3, "Bob": 5, "Alice": 5, "Carol": 2}
        self.assertEqual(top_counts(counts, 2), [("Alice", 5), ("Bob", 5)])
        self.assertEqual(top_counts({}, 3), [])
        with self.assertRaises(ValueError):
            top_counts(counts, 0)

    def test_text_is_clipped_and_terminal_controls_are_escaped(self):
        self.assertEqual(len(safe_text("x" * 10000)), 72)
        text = safe_text("a\n\x1b[31mb\t\u202ec")
        for control in ("\n", "\x1b", "\t", "\u202e"):
            self.assertNotIn(control, text)
        self.assertIn("\\u001b", text)
        table = format_table(("Name", "Count"), [("Bob\n", 2)])
        self.assertEqual(len(table.splitlines()), 3)
        self.assertEqual(format_table(("Name",), []), "No entries.")

    def test_known_alerts_and_custom_fallback_are_explained(self):
        cases = [
            ({"type": "brute_force", "details": {
                "consecutive_failures": 5}}, "5 consecutive login failures"),
            ({"type": "blacklist"}, "present in the blacklist"),
            ({"type": "critical"}, "severity is CRITICAL"),
            ({"type": "custom", "details": {"message": "Watch user"}},
             "Watch user"),
            ({"type": "custom"}, "Security rule matched"),
        ]
        for alert, expected in cases:
            with self.subTest(alert=alert):
                self.assertIn(expected, explain_alert(alert))

    def test_preview_has_category_and_does_not_change_record(self):
        record = next(transform_records([line()], ParseStats()))
        before = record.copy()
        preview = format_preview(record)
        self.assertIn("[auth_failure]", preview)
        self.assertIn("Alice@192.0.2.10", preview)
        self.assertEqual(record, before)

    def test_sink_observes_records_during_a_single_pass(self):
        seen = []

        def source():
            for index in range(3):
                self.assertEqual(len(seen), index)
                yield line(user=str(index))

        result = run_pipeline(source(), record_sink=lambda r: seen.append(
            format_preview(r)
        ))
        self.assertEqual(result["ingestion"]["valid_lines"], 3)
        self.assertEqual(len(seen), 3)

    def test_empty_report_and_omitted_alert_count(self):
        empty = render_report(run_pipeline([]))
        self.assertIn("No security alerts.", empty)
        self.assertNotIn("NORMALIZED PREVIEW", empty)
        result = run_pipeline([line(level="CRITICAL")] * 2)
        text = render_report(result, alerts=["First alert"])
        self.assertIn("1 more alerts in alerts.jsonl.", text)
        self.assertIn("EVENT CATEGORIES", text)

    def test_invalid_sink_is_rejected_before_reading_input(self):
        def source():
            self.fail("input was consumed")
            yield line()

        with self.assertRaisesRegex(ValueError, "record_sink"):
            run_pipeline(source(), record_sink=42)
