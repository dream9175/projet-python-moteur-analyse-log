"""Échappement HTML et rapports vides ou limités."""

import unittest

from log_engine.html_report import render_html
from log_engine.pipeline import run_pipeline
from tests.helpers import line


class HtmlReportTests(unittest.TestCase):
    def test_log_markup_is_escaped_in_all_sections(self):
        injected = '<img src=x onerror="alert(1)">'
        result = run_pipeline([line(user=injected)])
        html = render_html(result, preview=[injected], alerts=[injected])
        self.assertNotIn('<img', html)
        self.assertIn('&lt;img', html)
        self.assertNotIn('<script', html)

    def test_empty_report_has_no_invalid_chart_scale(self):
        html = render_html(run_pipeline([]))
        self.assertIn('Aucune alerte.', html)
        self.assertNotIn('max="0"', html)
        self.assertIn('href="summary.json"', html)

    def test_samples_are_labelled_and_exports_are_linked(self):
        result = run_pipeline([line(level='CRITICAL')] * 2)
        html = render_html(result, alerts=['First alert'])
        self.assertIn('1 alerte(s) supplémentaire(s)', html)
        self.assertIn('href="alerts.jsonl"', html)
        self.assertIn('value="2"', html)
