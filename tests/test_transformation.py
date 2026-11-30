"""Vérifie le routage, la normalisation et la composition paresseuse."""

from copy import deepcopy
from itertools import repeat
import tracemalloc
import unittest
from unittest.mock import patch

from log_engine.models import ParseStats
from log_engine.parsing import InvalidLog, parse_line, route_structure
from log_engine.pipeline import run_pipeline
from log_engine.transformation import (
    normalize_record, normalize_records, transform_records,
)
from tests.helpers import line


class TransformationTests(unittest.TestCase):
    def test_event_categories_and_priority_over_severity(self):
        cases = [
            ("ERROR", " LOGIN_FAILED ", "auth_failure"),
            ("CRITICAL", {"event": " LOGIN_SUCCESS "}, "auth_success"),
            ("ERROR", ["192.0.2.10", 443, "TCP"], "connection"),
            ("INFO", {"event": "http_request", "code": 404},
             "http_client_error"),
            ("WARNING", {"event": " HTTP_RESPONSE ", "code": 503},
             "http_server_error"),
            ("ERROR", {"event": "http_request", "code": 200},
             "http_request"),
            ("ERROR", {"event": "disk_failure", "code": 503},
             "system_error"),
            ("CRITICAL", "Out of memory", "system_error"),
            ("INFO", "Service started", "message"),
            ("INFO", {"event": "backup_done"}, "event"),
            ("INFO", {"code": 503}, "event"),
            ("INFO", "   ", "empty"),
            ("INFO", {}, "empty"),
        ]
        for level, payload, category in cases:
            with self.subTest(level=level, payload=payload):
                original = parse_line(line(level=level, payload=payload))
                before = deepcopy(original)
                actual = normalize_record(original)
                self.assertEqual(actual["category"], category)
                self.assertEqual(actual["level"], level)
                self.assertEqual(original, before)
                self.assertEqual(normalize_record(actual), actual)

    def test_http_code_boundaries_and_non_integer_codes(self):
        cases = [
            (399, "http_request"), (400, "http_client_error"),
            (499, "http_client_error"), (500, "http_server_error"),
            (599, "http_server_error"), (600, "http_request"),
            ("500", "http_request"), (500.0, "http_request"),
            (True, "http_request"), (None, "http_request"),
        ]
        for code, category in cases:
            with self.subTest(code=code):
                actual = normalize_record(parse_line(line(
                    level="INFO", payload={"event": "http_request",
                                           "code": code},
                )))
                self.assertEqual(actual["category"], category)
                self.assertEqual(actual["payload"]["code"], code)
        actual = normalize_record(parse_line(line(
            payload={"event": "http_request"},
        )))
        self.assertEqual(actual["category"], "http_request")

    def test_classification_preserves_alerts_and_event_identifiers(self):
        emitted = []
        result = run_pipeline(iter([
            line(payload={"event": "login_failed", "code": 500}),
            line(payload="LOGIN_FAILED"),
            line(payload={"event": " LOGIN_FAILED "}),
            line(level="INFO", payload={"event": "http_request",
                                        "code": 503}),
            line(level="CRITICAL", payload="Service stopped"),
        ]), alert_sink=emitted.append)
        self.assertEqual(result["alerts_by_type"],
                         {"brute_force": 1, "critical": 1})
        self.assertEqual([a["type"] for a in emitted],
                         ["brute_force", "critical"])
        self.assertEqual(result["analysis"]["counts_by_category"],
                         {"auth_failure": 3, "http_server_error": 1,
                          "system_error": 1})

    def test_lazy_chain_skips_rejections_and_preserves_order(self):
        consumed = []
        stats = ParseStats()

        def source():
            for text in ("  ", "invalid", line(user="Alice"),
                         line(user="Bob")):
                consumed.append(text)
                yield text

        with patch(
            "log_engine.transformation.normalize_record",
            wraps=normalize_record,
        ) as normalize:
            records = transform_records(source(), stats)
            self.assertEqual(consumed, [])
            self.assertEqual(stats.lines, 0)
            self.assertEqual(normalize.call_count, 0)
            self.assertEqual(next(records)["user"], "Alice")
            self.assertEqual(len(consumed), 3)
            self.assertEqual(normalize.call_count, 1)
            self.assertEqual(next(records)["user"], "Bob")
            with self.assertRaises(StopIteration):
                next(records)
            self.assertEqual(normalize.call_count, 2)
        self.assertEqual(stats.lines, 4)
        self.assertEqual(stats.blank_lines, 1)
        self.assertEqual(stats.invalid_lines, 1)
        self.assertEqual(stats.valid_lines, 2)

    def test_only_invalid_or_empty_lines_produce_no_records(self):
        stats = ParseStats()
        self.assertEqual(
            list(transform_records(iter(["\n", "{}", "bad"]), stats)), []
        )
        self.assertEqual(stats.blank_lines, 1)
        self.assertEqual(stats.invalid_lines, 2)
        self.assertEqual(stats.valid_lines, 0)

    def test_valid_empty_payloads_survive_filtering(self):
        parsed = [None, parse_line(line(payload={})), None,
                  parse_line(line(payload="  "))]
        actual = list(normalize_records(iter(parsed)))
        self.assertEqual(len(actual), 2)
        self.assertEqual([record["payload"] for record in actual], [{}, ""])
        self.assertEqual([record["event"] for record in actual], ["", ""])
        self.assertEqual(
            [record["payload_kind"] for record in actual], ["mapping", "raw"]
        )

    def test_raw_text_keeps_display_case_and_normalizes_event(self):
        original = parse_line(line(user=" Alice ", payload=" LOGIN_FAILED "))
        original["level"] = " error "
        original["connection"] = ("192.0.2.10", 22, " tcp ")
        actual = normalize_record(original)
        self.assertEqual(actual["level"], "ERROR")
        self.assertEqual(actual["user"], "Alice")
        self.assertEqual(actual["connection"], ("192.0.2.10", 22, "TCP"))
        self.assertEqual(actual["payload_kind"], "raw")
        self.assertEqual(actual["payload"], "LOGIN_FAILED")
        self.assertEqual(actual["event"], "login_failed")
        self.assertEqual(
            actual["message"],
            "2026-11-23T08:00:00+00:00 [ERROR] "
            "Alice@192.0.2.10: LOGIN_FAILED",
        )

    def test_mapping_keeps_opaque_values_and_utc_message(self):
        payload = {"event": " LOGIN_SUCCESS ", "resource": " /Case/Path ",
                   "nested": {"token": " AbC "}, "attempts": 0}
        actual = normalize_record(parse_line(line(
            timestamp="2026-11-23T10:00:00+02:00", payload=payload,
        )))
        self.assertEqual(actual["payload_kind"], "mapping")
        self.assertEqual(actual["payload"], payload)
        self.assertEqual(actual["event"], "login_success")
        self.assertEqual(
            actual["message"],
            "2026-11-23T08:00:00+00:00 [ERROR] "
            "Alice@192.0.2.10: login_success",
        )

    def test_error_route_includes_zero_code_and_keeps_severity(self):
        for code in (0, 503):
            with self.subTest(code=code):
                payload = {"level": " error ", "code": code,
                           "event": " SERVICE_FAILURE "}
                actual = normalize_record(parse_line(line(
                    level="WARNING", payload=payload,
                )))
                self.assertEqual(route_structure(payload), ("error", code))
                self.assertEqual(actual["payload_kind"], "error")
                self.assertEqual(actual["event"], "service_failure")
                self.assertEqual(actual["level"], "WARNING")
                self.assertTrue(actual["message"].endswith(
                    f"service_failure (code={code})"
                ))

    def test_incomplete_error_pattern_stays_a_mapping(self):
        for payload in ({"level": "ERROR"}, {"level": "INFO", "code": 7},
                        {"level": 42, "code": 7}):
            with self.subTest(payload=payload):
                actual = normalize_record(parse_line(line(payload=payload)))
                self.assertEqual(actual["payload_kind"], "mapping")
                self.assertEqual(actual["event"], "")

    def test_connection_array_is_routed_after_parsing(self):
        records = transform_records(iter([line(
            ip="2001:db8::1", payload=["2001:0db8::1", 443, " tcp "],
        )]), ParseStats())
        actual = next(records)
        self.assertEqual(actual["payload_kind"], "connection")
        self.assertEqual(actual["event"], "connection")
        self.assertEqual(actual["connection"], ("2001:db8::1", 443, "TCP"))
        self.assertTrue(actual["message"].endswith(
            "connection TCP 2001:db8::1 port=443"
        ))

    def test_connection_mapping_uses_validated_explicit_metadata(self):
        actual = normalize_record(parse_line(line(
            payload={"event": " CONNECTION ",
                     "connection": ["192.0.2.10", 53, "udp"]},
            connection=["192.0.2.10", 443, "tcp"],
        )))
        self.assertEqual(actual["payload_kind"], "connection")
        self.assertEqual(actual["connection"], ("192.0.2.10", 443, "TCP"))
        self.assertTrue(actual["message"].endswith(
            "connection TCP 192.0.2.10 port=443"
        ))

    def test_normalization_is_idempotent_and_leaves_input_unchanged(self):
        for payload in (" LOGIN_FAILED ", {"event": " LOGIN_FAILED "},
                        {"level": "ERROR", "code": 0},
                        ["192.0.2.10", 443, "tcp"]):
            with self.subTest(payload=payload):
                original = parse_line(line(user=" Alice ", payload=payload))
                before = deepcopy(original)
                actual = normalize_record(original)
                self.assertIsNot(actual, original)
                self.assertEqual(original, before)
                self.assertEqual(normalize_record(actual), actual)

    def test_strict_rejection_is_lazy_and_does_not_consume_later_input(self):
        def source():
            yield line()
            yield "invalid"
            self.fail("strict failure must leave subsequent input unread")

        stats = ParseStats()
        records = transform_records(source(), stats, strict=True)
        self.assertEqual(stats.lines, 0)
        self.assertEqual(next(records)["user"], "Alice")
        with self.assertRaisesRegex(InvalidLog, "line 2: invalid_raw_format"):
            next(records)
        self.assertEqual(stats.lines, 2)

    def test_normalization_does_not_retain_the_stream(self):
        parsed = parse_line(line())
        tracemalloc.start()
        try:
            count = sum(1 for _ in normalize_records(repeat(parsed, 20_000)))
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(count, 20_000)
        self.assertLess(peak, 512 * 1024)

    def test_all_routes_reach_analysis_and_security_rules(self):
        alerts = []
        summary = run_pipeline(iter([
            line(level="INFO", payload=" LOGIN_FAILED "),
            line(payload={"event": " LOGIN_FAILED "}),
            line(payload={"level": "ERROR", "code": 0,
                          "event": " LOGIN_FAILED "}),
            line(level="CRITICAL", payload=["192.0.2.10", 22, "tcp"]),
        ]), alert_sink=alerts.append)
        self.assertEqual(summary["transformation"]["counts_by_payload_kind"],
                         {"raw": 1, "mapping": 1, "error": 1, "connection": 1})
        self.assertEqual(summary["ingestion"]["valid_lines"], 4)
        self.assertEqual(summary["alerts_by_type"],
                         {"brute_force": 1, "critical": 1})
        self.assertEqual([alert["type"] for alert in alerts],
                         ["brute_force", "critical"])
