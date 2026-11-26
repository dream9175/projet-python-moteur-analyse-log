"""Cas limites et entrées malformées de l'ingestion paresseuse."""

from datetime import datetime, timezone
import io
import json
from pathlib import Path
import tempfile
import tracemalloc
import unittest
from unittest.mock import patch

from log_engine.ingestion import read_file, read_sources, read_stream
from log_engine.models import ParseStats
from log_engine.parsing import InvalidLog, parse_line, route_structure
from log_engine.transformation import normalize_record, transform_records
from tests.helpers import line, raw_record


class IngestionTests(unittest.TestCase):
    def test_mixed_sources_preserve_order_and_borrow_streams(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "first.log"
            path.write_text("file\n", encoding="utf-8")
            borrowed = io.StringIO("stream\n\nlast")
            self.assertEqual(
                list(read_sources([path, borrowed, path])),
                ["file", "stream", "", "last", "file"],
            )
            self.assertFalse(borrowed.closed)

    def test_stream_is_lazy_and_uses_only_bounded_reads(self):
        class GuardedStream(io.StringIO):
            requests = []

            def readline(self, size=-1):
                if size < 0 or size > 10:
                    raise AssertionError("Unbounded stream read")
                self.requests.append(size)
                return super().readline(size)

            def read(self, *args):
                raise AssertionError("Whole-stream read")

            def readlines(self, *args):
                raise AssertionError("Whole-stream materialization")

        stream = GuardedStream("first\n" + "x" * 1000 + "\nlast\n")
        lines = read_stream(stream, max_line_length=8)
        self.assertEqual(stream.requests, [])
        self.assertEqual(next(lines), "first")
        self.assertEqual(len(stream.requests), 1)
        self.assertEqual(next(lines), "x" * 9)
        self.assertEqual(next(lines), "last")
        lines.close()
        self.assertFalse(stream.closed)

    def test_closing_source_chain_closes_current_file_only(self):
        opened = io.StringIO("first\nsecond\n")
        with patch.object(Path, "open", return_value=opened) as mocked:
            lines = read_sources(["first.log", "not-opened.log"])
            self.assertEqual(next(lines), "first")
            lines.close()
            self.assertTrue(opened.closed)
            self.assertEqual(mocked.call_count, 1)

    def test_utf8_bom_and_non_ascii_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "unicode.log"
            source.write_text(
                line(user="Élodie", payload="Connexion réussie") + "\n",
                encoding="utf-8-sig",
            )
            parsed = parse_line(next(read_file(source)))
            self.assertEqual(parsed["user"], "Élodie")
            self.assertEqual(parsed["payload"], "Connexion réussie")

    def test_huge_physical_line_is_discarded_with_bounded_memory(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "huge.log"
            with source.open("w", encoding="utf-8") as stream:
                for _ in range(1024):
                    stream.write("x" * 4096)
                stream.write("\nOK\n")
            tracemalloc.start()
            try:
                lines = list(read_file(source, max_line_length=256))
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertEqual(lines, ["x" * 257, "OK"])
            self.assertLess(peak, 1024 * 1024)

    def test_multiple_sources_keep_order_and_empty_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "a.log"
            second = Path(directory) / "b.log"
            first.write_bytes(b"a\r\n\r\nb\n")
            second.write_text("c", encoding="utf-8")
            self.assertEqual(
                list(read_sources([first, second])), ["a", "", "b", "c"]
            )

    def test_oversized_line_does_not_consume_the_next_line(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "logs.txt"
            source.write_text("x" * 200_000 + "\nOK\n", encoding="utf-8")
            lines = list(read_file(source, max_line_length=10))
            self.assertEqual(len(lines), 2)
            self.assertEqual(len(lines[0]), 11)
            self.assertEqual(lines[1], "OK")

    def test_exact_line_limit_and_missing_final_newline(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "logs.txt"
            source.write_bytes(b"12345\r\n123456")
            self.assertEqual(list(read_file(source, 5)), ["12345", "123456"])

    def test_sources_are_opened_only_when_needed(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "first.txt"
            source.write_text("first\n", encoding="utf-8")
            stream = read_sources([source, Path(directory) / "missing"])
            self.assertEqual(next(stream), "first")
            with self.assertRaises(FileNotFoundError):
                next(stream)

    def test_invalid_line_limits_are_rejected_before_opening_source(self):
        for limit in (0, -1, True, 1.5, 10**100):
            with self.subTest(limit=limit):
                with self.assertRaises(ValueError):
                    next(read_file("missing-source.log", limit))


class ParsingTests(unittest.TestCase):
    def test_required_schema_for_every_level_and_payload_kind(self):
        for level in ("INFO", "WARNING", "ERROR", "CRITICAL"):
            for payload in ("request", {"event": "request", "bytes": 42}):
                with self.subTest(level=level, payload=payload):
                    parsed = parse_line(line(level=level, payload=payload))
                    self.assertIsInstance(parsed, dict)
                    self.assertIsInstance(parsed["timestamp"], datetime)
                    self.assertEqual(parsed["level"], level)
                    self.assertIsInstance(parsed["ip"], str)
                    self.assertIsInstance(parsed["user"], str)
                    self.assertEqual(parsed["payload"], payload)
                    self.assertIsInstance(parsed["connection"], tuple)
                    ip, port, protocol = parsed["connection"]
                    self.assertEqual(ip, parsed["ip"])
                    self.assertIsInstance(port, int)
                    self.assertIsInstance(protocol, str)

    def test_json_payload_in_pipe_format_and_malformed_payload(self):
        prefix = "2026-11-23T08:00:00Z|ERROR|192.0.2.10|Alice|"
        payload = {"event": "login_failed", "message": "a|b", "port": 22}
        parsed = normalize_record(parse_line(prefix + json.dumps(payload)))
        self.assertEqual(parsed["payload"], payload)
        self.assertEqual(parsed["event"], "login_failed")
        self.assertEqual(parsed["connection"][1], 22)
        connection = parse_line(prefix + '["192.0.2.10",53,"UDP"]')
        self.assertEqual(connection["connection"], ("192.0.2.10", 53, "UDP"))
        stats = ParseStats()
        self.assertIsNone(parse_line(prefix + '{"event":', stats))
        self.assertEqual(stats.rejected_by_reason, {"invalid_json": 1})
        with self.assertRaises(InvalidLog):
            parse_line(prefix + '{"event":', strict=True)

    def test_required_fields_and_connection_mismatch_diagnostics(self):
        for field in ("timestamp", "level", "ip", "user"):
            record = raw_record()
            del record[field]
            stats = ParseStats()
            self.assertIsNone(parse_line(json.dumps(record), stats))
            self.assertEqual(stats.rejected_by_reason, {"missing_fields": 1})
        stats = ParseStats()
        self.assertIsNone(parse_line(line(
            connection=["192.0.2.99", 22, "TCP"]
        ), stats))
        self.assertEqual(
            stats.rejected_by_reason, {"connection_ip_mismatch": 1}
        )

    def test_oversized_iterator_line_is_rejected_without_copy(self):
        source = "x" * (4 * 1024 * 1024) + "\r\n"
        stats = ParseStats()
        tracemalloc.start()
        try:
            result = parse_line(source, stats, max_line_length=256)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertIsNone(result)
        self.assertEqual(stats.rejected_by_reason, {"line_too_long": 1})
        self.assertLess(peak, 128 * 1024)

    def test_normalization_types_and_original_record(self):
        parsed = parse_line(line(
            timestamp="2026-11-23T10:00:00+02:00", level=" error ",
            ip=" 2001:0db8:0:0::1 ", user=" Alice ",
            payload={
                "event": " LOGIN_FAILED ", "port": 443, "protocol": " tcp "
            },
        ))
        normalized = normalize_record(parsed)
        self.assertEqual(normalized["timestamp"].hour, 8)
        self.assertEqual(normalized["timestamp"].tzinfo, timezone.utc)
        self.assertEqual(normalized["level"], "ERROR")
        self.assertEqual(normalized["ip"], "2001:db8::1")
        self.assertEqual(normalized["user"], "Alice")
        self.assertEqual(normalized["event"], "login_failed")
        self.assertEqual(normalized["connection"], ("2001:db8::1", 443, "TCP"))
        self.assertIn("Alice@2001:db8::1", normalized["message"])
        self.assertEqual(parsed["user"], " Alice ")

    def test_naive_time_assumes_utc_and_missing_payload_is_valid(self):
        record = raw_record(timestamp="2026-11-23 08:00:00")
        del record["payload"]
        parsed = normalize_record(parse_line(json.dumps(record)))
        self.assertEqual(parsed["timestamp"].tzinfo, timezone.utc)
        self.assertEqual(parsed["payload"], "")
        self.assertEqual(parsed["connection"], ("192.0.2.10", 0, "UNKNOWN"))

    def test_pipe_payload_can_contain_pipes(self):
        parsed = parse_line("2026-11-23T08:00:00Z|INFO|192.0.2.1|Bob| a|b|c ")
        self.assertEqual(normalize_record(parsed)["payload"], "a|b|c")

    def test_connection_payload_and_explicit_tuple_routing(self):
        parsed = parse_line(line(payload=["192.0.2.10", 53, "UDP"]))
        self.assertEqual(parsed["connection"], ("192.0.2.10", 53, "UDP"))
        self.assertIsInstance(parsed["connection"], tuple)
        self.assertEqual(
            route_structure(("192.0.2.1", 80, "TCP"))[0], "connection"
        )
        self.assertEqual(
            route_structure({"level": "ERROR", "code": 403}), ("error", 403)
        )
        self.assertEqual(route_structure({"level": "INFO"})[0], "mapping")
        self.assertEqual(route_structure("text"), ("raw", "text"))
        with self.assertRaises(InvalidLog):
            route_structure(42)

    def test_invalid_field_values_are_rejected(self):
        changes = [
            {"timestamp": "tomorrow"}, {"timestamp": "2026-11-23"},
            {"timestamp": 2}, {"ip": "999.2.3.4"}, {"ip": 123},
            {"level": "DEBUG"}, {"level": None}, {"user": "  "},
            {"user": 42}, {"payload": 42}, {"payload": {"event": 3}},
            {"port": True}, {"port": -1}, {"port": 65536},
            {"protocol": "SCTP"},
            {"connection": ["192.0.2.99", 443, "TCP"]},
            {"connection": ["192.0.2.10", 443]},
        ]
        for change in changes:
            with self.subTest(change=change):
                self.assertIsNone(parse_line(line(**change)))

    def test_invalid_structures_and_strict_mode(self):
        for value in (
            "{broken", "[]", "{}", '["192.0.2.1",80,"TCP"]', "garbage"
        ):
            with self.subTest(value=value):
                self.assertIsNone(parse_line(value))
                with self.assertRaises(InvalidLog):
                    parse_line(value, strict=True)

    def test_nonstandard_json_numbers_are_rejected_but_strings_are_valid(self):
        stats = ParseStats()
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(token=token):
                source = line(payload={"metric": float(token)})
                self.assertIsNone(parse_line(source, stats))
                with self.assertRaises(InvalidLog):
                    parse_line(source, strict=True)
                valid = parse_line(line(payload={"metric": token}))
                self.assertEqual(valid["payload"]["metric"], token)
        self.assertEqual(stats.rejected_by_reason, {"invalid_json": 3})

    def test_exact_counters_and_oversized_rejection(self):
        stats = ParseStats()
        for text in (line(), "\n", "broken", "x" * 100):
            parse_line(
                text, stats, max_line_length=250 if text != "x" * 100 else 99
            )
        self.assertEqual(
            (stats.lines, stats.valid_lines, stats.blank_lines,
             stats.invalid_lines),
            (4, 1, 1, 2),
        )
        self.assertEqual(stats.rejected_by_reason["line_too_long"], 1)

    def test_functional_pipeline_is_lazy_and_skips_invalid_records(self):
        consumed = []

        def source():
            for value in ("", "invalid", line(), line(user="Bob")):
                consumed.append(value)
                yield value

        stats = ParseStats()
        transformed = transform_records(source(), stats)
        self.assertEqual(consumed, [])
        self.assertEqual(next(transformed)["user"], "Alice")
        self.assertEqual(len(consumed), 3)
        self.assertEqual(stats.lines, 3)
        self.assertEqual(next(transformed)["user"], "Bob")
        with self.assertRaises(StopIteration):
            next(transformed)


if __name__ == "__main__":
    unittest.main()
