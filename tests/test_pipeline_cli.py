"""Vérifications complètes avec les attentes calculées pour la démo."""

from collections import Counter
from itertools import groupby
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from log_engine.audit import describe_scope
from log_engine.ingestion import read_sources
from log_engine.parsing import InvalidLog
from log_engine.pipeline import run_pipeline
from main import load_blacklist
from tests.helpers import line


ROOT = Path(__file__).resolve().parents[1]


class PipelineTests(unittest.TestCase):
    def test_entire_demo_matches_independent_oracle(self):
        expected = json.loads((ROOT / "data/expected.json").read_text())
        alerts = []
        actual = run_pipeline(
            read_sources(ROOT / value for value in expected["input_order"]),
            blacklist=load_blacklist(ROOT / "data/blacklist.txt", 100),
            alert_sink=alerts.append,
        )
        for key, value in expected["ingestion"].items():
            self.assertEqual(actual["ingestion"][key], value)
        self.assertEqual(
            actual["transformation"]["counts_by_payload_kind"],
            expected["counts_by_payload_kind"],
        )
        for key in (
            "counts_by_level", "counts_by_user", "counts_by_ip",
            "active_ips", "error_ips",
            "blacklist",
        ):
            self.assertEqual(actual["analysis"][key], expected[key])
        for key, value in expected["set_operations"].items():
            actual_key = (
                "difference"
                if key == "difference_active_minus_blacklist" else key
            )
            self.assertEqual(
                actual["analysis"]["set_operations"][actual_key], value
            )
        self.assertEqual(actual["total_alerts"], expected["total_alerts"])
        self.assertEqual(actual["alerts_by_type"], expected["alerts_by_type"])
        expected_alerts = Counter(
            (event["timestamp"], event["ip"], event["user"], kind)
            for event in expected["alert_events"] for kind in event["types"]
        )
        actual_alerts = Counter(
            (event["timestamp"], event["ip"], event["user"], event["type"])
            for event in alerts
        )
        self.assertEqual(actual_alerts, expected_alerts)

        # Garder l'ordre des logs, puis l'ordre des règles pour un même log.
        def event_key(event):
            return event["timestamp"], event["ip"], event["user"]

        expected_order = [
            (event_key(event), sorted(event["types"]))
            for event in expected["alert_events"]
        ]
        actual_order = [
            (identity, sorted(event["type"] for event in group))
            for identity, group in groupby(alerts, key=event_key)
        ]
        self.assertEqual(actual_order, expected_order)
        self.assertEqual(json.loads(json.dumps(actual)), actual)

    def test_alert_sink_is_called_during_input_consumption(self):
        emitted = []

        def source():
            for _ in range(3):
                yield line()
            self.assertEqual(len(emitted), 1)
            yield line(user="Bob")

        result = run_pipeline(source(), alert_sink=emitted.append)
        self.assertEqual(result["total_alerts"], 1)
        self.assertNotIn("alerts", result)

    def test_empty_input_and_strict_rejection(self):
        empty = run_pipeline(iter(()))
        self.assertEqual(empty["ingestion"]["lines"], 0)
        self.assertEqual(empty["total_alerts"], 0)
        self.assertEqual(empty["analysis"]["active_ips"], [])
        self.assertEqual(
            empty["transformation"]["counts_by_payload_kind"], {}
        )
        with self.assertRaises(InvalidLog):
            run_pipeline(iter([line(), "invalid"]), strict=True)

    def test_audit_reports_scope_metadata_without_values(self):
        inventory = describe_scope({
            "password": "never-export-this", "payload": {"secret": "private"},
            "ordinary": ["also-private"], "__internal": "hidden",
        })
        self.assertTrue(inventory["password"]["redacted"])
        self.assertEqual(inventory["ordinary"], {"type": "list", "size": 1})
        self.assertNotIn("__internal", inventory)
        serialized = json.dumps(inventory)
        for secret in ("never-export-this", "also-private", '"private"'):
            self.assertNotIn(secret, serialized)
        audit = run_pipeline(iter([line()]))["audit"]
        self.assertIn("run_pipeline", audit["globals"])
        self.assertIn("stats", audit["locals"])
        self.assertNotIn("login_failed", json.dumps(audit))


class CliTests(unittest.TestCase):
    def test_preview_with_stdin_preserves_all_exports(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_cli(
                "-", "--preview", "1", "--top", "1",
                "--output-dir", directory,
                input_text="\n" + "\n".join([line()] * 3),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.count("[auth_failure]"), 1)
            self.assertIn("TOP 1 USERS", result.stdout)
            self.assertIn("consecutive login failures", result.stdout)
            summary = json.loads(
                (Path(directory) / "summary.json").read_text()
            )
            self.assertEqual(summary["ingestion"]["lines"], 4)
            self.assertEqual(summary["ingestion"]["valid_lines"], 3)
            self.assertEqual(summary["total_alerts"], 1)

    def test_display_limits_and_failure_do_not_publish_preview(self):
        for flag in ("--preview", "--top"):
            for value in ("0", "-1", "101", "bad"):
                with self.subTest(flag=flag, value=value):
                    result = self.run_cli(flag, value)
                    self.assertEqual(result.returncode, 2)
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_cli(
                "--strict", "--preview", "3", "--output-dir", directory,
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")

    def test_console_samples_do_not_truncate_alert_exports(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_cli("--top", "2", "--output-dir", directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("FIRST 2 ALERTS", result.stdout)
            self.assertIn("9 more alerts", result.stdout)
            alerts = (Path(directory) / "alerts.jsonl").read_text()
            self.assertEqual(len(alerts.splitlines()), 11)

    def run_cli(self, *arguments, cwd=ROOT, input_text=None):
        return subprocess.run(
            [sys.executable, str(ROOT / "main.py"), *map(str, arguments)],
            cwd=cwd, input=input_text, capture_output=True,
            text=True, check=False,
        )

    def test_stdin_between_files_preserves_authentication_streak(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            first = directory / "first.log"
            last = directory / "last.log"
            first.write_text(line() + "\n", encoding="utf-8")
            last.write_text(line() + "\n", encoding="utf-8")
            destination = directory / "out"
            simulated = (
                "2026-11-23T08:00:01Z|ERROR|192.0.2.10|Alice|"
                '{"event":"login_failed"}\n'
            )
            result = self.run_cli(
                first, "-", last, "--output-dir", destination,
                input_text=simulated,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads((destination / "summary.json").read_text())
            self.assertEqual(summary["ingestion"]["valid_lines"], 3)
            self.assertEqual(summary["alerts_by_type"], {"brute_force": 1})
            self.assertEqual(
                summary["configuration"]["sources"],
                [str(first), "-", str(last)],
            )

    def test_stdin_rejects_huge_line_then_processes_next_record(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_cli(
                "-", "--max-line-length", "512",
                "--output-dir", directory,
                input_text="x" * 100_000 + "\n" + line() + "\n",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads(
                (Path(directory) / "summary.json").read_text()
            )
            self.assertEqual(summary["ingestion"]["lines"], 2)
            self.assertEqual(summary["ingestion"]["invalid_lines"], 1)
            self.assertEqual(summary["ingestion"]["valid_lines"], 1)
            self.assertEqual(
                summary["ingestion"]["rejected_by_reason"],
                {"line_too_long": 1},
            )

    def test_duplicate_stdin_is_rejected(self):
        result = self.run_cli("-", "-", input_text="")
        self.assertEqual(result.returncode, 2)
        self.assertIn("standard input (-) can appear only once", result.stderr)

    def test_default_demo_from_another_working_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "output"
            result = self.run_cli("--output-dir", destination, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads((destination / "summary.json").read_text())
            self.assertEqual(summary["ingestion"]["valid_lines"], 24)
            self.assertEqual(summary["total_alerts"], 11)
            alerts = (destination / "alerts.jsonl").read_text().splitlines()
            self.assertEqual(len(alerts), 11)
            self.assertTrue(all(
                isinstance(json.loads(value), dict) for value in alerts
            ))
            audit = json.loads((destination / "audit.json").read_text())
            self.assertIn("locals", audit)

    def test_failed_strict_run_preserves_existing_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory)
            paths = [destination / name for name in (
                "summary.json", "alerts.jsonl", "audit.json"
            )]
            for path in paths:
                path.write_text(
                    "previous successful output", encoding="utf-8"
                )
            result = self.run_cli("--strict", "--output-dir", destination)
            self.assertEqual(result.returncode, 1)
            self.assertIn("line 9", result.stderr)
            self.assertTrue(all(
                path.read_text() == "previous successful output"
                for path in paths
            ))
            self.assertEqual(len(list(destination.iterdir())), 3)

    def test_missing_input_and_invalid_utf8_are_reported_cleanly(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            broken = directory / "invalid.log"
            broken.write_bytes(b"\xff\xfe\n")
            for source in (directory / "missing.log", broken):
                with self.subTest(source=source):
                    result = self.run_cli(
                        source, "--output-dir", directory / "out"
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("Error:", result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertFalse((directory / "out/summary.json").exists())

    def test_source_output_collision_and_hardlink_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            source = directory / "summary.json"
            content = line() + "\n"
            source.write_text(content, encoding="utf-8")
            result = self.run_cli(source, "--output-dir", directory)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(source.read_text(), content)
            alias = directory / "source.log"
            os.link(source, alias)
            result = self.run_cli(alias, "--output-dir", directory)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(alias.read_text(), content)

    def test_invalid_cli_settings_and_blacklist(self):
        for arguments in (
            ("--threshold", "0"), ("--max-identities", "-1"),
            ("--max-line-length", "no"),
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.run_cli(*arguments).returncode, 2)
        with tempfile.TemporaryDirectory() as directory:
            blacklist = Path(directory) / "blacklist.txt"
            blacklist.write_text("999.999.999.999\n", encoding="utf-8")
            result = self.run_cli(
                "--blacklist", blacklist,
                "--output-dir", Path(directory) / "out",
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("invalid blacklist IP", result.stderr)

    def test_symlink_and_output_alias_collisions_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            source = directory / "source.log"
            content = line() + "\n"
            source.write_text(content, encoding="utf-8")
            destination = directory / "out"
            destination.mkdir()
            summary = destination / "summary.json"
            summary.symlink_to(source)
            result = self.run_cli(source, "--output-dir", destination)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(source.read_text(), content)
            summary.unlink()
            summary.write_text("previous output", encoding="utf-8")
            os.link(summary, destination / "audit.json")
            result = self.run_cli(source, "--output-dir", destination)
            self.assertEqual(result.returncode, 1)
            self.assertIn("output files must be distinct", result.stderr)
            self.assertEqual(summary.read_text(), "previous output")

    def test_identity_limit_aborts_without_publishing_partial_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "out"
            result = self.run_cli(
                "--max-identities", "2", "--output-dir", destination
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("max_identities", result.stderr)
            self.assertEqual(list(destination.iterdir()), [])

    def test_numeric_overflow_is_reported_without_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "out"
            for option in ("--threshold", "--max-line-length"):
                with self.subTest(option=option):
                    result = self.run_cli(
                        option, str(10**100), "--output-dir", destination
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertFalse((destination / "summary.json").exists())


if __name__ == "__main__":
    unittest.main()
