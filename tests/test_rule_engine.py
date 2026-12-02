"""Composition des règles, paramètres dynamiques et cas d'échec."""

from contextlib import redirect_stderr
from copy import deepcopy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import main
from log_engine.parsing import parse_line
from log_engine.pipeline import run_pipeline
from log_engine.security_rules import (
    DEFAULT_RULES, RuleExecutionError, apply_security_rules, blacklist_rule,
)
from log_engine.transformation import normalize_record
from tests.helpers import line
from tools.demo_rules import watched_user_rule


ROOT = Path(__file__).resolve().parents[1]


def alert(source, kind="custom", **details):
    return {
        "type": kind, "ip": source["ip"], "user": source["user"],
        "timestamp": source["timestamp"].isoformat(), "details": details,
    }


class RuleEngineTests(unittest.TestCase):
    def test_rule_order_optional_results_and_dynamic_keywords(self):
        seen = []

        def first(source, *, minimum, label):
            seen.append(("first", minimum, label))
            return alert(source, "first", minimum=minimum)

        def skipped(source, **config):
            seen.append(("skipped", config["minimum"], config["label"]))
            config.clear()  # Le dictionnaire **kwargs est local à la fonction.
            return None

        def last(source, **config):
            seen.append(("last", config["minimum"], config["label"]))
            return alert(source, "last", label=config["label"])

        source = normalize_record(parse_line(line()))
        for minimum, label in ((0, "first run"), (7, "second run")):
            actual = apply_security_rules(
                first, skipped, last, record=source,
                minimum=minimum, label=label,
            )
            self.assertEqual([item["type"] for item in actual],
                             ["first", "last"])
            self.assertEqual(seen[-3:], [
                ("first", minimum, label), ("skipped", minimum, label),
                ("last", minimum, label),
            ])

    def test_invalid_later_rule_prevents_any_rule_execution(self):
        seen = []

        def valid(source, **config):
            seen.append(source)

        with self.assertRaisesRegex(ValueError, "rule 2 is not callable"):
            apply_security_rules(valid, "invalid", record=parse_line(line()))
        self.assertEqual(seen, [])

    def test_pipeline_validates_configuration_before_reading_input(self):
        def source():
            self.fail("invalid rule configuration must not consume logs")
            yield line()

        for options in (
            {"rules": (object(),)}, {"rules": None},
            {"rule_config": []}, {"rule_config": {1: "value"}},
            {"rule_config": {"record": {}}},
            {"rule_config": {"blacklist": frozenset()}},
        ):
            with self.subTest(options=options):
                with self.assertRaises(ValueError):
                    run_pipeline(source(), **options)

    def test_pipeline_freezes_rule_order_and_top_level_configuration(self):
        seen = []

        def custom(source, **config):
            seen.append(config["minimum"])
            return alert(source, minimum=config["minimum"])

        functions = [custom]
        settings = {"minimum": 7}

        def source():
            functions.clear()
            settings["minimum"] = 99
            yield line()

        summary = run_pipeline(source(), rules=functions, rule_config=settings)
        self.assertEqual(seen, [7])
        self.assertEqual(summary["alerts_by_type"], {"custom": 1})

    def test_empty_rule_selection_keeps_stateful_detection(self):
        summary = run_pipeline(
            (line(level="CRITICAL") for _ in range(3)), rules=(),
            blacklist=frozenset({"192.0.2.10"}),
        )
        self.assertEqual(summary["ingestion"]["valid_lines"], 3)
        self.assertEqual(summary["alerts_by_type"], {"brute_force": 1})

    def test_custom_rule_can_replace_or_extend_default_rules(self):
        for rules, expected in (
            ((watched_user_rule,), {"watched_user": 1}),
            ((*DEFAULT_RULES, watched_user_rule),
             {"critical": 1, "watched_user": 1}),
        ):
            with self.subTest(rules=rules):
                result = run_pipeline(
                    iter([line(level="CRITICAL", user="Bob")]), rules=rules,
                    rule_config={"watched_users": frozenset({"Bob"})},
                )
                self.assertEqual(result["alerts_by_type"], expected)

    def test_rule_failure_keeps_original_cause_and_stops_later_rules(self):
        original = LookupError("diagnostic cause")
        seen = []

        def broken(source, **config):
            raise original

        def later(source, **config):
            seen.append(source)

        with self.assertRaisesRegex(RuleExecutionError, "broken") as caught:
            apply_security_rules(broken, later, record=parse_line(line()))
        self.assertIs(caught.exception.__cause__, original)
        self.assertEqual(seen, [])

    def test_process_interrupts_and_memory_failure_are_not_wrapped(self):
        for failure in (KeyboardInterrupt(), SystemExit(2), MemoryError()):
            with self.subTest(failure=type(failure).__name__):
                def interrupted(source, **config):
                    raise failure

                with self.assertRaises(type(failure)) as caught:
                    apply_security_rules(
                        interrupted, record=parse_line(line())
                    )
                self.assertIs(caught.exception, failure)

    def test_malformed_and_non_json_alerts_identify_the_rule(self):
        source = parse_line(line())
        cycle = {}
        cycle["self"] = cycle
        malformed = [
            42, {}, {**alert(source), "type": "  "},
            {**alert(source), "details": []},
            alert(source, value={1, 2}), alert(source, value=float("nan")),
            alert(source, value=float("inf")), alert(source, value=cycle),
        ]
        for result in malformed:
            with self.subTest(result_type=type(result).__name__):
                def malformed_rule(source, **config):
                    return result

                with self.assertRaisesRegex(ValueError, "malformed_rule"):
                    apply_security_rules(malformed_rule, record=source)

    def test_builtin_rules_leave_inputs_unchanged_and_match_ipv6(self):
        source = normalize_record(parse_line(line(
            ip="2001:db8::1", level="CRITICAL",
        )))
        before = deepcopy(source)
        settings = {"blacklist": frozenset({" 2001:0db8::1 "})}
        actual = apply_security_rules(
            *DEFAULT_RULES, record=source, **settings
        )
        self.assertEqual([item["type"] for item in actual],
                         ["blacklist", "critical"])
        self.assertEqual(source, before)
        self.assertEqual(
            settings["blacklist"], frozenset({" 2001:0db8::1 "})
        )
        with self.assertRaises(ValueError):
            apply_security_rules(
                blacklist_rule, record=source, blacklist=frozenset({"bad"})
            )

    def test_cli_rule_failure_preserves_existing_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory)
            names = ("summary.json", "alerts.jsonl", "audit.json")
            for name in names:
                (destination / name).write_text("previous report\n")
            stderr = io.StringIO()
            with patch.object(
                sys, "argv", ["main.py", "--output-dir", directory]
            ), patch(
                "main.run_pipeline", side_effect=RuleExecutionError("broken")
            ), redirect_stderr(stderr):
                status = main.main()
            self.assertEqual(status, 1)
            self.assertIn("broken", stderr.getvalue())
            for name in names:
                self.assertEqual((destination / name).read_text(),
                                 "previous report\n")
            self.assertEqual(len(list(destination.iterdir())), 3)

    def test_executable_custom_rule_demo(self):
        result = subprocess.run(
            [sys.executable, "-m", "tools.demo_rules"], cwd=ROOT,
            text=True, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["ingestion"]["valid_lines"], 24)
        self.assertEqual(summary["total_alerts"], 17)
        self.assertEqual(summary["alerts_by_type"], {
            "blacklist": 6, "critical": 2, "brute_force": 3,
            "watched_user": 6,
        })
