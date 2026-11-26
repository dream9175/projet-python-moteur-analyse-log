"""Attentes indépendantes pour la détection et les opérations d'ensembles."""

from datetime import datetime, timezone
import json
import random
import unittest

from log_engine.analysis import Analyzer
from log_engine.security_rules import (
    apply_security_rules, blacklist_rule, critical_rule,
)


def record(event="login_failed", ip="192.0.2.1", user="Alice", level="ERROR"):
    return {
        "timestamp": datetime(2026, 11, 23, 8, 0, tzinfo=timezone.utc),
        "ip": ip,
        "user": user,
        "level": level,
        "event": event,
    }


class AnalysisTests(unittest.TestCase):
    def test_counts_error_addresses_and_all_four_set_operations(self):
        analyzer = Analyzer(frozenset({"192.0.2.2", "192.0.2.3"}))
        analyzer.observe(record("request", "192.0.2.1", level="INFO"))
        analyzer.observe(record("request", "192.0.2.1", level="ERROR"))
        analyzer.observe(record(
            "request", "192.0.2.2", user="Bob", level="CRITICAL"
        ))
        summary = analyzer.summary()
        self.assertEqual(summary["total_records"], 3)
        self.assertEqual(summary["counts_by_user"], {"Alice": 2, "Bob": 1})
        self.assertEqual(
            summary["counts_by_level"], {"INFO": 1, "ERROR": 1, "CRITICAL": 1}
        )
        self.assertEqual(summary["error_ips"], ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(summary["set_operations"], {
            "union": ["192.0.2.1", "192.0.2.2", "192.0.2.3"],
            "intersection": ["192.0.2.2"],
            "difference": ["192.0.2.1"],
            "symmetric_difference": ["192.0.2.1", "192.0.2.3"],
        })
        self.assertEqual(json.loads(json.dumps(summary)), summary)

    def test_interleaving_unrelated_events_and_success_reset(self):
        analyzer = Analyzer(frozenset(), threshold=3)
        self.assertEqual(analyzer.observe(record()), [])
        self.assertEqual(analyzer.observe(record(user="Bob")), [])
        self.assertEqual(analyzer.observe(record()), [])
        self.assertEqual(analyzer.observe(record("request")), [])
        self.assertEqual(
            analyzer.observe(record("login_success", user="Bob")), []
        )
        self.assertEqual(analyzer.observe(record())[0]["type"], "brute_force")
        self.assertEqual(analyzer.observe(record()), [])
        self.assertEqual(analyzer.observe(record("login_success")), [])
        self.assertEqual(analyzer.observe(record()), [])
        self.assertEqual(analyzer.observe(record()), [])
        alert = analyzer.observe(record())[0]
        self.assertEqual(alert["details"]["consecutive_failures"], 3)
        self.assertEqual(analyzer.summary()["brute_force"]["alerts"], 2)

    def test_success_before_threshold_restarts_streak(self):
        analyzer = Analyzer(frozenset(), threshold=3)
        events = ["login_failed", "login_failed", "login_success",
                  "login_failed", "login_failed", "login_failed"]
        self.assertEqual(
            [len(analyzer.observe(record(event))) for event in events],
            [0, 0, 0, 0, 0, 1],
        )

    def test_detection_matches_simple_reference_on_mixed_streams(self):
        for threshold in (1, 2, 3, 7):
            analyzer = Analyzer(frozenset(), threshold=threshold)
            reference = {}
            random_source = random.Random(143)
            for _ in range(500):
                user = random_source.choice(("Alice", "Bob", "Charlie"))
                ip = random_source.choice(("192.0.2.1", "192.0.2.2"))
                event = random_source.choice((
                    "login_failed", "login_failed", "login_success", "request"
                ))
                identity = (ip, user)
                count = reference.get(identity, 0)
                expected = False
                if event == "login_success":
                    reference[identity] = 0
                elif event == "login_failed":
                    count += 1
                    reference[identity] = count
                    expected = count == threshold
                with self.subTest(
                    threshold=threshold, event=event, identity=identity
                ):
                    actual = bool(analyzer.observe(record(event, ip, user)))
                    self.assertEqual(actual, expected)

    def test_cardinality_limits_fail_before_partial_aggregation(self):
        analyzer = Analyzer(frozenset(), max_identities=2)
        analyzer.observe(record(ip="192.0.2.1", user="Alice"))
        analyzer.observe(record(ip="192.0.2.2", user="Bob"))
        before = analyzer.summary()
        for values in (
            {"ip": "192.0.2.3", "user": "Alice"},
            {"ip": "192.0.2.1", "user": "Charlie"},
            {"ip": "192.0.2.1", "user": "Bob"},
        ):
            with self.subTest(values=values):
                with self.assertRaises(ValueError):
                    analyzer.observe(record(**values))
                self.assertEqual(analyzer.summary(), before)

    def test_invalid_configuration_and_empty_summary(self):
        for options in (
            {"threshold": 0}, {"threshold": True}, {"threshold": -1},
            {"threshold": 10**100},
            {"max_identities": 0}, {"max_identities": True},
        ):
            with self.subTest(options=options):
                with self.assertRaises(ValueError):
                    Analyzer(frozenset(), **options)
        with self.assertRaises(ValueError):
            Analyzer(frozenset({"192.0.2.1", "192.0.2.2"}), max_identities=1)
        self.assertEqual(Analyzer(frozenset()).summary()["total_records"], 0)


class RuleTests(unittest.TestCase):
    def test_builtin_rules_and_no_rules(self):
        source = record(level="CRITICAL")
        alerts = apply_security_rules(
            blacklist_rule, critical_rule, record=source,
            blacklist=frozenset({"192.0.2.1"}),
        )
        self.assertEqual(
            [alert["type"] for alert in alerts], ["blacklist", "critical"]
        )
        self.assertEqual(apply_security_rules(record=source), [])
        self.assertEqual(
            apply_security_rules(critical_rule, record=record()), []
        )
        self.assertEqual(json.loads(json.dumps(alerts)), alerts)

    def test_custom_function_receives_dynamic_keyword_configuration(self):
        seen = []

        def custom(source, **configuration):
            seen.append(configuration["minimum"])
            return {
                "type": "custom", "ip": source["ip"], "user": source["user"],
                "timestamp": source["timestamp"].isoformat(),
                "details": {"minimum": configuration["minimum"]},
            }

        alerts = apply_security_rules(custom, record=record(), minimum=7)
        self.assertEqual(seen, [7])
        self.assertEqual(alerts[0]["details"], {"minimum": 7})

    def test_invalid_rule_configuration_and_outputs_raise(self):
        calls = (
            lambda: apply_security_rules(),
            lambda: apply_security_rules(42, record=record()),
            lambda: apply_security_rules(
                blacklist_rule, record=record(), blacklist=set()
            ),
            lambda: apply_security_rules(
                lambda *args, **kwargs: 3, record=record()
            ),
            lambda: apply_security_rules(
                lambda *args, **kwargs: {}, record=record()
            ),
        )
        for call in calls:
            with self.subTest(call=call):
                with self.assertRaises(ValueError):
                    call()


if __name__ == "__main__":
    unittest.main()
