"""Module 3 : agrégats exacts, configuration immuable et cycles bornés."""

from itertools import product
import tracemalloc
import unittest

from log_engine.analysis import Analyzer
from log_engine.pipeline import run_pipeline
from tests.helpers import line
from tests.test_analysis_rules import record


class AggregationTests(unittest.TestCase):
    def test_category_totals_include_only_accepted_records(self):
        summary = run_pipeline(iter([
            "", "bad", line(level="INFO", payload="Hello"),
            line(level="INFO", payload="Hello again"),
            line(payload={"event": "login_success"}),
            line(level="INFO", payload={}),
        ]))
        analysis = summary["analysis"]
        self.assertEqual(analysis["counts_by_category"],
                         {"auth_success": 1, "empty": 1, "message": 2})
        self.assertEqual(sum(analysis["counts_by_category"].values()),
                         analysis["total_records"])
        self.assertEqual(analysis["total_records"], 4)

    def test_category_summary_is_detached_and_handles_legacy_records(self):
        analyzer = Analyzer(frozenset())
        self.assertEqual(analyzer.summary()["counts_by_category"], {})
        analyzer.observe(record())
        first = analyzer.summary()
        self.assertEqual(first["counts_by_category"], {"uncategorized": 1})
        first["counts_by_category"]["uncategorized"] = 999
        self.assertEqual(analyzer.summary()["counts_by_category"],
                         {"uncategorized": 1})

    def test_unique_error_ips_and_counts_include_every_record_once(self):
        analyzer = Analyzer(frozenset({"192.0.2.3", "192.0.2.4"}))
        for level in ("INFO", "ERROR", "ERROR", "CRITICAL"):
            analyzer.observe(record("request", "192.0.2.1", "Alice", level))
        analyzer.observe(record("request", "192.0.2.2", "Bob", "CRITICAL"))
        analyzer.observe(record("request", "192.0.2.3", "Carol", "WARNING"))
        analyzer.observe(record("request", "192.0.2.3", "Carol", "INFO"))
        summary = analyzer.summary()
        self.assertEqual(summary["total_records"], 7)
        self.assertEqual(summary["counts_by_level"],
                         {"INFO": 2, "ERROR": 2, "CRITICAL": 2, "WARNING": 1})
        self.assertEqual(summary["counts_by_user"],
                         {"Alice": 4, "Bob": 1, "Carol": 2})
        self.assertEqual(summary["counts_by_ip"],
                         {"192.0.2.1": 4, "192.0.2.2": 1, "192.0.2.3": 2})
        self.assertEqual(summary["error_ips"], ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(summary["set_operations"]["intersection"],
                         ["192.0.2.3"])
        self.assertEqual(summary["brute_force"]["tracked_identities"], 0)

    def test_set_operations_for_empty_identical_and_disjoint_sets(self):
        first, second = "192.0.2.1", "192.0.2.2"
        # Attentes écrites à la main pour ne pas reproduire l'algorithme testé.
        cases = [
            ([], [], [[], [], [], []]),
            ([first], [], [[first], [], [first], [first]]),
            ([], [second], [[second], [], [], [second]]),
            ([first], [first], [[first], [first], [], []]),
            ([first], [second],
             [[first, second], [], [first], [first, second]]),
        ]
        keys = ("union", "intersection", "difference", "symmetric_difference")
        for active, blocked, expected in cases:
            with self.subTest(active=active, blocked=blocked):
                analyzer = Analyzer(frozenset(blocked))
                for ip in active:
                    analyzer.observe(record("request", ip, level="INFO"))
                self.assertEqual(analyzer.summary()["set_operations"],
                                 dict(zip(keys, expected)))

    def test_blacklist_is_validated_without_mutating_the_configuration(self):
        original = frozenset({" 2001:0db8:0:0::1 ", "2001:db8::1"})
        analyzer = Analyzer(original)
        self.assertEqual(analyzer.blacklist, frozenset({"2001:db8::1"}))
        self.assertIsInstance(analyzer.blacklist, frozenset)
        self.assertEqual(len(original), 2)
        for invalid in (set(), ["192.0.2.1"], frozenset({42}),
                        frozenset({"999.1.1.1"}), frozenset({""})):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    Analyzer(invalid)

    def test_canonical_ipv6_is_shared_by_aggregates_and_blacklist_rules(self):
        alerts = []
        summary = run_pipeline(iter([
            line(ip="2001:0db8:0:0::1", level="INFO", payload="request"),
            line(ip="2001:db8::1", level="ERROR", payload="request"),
        ]), blacklist=frozenset({" 2001:0db8::1 "}),
            alert_sink=alerts.append)
        analysis = summary["analysis"]
        self.assertEqual(analysis["active_ips"], ["2001:db8::1"])
        self.assertEqual(analysis["error_ips"], ["2001:db8::1"])
        self.assertEqual(analysis["counts_by_ip"], {"2001:db8::1": 2})
        self.assertEqual(analysis["set_operations"]["intersection"],
                         ["2001:db8::1"])
        self.assertEqual(summary["alerts_by_type"], {"blacklist": 2})
        self.assertEqual([alert["ip"] for alert in alerts],
                         ["2001:db8::1", "2001:db8::1"])

    def test_summary_is_detached_and_keys_are_deterministic(self):
        analyzer = Analyzer(frozenset({"192.0.2.3"}))
        analyzer.observe(record("request", "192.0.2.2", "Zoe"))
        analyzer.observe(record("request", "192.0.2.1", "Alice"))
        first = analyzer.summary()
        self.assertEqual(list(first["counts_by_user"]), ["Alice", "Zoe"])
        self.assertEqual(list(first["counts_by_ip"]),
                         ["192.0.2.1", "192.0.2.2"])
        first["counts_by_ip"]["192.0.2.1"] = 999
        first["error_ips"].clear()
        first["set_operations"]["union"].clear()
        second = analyzer.summary()
        self.assertEqual(second["counts_by_ip"]["192.0.2.1"], 1)
        self.assertEqual(second["error_ips"], ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(len(second["set_operations"]["union"]), 3)

    def test_exhaustive_short_sequences_match_a_simple_counter(self):
        events = ("login_failed", "login_success", "request")
        for threshold in (1, 2, 3, 5):
            for sequence in product(events, repeat=7):
                with self.subTest(threshold=threshold, sequence=sequence):
                    analyzer = Analyzer(frozenset(), threshold=threshold)
                    consecutive = 0
                    for event in sequence:
                        expected = False
                        if event == "login_success":
                            consecutive = 0
                        elif event == "login_failed":
                            consecutive += 1
                            expected = consecutive == threshold
                        actual = analyzer.observe(record(event))
                        self.assertEqual(bool(actual), expected)

    def test_same_user_on_different_ips_has_independent_failure_cycles(self):
        analyzer = Analyzer(frozenset(), threshold=2)
        alerts = []
        sequence = [
            ("login_failed", "192.0.2.1", "Alice"),
            ("login_failed", "192.0.2.2", "Alice"),
            ("login_success", "192.0.2.1", "Bob"),
            ("login_success", "192.0.2.1", "Alice"),
            ("login_failed", "192.0.2.2", "Alice"),
            ("login_failed", "192.0.2.1", "Alice"),
            ("login_failed", "192.0.2.1", "Alice"),
        ]
        for event, ip, user in sequence:
            alerts.extend(analyzer.observe(record(event, ip, user)))
        self.assertEqual([(alert["ip"], alert["user"]) for alert in alerts],
                         [("192.0.2.2", "Alice"), ("192.0.2.1", "Alice")])

    def test_success_discards_obsolete_history_before_the_next_failure(self):
        analyzer = Analyzer(frozenset(), threshold=128)
        for _ in range(127):
            self.assertEqual(analyzer.observe(record()), [])
        for _ in range(200):
            self.assertEqual(analyzer.observe(record("login_success")), [])
            state = analyzer._login_states[("192.0.2.1", "Alice")]
            self.assertLessEqual(len(state.events), 1)
        for _ in range(127):
            self.assertEqual(analyzer.observe(record()), [])
        self.assertEqual(analyzer.observe(record())[0]["type"], "brute_force")

    def test_long_attack_emits_once_without_retaining_record_history(self):
        analyzer = Analyzer(frozenset(), threshold=3)
        source = record()
        alerts = 0
        tracemalloc.start()
        try:
            for _ in range(20_000):
                alerts += len(analyzer.observe(source))
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(alerts, 1)
        self.assertEqual(analyzer.summary()["total_records"], 20_000)
        self.assertEqual(
            analyzer.summary()["brute_force"]["tracked_identities"], 1
        )
        self.assertLess(peak, 512 * 1024)
        analyzer.observe(record("login_success"))
        self.assertEqual(analyzer.observe(record()), [])
        self.assertEqual(analyzer.observe(record()), [])
        self.assertEqual(len(analyzer.observe(record())), 1)
