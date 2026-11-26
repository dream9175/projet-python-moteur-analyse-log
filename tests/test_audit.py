"""Portées réelles, inventaires bornés et métadonnées sans effet de bord."""

from datetime import datetime, timezone
import gc
import json
import tracemalloc
import unittest
import weakref

from log_engine.audit import build_audit, describe_scope


GLOBAL_MARKER = "global-value-must-not-be-exported"


class AuditTests(unittest.TestCase):
    def test_actual_globals_and_locals_and_function_identifiers(self):
        local_marker = "local-value-must-not-be-exported"

        def local_function():
            self.fail("introspection must not call functions")

        actual = build_audit(globals(), locals(), scope_name="audit-test")
        self.assertEqual(actual["scope"], "audit-test")
        self.assertIn("GLOBAL_MARKER", actual["globals"])
        self.assertNotIn("local_marker", actual["globals"])
        self.assertIn("local_marker", actual["locals"])
        function = actual["locals"]["local_function"]
        self.assertEqual(function["type"], "function")
        self.assertEqual(function["module"], __name__)
        self.assertEqual(
            function["qualified_name"], local_function.__qualname__
        )
        self.assertEqual(
            datetime.fromisoformat(actual["captured_at"]).tzinfo, timezone.utc
        )
        text = json.dumps(actual, allow_nan=False)
        self.assertNotIn(GLOBAL_MARKER, text)
        self.assertNotIn(local_marker, text)

    def test_shadowed_names_remain_in_separate_scopes(self):
        actual = build_audit({"value": 12}, {"value": "abc"})
        self.assertEqual(actual["globals"]["value"], {"type": "int"})
        self.assertEqual(actual["locals"]["value"],
                         {"type": "str", "size": 3})

    def test_report_limit_is_deterministic_and_omissions_are_explicit(self):
        values = {name: 1 for name in ("zeta", "beta", "alpha", "delta")}
        values["__internal"] = object()
        actual = build_audit(values, {}, max_variables=2)
        self.assertEqual(list(actual["globals"]), ["alpha", "beta"])
        self.assertEqual(actual["scope_counts"]["globals"],
                         {"available": 4, "reported": 2, "omitted": 2})
        self.assertEqual(actual["scope_counts"]["locals"],
                         {"available": 0, "reported": 0, "omitted": 0})
        self.assertEqual(actual["limit_per_scope"], 2)
        self.assertEqual(len(values), 5)

    def test_no_repr_custom_length_recursion_or_iterator_consumption(self):
        class HostileList(list):
            def __len__(self):
                raise AssertionError("custom len must not be called")

            def __repr__(self):
                raise AssertionError("repr must not be called")

        cyclic = []
        cyclic.append(cyclic)
        iterator = iter(["first", "second"])

        def unusual_function():
            pass

        unusual_function.__module__ = HostileList(["private-data"])
        actual = describe_scope({
            "items": HostileList([1, 2]), "cyclic": cyclic,
            "stream": iterator, "function": len, "unusual": unusual_function,
        })
        self.assertEqual(actual["items"], {"type": "HostileList", "size": 2})
        self.assertEqual(actual["cyclic"]["size"], 1)
        self.assertNotIn("size", actual["stream"])
        self.assertEqual(actual["function"]["qualified_name"], "len")
        self.assertIsNone(actual["unusual"]["module"])
        self.assertEqual(next(iterator), "first")
        json.dumps(actual, allow_nan=False)

    def test_sensitive_names_hide_values_and_lengths(self):
        values = {name: "sensitive-data" for name in (
            "PASSWORD", "access_token", "payload", "api_key", "cookie"
        )}
        actual = describe_scope(values)
        for name in values:
            self.assertEqual(actual[name], {"type": "str", "redacted": True})
        self.assertNotIn("sensitive-data", json.dumps(actual))

    def test_inventory_does_not_keep_inspected_objects_alive(self):
        class Probe:
            pass

        probe = Probe()
        reference = weakref.ref(probe)
        scope = {"probe": probe}
        actual = build_audit(scope, {})
        del probe, scope
        gc.collect()
        self.assertIsNone(reference())
        self.assertEqual(actual["globals"]["probe"], {"type": "Probe"})

    def test_large_scope_uses_bounded_selection_memory(self):
        scope = {f"variable_{number:05d}": None for number in range(20_000)}
        tracemalloc.start()
        try:
            actual = build_audit(scope, {}, max_variables=5)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(len(actual["globals"]), 5)
        self.assertEqual(actual["scope_counts"]["globals"]["omitted"], 19_995)
        self.assertLess(peak, 256 * 1024)

    def test_invalid_scope_and_limits_fail_clearly(self):
        for maximum in (0, -1, True, 1.5):
            with self.subTest(maximum=maximum):
                with self.assertRaises(ValueError):
                    build_audit({}, {}, max_variables=maximum)
        for scope in ([], {1: "value"}):
            with self.subTest(scope=scope):
                with self.assertRaises(ValueError):
                    describe_scope(scope)
        with self.assertRaises(ValueError):
            build_audit({}, {}, scope_name=" ")
