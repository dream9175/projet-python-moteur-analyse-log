"""Vérifie la reproductibilité et la génération progressive des logs."""

from collections import Counter
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from log_engine.models import ParseStats
from log_engine.transformation import transform_records
from tools.generate_logs import generate_lines


ROOT = Path(__file__).resolve().parents[1]


class GeneratorTests(unittest.TestCase):
    def test_reproducible_input_and_fixed_cardinality(self):
        first = list(generate_lines(60, identities=5))
        self.assertEqual(first, list(generate_lines(60, identities=5)))
        records = [json.loads(line) for line in first]
        self.assertEqual(len(records), 60)
        self.assertEqual(len({record["user"] for record in records}), 5)
        self.assertEqual(
            Counter(record["payload"]["event"] for record in records),
            {"login_failed": 20, "login_success": 5, "request": 35},
        )
        networks = [
            ipaddress.ip_network(network)
            for network in (
                "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"
            )
        ]
        for record in records:
            address = ipaddress.ip_address(record["ip"])
            self.assertTrue(any(address in network for network in networks))

    def test_large_requested_stream_is_lazy(self):
        lines = generate_lines(10**12)
        self.assertIs(iter(lines), lines)
        self.assertEqual(json.loads(next(lines))["user"], "user_000000")
        lines.close()

    def test_varied_volume_is_reproducible_and_unequal(self):
        first = list(generate_lines(3000, identities=12, varied=True))
        self.assertEqual(
            first, list(generate_lines(3000, identities=12, varied=True))
        )
        self.assertNotEqual(
            first, list(generate_lines(3000, identities=12, varied=True,
                                       seed=43))
        )
        stats = ParseStats()
        records = list(transform_records(first, stats))
        counts = Counter(record["user"] for record in records)
        self.assertGreater(counts["user_000000"], counts["user_000011"])
        self.assertEqual(stats.lines, 3000)
        self.assertGreater(stats.blank_lines, 0)
        self.assertGreater(stats.invalid_lines, 0)
        self.assertEqual(sum(counts.values()), stats.valid_lines)
        self.assertGreater(len({record["category"] for record in records}), 6)
        self.assertEqual(
            {record["level"] for record in records},
            {"INFO", "WARNING", "ERROR", "CRITICAL"},
        )
        self.assertTrue(any("|" in line for line in first))

    def test_invalid_counts_and_identity_counts(self):
        for count, identities in ((-1, 2), (1, 0), (True, 2), (1, False)):
            with self.subTest(count=count, identities=identities):
                with self.assertRaises(ValueError):
                    next(generate_lines(count, identities))
        self.assertEqual(list(generate_lines(0)), [])

    def test_cli_file_output(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "nested" / "logs.jsonl"
            result = subprocess.run(
                [
                    sys.executable, "-m", "tools.generate_logs",
                    "--count", "9",
                    "--identities", "3", "--output", str(destination),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(destination.read_text().splitlines()), 9)


if __name__ == "__main__":
    unittest.main()
