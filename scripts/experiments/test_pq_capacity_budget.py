"""Check arithmetic invariants without running GPU or any blockchain network."""
import unittest
from pq_capacity_budget import (
    ML_DSA_65_SIGNATURE_BYTES, ML_DSA_65_PUBLIC_KEY_BYTES, budget,
)


class PQBudgetTests(unittest.TestCase):
    def test_global_signature_cost_never_vanishes_with_sharding(self):
        for shards in (1, 4, 16, 64, 4096):
            with self.subTest(shards=shards):
                report = budget(1_000_000, shards, 7)
                self.assertEqual(report["minimum_global_signature_bytes_per_second"], 3_309_000_000)
                self.assertEqual(
                    report["minimum_per_shard_signature_bytes_per_second"] * shards,
                    report["minimum_global_signature_bytes_per_second"],
                )

    def test_public_key_bytes_are_additional(self):
        plain = budget(100, 4, 7)
        with_key = budget(100, 4, 7, include_key=True)
        self.assertEqual(
            with_key["minimum_global_wire_bytes_per_second"]
            - plain["minimum_global_wire_bytes_per_second"],
            100 * ML_DSA_65_PUBLIC_KEY_BYTES,
        )

    def test_qc_byte_budget_not_aggregation_claim(self):
        report = budget(1000, 4, 7)
        self.assertEqual(report["ml_dsa_65_qc_signature_bytes_at_committee_size"],
                         7 * ML_DSA_65_SIGNATURE_BYTES)
        self.assertIn("THEORETICAL", report["kind"])

    def test_bounds_fail_closed(self):
        for tps, shards, voters in ((0, 1, 1), (-1, 1, 1),
                                    (1, 0, 1), (1, 4097, 1),
                                    (1, 1, 0), (1, 1, 4097)):
            with self.subTest(tps=tps, shards=shards, voters=voters):
                with self.assertRaises(ValueError):
                    budget(tps, shards, voters)


if __name__ == "__main__":
    unittest.main()
