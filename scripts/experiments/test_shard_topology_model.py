"""Offline regression tests; not production BFT or QC verification."""

import unittest

from shard_topology_model import (
    MAX_SHARDS,
    MAX_U64,
    Topology,
    account_shard,
    eligible_existing_object,
    existing_object_shard,
    proposed_expansion,
)


class TopologyModelTests(unittest.TestCase):
    def setUp(self):
        self.network = bytes([7]) * 32
        self.old = Topology(self.network, revision=3, activation_height=100, shard_count=4)

    def test_expansion_preserves_preexisting_object_owner(self):
        new = Topology(self.network, revision=4, activation_height=200, shard_count=16)
        self.assertEqual(proposed_expansion(self.old, new), new)
        account = bytes([255]) * 8 + bytes(24)
        old_owner = account_shard(account, self.old.shard_count)
        encoded_id = old_owner.to_bytes(4, "big") + bytes(28)
        self.assertTrue(eligible_existing_object(encoded_id, self.old))
        self.assertTrue(eligible_existing_object(encoded_id, new))
        self.assertEqual(existing_object_shard(encoded_id), old_owner)
        self.assertNotEqual(account_shard(account, new.shard_count), old_owner)

    def test_rejects_cross_network_transition(self):
        new = Topology(bytes([8]) * 32, 4, 200, 16)
        with self.assertRaisesRegex(ValueError, "network mismatch"):
            proposed_expansion(self.old, new)

    def test_rejects_topology_revision_rollback_and_skip(self):
        for rev in (0, 3, 5):
            with self.subTest(rev=rev):
                with self.assertRaisesRegex(ValueError, "revision"):
                    proposed_expansion(self.old, Topology(self.network, rev, 200, 8))

    def test_rejects_activation_height_rollback(self):
        for height in (0, 99, 100):
            with self.subTest(height=height):
                with self.assertRaisesRegex(ValueError, "activation"):
                    proposed_expansion(self.old, Topology(self.network, 4, height, 8))

    def test_rejects_unsafe_shrink_or_noop(self):
        for count in (1, 4):
            with self.subTest(count=count):
                with self.assertRaisesRegex(ValueError, "only expansion"):
                    proposed_expansion(self.old, Topology(self.network, 4, 200, count))

    def test_rejects_noncanonical_bounds(self):
        invalid = (
            Topology(bytes(32), 0, 0, 4),
            Topology(b"x", 0, 0, 4),
            Topology(self.network, -1, 0, 4),
            Topology(self.network, MAX_U64 + 1, 0, 4),
            Topology(self.network, 0, -1, 4),
            Topology(self.network, 0, MAX_U64 + 1, 4),
            Topology(self.network, 0, 0, 0),
            Topology(self.network, 0, 0, MAX_SHARDS + 1),
        )
        for topology in invalid:
            with self.subTest(topology=topology):
                with self.assertRaises(ValueError):
                    topology.validate()

    def test_rejects_revision_overflow(self):
        last = Topology(self.network, MAX_U64, 100, 4)
        with self.assertRaisesRegex(ValueError, "revision"):
            proposed_expansion(last, Topology(self.network, MAX_U64, 200, 8))

    def test_object_id_and_account_id_size_rejected(self):
        with self.assertRaisesRegex(ValueError, "object_id"):
            existing_object_shard(b"short")
        with self.assertRaisesRegex(ValueError, "account_id"):
            account_shard(b"short", 4)

    def test_unknown_shard_in_current_topology_is_not_eligible(self):
        unknown = (7).to_bytes(4, "big") + bytes(28)
        self.assertFalse(eligible_existing_object(unknown, self.old))
        self.assertTrue(eligible_existing_object(
            unknown, Topology(self.network, 4, 200, 16)
        ))

    def test_no_conclusion_about_qc_validity(self):
        # The model accepts a numeric candidate with no cryptographic material.
        # Passing this test must NEVER count as authenticated finalized activation.
        self.assertEqual(
            proposed_expansion(self.old, Topology(self.network, 4, 200, 8)).shard_count,
            8,
        )


if __name__ == "__main__":
    unittest.main()
