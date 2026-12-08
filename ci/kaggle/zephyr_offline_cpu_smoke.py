"""Self-contained, offline Zephyr CPU admission test for the shared Kaggle MCP.

Only the exact immutable Git commit is submitted by the trusted Cloudflare
dispatcher. This notebook is intentionally Python-only; it does not compile
or claim to test the Go consensus engine, ML-DSA, or any production network.
No third-party packages, network access, secrets, or GPU required.
"""
import hashlib
import json
import re
import sys
import unittest

EXPECTED_REPOSITORY = "the-code-learner/Zephyr-Chain"
EXPECTED_SOURCE_PATH = "ci/kaggle/zephyr_offline_cpu_smoke.py"
MAX_SHARDS = 4096
MAX_U64 = (1 << 64) - 1
ML_DSA_65_SIGNATURE_BYTES = 3309
ML_DSA_65_PUBLIC_KEY_BYTES = 1952


def shard_for_new_account(account_id, shard_count):
    if len(account_id) != 32 or not 1 <= shard_count <= MAX_SHARDS:
        raise ValueError("invalid input")
    return int.from_bytes(account_id[:8], "big") % shard_count


def shard_for_existing_object(object_id):
    if len(object_id) != 32:
        raise ValueError("invalid object")
    return int.from_bytes(object_id[:4], "big")


def authorize_numeric_expansion(old, new):
    # Numeric model ONLY: this never verifies QC or activates a topology.
    for topology in (old, new):
        network, revision, height, count = topology
        if not (len(network) == 32 and any(network)
                and 0 <= revision <= MAX_U64
                and 0 <= height <= MAX_U64
                and 1 <= count <= MAX_SHARDS):
            raise ValueError("malformed topology")
    if old[0] != new[0] or old[1] == MAX_U64 or new[1] != old[1] + 1:
        raise ValueError("unsafe topology transition")
    if new[2] <= old[2] or new[3] <= old[3]:
        raise ValueError("unsafe topology transition")
    return new


class OfflineSmoke(unittest.TestCase):
    def setUp(self):
        self.network = bytes([7]) * 32
        self.original = (self.network, 3, 100, 4)

    def test_numeric_expansion_preserves_stored_object_shard(self):
        expanded = authorize_numeric_expansion(
            self.original, (self.network, 4, 200, 16))
        account = bytes([255]) * 8 + bytes(24)
        stored_object_id = shard_for_new_account(account, 4).to_bytes(4, "big") + bytes(28)
        self.assertEqual(shard_for_existing_object(stored_object_id), 3)
        self.assertNotEqual(shard_for_new_account(account, expanded[3]), 3)

    def test_rejects_replayed_epoch_and_rollback(self):
        for proposal in (
            (self.network, 3, 200, 8),
            (self.network, 4, 100, 8),
            (self.network, 4, 200, 4),
            (bytes([8]) * 32, 4, 200, 8),
        ):
            with self.subTest(proposal=proposal[1:]):
                with self.assertRaises(ValueError):
                    authorize_numeric_expansion(self.original, proposal)

    def test_rejects_excessive_shards(self):
        with self.assertRaises(ValueError):
            authorize_numeric_expansion(
                self.original, (self.network, 4, 200, MAX_SHARDS + 1))

    def test_signature_byte_budget_remains_global_under_sharding(self):
        for shard_count in (1, 4, 16, 64, 4096):
            with self.subTest(shards=shard_count):
                global_bytes = ML_DSA_65_SIGNATURE_BYTES * 1_000_000
                per_shard = global_bytes / shard_count
                self.assertEqual(global_bytes, per_shard * shard_count)
                self.assertEqual(global_bytes, 3_309_000_000)

    def test_public_key_byte_overhead(self):
        self.assertEqual(
            1_000_000 * (ML_DSA_65_PUBLIC_KEY_BYTES + ML_DSA_65_SIGNATURE_BYTES),
            5_261_000_000,
        )


def provider_provenance():
    repo = globals().get("POSTMASTER_APPROVED_REPO", "")
    path = globals().get("POSTMASTER_SOURCE_PATH", "")
    sha = globals().get("POSTMASTER_APPROVED_SHA", "")
    if (repo != EXPECTED_REPOSITORY
            or path != EXPECTED_SOURCE_PATH
            or not isinstance(sha, str)
            or not re.fullmatch(r"[a-f0-9]{40}", sha)):
        raise RuntimeError("no valid immutable Zephyr MCP source provenance")
    return sha


def run_smoke():
    sha = provider_provenance()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(OfflineSmoke)
    outcome = unittest.TextTestRunner(verbosity=2).run(suite)
    evidence = {
        "kind": "ZEPHYR_KAGGLE_OFFLINE_CPU_ADMISSION_V1",
        "repository": EXPECTED_REPOSITORY,
        "approved_sha": sha,
        "source_path": EXPECTED_SOURCE_PATH,
        "test_count": outcome.testsRun,
        "failures": len(outcome.failures),
        "errors": len(outcome.errors),
        "status": "PASS" if outcome.wasSuccessful() and outcome.testsRun == 5 else "FAIL",
        "go_consensus_covered": False,
        "pq_crypto_covered": False,
        "qc_finality_covered": False,
        "gpu_used": False,
    }
    print("ZEPHYR_CPU_ADMISSION_RECEIPT_JSON=" +
          json.dumps(evidence, sort_keys=True, separators=(",", ":")))
    if evidence["status"] != "PASS":
        raise RuntimeError("Zephyr CPU sanity regression failed")
    return evidence


run_smoke()
