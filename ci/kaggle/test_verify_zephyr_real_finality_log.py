"""Adversarial authenticated GitHub/Kaggle receipts for real V2 block commits.

Python may correlate two independently acquired receipts. Only the exact-source
Go VerifyCertificate/GlobalHeader verifier can report cryptographic PASS.
"""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import verify_zephyr_real_finality_log as proof

SHA = "abcdef0123456789abcdef0123456789abcdef01"
SERVER_PEER = "12D3KooWRQtB6wF8su1NkGq21HN3SYWNk34APkPofFhLkkrbxKkq"
KAGGLE_PEER = "12D3KooWGtq8DHvrBbdGZQdZXVMAGhEhS8BLS8h94fbNoQiPCG9Y"
SERVER_KEY = "04" + "ab" * 64
KAGGLE_KEY = "04" + "cd" * 64


def public_proof():
    return {
        "kind": proof.PROOF_KIND, "status": "PASS", "scope": proof.SCOPE,
        "challenge": {"kind": proof.PROOF_KIND, "run_sha": SHA,
                      "run_id": 8675, "nonce": "0123456789abcdef0123456789abcdef"},
        "server_peer_id": SERVER_PEER, "client_peer_id": KAGGLE_PEER,
        "server_public": SERVER_KEY, "client_public": KAGGLE_KEY,
        "network_id": "e" * 64, "validator_root": "f" * 64,
        "height_one": {
            "Header": {"Height": 1}, "Certificate": {"Height": 1},
            "Commitments": [], "Validators": {},
        },
        "height_two": {
            "Header": {"Height": 2}, "Certificate": {"Height": 2},
            "Commitments": [], "Validators": {},
        },
        "actual_finalized_blocks": 2, "no_quorum_verified": True,
        "no_quorum_proposer": "github",
        "independent_operator_custody": False,
        "durable_block_recovery_proven": False,
    }


def kaggle_receipt(server):
    roster = {
        "version": 2, "chainName": "github-kaggle-real-v2-empty-block-lab-not-mainnet",
        "genesisUnix": 1, "initialShardCount": 1, "maxShardCount": 1,
        "nativeSymbol": "ZPH", "allocations": [],
        "validators": [
            {"consensusPublicKey": SERVER_KEY, "votingPower": "1"},
            {"consensusPublicKey": KAGGLE_KEY, "votingPower": "1"},
        ],
    }
    return {
        "kind": proof.KIND, "provider": "kaggle-cpu",
        "status": "PASS", "source_sha": SHA,
        "github_run_id": 8675, "scope": proof.PROVIDER_SCOPE,
        "gpu_used": False, "public_proof": server,
        "public_genesis": roster,
        "public_proof_sha256": __import__("hashlib").sha256(proof.canonical(server)).hexdigest(),
    }


def log_of(r, provider_stdout=True):
    line = proof.KAGGLE_MARKER + json.dumps(r, sort_keys=True, separators=(",", ":"))
    if provider_stdout:
        return json.dumps({"stream_name": "stdout", "data": line + "\n"}) + "\n"
    return line + "\n"


class RealV2TwoProviderProofTests(unittest.TestCase):
    def test_strict_two_provider_receipts_match_without_implying_crypto_pass(self):
        server = public_proof()
        result = proof.correlate(log_of(kaggle_receipt(server)), server, SHA, 8675)
        self.assertEqual(result["status"], "RECEIPTS_MATCHED_AWAITING_CRYPTO_VERIFICATION")
        self.assertEqual(result["finalized_blocks"], 2)
        self.assertEqual(result["provider_count"], 2)
        self.assertFalse(result["independent_operator_custody"])
        self.assertFalse(result["durable_block_recovery_proven"])

    def test_no_stdout_source_echo_stderr_or_duplicate_receipt(self):
        server = public_proof()
        received = kaggle_receipt(server)
        raw = proof.KAGGLE_MARKER + json.dumps(received)
        for log in (
            json.dumps({"stream_name": "stderr", "data": raw}),
            json.dumps({"cell_type": "code", "source": raw}),
            log_of(received) + log_of(received),
            "",
        ):
            with self.subTest(log=log[:80]), self.assertRaises(ValueError):
                proof.correlate(log, server, SHA, 8675)

    def test_duplicate_keys_are_rejected(self):
        with self.assertRaises(ValueError):
            json.loads('{"height":1,"height":2}', object_pairs_hook=proof.unique_json_pairs)
        server = public_proof()
        bad = proof.KAGGLE_MARKER + json.dumps(kaggle_receipt(server))[:-1] + ',"status":"PASS"}'
        with self.assertRaises(ValueError):
            proof.correlate(bad, server, SHA, 8675)

    def test_wrong_provider_identity_run_source_and_gpu_rejected(self):
        server = public_proof()
        for key, value in (
            ("kind", "MAINNET_GO"), ("provider", "github"), ("status", "ERROR"),
            ("source_sha", "f" * 40), ("github_run_id", True),
            ("github_run_id", 2024), ("scope", "real_bft_mainnet"),
            ("gpu_used", True), ("public_proof_sha256", "0" * 64),
        ):
            with self.subTest(key=key):
                bad = dict(kaggle_receipt(server))
                bad[key] = value
                with self.assertRaises(ValueError):
                    proof.correlate(log_of(bad), server, SHA, 8675)

    def test_forged_finality_and_nonquorum_flags_rejected(self):
        for key, value in (
            ("kind", "synthetic"), ("scope", "mainnet_go"),
            ("status", "BROKEN"), ("actual_finalized_blocks", 0),
            ("actual_finalized_blocks", True),
            ("no_quorum_verified", False),
            ("no_quorum_proposer", "unknown"),
            ("independent_operator_custody", True),
            ("durable_block_recovery_proven", True),
            ("server_public", KAGGLE_KEY),
            ("client_peer_id", SERVER_PEER),
        ):
            with self.subTest(key=key):
                bad = dict(public_proof())
                bad[key] = value
                with self.assertRaises(ValueError):
                    proof.correlate(log_of(kaggle_receipt(bad)), bad, SHA, 8675)

    def test_genesis_roster_height_and_public_receipt_disagreement_rejected(self):
        s = public_proof()
        bad = kaggle_receipt(s)
        bad["public_genesis"] = dict(bad["public_genesis"], chainName="production")
        with self.assertRaises(ValueError):
            proof.correlate(log_of(bad), s, SHA, 8675)
        bad = kaggle_receipt(s)
        bad["public_genesis"]["validators"][1]["consensusPublicKey"] = SERVER_KEY
        with self.assertRaises(ValueError):
            proof.correlate(log_of(bad), s, SHA, 8675)
        for value in (0, 3, True):
            with self.subTest(value=value):
                changed = public_proof()
                changed["height_two"] = {
                    "Header": {"Height": value}, "Certificate": {"Height": 2},
                    "Commitments": [], "Validators": {},
                }
                with self.assertRaises(ValueError):
                    proof.correlate(log_of(kaggle_receipt(changed)), changed, SHA, 8675)

    def test_independent_go_cryptographic_finality_is_mandatory(self):
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp) / "go-verifier"
            server_file = Path(tmp) / "server.json"
            tool.write_text("test-only")
            server_file.write_text("{}")
            class Rejected:
                returncode = 1
                stdout = "INVALID V2 GLOBALHEADER"
            with mock.patch.object(proof.subprocess, "run", return_value=Rejected()):
                with self.assertRaises(ValueError):
                    proof.check_with_source_pinned_go(
                        str(tool), str(server_file), SHA, 8675,
                        "0123456789abcdef0123456789abcdef")
            class Accepted:
                returncode = 0
                stdout = "ZEPHYR_INDEPENDENT_TWO_REAL_V2_BLOCKS_VERIFIED=PASS"
            with mock.patch.object(proof.subprocess, "run", return_value=Accepted()):
                self.assertTrue(proof.check_with_source_pinned_go(
                    str(tool), str(server_file), SHA, 8675,
                    "0123456789abcdef0123456789abcdef"))


if __name__ == "__main__":
    unittest.main()
