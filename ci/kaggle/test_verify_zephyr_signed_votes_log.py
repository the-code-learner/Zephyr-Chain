"""Adversarial actual-provider stdout vs GH artifact, source-pinned V2 verify."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import verify_zephyr_signed_votes_log as v

SHA = "abcdef0123456789abcdef0123456789abcdef01"
SERVER_PEER = "12D3KooWRQtB6wF8su1NkGq21HN3SYWNk34APkPofFhLkkrbxKkq"
KAGGLE_PEER = "12D3KooWGtq8DHvrBbdGZQdZXVMAGhEhS8BLS8h94fbNoQiPCG9Y"


def public_proof():
    return {
        "kind": v.PROOF_KIND,
        "status": "PASS",
        "scope": v.SCOPE,
        "challenge": {"kind": v.PROOF_KIND, "run_sha": SHA,
                      "run_id": 8675, "nonce": "0123456789abcdef0123456789abcdef"},
        "server_peer_id": SERVER_PEER, "client_peer_id": KAGGLE_PEER,
        "server_public": "04" + "ab" * 64, "client_public": "04" + "cd" * 64,
        "network_id": "e" * 64, "validator_root": "f" * 64,
        "height_one_certificate_hex": "11" * 500,
        "height_two_certificate_hex": "22" * 500,
        "actual_finalized_blocks": 0, "independent_operator_custody": False,
    }


def kaggle(proof):
    return {
        "kind": v.KIND, "provider": "kaggle-cpu",
        "status": "PASS", "source_sha": SHA,
        "github_run_id": 8675, "scope": v.PROVIDER_SCOPE,
        "gpu_used": False, "public_proof": proof,
        "public_proof_sha256": __import__("hashlib").sha256(v.canonical(proof)).hexdigest(),
    }


def log_of(r, provider_stdout=True):
    line = v.KAGGLE_MARKER + json.dumps(r, sort_keys=True, separators=(",", ":"))
    if provider_stdout:
        return json.dumps({"stream_name": "stdout", "data": line + "\n"}) + "\n"
    return line + "\n"


class ProviderSignedSyntheticV2VerifierTests(unittest.TestCase):
    def test_receipt_correlator_is_explicitly_not_crypto_pass(self):
        proof = public_proof()
        result = v.correlate(log_of(kaggle(proof)), proof, SHA, 8675)
        self.assertEqual(result["status"], "RECEIPTS_MATCHED_AWAITING_CRYPTO_VERIFICATION")
        self.assertEqual(result["finalized_blocks"], 0)
        self.assertFalse(result["independent_operator_custody"])
        self.assertEqual(result["provider_count"], 2)

    def test_only_one_authenticated_stdout_not_source_echo(self):
        proof = public_proof()
        r = kaggle(proof)
        raw = v.KAGGLE_MARKER + json.dumps(r)
        for log in (
            json.dumps({"stream_name": "stderr", "data": raw}),
            json.dumps({"cell_type": "code", "source": raw}),
            log_of(r) + log_of(r),
            "garbage",
        ):
            with self.subTest(log=log[:80]), self.assertRaises(ValueError):
                v.correlate(log, proof, SHA, 8675)

    def test_duplicate_json_rejected(self):
        with self.assertRaises(ValueError):
            json.loads('{"status":"PASS","status":"PASS"}', object_pairs_hook=v.unique_json_pairs)
        p = public_proof()
        bad = v.KAGGLE_MARKER + json.dumps(kaggle(p))[:-1] + ',"status":"PASS"}'
        with self.assertRaises(ValueError):
            v.correlate(bad, p, SHA, 8675)

    def test_independent_provider_scope_source_status_and_run_checked(self):
        proof = public_proof()
        for key, value in (
            ("kind", "MAINNET_QC"), ("status", "ERROR"),
            ("provider", "github-actions"), ("gpu_used", True),
            ("scope", "finality_mainnet"), ("source_sha", "f" * 40),
            ("github_run_id", True), ("github_run_id", 9),
            ("public_proof_sha256", "0" * 64),
        ):
            with self.subTest(key=key):
                bad = kaggle(proof)
                bad[key] = value
                with self.assertRaises(ValueError):
                    v.correlate(log_of(bad), proof, SHA, 8675)

    def test_server_artifact_scope_and_source_required(self):
        proof = public_proof()
        for key, value in (
            ("kind", "mainnet_finality"),
            ("scope", "consensus_go"),
            ("actual_finalized_blocks", 2),
            ("actual_finalized_blocks", True),
            ("independent_operator_custody", True),
            ("client_peer_id", SERVER_PEER),
            ("server_public", proof["client_public"]),
        ):
            with self.subTest(key=key):
                forged = dict(proof)
                forged[key] = value
                with self.assertRaises(ValueError):
                    v.correlate(log_of(kaggle(forged)), forged, SHA, 8675)
        forged = dict(proof, unexpected="x")
        with self.assertRaises(ValueError):
            v.correlate(log_of(kaggle(forged)), forged, SHA, 8675)

    def test_go_crypto_verification_is_mandatory(self):
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp) / "go-verifier"
            proof = Path(tmp) / "server.json"
            tool.write_text("not a real verifier")
            proof.write_text("{}")
            class Result:
                returncode = 1
                stdout = "INVALID VOTES"
            with mock.patch.object(v.subprocess, "run", return_value=Result()) as run:
                with self.assertRaises(ValueError):
                    v.check_with_source_pinned_go(str(tool), str(proof), SHA, 8675,
                                                  "0123456789abcdef0123456789abcdef")
                self.assertEqual(run.call_count, 1)
            class FakeSuccess:
                returncode = 0
                stdout = "ZEPHYR_INDEPENDENT_SYNTHETIC_TWO_HEIGHT_QC_VERIFIED=PASS"
            with mock.patch.object(v.subprocess, "run", return_value=FakeSuccess()):
                self.assertTrue(v.check_with_source_pinned_go(
                    str(tool), str(proof), SHA, 8675, "0123456789abcdef0123456789abcdef"))

    def test_source_pins_and_stdout_size(self):
        p = public_proof()
        for sha, run in (("bad", 8675), ("f" * 40, 8675), (SHA, True), (SHA, 9)):
            with self.subTest(sha=sha, run=run), self.assertRaises(ValueError):
                v.correlate(log_of(kaggle(p)), p, sha, run)
        with self.assertRaises(ValueError):
            v.extract_authenticated_kaggle("x" * (v.MAX_LOG_BYTES + 1))


if __name__ == "__main__":
    unittest.main()
