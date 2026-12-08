"""Adversarial Kaggle CPU ↔ GitHub libp2p WSS independent proof verifier."""
import json
import unittest

import verify_zephyr_libp2p_wss_log as proof

SHA = "abcdef0123456789abcdef0123456789abcdef01"
SERVER = "12D3KooWCbsZDTEeJ3T13tWEZSknocK4D9DfN6J5kUMXECTEPyMq"
KAGGLE = "12D3KooWPL4eFoWoiSzLZ5rtoBxiMjKnp6jT1s74dLMD61GgWudV"


def records():
    base = {
        "kind": proof.RUNNER_KIND, "status": "PASS", "scope": proof.RUNNER_SCOPE,
        "run_sha": SHA, "run_id": 321,
        "network_id": "a" * 64, "server_peer_id": SERVER,
        "client_peer_id": KAGGLE,
        "nonce_sha256": "b" * 64, "proof_sha256": "c" * 64,
    }
    client = dict(base, kind=proof.KAGGLE_KIND, scope=proof.KAGGLE_SCOPE,
                  source_sha=SHA, provider="kaggle-cpu", gpu_used=False)
    return client, base


def log_of(r, provider_event=True):
    line = proof.KAGGLE_MARKER + json.dumps(r, sort_keys=True, separators=(",", ":"))
    if provider_event:
        return json.dumps({"stream_name": "stdout", "data": line + "\n"}) + "\n"
    return line + "\n"


class CrossProviderWebSocketVerifierTests(unittest.TestCase):
    def test_strict_authenticated_two_receipts_agree(self):
        client, server = records()
        result = proof.cross_provider_verify(log_of(client), server, SHA, 321)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["kaggle_peer_id"], KAGGLE)
        self.assertIn("no_bft", result["scope"])

    def test_raw_cli_stdout_legacy_format_allowed(self):
        client, server = records()
        result = proof.cross_provider_verify(log_of(client, provider_event=False), server, SHA, 321)
        self.assertEqual(result["github_run_id"], 321)

    def test_rejects_source_cell_echo_stderr_and_duplicate_stdout(self):
        client, server = records()
        raw = proof.KAGGLE_MARKER + json.dumps(client)
        for log in (
            json.dumps({"stream_name": "stderr", "data": raw}) + "\n",
            json.dumps({"cell_type": "code", "source": raw}) + "\n",
            json.dumps({"stream_name": "stdout", "data": raw}) + "\n" +
            json.dumps({"stream_name": "stdout", "data": raw}) + "\n",
        ):
            with self.subTest(log=log[:80]), self.assertRaises(ValueError):
                proof.cross_provider_verify(log, server, SHA, 321)

    def test_rejects_all_receipt_field_forgery(self):
        client, server = records()
        for key, value in (
            ("scope", "BFT_FINALITY"),
            ("status", "ERROR"),
            ("run_sha", "f" * 40),
            ("run_id", True),
            ("gpu_used", True),
            ("provider", "github-actions"),
            ("network_id", "x" * 64),
            ("client_peer_id", SERVER),
            ("proof_sha256", "d" * 64),
            ("source_sha", "f" * 40),
        ):
            with self.subTest(key=key):
                bad = dict(client)
                bad[key] = value
                with self.assertRaises(ValueError):
                    proof.cross_provider_verify(log_of(bad), server, SHA, 321)

    def test_rejects_github_artifact_forgery_and_extra_fields(self):
        client, server = records()
        for key, value in (
            ("scope", "signed_bft_QC"),
            ("status", "FAIL"),
            ("run_sha", "f" * 40),
            ("run_id", True),
            ("client_peer_id", SERVER),
            ("nonce_sha256", "d" * 64),
        ):
            with self.subTest(key=key):
                bad = dict(server)
                bad[key] = value
                with self.assertRaises(ValueError):
                    proof.cross_provider_verify(log_of(client), bad, SHA, 321)
        extra = dict(server, illegal="x")
        with self.assertRaises(ValueError):
            proof.cross_provider_verify(log_of(client), extra, SHA, 321)

    def test_bad_expected_run_sha_and_log_length(self):
        client, server = records()
        for sha, run in (("bad", 321), ("f" * 40, 321), (SHA, 123), (SHA, True)):
            with self.subTest(sha=sha, run=run), self.assertRaises(ValueError):
                proof.cross_provider_verify(log_of(client), server, sha, run)
        with self.assertRaises(ValueError):
            proof.extract_authenticated_kaggle_receipt("x" * (2 * 1024 * 1024 + 1))

    def test_reject_duplicate_json(self):
        with self.assertRaises(ValueError):
            json.loads('{"run_id":321,"run_id":321}',
                       object_pairs_hook=proof.unique_json_pairs)
        client, server = records()
        duplicate_raw = json.dumps(client)[:-1] + ',"status":"PASS"}'
        with self.assertRaises(ValueError):
            proof.cross_provider_verify(proof.KAGGLE_MARKER + duplicate_raw, server, SHA, 321)


if __name__ == "__main__":
    unittest.main()
