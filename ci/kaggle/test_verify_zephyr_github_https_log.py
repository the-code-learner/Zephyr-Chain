"""Offline tests of authenticated cross-provider network receipt parser."""
import hashlib
import json
import unittest

from verify_zephyr_github_https_log import verify_provider_log
from zephyr_github_https_probe import REPO, SOURCE_PATH, RUN_ID, RUN_SHA

SHA = "715b40463d69b475ec853fcf8d0a474f5757a172"
MARKER = "ZEPHYR_GITHUB_HTTPS_PROBE_JSON="


def evidence():
    value = {
        "kind": "ZEPHYR_CROSS_PROVIDER_HTTPS_PROBE_V1",
        "approved_sha": SHA,
        "source_path": SOURCE_PATH,
        "repo": REPO,
        "github_actions_run_id": RUN_ID,
        "github_actions_run_sha": RUN_SHA,
        "provider": "kaggle-cpu",
        "tests": {
            "github_public_commit_get": "PASS",
            "github_actions_completed_run_get": "PASS",
        },
        "https_egress_verified": True,
        "github_actions_live_peer_verified": False,
        "udp_quic_peer_to_peer_verified": False,
        "consensus_qc_verified": False,
        "gpu_used": False,
        "duration_ms": 52.3,
    }
    value["proof_sha256"] = hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return value


def line(item, stream="stdout"):
    return json.dumps({
        "stream_name": stream,
        "time": 12.5,
        "data": MARKER + json.dumps(item, sort_keys=True) + "\n",
    })


class CrossProviderLogTests(unittest.TestCase):
    def test_exact_pinned_stdout_receipt(self):
        log = "[\n" + line(evidence()) + "\n]"
        result = verify_provider_log(log, SHA)
        self.assertEqual(result["status"], "PASS")
        self.assertFalse(result["live_devnet_proven"])
        self.assertEqual(result["verified_github_action_run"], RUN_ID)

    def test_rejects_stderr_source_echo(self):
        with self.assertRaisesRegex(ValueError, "exactly one"):
            verify_provider_log(line(evidence(), "stderr"), SHA)

    def test_rejects_duplicate_stdout_receipts(self):
        value = line(evidence())
        with self.assertRaisesRegex(ValueError, "exactly one"):
            verify_provider_log(value + "\n" + value, SHA)

    def test_rejects_wrong_pinned_commit_and_run(self):
        for change in (
            {"approved_sha": "a" * 40},
            {"github_actions_run_id": RUN_ID + 1},
            {"github_actions_run_sha": "b" * 40},
        ):
            with self.subTest(change=change):
                corrupted = evidence()
                corrupted.update(change)
                with self.assertRaisesRegex(ValueError, "invalid or inflated"):
                    verify_provider_log(line(corrupted), SHA)

    def test_rejects_false_full_devnet_claims(self):
        for flag in (
            "github_actions_live_peer_verified",
            "udp_quic_peer_to_peer_verified",
            "consensus_qc_verified",
            "gpu_used",
        ):
            with self.subTest(flag=flag):
                corrupted = evidence()
                corrupted[flag] = True
                with self.assertRaisesRegex(ValueError, "invalid or inflated"):
                    verify_provider_log(line(corrupted), SHA)

    def test_rejects_failed_http_or_changed_digest(self):
        bad = evidence()
        bad["tests"]["github_public_commit_get"] = "FAIL"
        with self.assertRaisesRegex(ValueError, "invalid or inflated"):
            verify_provider_log(line(bad), SHA)
        bad = evidence()
        bad["proof_sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            verify_provider_log(line(bad), SHA)

    def test_rejects_noncanonical_duration(self):
        for value in (None, -1, 300001, "50", True):
            with self.subTest(value=value):
                bad = evidence()
                bad["duration_ms"] = value
                with self.assertRaisesRegex(ValueError, "provider duration"):
                    verify_provider_log(line(bad), SHA)

    def test_rejects_untrusted_sha_and_oversized_log(self):
        with self.assertRaises(ValueError):
            verify_provider_log(line(evidence()), "not-sha")
        with self.assertRaises(ValueError):
            verify_provider_log("x" * (2 * 1024 * 1024 + 1), SHA)


if __name__ == "__main__":
    unittest.main()
