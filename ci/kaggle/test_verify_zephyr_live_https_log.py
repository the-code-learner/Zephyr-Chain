"""Offline regression: never conflate GitHub-runner ACK with Kaggle output."""
import json
import unittest

from verify_zephyr_live_https_log import verify_cross_provider

SOURCE = "d43ae67197f11bdce15b205ed80f3758920f24ae"
RUN_SHA = "fd9156868f3eb8a77d444cd3c7837eb95e75bdd2"
RUN_ID = 48153437224
NONCE_HASH = "1" * 64
ACK_HASH = "2" * 64


def kaggle_receipt():
    return {
        "kind": "ZEPHYR_KAGGLE_LIVE_GITHUB_RUNNER_HTTPS_RECEIPT_V1",
        "source_sha": SOURCE, "run_sha": RUN_SHA, "run_id": RUN_ID,
        "provider": "kaggle-cpu",
        "challenge_nonce_sha256": NONCE_HASH, "ack_proof_sha256": ACK_HASH,
        "live_https_connected": True, "libp2p_connected": False,
        "qc_finality_proven": False, "gpu_used": False,
    }


def gh_ack():
    return {
        "kind": "ZEPHYR_GITHUB_RUNNER_RECEIVED_KAGGLE_ACK_V1",
        "run_sha": RUN_SHA, "source_sha": SOURCE,
        "nonce_sha256": NONCE_HASH, "ack_proof_sha256": ACK_HASH,
        "recorded_at_unix": 1796762200,
        "scope": "live_http_only_not_p2p_or_qc",
    }


def log(records, stream="stdout"):
    return "\n".join(json.dumps({
        "stream_name": stream,
        "time": 12.0,
        "data": "ZEPHYR_KAGGLE_LIVE_HTTPS_RECEIPT_JSON=" +
                json.dumps(item, sort_keys=True) + "\n",
    }) for item in records)


class LiveCorrelatorTests(unittest.TestCase):
    def test_exact_two_sided_receipts(self):
        result = verify_cross_provider(
            log([kaggle_receipt()]), gh_ack(), SOURCE, RUN_SHA, RUN_ID)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["scope"],
                         "simultaneous_cross_provider_http_only_no_libp2p_no_bft")

    def test_rejects_source_echo_and_duplicates(self):
        with self.assertRaisesRegex(ValueError, "exactly one"):
            verify_cross_provider(
                log([kaggle_receipt()], "stderr"), gh_ack(), SOURCE, RUN_SHA, RUN_ID)
        with self.assertRaisesRegex(ValueError, "exactly one"):
            verify_cross_provider(
                log([kaggle_receipt(), kaggle_receipt()]), gh_ack(),
                SOURCE, RUN_SHA, RUN_ID)

    def test_rejects_receipt_mismatch(self):
        for changed in (
            {"run_id": RUN_ID + 1}, {"source_sha": "f" * 40},
            {"live_https_connected": False}, {"libp2p_connected": True},
            {"qc_finality_proven": True}, {"gpu_used": True},
        ):
            with self.subTest(changed=changed):
                item = kaggle_receipt()
                item.update(changed)
                with self.assertRaisesRegex(ValueError, "provider evidence"):
                    verify_cross_provider(
                        log([item]), gh_ack(), SOURCE, RUN_SHA, RUN_ID)

    def test_rejects_github_artifact_mismatch(self):
        for changed in (
            {"nonce_sha256": "f" * 64}, {"ack_proof_sha256": "f" * 64},
            {"source_sha": "f" * 40}, {"scope": "signed-qc-verified"},
        ):
            with self.subTest(changed=changed):
                item = gh_ack()
                item.update(changed)
                with self.assertRaisesRegex(ValueError, "cross-provider mismatch"):
                    verify_cross_provider(
                        log([kaggle_receipt()]), item, SOURCE, RUN_SHA, RUN_ID)

    def test_rejects_no_gh_ack(self):
        with self.assertRaises(ValueError):
            verify_cross_provider(log([kaggle_receipt()]), {}, SOURCE, RUN_SHA, RUN_ID)


if __name__ == "__main__":
    unittest.main()
