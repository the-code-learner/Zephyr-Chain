"""Offline tests for receipt parsing; never claim an unauthenticated fixture is real Kaggle proof."""
import json
import unittest

from verify_zephyr_cpu_log import verify_receipt

SHA = "ae06bbf4fea74e2f04e47e52e7113fc98459f9ba"
MARKER = "ZEPHYR_CPU_ADMISSION_RECEIPT_JSON="
VALID = {
    "kind": "ZEPHYR_KAGGLE_OFFLINE_CPU_ADMISSION_V1",
    "repository": "the-code-learner/Zephyr-Chain",
    "approved_sha": SHA,
    "source_path": "ci/kaggle/zephyr_offline_cpu_smoke.py",
    "test_count": 5,
    "failures": 0,
    "errors": 0,
    "status": "PASS",
    "go_consensus_covered": False,
    "pq_crypto_covered": False,
    "qc_finality_covered": False,
    "gpu_used": False,
}


def event(stream, message):
    return json.dumps({"stream_name": stream, "time": 11.99, "data": message})


class KaggleCPUReceiptTests(unittest.TestCase):
    def test_exact_provider_json_stdout_event(self):
        log = "[\n" + event("stderr", "Ran 5 tests in 0.008s\nOK\n")
        log += ",\n" + event("stdout", MARKER + json.dumps(VALID, sort_keys=True) + "\n") + "\n]"
        parsed = verify_receipt(log, SHA)
        self.assertEqual(parsed["status"], "PASS")
        self.assertEqual(parsed["test_count"], 5)
        self.assertEqual(len(parsed["receipt_sha256"]), 64)

    def test_plain_stdout_backward_compatibility(self):
        log = MARKER + json.dumps(VALID) + "\n"
        self.assertEqual(verify_receipt(log, SHA)["status"], "PASS")

    def test_rejects_source_echo_in_stderr(self):
        log = event("stderr", "source: print('" + MARKER + json.dumps(VALID) + "')")
        with self.assertRaisesRegex(ValueError, "exactly one"):
            verify_receipt(log, SHA)

    def test_rejects_wrong_pinned_sha(self):
        log = event("stdout", MARKER + json.dumps(VALID))
        with self.assertRaisesRegex(ValueError, "approved_sha"):
            verify_receipt(log, "f" * 40)

    def test_rejects_duplicate_receipts(self):
        line = event("stdout", MARKER + json.dumps(VALID))
        with self.assertRaisesRegex(ValueError, "exactly one"):
            verify_receipt(line + "\n" + line, SHA)

    def test_rejects_failed_test_count_or_status(self):
        for change in ({"failures": 1}, {"test_count": 4}, {"status": "FAIL"},
                       {"go_consensus_covered": True}, {"gpu_used": True}):
            bad = dict(VALID, **change)
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    verify_receipt(event("stdout", MARKER + json.dumps(bad)), SHA)

    def test_rejects_malformed_and_oversized_logs(self):
        with self.assertRaises(ValueError):
            verify_receipt("garbage", SHA)
        with self.assertRaisesRegex(ValueError, "size limit"):
            verify_receipt("x" * (2 * 1024 * 1024 + 1), SHA)


if __name__ == "__main__":
    unittest.main()
