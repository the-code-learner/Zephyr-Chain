"""Offline live-gateway challenge server tests; binds only loopback."""
import hashlib
import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer
from pathlib import Path

from zephyr_live_tunnel_server import (
    ChallengeState, MAX_REQUEST_BYTES, MAX_REQUESTS, expected_ack, make_handler,
)

RUN_SHA = "1" * 40
SOURCE_SHA = "2" * 40
NONCE = "3" * 32


def ack():
    return {
        "kind": "ZEPHYR_LIVE_HTTPS_ACK_V1",
        "nonce": NONCE,
        "run_sha": RUN_SHA,
        "source_sha": SOURCE_SHA,
        "client": "kaggle-cpu",
        "proof_sha256": expected_ack(NONCE, RUN_SHA, SOURCE_SHA),
    }


class TunnelServerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "ack.json"
        self.state = ChallengeState(RUN_SHA, SOURCE_SHA, self.path, nonce=NONCE)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.state))
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()
        self.base = "http://127.0.0.1:" + str(self.server.server_address[1])

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join(timeout=3)
        self.temp.cleanup()

    def post(self, payload):
        raw = json.dumps(payload).encode()
        request = urllib.request.Request(
            self.base + "/ack", data=raw,
            headers={"Content-Type": "application/json"}, method="POST")
        return urllib.request.urlopen(request, timeout=3)

    def test_exact_pinned_challenge_and_ack(self):
        with urllib.request.urlopen(self.base + "/challenge", timeout=3) as response:
            challenge = json.loads(response.read())
        self.assertEqual(challenge["kind"], "ZEPHYR_LIVE_HTTPS_CHALLENGE_V1")
        self.assertEqual(challenge["nonce"], NONCE)
        self.assertEqual(challenge["source_sha"], SOURCE_SHA)
        with self.post(ack()) as response:
            result = json.loads(response.read())
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(self.path.is_file())
        proof = json.loads(self.path.read_text())
        self.assertEqual(proof["ack_proof_sha256"], ack()["proof_sha256"])
        self.assertEqual(proof["scope"], "live_http_only_not_p2p_or_qc")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(self.base + "/challenge", timeout=3)
        self.assertEqual(ctx.exception.code, 404)

    def test_rejects_bad_nonce_and_foreign_source(self):
        for changed in (
            {"nonce": "4" * 32},
            {"source_sha": "5" * 40},
            {"run_sha": "6" * 40},
            {"client": "unknown"},
            {"proof_sha256": "f" * 64},
        ):
            with self.subTest(changed=changed):
                bad = ack()
                bad.update(changed)
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    self.post(bad)
                self.assertEqual(ctx.exception.code, 400)
        self.assertFalse(self.path.exists())

    def test_rejects_oversized_request(self):
        too_large = dict(ack(), padding="x" * MAX_REQUEST_BYTES)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.post(too_large)
        self.assertEqual(ctx.exception.code, 400)
        self.assertFalse(self.path.exists())

    def test_rejects_ambiguous_duplicate_json_keys(self):
        # A JSON parser may silently overwrite the first occurrence of an
        # important identity field. No ambiguous ACK can enter evidence.
        raw = json.dumps(ack()).encode()
        raw = raw.replace(b'"kind":', b'"kind":"wrong","kind":', 1)
        request = urllib.request.Request(
            self.base + "/ack", data=raw,
            headers={"Content-Type": "application/json"}, method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(request, timeout=3)
        self.assertEqual(ctx.exception.code, 400)
        self.assertFalse(self.path.exists())

    def test_concurrent_requests_never_exceed_resource_budget(self):
        with ThreadPoolExecutor(max_workers=32) as pool:
            outcomes = list(pool.map(
                lambda _: self.state.valid(), range(MAX_REQUESTS * 4)))
        self.assertEqual(sum(outcomes), MAX_REQUESTS)
        self.assertEqual(self.state.request_count, MAX_REQUESTS)
        self.assertFalse(self.state.valid())

    def test_rejects_bad_path_and_invalid_source(self):
        with self.assertRaises(urllib.error.HTTPError):
            urllib.request.urlopen(self.base + "/anything", timeout=3)
        with self.assertRaises(ValueError):
            ChallengeState("invalid", SOURCE_SHA, self.path)

    def test_rejects_expired_state(self):
        self.state.started = time.time() - 901
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(self.base + "/challenge", timeout=3)
        self.assertEqual(ctx.exception.code, 404)


if __name__ == "__main__":
    unittest.main()
