"""Offline tests for single-file Kaggle -> live GitHub runner challenge."""
import hashlib
import json
import time
import unittest

from zephyr_live_runner_https_probe import (
    COMMENTS, COMMENT_PREFIX, SOURCE_PATH, REPO, ack_proof,
    approved_sha, find_live_tunnel, run,
)

SOURCE_SHA = "1" * 40
RUN_SHA = "2" * 40
NONCE = "3" * 32
URL = "https://unit-test.trycloudflare.com"


def comment(now=None, user="github-actions[bot]", source=SOURCE_SHA, url=URL):
    now = time.time() if now is None else now
    return {"user": {"login": user},
            "body": COMMENT_PREFIX + json.dumps({
                "url": url, "run_sha": RUN_SHA, "source_sha": source,
                "run_id": 1234, "expires_at_unix": int(now) + 600,
            })}


class FakeResponse:
    def __init__(self, request, payload, status=200):
        self.payload = json.dumps(payload).encode()
        self.status = status
        self.url = request.full_url

    def geturl(self):
        return self.url

    def read(self, n):
        return self.payload[:n]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class KaggleLiveClientTests(unittest.TestCase):
    def setUp(self):
        self.provenance = {
            "POSTMASTER_APPROVED_SHA": SOURCE_SHA,
            "POSTMASTER_SOURCE_PATH": SOURCE_PATH,
            "POSTMASTER_APPROVED_REPO": REPO,
        }

    def test_exact_live_ack_roundtrip(self):
        def fake_open(request, timeout):
            if request.full_url == COMMENTS:
                return FakeResponse(request, [comment()])
            if request.full_url == URL + "/challenge":
                return FakeResponse(request, {
                    "kind": "ZEPHYR_LIVE_HTTPS_CHALLENGE_V1",
                    "nonce": NONCE, "run_sha": RUN_SHA,
                    "source_sha": SOURCE_SHA, "expires_at_unix": int(time.time()) + 600,
                })
            if request.full_url == URL + "/ack":
                posted = json.loads(request.data)
                self.assertEqual(posted["nonce"], NONCE)
                self.assertEqual(posted["proof_sha256"], ack_proof(NONCE, RUN_SHA, SOURCE_SHA))
                return FakeResponse(request, {
                    "kind": "ZEPHYR_LIVE_HTTPS_ACK_RECEIVED_V1",
                    "status": "PASS",
                    "nonce_sha256": hashlib.sha256(NONCE.encode()).hexdigest(),
                })
            raise AssertionError("unexpected URL")

        result = run(self.provenance, fake_open, wait_seconds=15)
        self.assertTrue(result["live_https_connected"])
        self.assertFalse(result["libp2p_connected"])
        self.assertFalse(result["qc_finality_proven"])
        self.assertFalse(result["gpu_used"])

    def test_rejects_wrong_author_or_source(self):
        self.assertIsNone(find_live_tunnel([comment(user="attacker")], SOURCE_SHA))
        self.assertIsNone(find_live_tunnel([comment(source="f" * 40)], SOURCE_SHA))

    def test_rejects_disallowed_tunnel_domains(self):
        for url in (
            "http://unit-test.trycloudflare.com",
            "https://attacker.example",
            "https://unit-test.trycloudflare.com:4443",
            "https://unit-test.trycloudflare.com/unsafe",
        ):
            with self.subTest(url=url):
                self.assertIsNone(find_live_tunnel([comment(url=url)], SOURCE_SHA))

    def test_rejects_stale_or_invalid_tunnel(self):
        old = comment(now=time.time() - 1500)
        self.assertIsNone(find_live_tunnel([old], SOURCE_SHA))
        self.assertIsNone(find_live_tunnel([], SOURCE_SHA))

    def test_rejects_invalid_cloudflare_provenance(self):
        for field in ("POSTMASTER_APPROVED_SHA", "POSTMASTER_SOURCE_PATH",
                      "POSTMASTER_APPROVED_REPO"):
            bad = dict(self.provenance, **{field: "wrong"})
            with self.assertRaises(ValueError):
                approved_sha(bad)


if __name__ == "__main__":
    unittest.main()
