"""Adversarial offline lab checks: no Cloudflare, GitHub token or provider use."""
import json
import unittest

import zephyr_ws_rendezvous as rendezvous
import verify_zephyr_ws_receipts as verifier

RUN_SHA = "abcdef0123456789abcdef0123456789abcdef01"
NONCE = "0123456789abcdef0123456789abcdef"
SERVER_ID = "12D3KooWABCDEFGHIJKLMNOPabcdefghijklmnopqrstUV1234"
CLIENT_ID = "12D3KooWVUTSRQPONMLKJIHGFEDCBAabcdefghijklmn4567"


def entry():
    return {
        "kind": rendezvous.KIND,
        "url": "https://careful-marble-probe.trycloudflare.com",
        "run_sha": RUN_SHA, "run_id": 8675309,
        "nonce": NONCE, "server_peer_id": SERVER_ID,
        "network_id": "a" * 64, "expires_at_unix": 2000000600,
    }


def receipt(p):
    data = {
        "kind": rendezvous.KIND, "status": "PASS",
        "scope": verifier.SCOPE,
        "run_sha": p["run_sha"], "run_id": p["run_id"],
        "network_id": p["network_id"],
        "server_peer_id": p["server_peer_id"], "client_peer_id": CLIENT_ID,
        "nonce_sha256": verifier.sha256(p["nonce"]),
    }
    data["proof_sha256"] = verifier.sha256("\x00".join((
        "zephyr-live-ws-transport-v1", p["nonce"], p["run_sha"],
        str(p["run_id"]), p["network_id"], SERVER_ID, CLIENT_ID,
    )))
    return data


class WebSocketRendezvousAndReceiptTests(unittest.TestCase):
    def test_exact_bot_comment_accepted(self):
        p = entry()
        items = [{"user": {"login": "github-actions[bot]"},
                  "body": rendezvous.PREFIX + json.dumps(p)}]
        self.assertEqual(rendezvous.find(items, RUN_SHA, 8675309, now=2000000000), p)

    def test_ignore_untrusted_author_wrong_run_and_expired(self):
        p = entry()
        comments = [{"user": {"login": "another"},
                     "body": rendezvous.PREFIX + json.dumps(p)}]
        self.assertIsNone(rendezvous.find(comments, RUN_SHA, 8675309, now=2000000000))
        comments[0]["user"]["login"] = "github-actions[bot]"
        self.assertIsNone(rendezvous.find(comments, RUN_SHA, 8675310, now=2000000000))
        self.assertIsNone(rendezvous.find(comments, RUN_SHA, 8675309, now=2000001000))

    def test_reject_unsafe_wss_targets(self):
        for url in (
            "https://evil.example.com", "http://careful-marble-probe.trycloudflare.com",
            "https://careful-marble-probe.trycloudflare.com:8443",
            "https://careful-marble-probe.trycloudflare.com/other",
            "https://careful-marble-probe.trycloudflare.com@evil.example.com",
            "https://careful-marble-probe.trycloudflare.com?secret=1",
            "https://careful-marble-probe.trycloudflare.com#frag",
        ):
            with self.subTest(url=url):
                p = entry()
                p["url"] = url
                self.assertFalse(rendezvous.approved_entry(p, RUN_SHA, 8675309, now=2000000000))

    def test_reject_json_duplicate_keys(self):
        with self.assertRaises(ValueError):
            json.loads('{"run_id":12,"run_id":13}', object_pairs_hook=rendezvous.unique_json_pairs)
        p = entry()
        body = rendezvous.PREFIX + json.dumps(p)[:-1] + ',"nonce":"ffffffffffffffffffffffffffffffff"}'
        comments = [{"user": {"login": "github-actions[bot]"}, "body": body}]
        self.assertIsNone(rendezvous.find(comments, RUN_SHA, 8675309, now=2000000000))

    def test_signed_transport_receipts_correlate(self):
        p = entry()
        r = receipt(p)
        out = verifier.verify(r, r.copy(), p, RUN_SHA, 8675309)
        self.assertEqual(out["status"], "PASS")
        self.assertIn("no_kaggle_modal_or_bft", out["scope"])

    def test_mismatch_and_forgery_are_rejected(self):
        p = entry()
        good = receipt(p)
        for key, value in (
            ("proof_sha256", "0" * 64),
            ("nonce_sha256", "f" * 64),
            ("client_peer_id", SERVER_ID),
            ("run_sha", "f" * 40),
            ("network_id", "b" * 64),
            ("scope", "signed-bft-mainnet"),
            ("run_id", True),
        ):
            with self.subTest(key=key):
                bad = dict(good)
                bad[key] = value
                with self.assertRaises(ValueError):
                    verifier.verify(good, bad, p, RUN_SHA, 8675309)
        bad = dict(good)
        bad["new_unexpected_field"] = "anything"
        with self.assertRaises(ValueError):
            verifier.verify(bad, bad, p, RUN_SHA, 8675309)

    def test_mismatched_sha_or_expected_run_cannot_pass(self):
        p, r = entry(), receipt(entry())
        with self.assertRaises(ValueError):
            verifier.verify(r, r, p, "f" * 40, 8675309)
        with self.assertRaises(ValueError):
            verifier.verify(r, r, p, RUN_SHA, 8675310)


if __name__ == "__main__":
    unittest.main()
