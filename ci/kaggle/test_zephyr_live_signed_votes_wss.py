"""Fail-closed Kaggle CPU signed synthetic V2 proof admission, OFFLINE only."""
import json
import re
import tempfile
import unittest
from unittest import mock
from urllib.request import Request

import zephyr_live_signed_votes_wss as v

SHA = "abcdef0123456789abcdef0123456789abcdef01"
SERVER_PEER = "12D3KooWRQtB6wF8su1NkGq21HN3SYWNk34APkPofFhLkkrbxKkq"
KAGGLE_PEER = "12D3KooWGtq8DHvrBbdGZQdZXVMAGhEhS8BLS8h94fbNoQiPCG9Y"


def entry():
    return {
        "kind": v.PROBE_KIND,
        "url": "https://careful-marble-probe.trycloudflare.com",
        "run_sha": SHA,
        "run_id": 8675,
        "nonce": "0123456789abcdef0123456789abcdef",
        "server_peer_id": SERVER_PEER,
        "network_id": v.TRANSPORT_NETWORK,
        "expires_at_unix": 2000000600,
    }


def bot(entry, login="github-actions[bot]"):
    return {"user": {"login": login},
            "body": v.PREFIX + json.dumps(entry, sort_keys=True, separators=(",", ":"))}


def proof(p):
    return {
        "kind": v.PROBE_KIND,
        "status": "PASS",
        "scope": v.EXPECTED_SCOPE,
        "challenge": {"kind": v.PROBE_KIND, "run_sha": SHA, "run_id": 8675, "nonce": p["nonce"]},
        "server_peer_id": SERVER_PEER,
        "client_peer_id": KAGGLE_PEER,
        "server_public": "04" + "ab" * 64,
        "client_public": "04" + "cd" * 64,
        "network_id": "e" * 64,
        "validator_root": "f" * 64,
        "height_one_certificate_hex": "11" * 500,
        "height_two_certificate_hex": "22" * 500,
        "actual_finalized_blocks": 0,
        "independent_operator_custody": False,
    }


class SignedKaggleLabAdmissionTests(unittest.TestCase):
    def test_require_exact_cloudflare_provenance(self):
        actual = {
            "POSTMASTER_APPROVED_REPO": v.REPO,
            "POSTMASTER_SOURCE_PATH": v.SOURCE_PATH,
            "POSTMASTER_APPROVED_SHA": SHA,
        }
        self.assertEqual(v.approved_sha(actual), SHA)
        for key in actual:
            other = dict(actual)
            other[key] = "wrong"
            with self.subTest(key=key), self.assertRaises(ValueError):
                v.approved_sha(other)

    def test_source_pinned_helper_cannot_use_unreviewed_branch(self):
        raw = (
            'REPO = "the-code-learner/Zephyr-Chain"\n'
            'SOURCE_PATH = "ci/kaggle/zephyr_live_libp2p_wss.py"\n'
            'GO_VERSION = "go1.26.6"\n'
            'GO_SHA256 = "708effb774be8237570d0add163225abbdfaf4fca28b2611df167beba4feef89"\n'
            'def compile_probe(*args, **kwargs): return None\n'
        ).encode()
        calls = []

        def read(url, hosts, max_bytes):
            calls.append((url, hosts, max_bytes))
            return raw

        helper = v.load_pinned_source_helper(SHA, read)
        self.assertEqual(helper.SOURCE_PATH, v.HELPER_PATH)
        self.assertEqual(calls, [
            ("https://raw.githubusercontent.com/the-code-learner/Zephyr-Chain/" +
             SHA + "/" + v.HELPER_PATH, {"raw.githubusercontent.com"}, 64 * 1024)
        ])
        with self.assertRaises(ValueError):
            v.load_pinned_source_helper("main", read)

    def test_strict_signed_vote_wss_rendezvous(self):
        p = entry()
        self.assertEqual(v.select_live_server([bot(p)], SHA, now=2000000000), p)
        self.assertIsNone(v.select_live_server([bot(p, login="attacker")], SHA, now=2000000000))

    def test_reject_rogue_host_wrong_network_and_expired_nonce(self):
        for key, change in (
            ("url", "https://evil.example.com"),
            ("url", "http://careful-marble-probe.trycloudflare.com"),
            ("url", "https://careful-marble-probe.trycloudflare.com@evil.example.com"),
            ("url", "https://careful-marble-probe.trycloudflare.com:18892"),
            ("url", "https://careful-marble-probe.trycloudflare.com/secret"),
            ("url", "https://careful-marble-probe.trycloudflare.com?payload=0"),
            ("network_id", "0" * 64),
            ("run_sha", "f" * 40),
            ("run_id", True),
            ("nonce", "bad"),
            ("expires_at_unix", 1999999999),
            ("expires_at_unix", 2000001000),
            ("server_peer_id", KAGGLE_PEER + "/evil"),
        ):
            with self.subTest(key=key, change=change):
                p = entry()
                p[key] = change
                self.assertIsNone(v.select_live_server([bot(p)], SHA, now=2000000000))

    def test_duplicate_json_and_malformed_bot(self):
        with self.assertRaises(ValueError):
            json.loads('{"run_id":1,"run_id":2}', object_pairs_hook=v.unique_pairs)
        p = entry()
        duplicate = v.PREFIX + json.dumps(p)[:-1] + ',"nonce":"ffffffffffffffffffffffffffffffff"}'
        self.assertIsNone(v.select_live_server([{
            "user": {"login": "github-actions[bot]"}, "body": duplicate,
        }], SHA, now=2000000000))
        self.assertIsNone(v.select_live_server([{"user": None}], SHA, now=2000000000))

    def test_reject_nonfinality_mislabel_or_wrong_sig_attestation(self):
        p = entry()
        self.assertTrue(v.verify_client_proof(proof(p), p, SHA))
        for key, change in (
            ("kind", "MAINNET_GO"),
            ("status", "FAILED"),
            ("scope", "real_bft_finality"),
            ("actual_finalized_blocks", 2),
            ("actual_finalized_blocks", True),
            ("independent_operator_custody", True),
            ("client_peer_id", SERVER_PEER),
            ("server_peer_id", KAGGLE_PEER),
            ("server_public", "not-a-P256-key"),
            ("client_public", "04" + "ab" * 64),
            ("network_id", "untrusted"),
            ("height_one_certificate_hex", "ff" * 500),
        ):
            with self.subTest(key=key):
                bad = dict(proof(p))
                bad[key] = change
                # Python validates schema and provenance. Actual signatures
                # are validated separately by exact-source Go -role verify.
                if key == "height_one_certificate_hex":
                    self.assertTrue(v.verify_client_proof(bad, p, SHA))
                else:
                    with self.assertRaises(ValueError):
                        v.verify_client_proof(bad, p, SHA)
        extra = dict(proof(p), unexpected="x")
        with self.assertRaises(ValueError):
            v.verify_client_proof(extra, p, SHA)

    def test_https_redirect_rejected_before_fetching_unapproved_host(self):
        handler = v.AllowedRedirect({"raw.githubusercontent.com"})
        request = Request("https://raw.githubusercontent.com/test")
        for bad in (
            "https://evil.example.com/file.py",
            "http://raw.githubusercontent.com/unsafe.py",
            "https://username:password@raw.githubusercontent.com/file.py",
            "https://raw.githubusercontent.com:8443/file.py",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                handler.redirect_request(request, None, 302, "Found", {}, bad)
        with self.assertRaises(ValueError):
            v.get_bytes("https://127.0.0.1:18892/not-allowed", {"raw.githubusercontent.com"})


if __name__ == "__main__":
    unittest.main()
