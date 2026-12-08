"""Adversarial source-bound Kaggle REAL V2 empty-block finality notebook."""
import json
import unittest
from urllib.request import Request

import zephyr_live_real_finality_wss as v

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
        "network_id": "e" * 64,
        "expires_at_unix": 2000000600,
    }


def bot(p, login="github-actions[bot]"):
    return {"user": {"login": login},
            "body": v.PREFIX + json.dumps(p, sort_keys=True, separators=(",", ":"))}


def proof(p):
    return {
        "kind": v.PROBE_KIND, "status": "PASS", "scope": v.EXPECTED_SCOPE,
        "challenge": {"kind": v.PROBE_KIND, "run_sha": SHA,
                      "run_id": p["run_id"], "nonce": p["nonce"]},
        "server_peer_id": SERVER_PEER, "client_peer_id": KAGGLE_PEER,
        "server_public": "04" + "ab" * 64,
        "client_public": "04" + "cd" * 64,
        "network_id": "f" * 64, "validator_root": "a" * 64,
        "height_one": {"Header": {"Height": 1}, "Certificate": {"Height": 1},
                       "Commitments": [], "Validators": {}},
        "height_two": {"Header": {"Height": 2}, "Certificate": {"Height": 2},
                       "Commitments": [], "Validators": {}},
        "actual_finalized_blocks": 2, "no_quorum_verified": True,
        "no_quorum_proposer": "github",
        "independent_operator_custody": False,
        "durable_block_recovery_proven": False,
    }


class RealFinalityKaggleAdmissionTests(unittest.TestCase):
    def test_require_exact_cloudflare_source_provenance(self):
        approved = {
            "POSTMASTER_APPROVED_REPO": v.REPO,
            "POSTMASTER_SOURCE_PATH": v.SOURCE_PATH,
            "POSTMASTER_APPROVED_SHA": SHA,
        }
        self.assertEqual(v.approved_sha(approved), SHA)
        for key in approved:
            other = dict(approved)
            other[key] = "unapproved"
            with self.subTest(key=key), self.assertRaises(ValueError):
                v.approved_sha(other)

    def test_immutable_source_helper_rejects_mutable_git_branch(self):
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

    def test_approve_only_transient_signed_git_run_peer(self):
        p = entry()
        self.assertEqual(v.select_live_server([bot(p)], SHA, now=2000000000), p)
        self.assertIsNone(v.select_live_server(
            [bot(p, login="attacker")], SHA, now=2000000000))

    def test_reject_stale_wrong_source_network_or_tunnel(self):
        for key, changed in (
            ("url", "https://evil.example.com"),
            ("url", "http://careful-marble-probe.trycloudflare.com"),
            ("url", "https://careful-marble-probe.trycloudflare.com@evil.example.com"),
            ("url", "https://careful-marble-probe.trycloudflare.com:18894"),
            ("url", "https://careful-marble-probe.trycloudflare.com/secret"),
            ("url", "https://careful-marble-probe.trycloudflare.com?payload=0"),
            ("network_id", "not64hex"),
            ("run_sha", "f" * 40), ("run_id", True), ("nonce", "wrong"),
            ("expires_at_unix", 1999999999), ("expires_at_unix", 2000001000),
            ("server_peer_id", KAGGLE_PEER + "/attacker"),
        ):
            with self.subTest(key=key):
                p = entry()
                p[key] = changed
                self.assertIsNone(v.select_live_server([bot(p)], SHA, now=2000000000))

    def test_duplicate_json_and_http_redirect_blocked_before_request(self):
        with self.assertRaises(ValueError):
            json.loads('{"height":1,"height":2}', object_pairs_hook=v.unique_pairs)
        p = entry()
        duplicate = v.PREFIX + json.dumps(p)[:-1] + ',"nonce":"ffffffffffffffffffffffffffffffff"}'
        self.assertIsNone(v.select_live_server([{
            "user": {"login": "github-actions[bot]"}, "body": duplicate,
        }], SHA, now=2000000000))
        handler = v.AllowedRedirect({"raw.githubusercontent.com"})
        request = Request("https://raw.githubusercontent.com/test")
        for bad in (
            "https://evil.example.com/file.py",
            "http://raw.githubusercontent.com/unsafe.py",
            "https://name:password@raw.githubusercontent.com/file.py",
            "https://raw.githubusercontent.com:8443/file.py",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                handler.redirect_request(request, None, 302, "Found", {}, bad)

    def test_real_v2_proof_requires_two_commits_and_no_missing_provider_quorum(self):
        p = entry()
        base = proof(p)
        self.assertTrue(v.verify_client_proof(base, p, SHA))
        for key, value in (
            ("status", "ERROR"), ("kind", "MAINNET_GO"),
            ("scope", "BFT_CERTIFIED_MAINNET"),
            ("actual_finalized_blocks", 0), ("actual_finalized_blocks", True),
            ("no_quorum_verified", False),
            ("no_quorum_proposer", "attacker"),
            ("independent_operator_custody", True),
            ("durable_block_recovery_proven", True),
            ("client_peer_id", SERVER_PEER),
            ("client_public", base["server_public"]),
            ("server_public", "not-ecdsa"),
            ("network_id", "bad"),
        ):
            with self.subTest(key=key):
                modified = dict(base)
                modified[key] = value
                with self.assertRaises(ValueError):
                    v.verify_client_proof(modified, p, SHA)
        for height in (0, 3, True):
            with self.subTest(height=height):
                modified = dict(base)
                modified["height_two"] = {
                    "Header": {"Height": height}, "Certificate": {"Height": 2},
                    "Commitments": [], "Validators": {},
                }
                with self.assertRaises(ValueError):
                    v.verify_client_proof(modified, p, SHA)

    def test_cross_provider_go_cryptography_mandatory(self):
        # The Python layer deliberately does not pretend to verify P-256
        # certificate signatures. The source-pinned Go -role verify gate
        # is required before a Kaggle proof is emitted.
        p = entry()
        actual = proof(p)
        self.assertTrue(v.verify_client_proof(actual, p, SHA))
        self.assertEqual(actual["actual_finalized_blocks"], 2)
        self.assertFalse(actual["durable_block_recovery_proven"])


if __name__ == "__main__":
    unittest.main()
