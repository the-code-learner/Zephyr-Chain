"""Offline/adversarial tests for source-pinned Kaggle Go libp2p WSS notebook."""
import io
import json
from pathlib import Path
import stat
import tempfile
import time
import unittest
import zipfile

import zephyr_live_libp2p_wss as client

SHA = "abcdef0123456789abcdef0123456789abcdef01"
SERVER = "12D3KooWCbsZDTEeJ3T13tWEZSknocK4D9DfN6J5kUMXECTEPyMq"
PEER = "12D3KooWPL4eFoWoiSzLZ5rtoBxiMjKnp6jT1s74dLMD61GgWudV"


def selected():
    return {
        "kind": client.PROBE_KIND,
        "url": "https://careful-marble-probe.trycloudflare.com",
        "run_sha": SHA, "run_id": 321,
        "nonce": "0123456789abcdef0123456789abcdef",
        "network_id": "a" * 64, "server_peer_id": SERVER,
        "expires_at_unix": 2000000600,
    }


def bot_comment(p, login="github-actions[bot]"):
    return {"user": {"login": login},
            "body": client.PREFIX + json.dumps(p, sort_keys=True)}


def valid_go_receipt(p):
    nonce_hash = client.hashlib.sha256(p["nonce"].encode()).hexdigest()
    proof = client.hashlib.sha256("\x00".join((
        "zephyr-live-ws-transport-v1",
        p["nonce"], p["run_sha"], str(p["run_id"]), p["network_id"],
        p["server_peer_id"], PEER,
    )).encode()).hexdigest()
    return {
        "kind": client.PROBE_KIND, "status": "PASS", "scope": client.LAB_SCOPE,
        "run_sha": SHA, "run_id": p["run_id"], "network_id": p["network_id"],
        "server_peer_id": SERVER, "client_peer_id": PEER,
        "nonce_sha256": nonce_hash, "proof_sha256": proof,
    }


def source_zip(files):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for path, data in files.items():
            info = zipfile.ZipInfo("the-code-learner-Zephyr-Chain-abcdef/" + path)
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(info, data)
    return stream.getvalue()


class KaggleWSSNotebookTests(unittest.TestCase):
    def test_exact_cloudflare_source_provenance(self):
        accepted = {
            "POSTMASTER_APPROVED_REPO": client.REPO,
            "POSTMASTER_SOURCE_PATH": client.SOURCE_PATH,
            "POSTMASTER_APPROVED_SHA": SHA,
        }
        self.assertEqual(client.approved_sha(accepted), SHA)
        for key in accepted:
            bad = dict(accepted)
            bad[key] = "not approved"
            with self.subTest(key=key), self.assertRaises(ValueError):
                client.approved_sha(bad)

    def test_pinned_live_github_bot_comment(self):
        p = selected()
        self.assertEqual(client.choose_rendezvous([bot_comment(p)], SHA, now=2000000000), p)
        self.assertIsNone(client.choose_rendezvous(
            [bot_comment(p, "attacker")], SHA, now=2000000000))

    def test_rejects_replayed_or_external_tunnel(self):
        for key, value in (
            ("run_sha", "f" * 40),
            ("url", "http://careful-marble-probe.trycloudflare.com"),
            ("url", "https://careful-marble-probe.trycloudflare.com@evil.com"),
            ("url", "https://careful-marble-probe.trycloudflare.com/other"),
            ("url", "https://127.0.0.1:8080"),
            ("url", "https://careful-marble-probe.trycloudflare.com?nonce=x"),
            ("network_id", "not64hex"),
            ("expires_at_unix", 1999999999),
            ("nonce", "bad"),
            ("run_id", True),
        ):
            with self.subTest(key=key):
                p = selected()
                p[key] = value
                self.assertIsNone(client.choose_rendezvous(
                    [bot_comment(p)], SHA, now=2000000000))

    def test_duplicate_json_and_ambiguous_evidence_rejected(self):
        with self.assertRaises(ValueError):
            json.loads('{"url":"good","url":"bad"}', object_pairs_hook=client.reject_duplicate_keys)
        p = selected()
        body = client.PREFIX + json.dumps(p)[:-1] + ',"nonce":"ffffffffffffffffffffffffffffffff"}'
        self.assertIsNone(client.choose_rendezvous(
            [{"user": {"login": "github-actions[bot]"}, "body": body}],
            SHA, now=2000000000))

    def test_received_real_libp2p_receipt_is_proof_bound(self):
        p = selected()
        received = valid_go_receipt(p)
        result = client.verify_live_peer(received, p, SHA)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["provider"], "kaggle-cpu")
        self.assertFalse(result["gpu_used"])
        self.assertIn("no_qc", result["scope"])
        for key, value in (
            ("proof_sha256", "0" * 64),
            ("client_peer_id", SERVER),
            ("network_id", "b" * 64),
            ("scope", "BFT_QC_FINALITY"),
            ("run_id", True),
        ):
            with self.subTest(key=key), self.assertRaises((ValueError, RuntimeError)):
                bad = dict(received)
                bad[key] = value
                client.verify_live_peer(bad, p, SHA)

    def test_public_archive_uses_exact_immutable_codeload(self):
        fixture = source_zip({
            "go.mod": "module example.com/zephyr",
            "go.sum": "checksum",
            "cmd/v2-ws-probe/main.go": "package main",
        })
        calls = []

        def fake_fetch(url, hosts, max_bytes, timeout=30):
            calls.append((url, hosts, max_bytes))
            return fixture

        self.assertEqual(client.verified_repo_archive(SHA, fake_fetch), fixture)
        self.assertEqual(calls, [
            ("https://codeload.github.com/the-code-learner/Zephyr-Chain/zip/" + SHA,
             {"codeload.github.com"}, client.MAX_ARCHIVE_BYTES)
        ])
        with self.assertRaises(ValueError):
            client.verified_repo_archive("main", fake_fetch)

    def test_bounded_source_archive_and_rejected_symlinks(self):
        files = {
            "go.mod": "module example.com/zephyr",
            "go.sum": "checksum",
            "cmd/v2-ws-probe/main.go": "package main",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            client.safe_unpack_zip(source_zip(files), root)
            self.assertTrue((root / "cmd/v2-ws-probe/main.go").is_file())
        evil = io.BytesIO()
        with zipfile.ZipFile(evil, "w") as archive:
            info = zipfile.ZipInfo("prefix/symlink.go")
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "target")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                client.safe_unpack_zip(evil.getvalue(), tmp)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                client.safe_unpack_zip(source_zip({"../escaped": "x"}), tmp)

    def test_redirect_policy_blocks_untrusted_host_before_network(self):
        from urllib.request import Request
        handler = client.AllowlistedHTTPSRedirect({"go.dev", "dl.google.com"})
        request = Request("https://go.dev/dl/fake")
        for redirected in (
            "https://evil.example.com/go.tar.gz",
            "http://dl.google.com/go.tar.gz",
            "https://name:password@dl.google.com/go.tar.gz",
            "https://dl.google.com:444/go.tar.gz",
        ):
            with self.subTest(redirected=redirected), self.assertRaises(RuntimeError):
                handler.redirect_request(request, None, 302, "Found", {}, redirected)

    def test_go_toolchain_checksum_and_download_host_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                client.safe_unpack_go(b"unverified", tmp)
        with self.assertRaises(ValueError):
            client.fetch_limited("http://go.dev/dl/fake", {"go.dev"}, 128)
        with self.assertRaises(ValueError):
            client.fetch_limited("https://evil.com/executable", {"go.dev"}, 128)


if __name__ == "__main__":
    unittest.main()
