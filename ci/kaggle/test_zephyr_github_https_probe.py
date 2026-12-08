"""Offline regression for cross-provider HTTPS probe; no network calls."""
import io
import json
import unittest

from zephyr_github_https_probe import (
    REPO, RUN_ID, RUN_SHA, SOURCE_PATH, approved_provenance, fetch_public_github_api, probe
)

SHA = "a" * 40


class FakeResponse:
    def __init__(self, request, payload, status=200, url=None):
        self.payload = json.dumps(payload).encode()
        self.status = status
        self.url = request.full_url if url is None else url

    def geturl(self):
        return self.url

    def read(self, n):
        return self.payload[:n]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def fake_open(request, timeout):
    if request.full_url.endswith("/commits/" + SHA):
        return FakeResponse(request, {"sha": SHA})
    if request.full_url.endswith("/actions/runs/" + str(RUN_ID)):
        return FakeResponse(request, {
            "id": RUN_ID, "head_sha": RUN_SHA, "status": "completed", "conclusion": "success"})
    raise AssertionError("unexpected URL")


class CrossProviderProbeTests(unittest.TestCase):
    def setUp(self):
        self.p = {"POSTMASTER_APPROVED_REPO": REPO,
                  "POSTMASTER_SOURCE_PATH": SOURCE_PATH,
                  "POSTMASTER_APPROVED_SHA": SHA}

    def test_exact_pinned_egress_receipt(self):
        result = probe(self.p, fake_open)
        self.assertEqual(result["approved_sha"], SHA)
        self.assertEqual(result["https_egress_verified"], True)
        self.assertEqual(result["github_actions_live_peer_verified"], False)
        self.assertEqual(result["udp_quic_peer_to_peer_verified"], False)
        self.assertEqual(result["consensus_qc_verified"], False)
        self.assertEqual(len(result["proof_sha256"]), 64)

    def test_wrong_source_and_network_rejected(self):
        for field in ("POSTMASTER_APPROVED_REPO", "POSTMASTER_SOURCE_PATH",
                      "POSTMASTER_APPROVED_SHA"):
            wrong = dict(self.p, **{field: "unsafe"})
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    approved_provenance(wrong)

    def test_wrong_commit_rejected(self):
        def bad(request, timeout):
            if "/commits/" in request.full_url:
                return FakeResponse(request, {"sha": "b" * 40})
            return fake_open(request, timeout)
        with self.assertRaisesRegex(RuntimeError, "commit"):
            probe(self.p, bad)

    def test_wrong_actions_run_rejected(self):
        def bad(request, timeout):
            if "/actions/runs/" in request.full_url:
                return FakeResponse(request, {"id": RUN_ID, "head_sha": RUN_SHA,
                                              "status": "completed", "conclusion": "failure"})
            return fake_open(request, timeout)
        with self.assertRaisesRegex(RuntimeError, "run mismatch"):
            probe(self.p, bad)

    def test_nonallowlisted_url_and_redirect_rejected(self):
        with self.assertRaises(ValueError):
            fetch_public_github_api("/repos/other/repo/commits/abc", fake_open)
        with self.assertRaises(ValueError):
            fetch_public_github_api("/repos/the-code-learner/Zephyr-Chain/../admin", fake_open)
        def redirect(request, timeout):
            return FakeResponse(request, {"sha": SHA}, url="https://attacker.invalid/redirect")
        with self.assertRaisesRegex(RuntimeError, "redirect"):
            fetch_public_github_api(
                "/repos/the-code-learner/Zephyr-Chain/commits/" + SHA, redirect)

    def test_excessive_response_bytes_rejected(self):
        def giant(request, timeout):
            return FakeResponse(request, {"big": "x" * (130 * 1024)})
        with self.assertRaisesRegex(RuntimeError, "bounded size"):
            fetch_public_github_api(
                "/repos/the-code-learner/Zephyr-Chain/commits/" + SHA, giant)


if __name__ == "__main__":
    unittest.main()
