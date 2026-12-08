"""Internet-enabled, pinned-source Kaggle->GitHub Actions egress probe.

The shared Cloudflare MCP injects POSTMASTER_APPROVED_* into a preceding
notebook cell. This single-file probe uses *only* anonymous HTTPS GETs to
public github.com GitHub API resources. It is not a P2P, QUIC, BFT or mainnet
test. No secrets, HTTP POSTs, external commands, or downloads to disk.

This file executes automatically only with the Cloudflare-injected provenance.
"""
import hashlib
import json
import re
import ssl
import time
import urllib.error
import urllib.request

REPO = "the-code-learner/Zephyr-Chain"
SOURCE_PATH = "ci/kaggle/zephyr_github_https_probe.py"
RUN_ID = 48139022400
RUN_SHA = "3d0d82ed64ff1675fc393aca16332de285763c8e"
ROOT = "https://api.github.com"
MAX_RESPONSE = 128 * 1024
CONNECTION_TIMEOUT = 12


def approved_provenance(data):
    if (data.get("POSTMASTER_APPROVED_REPO") != REPO or
        data.get("POSTMASTER_SOURCE_PATH") != SOURCE_PATH):
        raise ValueError("Cloudflare source identity mismatch")
    sha = data.get("POSTMASTER_APPROVED_SHA")
    if not isinstance(sha, str) or re.fullmatch(r"[a-f0-9]{40}", sha) is None:
        raise ValueError("missing immutable 40-hex Git source SHA")
    return sha


def fetch_public_github_api(path, fetcher=None):
    """Fixed-host, bounded TLS GET. Caller supplies fixed literal paths only."""
    if (not path.startswith("/repos/the-code-learner/Zephyr-Chain/") or
        re.fullmatch(r"/[A-Za-z0-9_/.-]{1,190}", path) is None or
        ".." in path or "//" in path):
        raise ValueError("non-allowlisted GitHub API path")
    url = ROOT + path
    opener = fetcher or urllib.request.urlopen
    request = urllib.request.Request(
        url, headers={"Accept": "application/vnd.github+json",
                      "User-Agent": "zephyr-ci-egress-probe/1"},
        method="GET")
    with opener(request, timeout=CONNECTION_TIMEOUT) as response:
        if response.status != 200 or response.geturl() != url:
            raise RuntimeError("GitHub HTTPS response or redirect rejected")
        raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise RuntimeError("GitHub response exceeds bounded size")
    return json.loads(raw.decode("utf-8", errors="strict"))


def probe(provenance, fetcher=None):
    approved_sha = approved_provenance(provenance)
    start = time.monotonic()
    commit = fetch_public_github_api(
        "/repos/the-code-learner/Zephyr-Chain/commits/" + approved_sha, fetcher)
    if not isinstance(commit, dict) or commit.get("sha") != approved_sha:
        raise RuntimeError("pinned Git commit not found in GitHub API")
    run = fetch_public_github_api(
        "/repos/the-code-learner/Zephyr-Chain/actions/runs/" + str(RUN_ID),
        fetcher)
    if (not isinstance(run, dict) or run.get("id") != RUN_ID or
        run.get("head_sha") != RUN_SHA or
        run.get("status") != "completed" or
        run.get("conclusion") != "success"):
        raise RuntimeError("GitHub Actions run mismatch")
    receipt = {
        "kind": "ZEPHYR_CROSS_PROVIDER_HTTPS_PROBE_V1",
        "approved_sha": approved_sha,
        "source_path": SOURCE_PATH,
        "repo": REPO,
        "github_actions_run_id": RUN_ID,
        "github_actions_run_sha": RUN_SHA,
        "provider": "kaggle-cpu",
        "tests": {"github_public_commit_get": "PASS",
                  "github_actions_completed_run_get": "PASS"},
        "https_egress_verified": True,
        "github_actions_live_peer_verified": False,
        "udp_quic_peer_to_peer_verified": False,
        "consensus_qc_verified": False,
        "gpu_used": False,
        "duration_ms": round((time.monotonic() - start) * 1000, 3),
    }
    # Bind this receipt to the exact public commit, not mutable branch HEAD.
    receipt["proof_sha256"] = hashlib.sha256(
        json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return receipt


if "POSTMASTER_APPROVED_SHA" in globals():
    result = probe(globals())
    print("ZEPHYR_GITHUB_HTTPS_PROBE_JSON=" +
          json.dumps(result, sort_keys=True, separators=(",", ":")))
