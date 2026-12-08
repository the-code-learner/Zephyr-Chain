"""LAB ONLY: Kaggle CPU live HTTPS challenge to a temporary GitHub runner.

Single-file, SHA-pinned Cloudflare Kaggle source. It reads a public GitHub
Actions bot comment on Zephyr issue #253, then contacts one short-lived
Cloudflare Quick Tunnel. The tunnel has NO validator, wallet, signing or
RPC interface. No credentials or validator keys. NOT a libp2p/BFT test.
"""
import hashlib
import json
import re
import time
import urllib.parse
import urllib.request

REPO = "the-code-learner/Zephyr-Chain"
SOURCE_PATH = "ci/kaggle/zephyr_live_runner_https_probe.py"
COMMENTS = "https://api.github.com/repos/the-code-learner/Zephyr-Chain/issues/253/comments?per_page=60"
COMMENT_PREFIX = "ZEPHYR_LIVE_HTTPS_TUNNEL_V1="
MAX_HTTP_BYTES = 192 * 1024
MAX_REPLY_BYTES = 4096
MAX_COMMENT_WAIT_SECONDS = 120


def strict_get_json(url, max_bytes=MAX_REPLY_BYTES, fetcher=None, method="GET", body=None):
    if not url.startswith("https://"):
        raise ValueError("HTTPS required")
    request = urllib.request.Request(
        url, data=body,
        headers={
            "User-Agent": "zephyr-ephemeral-cross-provider-lab/1",
            "Accept": "application/vnd.github+json" if url == COMMENTS else "application/json",
            **({"Content-Type": "application/json"} if body else {}),
        }, method=method)
    opener = fetcher or urllib.request.urlopen
    with opener(request, timeout=12) as result:
        if result.status != 200 or result.geturl() != url:
            raise RuntimeError("HTTPS endpoint status or redirect rejected")
        data = result.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise RuntimeError("HTTPS response size exceeds bound")
    return json.loads(data.decode("utf-8", errors="strict"))


def approved_sha(provenance):
    if (provenance.get("POSTMASTER_APPROVED_REPO") != REPO or
        provenance.get("POSTMASTER_SOURCE_PATH") != SOURCE_PATH):
        raise ValueError("unapproved notebook provenance")
    sha = provenance.get("POSTMASTER_APPROVED_SHA")
    if not isinstance(sha, str) or re.fullmatch(r"[a-f0-9]{40}", sha) is None:
        raise ValueError("invalid pinned Git SHA")
    return sha


def find_live_tunnel(comments, source_sha, now=None):
    now = time.time() if now is None else now
    if not isinstance(comments, list) or len(comments) > 60:
        raise ValueError("unbounded issue comments")
    for comment in reversed(comments):
        if not isinstance(comment, dict):
            continue
        if comment.get("user", {}).get("login") != "github-actions[bot]":
            continue
        body = comment.get("body", "")
        if not isinstance(body, str) or not body.startswith(COMMENT_PREFIX):
            continue
        try:
            candidate = json.loads(body[len(COMMENT_PREFIX):])
        except json.JSONDecodeError:
            continue
        if not isinstance(candidate, dict) or candidate.get("source_sha") != source_sha:
            continue
        run_sha = candidate.get("run_sha")
        run_id = candidate.get("run_id")
        expires = candidate.get("expires_at_unix")
        url = candidate.get("url")
        if (not isinstance(run_sha, str) or re.fullmatch(r"[a-f0-9]{40}", run_sha) is None
            or type(run_id) is not int or run_id < 1
            or type(expires) is not int or not now < expires <= now + 900
            or not isinstance(url, str)):
            continue
        parsed = urllib.parse.urlsplit(url)
        if (parsed.scheme != "https" or parsed.username or parsed.password or
            parsed.port or parsed.path not in ("", "/") or parsed.query or parsed.fragment or
            not parsed.hostname or
            re.fullmatch(r"[a-z0-9-]{4,80}\.trycloudflare\.com", parsed.hostname) is None):
            continue
        return candidate
    return None


def ack_proof(nonce, run_sha, source_sha):
    return hashlib.sha256(
        ("zephyr-cross-provider-http-v1\0" + nonce + "\0" +
         run_sha + "\0" + source_sha).encode()
    ).hexdigest()


def run(provenance, fetcher=None, wait_seconds=MAX_COMMENT_WAIT_SECONDS):
    source_sha = approved_sha(provenance)
    start = time.monotonic()
    tunnel = None
    while time.monotonic() - start < wait_seconds:
        comments = strict_get_json(COMMENTS, MAX_HTTP_BYTES, fetcher)
        tunnel = find_live_tunnel(comments, source_sha)
        if tunnel is not None:
            break
        time.sleep(8)
    if tunnel is None:
        raise RuntimeError("no unexpired GitHub Actions bot tunnel found")
    url = tunnel["url"].rstrip("/")
    challenge = strict_get_json(url + "/challenge", fetcher=fetcher)
    nonce = challenge.get("nonce")
    if (not isinstance(nonce, str) or re.fullmatch(r"[a-f0-9]{32}", nonce) is None
        or challenge.get("kind") != "ZEPHYR_LIVE_HTTPS_CHALLENGE_V1"
        or challenge.get("run_sha") != tunnel["run_sha"]
        or challenge.get("source_sha") != source_sha
        or type(challenge.get("expires_at_unix")) is not int
        or not time.time() < challenge["expires_at_unix"]):
        raise RuntimeError("wrong or expired live runner challenge")
    proof = ack_proof(nonce, tunnel["run_sha"], source_sha)
    payload = {
        "kind": "ZEPHYR_LIVE_HTTPS_ACK_V1",
        "nonce": nonce, "run_sha": tunnel["run_sha"],
        "source_sha": source_sha, "client": "kaggle-cpu",
        "proof_sha256": proof,
    }
    accepted = strict_get_json(
        url + "/ack", fetcher=fetcher, method="POST",
        body=json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
    nonce_hash = hashlib.sha256(nonce.encode()).hexdigest()
    if (accepted.get("kind") != "ZEPHYR_LIVE_HTTPS_ACK_RECEIVED_V1"
        or accepted.get("status") != "PASS"
        or accepted.get("nonce_sha256") != nonce_hash):
        raise RuntimeError("live runner did not confirm acknowledgement")
    return {
        "kind": "ZEPHYR_KAGGLE_LIVE_GITHUB_RUNNER_HTTPS_RECEIPT_V1",
        "source_sha": source_sha,
        "run_sha": tunnel["run_sha"],
        "run_id": tunnel["run_id"],
        "provider": "kaggle-cpu",
        "challenge_nonce_sha256": nonce_hash,
        "ack_proof_sha256": proof,
        "live_https_connected": True,
        "libp2p_connected": False,
        "qc_finality_proven": False,
        "gpu_used": False,
    }


if "POSTMASTER_APPROVED_SHA" in globals():
    result = run(globals())
    print("ZEPHYR_KAGGLE_LIVE_HTTPS_RECEIPT_JSON=" +
          json.dumps(result, sort_keys=True, separators=(",", ":")))
