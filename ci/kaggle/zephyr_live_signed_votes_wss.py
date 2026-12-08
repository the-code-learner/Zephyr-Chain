"""CPU ONLY. Two-provider signed V2 votes over synthetic lab headers.

The Kaggle notebook downloads source-pinned, allowlisted Go code and generates
a distinct ephemeral P-256 voting key in its own process. Neither provider
exports its private key. The 2-of-2 V2 quorum over synthetic header hashes
is NOT real ledger finalization, BFT liveness or independent operator custody.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import types
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

REPO = "the-code-learner/Zephyr-Chain"
SOURCE_PATH = "ci/kaggle/zephyr_live_signed_votes_wss.py"
PROBE_KIND = "ZEPHYR_V2_CROSS_PROVIDER_SYNTHETIC_QC_V1"
EXPECTED_SCOPE = "two_host_signed_v2_synthetic_quorum_only_no_block_finality"
PREFIX = "ZEPHYR_V2_LIVE_SIGNED_VOTES_KAGGLE_V1="
COMMENTS = "https://api.github.com/repos/the-code-learner/Zephyr-Chain/issues/252/comments?per_page=100"
TRANSPORT_NETWORK = "f642f64dbe367e663798ad60c1c128561300756d027ed32021ebe27a8ee22150"
MAX_LOG_BYTES = 16 * 1024
MAX_WAIT_SECONDS = 180
MAX_COMMENTS_BYTES = 2 * 1024 * 1024
HELPER_PATH = "ci/kaggle/zephyr_live_libp2p_wss.py"


def unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("ambiguous public challenge or receipt")
        out[key] = value
    return out


def approved_sha(provenance):
    if (provenance.get("POSTMASTER_APPROVED_REPO") != REPO or
        provenance.get("POSTMASTER_SOURCE_PATH") != SOURCE_PATH):
        raise ValueError("unapproved source project/path")
    sha = provenance.get("POSTMASTER_APPROVED_SHA")
    if not isinstance(sha, str) or re.fullmatch(r"[a-f0-9]{40}", sha) is None:
        raise ValueError("missing immutable approved source SHA")
    return sha


class AllowedRedirect(HTTPRedirectHandler):
    def __init__(self, hosts):
        self.hosts = frozenset(hosts)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        if (parsed.scheme != "https" or parsed.hostname not in self.hosts or
            parsed.username or parsed.password or parsed.port not in (None, 443)):
            raise ValueError("redirect to unapproved host")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def get_bytes(url, hosts, max_bytes=MAX_COMMENTS_BYTES, timeout=15):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.hostname not in hosts or
        parsed.username or parsed.password or parsed.port not in (None, 443)):
        raise ValueError("unapproved HTTPS source host")
    req = Request(url, method="GET", headers={"User-Agent": "zephyr-v2-synthetic-quorum-lab/1"})
    with build_opener(AllowedRedirect(hosts)).open(req, timeout=timeout) as response:
        resolved = urlsplit(response.geturl())
        if (response.status != 200 or resolved.scheme != "https" or
            resolved.hostname not in hosts):
            raise RuntimeError("unapproved download response")
        raw = response.read(max_bytes + 1)
    if not raw or len(raw) > max_bytes:
        raise ValueError("oversized or empty approved GitHub resource")
    return raw


def load_pinned_source_helper(sha, reader=get_bytes):
    if re.fullmatch(r"[a-f0-9]{40}", sha) is None:
        raise ValueError("invalid pinned Go source")
    url = ("https://raw.githubusercontent.com/the-code-learner/Zephyr-Chain/" +
           sha + "/" + HELPER_PATH)
    raw = reader(url, {"raw.githubusercontent.com"}, 64 * 1024)
    module = types.ModuleType("source_bound_kaggle_go_helper")
    exec(compile(raw.decode("utf-8"), url, "exec"), module.__dict__)
    if (module.__dict__.get("SOURCE_PATH") != HELPER_PATH or
        module.__dict__.get("REPO") != REPO or
        module.__dict__.get("GO_VERSION") != "go1.26.6" or
        module.__dict__.get("GO_SHA256") !=
        "708effb774be8237570d0add163225abbdfaf4fca28b2611df167beba4feef89"):
        raise ValueError("approved SHA helper contract changed")
    return module


def select_live_server(comments, sha, now=None):
    if not isinstance(comments, list) or len(comments) > 100:
        raise ValueError("unbounded GitHub bot comments")
    now = time.time() if now is None else now
    for comment in reversed(comments):
        if not isinstance(comment, dict) or not isinstance(comment.get("user"), dict):
            continue
        if comment["user"].get("login") != "github-actions[bot]":
            continue
        body = comment.get("body")
        if not isinstance(body, str) or not body.startswith(PREFIX):
            continue
        try:
            candidate = json.loads(body[len(PREFIX):], object_pairs_hook=unique_pairs)
        except (ValueError, TypeError):
            continue
        if not isinstance(candidate, dict) or set(candidate) != {
            "kind", "url", "run_sha", "run_id", "nonce", "server_peer_id",
            "network_id", "expires_at_unix",
        }:
            continue
        if (candidate.get("kind") != PROBE_KIND or candidate.get("run_sha") != sha or
            type(candidate.get("run_id")) is not int or candidate["run_id"] < 1 or
            type(candidate.get("expires_at_unix")) is not int or
            not now < candidate["expires_at_unix"] <= now + 720):
            continue
        if (not isinstance(candidate.get("nonce"), str) or
            re.fullmatch(r"[a-f0-9]{32}", candidate["nonce"]) is None or
            not isinstance(candidate.get("server_peer_id"), str) or
            re.fullmatch(r"[A-Za-z0-9]{36,64}", candidate["server_peer_id"]) is None or
            candidate.get("network_id") != TRANSPORT_NETWORK):
            continue
        url = candidate.get("url")
        if not isinstance(url, str):
            continue
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or parsed.username or parsed.password or
            parsed.port or parsed.path not in ("", "/") or
            parsed.query or parsed.fragment or parsed.netloc != parsed.hostname or
            not parsed.hostname or
            re.fullmatch(r"[a-z0-9-]{4,80}\.trycloudflare\.com", parsed.hostname) is None):
            continue
        return candidate
    return None


def wait_server(sha, get=get_bytes, wait_seconds=MAX_WAIT_SECONDS):
    deadline = time.monotonic() + min(wait_seconds, MAX_WAIT_SECONDS)
    while time.monotonic() < deadline:
        raw = get(COMMENTS, {"api.github.com"}, MAX_COMMENTS_BYTES, timeout=12)
        comments = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs)
        found = select_live_server(comments, sha)
        if found is not None:
            return found
        time.sleep(8)
    raise RuntimeError("no exact-run Kaggle-targeted signed-vote server")


def verify_client_proof(proof, selected, source_sha):
    if not isinstance(proof, dict) or set(proof) != {
        "kind", "status", "scope", "challenge", "server_peer_id", "client_peer_id",
        "server_public", "client_public", "network_id", "validator_root",
        "height_one_certificate_hex", "height_two_certificate_hex",
        "actual_finalized_blocks", "independent_operator_custody",
    }:
        raise ValueError("noncanonical or incomplete signed V2 two-provider evidence")
    c = proof.get("challenge")
    expected = {"kind": PROBE_KIND, "run_sha": source_sha,
                "run_id": selected["run_id"], "nonce": selected["nonce"]}
    if (not isinstance(c, dict) or c != expected or
        proof["kind"] != PROBE_KIND or proof["status"] != "PASS" or
        proof["scope"] != EXPECTED_SCOPE or
        proof["server_peer_id"] != selected["server_peer_id"] or
        type(proof["actual_finalized_blocks"]) is not int or
        proof["actual_finalized_blocks"] != 0 or
        proof["independent_operator_custody"] is not False):
        raise ValueError("wrong signed-V2 lab proof scope, nonce or source")
    for field in ("client_peer_id", "server_peer_id"):
        if not isinstance(proof[field], str) or re.fullmatch(r"[A-Za-z0-9]{36,64}", proof[field]) is None:
            raise ValueError("invalid authenticated libp2p PeerID")
    if proof["server_peer_id"] == proof["client_peer_id"]:
        raise ValueError("signed lab cannot self-connect")
    for field in ("server_public", "client_public"):
        if not isinstance(proof[field], str) or re.fullmatch(r"04[a-f0-9]{128}", proof[field]) is None:
            raise ValueError("invalid P-256 public signing key")
    if proof["server_public"] == proof["client_public"]:
        raise ValueError("one signing key controlled both provider votes")
    for field in ("network_id", "validator_root"):
        if not isinstance(proof[field], str) or re.fullmatch(r"[a-f0-9]{64}", proof[field]) is None:
            raise ValueError("invalid pinned genesis trust anchor")
    for field in ("height_one_certificate_hex", "height_two_certificate_hex"):
        value = proof[field]
        if not isinstance(value, str) or re.fullmatch(r"[a-f0-9]{1,8192}", value) is None or len(value) % 2:
            raise ValueError("invalid source-bound quorum certificate")
    if proof["height_one_certificate_hex"] == proof["height_two_certificate_hex"]:
        raise ValueError("height-two QC is an identical replay")
    return True


def run(provenance):
    sha = approved_sha(provenance)
    helper = load_pinned_source_helper(sha)
    with tempfile.TemporaryDirectory(prefix="zephyr-kaggle-cross-provider-votes-") as workdir:
        binary = helper.compile_probe(
            sha, Path(workdir), target="./cmd/v2-cross-provider-votes")
        selected = wait_server(sha)
        hostname = urlsplit(selected["url"]).hostname
        dial = "/dns4/" + hostname + "/tcp/443/wss/p2p/" + selected["server_peer_id"]
        argv = [
            binary, "-acknowledge-lab-only", "-role", "client", "-run-sha", sha,
            "-run-id", str(selected["run_id"]), "-nonce", selected["nonce"],
            "-expected-peer-id", selected["server_peer_id"], "-dial", dial,
        ]
        client = subprocess.run(argv, capture_output=True, text=True, timeout=90, check=False)
        if client.returncode:
            raise RuntimeError("authenticated V2 synthetic QC client refused: " + client.stderr[-600:])
        marker = "ZEPHYR_LIVE_TWO_PROVIDER_SIGNED_VOTES_CLIENT_JSON="
        lines = [line[len(marker):] for line in client.stdout.splitlines()
                 if line.startswith(marker)]
        if len(lines) != 1 or len(lines[0]) > MAX_LOG_BYTES:
            raise RuntimeError("missing unique V2 synthetic QC client proof")
        public_proof = json.loads(lines[0], object_pairs_hook=unique_pairs)
        verify_client_proof(public_proof, selected, sha)
        public_file = Path(workdir) / "client-signed-qc.json"
        with public_file.open("x", encoding="utf-8") as file:
            file.write(json.dumps(public_proof, sort_keys=True, separators=(",", ":")))
        verified = subprocess.run(
            [binary, "-acknowledge-lab-only", "-role", "verify",
             "-run-sha", sha, "-run-id", str(selected["run_id"]),
             "-nonce", selected["nonce"], "-evidence", str(public_file)],
            capture_output=True, text=True, timeout=20, check=False)
        if (verified.returncode or
            "ZEPHYR_INDEPENDENT_SYNTHETIC_TWO_HEIGHT_QC_VERIFIED=PASS"
            not in verified.stdout):
            raise RuntimeError("local Kaggle V2 signature/certificate verification rejected")
        return {
            "kind": "ZEPHYR_KAGGLE_CPU_SIGNED_SYNTHETIC_V2_QC_V1",
            "provider": "kaggle-cpu",
            "status": "PASS",
            "source_sha": sha,
            "github_run_id": selected["run_id"],
            "scope": "two_host_two_key_signed_synthetic_v2_qc_only_not_real_block_finality",
            "gpu_used": False,
            "public_proof": public_proof,
            "public_proof_sha256": hashlib.sha256(
                json.dumps(public_proof, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
        }


if "POSTMASTER_APPROVED_SHA" in globals():
    result = run(globals())
    print("ZEPHYR_KAGGLE_LIVE_SIGNED_SYNTHETIC_QC_RECEIPT_JSON=" +
          json.dumps(result, sort_keys=True, separators=(",", ":")))
