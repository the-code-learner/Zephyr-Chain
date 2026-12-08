"""CPU ONLY. Two-provider actual Protocol V2 empty-block commits.

The Kaggle notebook downloads source-pinned, allowlisted Go code and generates
a distinct ephemeral P-256 voting key in its own process. Neither provider
exports its private key. The 2-of-2 quorum now executes real, signed empty-shard GlobalHeaders through
Runtime.Commit on each host. Still NOT independent operator custody, durable
block recovery, certified BFT unlocking or mainnet readiness.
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
SOURCE_PATH = "ci/kaggle/zephyr_live_real_finality_wss.py"
PROBE_KIND = "ZEPHYR_V2_CROSS_PROVIDER_REAL_EMPTY_BLOCK_FINALITY_LAB_V1"
EXPECTED_SCOPE = "two_host_real_v2_two_empty_block_commits_only_no_independent_operator_or_bft_audit"
PREFIX = "ZEPHYR_V2_LIVE_REAL_FINALITY_KAGGLE_V1="
COMMENTS = "https://api.github.com/repos/the-code-learner/Zephyr-Chain/issues/252/comments?per_page=100"
TRANSPORT_NETWORK = None  # The Go client authenticates the lab-scoped protocol.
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
            not isinstance(candidate.get("network_id"), str) or
            re.fullmatch(r"[a-f0-9]{64}", candidate["network_id"]) is None):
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
        "height_one", "height_two", "actual_finalized_blocks",
        "no_quorum_verified", "no_quorum_proposer",
        "independent_operator_custody", "durable_block_recovery_proven",
    }:
        raise ValueError("noncanonical or incomplete actual V2 two-height evidence")
    expected = {"kind": PROBE_KIND, "run_sha": source_sha,
                "run_id": selected["run_id"], "nonce": selected["nonce"]}
    if (proof["challenge"] != expected or proof["kind"] != PROBE_KIND or
        proof["status"] != "PASS" or proof["scope"] != EXPECTED_SCOPE or
        proof["server_peer_id"] != selected["server_peer_id"] or
        type(proof["actual_finalized_blocks"]) is not int or
        proof["actual_finalized_blocks"] != 2 or
        proof["no_quorum_verified"] is not True or
        proof["no_quorum_proposer"] not in ("github", "kaggle") or
        proof["independent_operator_custody"] is not False or
        proof["durable_block_recovery_proven"] is not False):
        raise ValueError("wrong real V2 block proof scope, source or custody")
    for field in ("client_peer_id", "server_peer_id"):
        if (not isinstance(proof[field], str) or
            re.fullmatch(r"[A-Za-z0-9]{36,64}", proof[field]) is None):
            raise ValueError("invalid authenticated libp2p PeerID")
    if proof["server_peer_id"] == proof["client_peer_id"]:
        raise ValueError("same peer cannot attest two hosts")
    for field in ("server_public", "client_public"):
        if (not isinstance(proof[field], str) or
            re.fullmatch(r"04[a-f0-9]{128}", proof[field]) is None):
            raise ValueError("invalid P-256 voting public key")
    if proof["server_public"] == proof["client_public"]:
        raise ValueError("two cloud hosts may not share the same voting key")
    for field in ("network_id", "validator_root"):
        if (not isinstance(proof[field], str) or
            re.fullmatch(r"[a-f0-9]{64}", proof[field]) is None):
            raise ValueError("invalid actual V2 genesis trust anchor")
    for height, field in ((1, "height_one"), (2, "height_two")):
        snapshot = proof[field]
        if (not isinstance(snapshot, dict) or
            set(snapshot) != {"Header", "Certificate", "Commitments", "Validators"} or
            not isinstance(snapshot["Header"], dict) or
            snapshot["Header"].get("Height") != height or
            not isinstance(snapshot["Certificate"], dict) or
            snapshot["Certificate"].get("Height") != height or
            not isinstance(snapshot["Commitments"], list) or
            not isinstance(snapshot["Validators"], dict)):
            raise ValueError("wrong or synthetic V2 finalized block snapshot")
    # Full V2 signature, network root, certificate, quorum and parent-hash
    # cryptography are independently checked by the SAME SHA Go binary.
    return True


def run(provenance):
    sha = approved_sha(provenance)
    helper = load_pinned_source_helper(sha)
    with tempfile.TemporaryDirectory(prefix="zephyr-kaggle-real-v2-finality-") as workdir:
        binary = helper.compile_probe(
            sha, Path(workdir), target="./cmd/v2-cross-provider-finality")
        selected = wait_server(sha)
        hostname = urlsplit(selected["url"]).hostname
        dial = "/dns4/" + hostname + "/tcp/443/wss/p2p/" + selected["server_peer_id"]
        argv = [
            binary, "-acknowledge-lab-only", "-role", "client", "-run-sha", sha,
            "-run-id", str(selected["run_id"]), "-nonce", selected["nonce"],
            "-expected-peer-id", selected["server_peer_id"], "-dial", dial,
        ]
        client = subprocess.run(argv, capture_output=True, text=True, timeout=110,
                                check=False)
        if client.returncode:
            raise RuntimeError("real GitHub-Kaggle V2 two-height client refused: " +
                               client.stderr[-600:])
        marker = "ZEPHYR_KAGGLE_V2_REAL_TWO_BLOCKS_RECEIPT_JSON="
        lines = [line[len(marker):] for line in client.stdout.splitlines()
                 if line.startswith(marker)]
        if len(lines) != 1 or len(lines[0]) > 128 * 1024:
            raise RuntimeError("missing or ambiguous two-height real V2 client receipt")
        received = json.loads(lines[0], object_pairs_hook=unique_pairs)
        if not isinstance(received, dict) or set(received) != {
            "proof", "public_genesis"}:
            raise RuntimeError("real V2 client did not provide public-genesis receipt")
        proof, public_genesis = received["proof"], received["public_genesis"]
        verify_client_proof(proof, selected, sha)
        if (not isinstance(public_genesis, dict) or
            public_genesis.get("chainName") !=
            "github-kaggle-real-v2-empty-block-lab-not-mainnet" or
            len(public_genesis.get("validators", [])) != 2):
            raise RuntimeError("wrong public roster for real V2 protocol")
        proof_file = Path(workdir) / "public-real-finality-evidence.json"
        with proof_file.open("x", encoding="utf-8") as file:
            file.write(json.dumps(proof, sort_keys=True, separators=(",", ":")))
        verified = subprocess.run(
            [binary, "-acknowledge-lab-only", "-role", "verify",
             "-run-sha", sha, "-run-id", str(selected["run_id"]),
             "-nonce", selected["nonce"], "-evidence", str(proof_file)],
            capture_output=True, text=True, timeout=30, check=False)
        if (verified.returncode or
            "ZEPHYR_INDEPENDENT_TWO_REAL_V2_BLOCKS_VERIFIED=PASS"
            not in verified.stdout):
            raise RuntimeError("source-bound Go real V2 block and quorum verification refused")
        return {
            "kind": "ZEPHYR_KAGGLE_CPU_TWO_REAL_V2_BLOCK_FINALITY_LAB_V1",
            "provider": "kaggle-cpu",
            "status": "PASS",
            "source_sha": sha,
            "github_run_id": selected["run_id"],
            "scope": "two_host_real_v2_two_empty_commits_only_no_operator_custody_or_bft_audit",
            "gpu_used": False,
            "public_proof": proof,
            "public_genesis": public_genesis,
            "public_proof_sha256": hashlib.sha256(
                json.dumps(proof, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
        }


if "POSTMASTER_APPROVED_SHA" in globals():
    result = run(globals())
    print("ZEPHYR_KAGGLE_REAL_TWO_BLOCK_FINALITY_RECEIPT_JSON=" +
          json.dumps(result, sort_keys=True, separators=(",", ":")))
