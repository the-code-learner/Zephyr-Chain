#!/usr/bin/env python3
"""Fail-closed independent Kaggle CPU ↔ GitHub VM libp2p WSS receipt proof.

Only accepts authenticated Kaggle CLI stdout and a separately fetched
GitHub Actions artifact for the exact run. The caller must acquire the
logs/artifact via authenticated provider interfaces; this local code does
not claim to authenticate unauthenticated text on its own.

Proof scope: one REAL libp2p WSS transport session between two providers.
No validator BFT/QC, operator signing key custody or public mainnet.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

KAGGLE_MARKER = "ZEPHYR_KAGGLE_CPU_LIVE_LIBP2P_WSS_RECEIPT_JSON="
KAGGLE_KIND = "ZEPHYR_KAGGLE_CPU_REAL_LIBP2P_WSS_CLIENT_V1"
RUNNER_KIND = "ZEPHYR_V2_LAB_WS_TRANSPORT_V1"
RUNNER_SCOPE = "authenticated_libp2p_ws_transport_only_no_bft_or_independent_operator"
KAGGLE_SCOPE = "kaggle_cpu_to_github_vm_real_libp2p_wss_only_no_qc"
HEX40 = re.compile(r"^[a-f0-9]{40}$")
HEX64 = re.compile(r"^[a-f0-9]{64}$")
PEER = re.compile(r"^[A-Za-z0-9]{36,64}$")
KAGGLE_KEYS = {
    "kind", "status", "provider", "source_sha", "run_sha", "run_id",
    "network_id", "server_peer_id", "client_peer_id", "nonce_sha256",
    "proof_sha256", "scope", "gpu_used",
}
GITHUB_KEYS = {
    "kind", "status", "scope", "run_sha", "run_id", "network_id",
    "server_peer_id", "client_peer_id", "nonce_sha256", "proof_sha256",
}


def unique_json_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("ambiguous JSON member")
        obj[key] = value
    return obj


def kaggle_stdout_lines(log):
    """Only stdout data, never an echoed source cell or arbitrary JSON field."""
    for line in log.splitlines():
        stripped = line.strip()
        candidate = stripped.lstrip(",[ ")
        if candidate.startswith("{"):
            try:
                event, end = json.JSONDecoder(object_pairs_hook=unique_json_pairs).raw_decode(candidate)
            except ValueError:
                event, end = None, 0
            if isinstance(event, dict) and not candidate[end:].strip(", ]"):
                if event.get("stream_name") == "stdout" and isinstance(event.get("data"), str):
                    for value in event["data"].splitlines():
                        yield value.strip()
                continue
        if stripped.startswith(KAGGLE_MARKER):
            yield stripped


def extract_authenticated_kaggle_receipt(log):
    if not isinstance(log, str) or len(log.encode("utf-8")) > 2 * 1024 * 1024:
        raise ValueError("Kaggle provider stdout exceeds admissible limit")
    records = []
    for line in kaggle_stdout_lines(log):
        if line.startswith(KAGGLE_MARKER):
            raw = line[len(KAGGLE_MARKER):].strip()
            try:
                item = json.loads(raw, object_pairs_hook=unique_json_pairs)
            except ValueError:
                continue
            if isinstance(item, dict):
                records.append(item)
    if len(records) != 1:
        raise ValueError("exactly one distinct authenticated Kaggle receipt is required")
    return records[0]


def validate_peer(peer):
    return isinstance(peer, str) and PEER.fullmatch(peer) is not None


def cross_provider_verify(log, github, source_sha, run_id):
    if not isinstance(source_sha, str) or HEX40.fullmatch(source_sha) is None:
        raise ValueError("unapproved source commit SHA")
    if type(run_id) is not int or run_id < 1:
        raise ValueError("invalid pinned GitHub Actions run")
    kaggle = extract_authenticated_kaggle_receipt(log)
    if not isinstance(github, dict) or set(github) != GITHUB_KEYS or set(kaggle) != KAGGLE_KEYS:
        raise ValueError("extra, missing or ambiguous provider receipt fields")
    expected = {
        "kind": KAGGLE_KIND, "status": "PASS", "provider": "kaggle-cpu",
        "source_sha": source_sha, "run_sha": source_sha, "run_id": run_id,
        "scope": KAGGLE_SCOPE, "gpu_used": False,
    }
    for key, value in expected.items():
        if type(kaggle.get(key)) is not type(value) or kaggle.get(key) != value:
            raise ValueError("incorrect Kaggle provider evidence " + key)
    expected_runner = {
        "kind": RUNNER_KIND, "status": "PASS", "scope": RUNNER_SCOPE,
        "run_sha": source_sha, "run_id": run_id,
    }
    for key, value in expected_runner.items():
        if type(github.get(key)) is not type(value) or github.get(key) != value:
            raise ValueError("incorrect GitHub runner evidence " + key)
    fields = ("network_id", "server_peer_id", "client_peer_id", "nonce_sha256", "proof_sha256")
    for field in fields:
        if type(kaggle[field]) is not str or github[field] != kaggle[field]:
            raise ValueError("GitHub/Kaggle provider receipts differ on " + field)
    if kaggle["client_peer_id"] == kaggle["server_peer_id"]:
        raise ValueError("self-connection cannot be cross-provider")
    if not validate_peer(kaggle["server_peer_id"]) or not validate_peer(kaggle["client_peer_id"]):
        raise ValueError("invalid authenticated libp2p identity")
    for field in ("network_id", "nonce_sha256", "proof_sha256"):
        if HEX64.fullmatch(kaggle[field]) is None:
            raise ValueError("invalid network/nonce/challenge digest")
    # The source client and server each independently recomputed the proof
    # from the signed exact-run nonce. Here we can compare their hashes
    # without leaking the public nonce itself in provider receipts.
    public = {
        "kind": "ZEPHYR_GITHUB_KAGGLE_REAL_LIBP2P_WSS_PROOF_V1",
        "status": "PASS",
        "source_sha": source_sha,
        "github_run_id": run_id,
        "network_id": kaggle["network_id"],
        "server_peer_id": kaggle["server_peer_id"],
        "kaggle_peer_id": kaggle["client_peer_id"],
        "nonce_sha256": kaggle["nonce_sha256"],
        "proof_sha256": kaggle["proof_sha256"],
        "authenticated_kaggle_log_sha256": hashlib.sha256(log.encode()).hexdigest(),
        "authenticated_github_receipt_sha256": hashlib.sha256(
            json.dumps(github, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        "scope": "two_providers_authenticated_libp2p_wss_transport_only_no_bft_or_signer_custody",
    }
    return public


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kaggle-log", required=True)
    parser.add_argument("--github-receipt", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    args = parser.parse_args()
    kaggle_path = Path(args.kaggle_log)
    github_path = Path(args.github_receipt)
    if not kaggle_path.is_file() or kaggle_path.stat().st_size > 2 * 1024 * 1024:
        raise ValueError("missing or oversized authenticated Kaggle stdout")
    if not github_path.is_file() or github_path.stat().st_size > 8192:
        raise ValueError("missing or oversized GitHub artifact")
    result = cross_provider_verify(
        kaggle_path.read_text(encoding="utf-8"),
        json.loads(github_path.read_text(encoding="utf-8"),
                   object_pairs_hook=unique_json_pairs),
        args.source_sha, args.run_id,
    )
    print("ZEPHYR_TWO_PROVIDER_LIBP2P_WSS_VERIFIED_JSON=" +
          json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError) as exc:
        print("Cross-provider WSS verification refused:", exc, file=sys.stderr)
        sys.exit(1)
