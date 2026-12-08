#!/usr/bin/env python3
"""Independent authenticated Kaggle/GitHub, TWO REAL Protocol V2 committed blocks.

The input Kaggle log MUST be acquired by authenticated Kaggle API and the
server JSON MUST be the independently downloaded exact GitHub Actions
artifact. A cryptographic PASS also requires executing the exact-source
Go consensus verifier, not just matching two self-reported JSON objects.
Signed empty-shard blocks are NOT mainnet readiness or independently managed custody.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

KAGGLE_MARKER = "ZEPHYR_KAGGLE_REAL_TWO_BLOCK_FINALITY_RECEIPT_JSON="
KIND = "ZEPHYR_KAGGLE_CPU_TWO_REAL_V2_BLOCK_FINALITY_LAB_V1"
PROOF_KIND = "ZEPHYR_V2_CROSS_PROVIDER_REAL_EMPTY_BLOCK_FINALITY_LAB_V1"
SCOPE = "two_host_real_v2_two_empty_block_commits_only_no_independent_operator_or_bft_audit"
PROVIDER_SCOPE = "two_host_real_v2_two_empty_commits_only_no_operator_custody_or_bft_audit"
MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_PROOF_BYTES = 1 << 20
EXPECTED_FIELDS = {
    "kind", "status", "scope", "challenge", "server_peer_id", "client_peer_id",
    "server_public", "client_public", "network_id", "validator_root",
    "height_one", "height_two", "actual_finalized_blocks", "no_quorum_verified",
    "no_quorum_proposer", "independent_operator_custody", "durable_block_recovery_proven",
}
EXPECTED_PROVIDER_FIELDS = {
    "kind", "provider", "status", "source_sha", "github_run_id",
    "scope", "gpu_used", "public_proof", "public_proof_sha256", "public_genesis",
}


def unique_json_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("ambiguous receipt member")
        out[key] = value
    return out


def _stdout_lines(log):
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
                    for output in event["data"].splitlines():
                        yield output.strip()
                continue
        if stripped.startswith(KAGGLE_MARKER):
            yield stripped


def extract_authenticated_kaggle(log):
    if not isinstance(log, str) or len(log.encode("utf-8")) > MAX_LOG_BYTES:
        raise ValueError("Kaggle stdout exceeds strict size cap")
    found = []
    for line in _stdout_lines(log):
        if line.startswith(KAGGLE_MARKER):
            try:
                value = json.loads(line[len(KAGGLE_MARKER):], object_pairs_hook=unique_json_pairs)
            except ValueError:
                continue
            if isinstance(value, dict):
                found.append(value)
    if len(found) != 1:
        raise ValueError("requires exactly one authenticated Kaggle signed-V2 output")
    return found[0]


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def correlate(log, server, source_sha, run_id):
    if not isinstance(source_sha, str) or re.fullmatch(r"[a-f0-9]{40}", source_sha) is None:
        raise ValueError("unapproved real V2 source SHA")
    if type(run_id) is not int or run_id < 1:
        raise ValueError("unapproved V2 signing server run")
    kaggle = extract_authenticated_kaggle(log)
    if not isinstance(kaggle, dict) or set(kaggle) != EXPECTED_PROVIDER_FIELDS:
        raise ValueError("Kaggle stdout does not contain an exact source-bound receipt")
    if not isinstance(server, dict) or set(server) != EXPECTED_FIELDS:
        raise ValueError("GitHub artifact does not contain exact public V2 certificates")
    if (kaggle.get("kind") != KIND or kaggle.get("status") != "PASS" or
        kaggle.get("provider") != "kaggle-cpu" or kaggle.get("scope") != PROVIDER_SCOPE or
        kaggle.get("source_sha") != source_sha or type(kaggle.get("github_run_id")) is not int or
        kaggle["github_run_id"] != run_id or kaggle.get("gpu_used") is not False):
        raise ValueError("unapproved Kaggle V2 provider, source or execution status")
    if kaggle["public_proof"] != server or kaggle["public_proof_sha256"] != hashlib.sha256(canonical(server)).hexdigest():
        raise ValueError("Kaggle-validated real blocks mismatch GH artifact")
    if (server.get("kind") != PROOF_KIND or server.get("status") != "PASS" or
        server.get("scope") != SCOPE or type(server.get("actual_finalized_blocks")) is not int or
        server["actual_finalized_blocks"] != 2 or server.get("no_quorum_verified") is not True or
        server.get("no_quorum_proposer") not in ("github", "kaggle") or
        server.get("independent_operator_custody") is not False or
        server.get("durable_block_recovery_proven") is not False):
        raise ValueError("real V2 chain-finality proof misstates its scope")
    c = server.get("challenge")
    if (not isinstance(c, dict) or set(c) != {"kind", "run_sha", "run_id", "nonce"} or
        c["kind"] != PROOF_KIND or c["run_sha"] != source_sha or
        type(c.get("run_id")) is not int or c["run_id"] != run_id or
        not isinstance(c.get("nonce"), str) or re.fullmatch(r"[a-f0-9]{32}", c["nonce"]) is None):
        raise ValueError("real V2 challenge not bound to exact source/run/nonce")
    if (server.get("client_peer_id") == server.get("server_peer_id") or
        server.get("client_public") == server.get("server_public")):
        raise ValueError("same host/key cannot claim two independent vote identities")
    for field in ("client_public", "server_public"):
        if (not isinstance(server[field], str) or
            re.fullmatch(r"04[a-f0-9]{128}", server[field]) is None):
            raise ValueError("invalid public ECDSA P-256 voting key")
    if (not isinstance(server.get("network_id"), str) or
        re.fullmatch(r"[a-f0-9]{64}", server["network_id"]) is None or
        not isinstance(server.get("validator_root"), str) or
        re.fullmatch(r"[a-f0-9]{64}", server["validator_root"]) is None):
        raise ValueError("inconsistent signed real V2 public-genesis anchor")
    for height, field in ((1, "height_one"), (2, "height_two")):
        snap = server.get(field)
        if (not isinstance(snap, dict) or
            set(snap) != {"Header", "Certificate", "Commitments", "Validators"} or
            not isinstance(snap["Header"], dict) or
            type(snap["Header"].get("Height")) is not int or
            snap["Header"]["Height"] != height or
            not isinstance(snap["Certificate"], dict) or
            type(snap["Certificate"].get("Height")) is not int or
            snap["Certificate"]["Height"] != height or
            not isinstance(snap["Commitments"], list) or
            not isinstance(snap["Validators"], dict)):
            raise ValueError("missing actual V2 two-height signed block evidence")
    public_genesis = kaggle.get("public_genesis")
    if (not isinstance(public_genesis, dict) or
        public_genesis.get("chainName") != "github-kaggle-real-v2-empty-block-lab-not-mainnet" or
        public_genesis.get("version") != 2 or
        not isinstance(public_genesis.get("validators"), list) or
        len(public_genesis["validators"]) != 2):
        raise ValueError("Kaggle and GH did not agree on the reviewed public genesis")
    keys = [v.get("consensusPublicKey") for v in public_genesis["validators"]
            if isinstance(v, dict)]
    if sorted(keys) != sorted([server["client_public"], server["server_public"]]):
        raise ValueError("real V2 public genesis roster signer keys changed")
    if len(canonical(server)) > MAX_PROOF_BYTES:
        raise ValueError("unbounded public real-block QC artifact")
    return {
        "kind": "ZEPHYR_TWO_PROVIDER_V2_REAL_TWO_BLOCK_FINALITY_PROOF_V1",
        "status": "RECEIPTS_MATCHED_AWAITING_CRYPTO_VERIFICATION",
        "source_sha": source_sha,
        "run_id": run_id,
        "kaggle_log_sha256": hashlib.sha256(log.encode()).hexdigest(),
        "github_artifact_sha256": hashlib.sha256(canonical(server)).hexdigest(),
        "height_count": 2,
        "provider_count": 2,
        "finalized_blocks": 2,
        "no_quorum_verified": True,
        "independent_operator_custody": False,
        "durable_block_recovery_proven": False,
        "scope": "two_providers_real_v2_two_empty_block_commits_only_no_independent_ops_or_bft",
    }


def check_with_source_pinned_go(binary, proof_path, source_sha, run_id, nonce):
    if not Path(binary).is_file() or not Path(proof_path).is_file():
        raise ValueError("missing exact-source independently compiled Go validator")
    attempt = subprocess.run(
        [str(binary), "-acknowledge-lab-only", "-role", "verify",
         "-run-sha", source_sha, "-run-id", str(run_id),
         "-nonce", nonce, "-evidence", str(Path(proof_path).resolve())],
        capture_output=True, text=True, timeout=30, check=False,
    )
    if attempt.returncode != 0 or "ZEPHYR_INDEPENDENT_TWO_REAL_V2_BLOCKS_VERIFIED=PASS" not in attempt.stdout:
        raise ValueError("V2 real GlobalHeader certificates, state roots or 2-of-2 consensus failed")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kaggle-log", required=True)
    parser.add_argument("--github-receipt", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--go-binary", required=True)
    args = parser.parse_args()
    provider_path, artifact_path = Path(args.kaggle_log), Path(args.github_receipt)
    if (not provider_path.is_file() or provider_path.stat().st_size > MAX_LOG_BYTES or
        not artifact_path.is_file() or artifact_path.stat().st_size > MAX_PROOF_BYTES or
        not artifact_path.is_absolute()):
        raise ValueError("untrusted or oversized independent provider artifacts")
    log = provider_path.read_text(encoding="utf-8")
    server = json.loads(artifact_path.read_text(encoding="utf-8"),
                        object_pairs_hook=unique_json_pairs)
    result = correlate(log, server, args.source_sha, args.run_id)
    if not check_with_source_pinned_go(
            args.go_binary, str(artifact_path), args.source_sha,
            args.run_id, server["challenge"]["nonce"]):
        raise ValueError("unexpected Go certificate verification state")
    result["status"] = "PASS"
    result["exact_source_v2_cryptographic_finality_verified"] = True
    print("ZEPHYR_TWO_PROVIDER_V2_REAL_TWO_BLOCK_FINALITY_VERIFIED_JSON=" +
          json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired) as exc:
        print("Signed V2 synthetic QC provider proof REJECTED:", exc, file=sys.stderr)
        sys.exit(1)
