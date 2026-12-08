"""Correlate authenticated Kaggle notebook output with GitHub runner ACK artifact.

Two separately produced receipts must agree on immutable source SHA, run SHA,
challenge nonce hash and acknowledgement proof. Neither alone is proof of
the other provider's execution. This is *live HTTPS*, not libp2p or BFT QC.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

from verify_zephyr_cpu_log import _provider_stdout_lines

MARKER = "ZEPHYR_KAGGLE_LIVE_HTTPS_RECEIPT_JSON="
KIND = "ZEPHYR_KAGGLE_LIVE_GITHUB_RUNNER_HTTPS_RECEIPT_V1"
ACK_KIND = "ZEPHYR_GITHUB_RUNNER_RECEIVED_KAGGLE_ACK_V1"


def verify_cross_provider(log, github_ack, source_sha, run_sha, run_id):
    for value in (source_sha, run_sha):
        if not isinstance(value, str) or re.fullmatch(r"[a-f0-9]{40}", value) is None:
            raise ValueError("invalid pinned Git SHA")
    if type(run_id) is not int or run_id < 1:
        raise ValueError("invalid GitHub Actions run")
    if len(log.encode("utf-8")) > 2 * 1024 * 1024:
        raise ValueError("unbounded Kaggle log")
    records = []
    for line in _provider_stdout_lines(log):
        if line.startswith(MARKER):
            try:
                contents = line[len(MARKER):].strip()
                item, end = json.JSONDecoder().raw_decode(contents)
                if isinstance(item, dict) and not contents[end:].strip():
                    records.append(item)
            except json.JSONDecodeError:
                continue
    if len(records) != 1:
        raise ValueError("requires exactly one authenticated Kaggle stdout receipt")
    kaggle = records[0]
    expected = {
        "kind": KIND, "source_sha": source_sha, "run_sha": run_sha,
        "run_id": run_id, "provider": "kaggle-cpu",
        "live_https_connected": True, "libp2p_connected": False,
        "qc_finality_proven": False, "gpu_used": False,
    }
    for k, v in expected.items():
        if k not in kaggle or type(kaggle[k]) is not type(v) or kaggle[k] != v:
            raise ValueError("inconsistent Kaggle provider evidence "+k)
    for k in ("challenge_nonce_sha256", "ack_proof_sha256"):
        if (not isinstance(kaggle.get(k), str) or
            re.fullmatch(r"[a-f0-9]{64}", kaggle[k]) is None):
            raise ValueError("missing Kaggle evidence hash "+k)
    if not isinstance(github_ack, dict):
        raise ValueError("GitHub ACK artifact is malformed")
    expected_ack = {
        "kind": ACK_KIND, "run_sha": run_sha, "source_sha": source_sha,
        "scope": "live_http_only_not_p2p_or_qc",
        "nonce_sha256": kaggle["challenge_nonce_sha256"],
        "ack_proof_sha256": kaggle["ack_proof_sha256"],
    }
    for k, v in expected_ack.items():
        if github_ack.get(k) != v:
            raise ValueError("cross-provider mismatch "+k)
    if type(github_ack.get("recorded_at_unix")) is not int:
        raise ValueError("GitHub ACK missing timestamp")
    return {
        "kind": "ZEPHYR_TWO_SIDED_LIVE_HTTPS_PROOF_V1",
        "source_sha": source_sha, "runner_sha": run_sha, "runner_id": run_id,
        "kaggle_log_sha256": hashlib.sha256(log.encode()).hexdigest(),
        "github_ack_sha256": hashlib.sha256(
            json.dumps(github_ack, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        "nonce_sha256": kaggle["challenge_nonce_sha256"],
        "status": "PASS",
        "scope": "simultaneous_cross_provider_http_only_no_libp2p_no_bft",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--run-sha", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--kaggle-log", required=True)
    parser.add_argument("--github-ack", required=True)
    args = parser.parse_args()
    kaggle_log = Path(args.kaggle_log).read_text(encoding="utf-8")
    ack = json.loads(Path(args.github_ack).read_text(encoding="utf-8"))
    result = verify_cross_provider(
        kaggle_log, ack, args.source_sha, args.run_sha, args.run_id)
    print("ZEPHYR_TWO_SIDED_LIVE_HTTPS_VERIFIED_JSON=" +
          json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
