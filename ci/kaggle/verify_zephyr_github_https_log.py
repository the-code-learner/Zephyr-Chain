"""Verify the independently retrieved, authenticated Kaggle->GitHub HTTPS receipt.

Accept only a single JSON event from Kaggle notebook stdout, exact SHA and
run identity, and a canonical receipt digest. This proves an HTTPS probe,
NOT a live P2P session or signed QC finality.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

from verify_zephyr_cpu_log import _provider_stdout_lines
from zephyr_github_https_probe import REPO, SOURCE_PATH, RUN_ID, RUN_SHA

MARKER = "ZEPHYR_GITHUB_HTTPS_PROBE_JSON="
KIND = "ZEPHYR_CROSS_PROVIDER_HTTPS_PROBE_V1"


def verify_provider_log(log: str, approved_sha: str) -> dict:
    if re.fullmatch(r"[a-f0-9]{40}", approved_sha) is None:
        raise ValueError("invalid pinned Git SHA")
    if len(log.encode("utf-8")) > 2 * 1024 * 1024:
        raise ValueError("log exceeds safety budget")
    receipts = []
    for line in _provider_stdout_lines(log):
        if line.startswith(MARKER):
            try:
                content = line[len(MARKER):].strip()
                item, end = json.JSONDecoder().raw_decode(content)
                if isinstance(item, dict) and not content[end:].strip():
                    receipts.append(item)
            except json.JSONDecodeError:
                continue
    if len(receipts) != 1:
        raise ValueError("expected exactly one authenticated stdout HTTPS receipt")
    item = receipts[0]
    expected = {
        "kind": KIND,
        "approved_sha": approved_sha,
        "source_path": SOURCE_PATH,
        "repo": REPO,
        "github_actions_run_id": RUN_ID,
        "github_actions_run_sha": RUN_SHA,
        "provider": "kaggle-cpu",
        "tests": {
            "github_public_commit_get": "PASS",
            "github_actions_completed_run_get": "PASS",
        },
        "https_egress_verified": True,
        "github_actions_live_peer_verified": False,
        "udp_quic_peer_to_peer_verified": False,
        "consensus_qc_verified": False,
        "gpu_used": False,
    }
    for k, v in expected.items():
        if k not in item or type(item[k]) is not type(v) or item[k] != v:
            raise ValueError("invalid or inflated HTTPS receipt: "+k)
    elapsed = item.get("duration_ms")
    if type(elapsed) not in (int, float) or not 0 <= elapsed <= 300000:
        raise ValueError("invalid provider duration")
    supplied = item.get("proof_sha256")
    if not isinstance(supplied, str) or re.fullmatch(r"[a-f0-9]{64}", supplied) is None:
        raise ValueError("missing canonical receipt checksum")
    canonical = dict(item)
    del canonical["proof_sha256"]
    calculated = hashlib.sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    if calculated != supplied:
        raise ValueError("receipt digest mismatch")
    return {
        "kind": "ZEPHYR_AUTHENTICATED_CROSS_PROVIDER_HTTPS_PROOF",
        "status": "PASS",
        "source_sha": approved_sha,
        "provider": "kaggle-cpu",
        "verified_github_action_run": RUN_ID,
        "receipt_sha256": supplied,
        "log_sha256": hashlib.sha256(log.encode()).hexdigest(),
        "scope": "kaggle_outbound_https_to_public_github_api_only",
        "live_devnet_proven": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approved-sha", required=True)
    parser.add_argument("--log", required=True)
    args = parser.parse_args()
    log = Path(args.log).read_text(encoding="utf-8")
    print("ZEPHYR_GITHUB_HTTPS_PROVIDER_VERIFIED_JSON=" +
          json.dumps(verify_provider_log(log, args.approved_sha),
                     sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
