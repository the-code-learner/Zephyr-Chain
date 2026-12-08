"""Validate one authenticated Kaggle Zephyr notebook log against exact source.

Provider job COMPLETE is not proof of tests passing. The caller must fetch
the log through an authenticated Kaggle API for this exact private kernel.
Never accept untrusted pasted log text as proof of provider origin.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

MARKER = "ZEPHYR_CPU_ADMISSION_RECEIPT_JSON="
EXPECTED_REPO = "the-code-learner/Zephyr-Chain"
EXPECTED_SOURCE = "ci/kaggle/zephyr_offline_cpu_smoke.py"
EXPECTED_KIND = "ZEPHYR_KAGGLE_OFFLINE_CPU_ADMISSION_V1"


def _provider_stdout_lines(log: str):
    """Unwrap Kaggle JSON-stream events rather than trusting source echoes.

    Kaggle CLI 2.x returns one event per line, often prefixed with a comma.
    An event's `data` string is the executed notebook output. A marker
    appearing only in another JSON field or code cell is not admissible.
    """
    for line in log.splitlines():
        stripped = line.strip()
        candidate = stripped.lstrip(",[ ")
        if candidate.startswith("{"):
            try:
                event, remainder = json.JSONDecoder().raw_decode(candidate)
            except json.JSONDecodeError:
                event = None
                remainder = ""
            if isinstance(event, dict) and remainder.strip(", ]") == "":
                if event.get("stream_name") == "stdout" and isinstance(event.get("data"), str):
                    for output_line in event["data"].splitlines():
                        yield output_line
                # A non-stdout event is not a trusted receipt, even if it
                # happens to contain the marker in its source/trace fields.
                continue
        # Older Kaggle CLI versions can return bare captured stdout.
        if stripped.startswith(MARKER):
            yield stripped


def verify_receipt(log: str, approved_sha: str) -> dict:
    if not re.fullmatch(r"[a-f0-9]{40}", approved_sha):
        raise ValueError("invalid pinned Git SHA")
    if len(log.encode("utf-8")) > 2 * 1024 * 1024:
        raise ValueError("provider log exceeds verified size limit")
    receipts = []
    decoder = json.JSONDecoder()
    for line in _provider_stdout_lines(log):
        if not line.startswith(MARKER):
            continue
        value = line[len(MARKER):].strip()
        try:
            candidate, remainder = decoder.raw_decode(value)
        except (json.JSONDecodeError, TypeError):
            continue
        if remainder.strip() or not isinstance(candidate, dict):
            continue
        receipts.append(candidate)
    if len(receipts) != 1:
        raise ValueError("exactly one valid Kaggle CPU receipt required")
    r = receipts[0]
    required = {
        "kind": EXPECTED_KIND,
        "repository": EXPECTED_REPO,
        "approved_sha": approved_sha,
        "source_path": EXPECTED_SOURCE,
        "test_count": 5,
        "failures": 0,
        "errors": 0,
        "status": "PASS",
        "go_consensus_covered": False,
        "pq_crypto_covered": False,
        "qc_finality_covered": False,
        "gpu_used": False,
    }
    # Python bool is a subclass of int; ensure exact value/type.
    for field, value in required.items():
        if field not in r or type(r[field]) is not type(value) or r[field] != value:
            raise ValueError("incorrect Kaggle CPU receipt field " + field)
    canonical = json.dumps(r, sort_keys=True, separators=(",", ":")).encode()
    return {
        "kind": "ZEPHYR_KAGGLE_CPU_AUTHENTICATED_LOG_PROOF_V1",
        "approved_sha": approved_sha,
        "source_path": EXPECTED_SOURCE,
        "test_count": 5,
        "status": "PASS",
        "receipt_sha256": hashlib.sha256(canonical).hexdigest(),
        "log_sha256": hashlib.sha256(log.encode()).hexdigest(),
        "scope": "offline-numeric-model-only",
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--approved-sha", required=True)
    p.add_argument("--log", required=True)
    args = p.parse_args()
    log = Path(args.log).read_text(encoding="utf-8")
    result = verify_receipt(log, args.approved_sha)
    print("ZEPHYR_KAGGLE_CPU_VERIFIED_JSON=" +
          json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
