"""Arithmetic-only PQ size budget; NEVER report output as measured TPS.

Run: python3 scripts/experiments/pq_capacity_budget.py --tps 1000000 --shards 16
"""
import argparse
import json

P256_SIGNATURE_BYTES = 64
P256_PUBLIC_KEY_BYTES = 65
ML_DSA_65_SIGNATURE_BYTES = 3309
ML_DSA_65_PUBLIC_KEY_BYTES = 1952
MAX_SHARDS = 4096


def budget(tps: int, shard_count: int, committee_size: int, *, include_key: bool = False) -> dict:
    if not (0 < tps <= 1_000_000_000):
        raise ValueError("tps must be 1..1e9")
    if not (1 <= shard_count <= MAX_SHARDS):
        raise ValueError("shard count must be 1..4096")
    if not (1 <= committee_size <= 4096):
        raise ValueError("committee size must be 1..4096")
    sig_bytes_second = tps * ML_DSA_65_SIGNATURE_BYTES
    per_shard = sig_bytes_second / shard_count
    return {
        "kind": "THEORETICAL_ARITHMETIC_NOT_A_BENCHMARK",
        "target_tps": tps,
        "shard_count": shard_count,
        "uniform_tps_per_shard": tps / shard_count,
        "ml_dsa_65_signature_bytes": ML_DSA_65_SIGNATURE_BYTES,
        "ml_dsa_65_public_key_bytes": ML_DSA_65_PUBLIC_KEY_BYTES,
        "minimum_global_signature_bytes_per_second": sig_bytes_second,
        "minimum_per_shard_signature_bytes_per_second": per_shard,
        "minimum_global_wire_bytes_per_second": sig_bytes_second
            + (tps * ML_DSA_65_PUBLIC_KEY_BYTES if include_key else 0),
        "ml_dsa_65_qc_signature_bytes_at_committee_size": committee_size * ML_DSA_65_SIGNATURE_BYTES,
        "p256_qc_signature_bytes_at_committee_size": committee_size * P256_SIGNATURE_BYTES,
        "exclusions": [
            "transaction payload", "network replication", "state and receipts",
            "finality latency", "QC metadata", "proposer signature",
            "network overhead", "cross-shard fanout", "actual signature verification",
        ],
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--tps", type=int, default=1_000_000)
    p.add_argument("--shards", type=int, default=16)
    p.add_argument("--committee-size", type=int, default=7)
    p.add_argument("--include-public-key", action="store_true")
    args = p.parse_args()
    print(json.dumps(budget(args.tps, args.shards, args.committee_size,
                            include_key=args.include_public_key), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
