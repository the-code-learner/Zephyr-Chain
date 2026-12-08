#!/usr/bin/env python3
"""Independent offline verifier for the same-run GitHub↔GitHub WSS lab.

Two separate authenticated GitHub Actions VM artifacts are required; a public
tunnel receipt alone is not proof of two hosts or of independent validator
operators. This is TRANSPORT ONLY, not signed BFT or cross-provider custody.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from . import zephyr_ws_rendezvous as rendezvous

EXPECTED_RECEIPT_FIELDS = {
    "kind", "status", "scope", "run_sha", "run_id", "network_id",
    "server_peer_id", "client_peer_id", "nonce_sha256", "proof_sha256",
}
SCOPE = "authenticated_libp2p_ws_transport_only_no_bft_or_independent_operator"


def read_limited_json(path):
    p = Path(path)
    if not p.is_file() or p.stat().st_size <= 0 or p.stat().st_size > 8192:
        raise ValueError("unbounded or missing proof")
    return json.loads(p.read_bytes().decode("utf-8"), object_pairs_hook=rendezvous.unique_json_pairs)


def sha256(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def verify(server, client, published, run_sha, run_id):
    if not rendezvous.approved_entry(published, run_sha, run_id, now=published["expires_at_unix"] - 60):
        raise ValueError("invalid rendezvous provenance or host")
    for record in (server, client):
        if not isinstance(record, dict) or set(record) != EXPECTED_RECEIPT_FIELDS:
            raise ValueError("missing or ambiguous receipt fields")
        if (record.get("kind") != rendezvous.KIND or
            record.get("scope") != SCOPE or record.get("status") != "PASS" or
            record.get("run_sha") != run_sha or
            type(record.get("run_id")) is not int or record["run_id"] != run_id or
            record.get("server_peer_id") != published["server_peer_id"] or
            record.get("network_id") != published["network_id"]):
            raise ValueError("wrong source/run, identity, network or transport scope")
        if (not isinstance(record.get("client_peer_id"), str) or
            re.fullmatch(r"[A-Za-z0-9]{36,64}", record["client_peer_id"]) is None or
            any(not isinstance(record.get(k), str) or
                re.fullmatch(r"[a-f0-9]{64}", record[k]) is None
                for k in ("nonce_sha256", "proof_sha256"))):
            raise ValueError("invalid peer or proof digest")
    if client != server:
        raise ValueError("authenticated GitHub runner receipts do not correlate")
    if server["server_peer_id"] == server["client_peer_id"]:
        raise ValueError("self-connection masquerading as distinct runner")
    if server["nonce_sha256"] != sha256(published["nonce"]):
        raise ValueError("wrong challenge nonce")
    expected = sha256("\x00".join((
        "zephyr-live-ws-transport-v1",
        published["nonce"], run_sha, str(run_id), published["network_id"],
        server["server_peer_id"], server["client_peer_id"],
    )))
    if server["proof_sha256"] != expected:
        raise ValueError("replay or incorrectly bound peer proof")
    return {
        "kind": "ZEPHYR_V2_LIVE_CROSS_RUNNER_WS_PROOF_V1",
        "status": "PASS",
        "run_sha": run_sha,
        "run_id": run_id,
        "server_peer_id": server["server_peer_id"],
        "client_peer_id": server["client_peer_id"],
        "nonce_sha256": server["nonce_sha256"],
        "proof_sha256": expected,
        "scope": "two_github_vms_libp2p_wss_transport_only_no_kaggle_modal_or_bft",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True)
    parser.add_argument("--client", required=True)
    parser.add_argument("--rendezvous", required=True)
    parser.add_argument("--run-sha", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    args = parser.parse_args()
    result = verify(
        read_limited_json(args.server), read_limited_json(args.client),
        read_limited_json(args.rendezvous), args.run_sha, args.run_id,
    )
    print("ZEPHYR_TWO_GITHUB_VM_LIVE_WSS_VERIFIED_JSON=" +
          json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    try:
        # Valid for both package and direct-file CLI execution.
        if not __package__:
            import os
            sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
            from network import zephyr_ws_rendezvous as rendezvous
        main()
    except (ValueError, KeyError, TypeError, OSError) as exc:
        print("WSS proof rejected:", exc, file=sys.stderr)
        sys.exit(1)
