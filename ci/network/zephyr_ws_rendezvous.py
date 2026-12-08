#!/usr/bin/env python3
"""Read only bot-published, exact-run, short-lived WSS rendezvous.

The comments endpoint is NOT an authorization to select an arbitrary host.
Never dial anything outside the transient trycloudflare.com hostname allowlist.
"""
import argparse
import json
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlsplit

PREFIX = "ZEPHYR_LIVE_WSS_P2P_V1="
KIND = "ZEPHYR_V2_LAB_WS_TRANSPORT_V1"
EXPECTED_FIELDS = {
    "kind", "url", "run_sha", "run_id", "nonce", "server_peer_id",
    "network_id", "expires_at_unix",
}
MAX_COMMENT_BYTES = 2 * 1024 * 1024


def unique_json_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def approved_entry(entry, sha, run_id, now):
    if not isinstance(entry, dict) or set(entry) != EXPECTED_FIELDS:
        return False
    if (entry.get("kind") != KIND or entry.get("run_sha") != sha or
        type(entry.get("run_id")) is not int or entry["run_id"] != run_id or
        type(entry.get("expires_at_unix")) is not int or
        not now < entry["expires_at_unix"] <= now + 720):
        return False
    if not all(isinstance(entry.get(k), str) for k in (
            "nonce", "server_peer_id", "network_id", "url")):
        return False
    if (re.fullmatch(r"[a-f0-9]{32}", entry["nonce"]) is None or
        re.fullmatch(r"[a-f0-9]{64}", entry["network_id"]) is None or
        not 36 <= len(entry["server_peer_id"]) <= 64 or
        re.fullmatch(r"[A-Za-z0-9]+", entry["server_peer_id"]) is None):
        return False
    parts = urlsplit(entry["url"])
    if (parts.scheme != "https" or parts.username or parts.password or
        parts.port or parts.path not in ("", "/") or parts.query or parts.fragment or
        not parts.hostname or parts.hostname != parts.netloc or
        re.fullmatch(r"[a-z0-9-]{4,80}\.trycloudflare\.com", parts.hostname) is None):
        return False
    return True


def find(comments, sha, run_id, now=None):
    if re.fullmatch(r"[a-f0-9]{40}", sha) is None or type(run_id) is not int or run_id < 1:
        raise ValueError("invalid pinned run")
    if not isinstance(comments, list) or len(comments) > 100:
        raise ValueError("invalid comment response")
    now = time.time() if now is None else now
    for comment in reversed(comments):
        if not isinstance(comment, dict):
            continue
        actor = comment.get("user")
        if not isinstance(actor, dict) or actor.get("login") != "github-actions[bot]":
            continue
        body = comment.get("body")
        if not isinstance(body, str) or not body.startswith(PREFIX):
            continue
        try:
            candidate = json.loads(body[len(PREFIX):], object_pairs_hook=unique_json_pairs)
        except (ValueError, TypeError):
            continue
        if approved_entry(candidate, sha, run_id, now):
            return candidate
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--comments", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    file = Path(args.comments)
    if not file.is_file() or file.stat().st_size > MAX_COMMENT_BYTES:
        raise ValueError("unbounded GitHub comment payload")
    comments = json.loads(file.read_text(encoding="utf-8"), object_pairs_hook=unique_json_pairs)
    result = find(comments, args.sha, args.run_id)
    if result is None:
        return 2
    Path(args.out).write_text(json.dumps(result, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    print("ZEPHYR_LAB_WSS_RENDEZVOUS_SELECTED=valid-bot-run-and-short-lived-host")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, TypeError) as exc:
        print("WSS rendezvous refused:", exc, file=sys.stderr)
        sys.exit(1)
