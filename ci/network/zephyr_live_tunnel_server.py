"""LAB ONLY: one short-lived, resource-bounded GitHub runner challenge server.

Run behind a temporary HTTPS Cloudflare Quick Tunnel. The server binds ONLY
127.0.0.1 and exposes no validator, signer, P2P, RPC or credentials. A third
party could forge the public challenge: ONLY independently authenticated
Kaggle provider logs may establish genuine cross-provider evidence.
"""
import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_REQUEST_BYTES = 4096
MAX_REQUESTS = 100
TTL_SECONDS = 15 * 60


def reject_duplicate_json_keys(pairs):
    """Fail closed on ambiguous JSON rather than accepting last-key-wins."""
    decoded = {}
    for key, value in pairs:
        if key in decoded:
            raise ValueError("duplicate JSON key")
        decoded[key] = value
    return decoded


def expected_ack(nonce: str, run_sha: str, source_sha: str) -> str:
    return hashlib.sha256(
        ("zephyr-cross-provider-http-v1\0" + nonce + "\0" +
         run_sha + "\0" + source_sha).encode()
    ).hexdigest()


class ChallengeState:
    def __init__(self, run_sha, source_sha, ack_file, nonce=None, now=None):
        for label, value in (("run_sha", run_sha), ("source_sha", source_sha)):
            if not isinstance(value, str) or re.fullmatch(r"[a-f0-9]{40}", value) is None:
                raise ValueError("invalid pinned " + label)
        self.run_sha = run_sha
        self.source_sha = source_sha
        self.ack_file = Path(ack_file)
        self.nonce = nonce if nonce is not None else secrets.token_hex(16)
        if re.fullmatch(r"[a-f0-9]{32}", self.nonce) is None:
            raise ValueError("invalid challenge nonce")
        self.started = time.time() if now is None else now
        self.request_count = 0
        self._request_lock = threading.Lock()

    def valid(self):
        # ThreadingHTTPServer handles requests concurrently. A request cap
        # without an atomic check/increment can be exceeded under contention.
        with self._request_lock:
            if self.request_count >= MAX_REQUESTS:
                return False
            self.request_count += 1
            return (time.time() < self.started + TTL_SECONDS and
                    not self.ack_file.exists())

    def accept_ack(self, body):
        if not isinstance(body, dict) or set(body) != {
            "kind", "nonce", "run_sha", "source_sha", "client", "proof_sha256"
        }:
            return False
        expected = {
            "kind": "ZEPHYR_LIVE_HTTPS_ACK_V1",
            "nonce": self.nonce, "run_sha": self.run_sha,
            "source_sha": self.source_sha,
            "client": "kaggle-cpu",
            "proof_sha256": expected_ack(self.nonce, self.run_sha, self.source_sha),
        }
        for key, value in expected.items():
            if type(body.get(key)) is not str or not hmac.compare_digest(body[key], value):
                return False
        return True

    def record(self, body):
        raw = json.dumps({
            "kind": "ZEPHYR_GITHUB_RUNNER_RECEIVED_KAGGLE_ACK_V1",
            "run_sha": self.run_sha,
            "source_sha": self.source_sha,
            "nonce_sha256": hashlib.sha256(self.nonce.encode()).hexdigest(),
            "ack_proof_sha256": body["proof_sha256"],
            "recorded_at_unix": int(time.time()),
            "scope": "live_http_only_not_p2p_or_qc",
        }, sort_keys=True, separators=(",", ":")).encode()
        self.ack_file.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.ack_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())


def make_handler(state):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ZephyrEphemeralLab/1"
        protocol_version = "HTTP/1.0"

        def log_message(self, fmt, *args):
            pass  # do not leak tunnel query details to public Actions logs

        def send_json(self, status, payload):
            data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path != "/challenge" or not state.valid():
                self.send_json(404, {"error": "closed"})
                return
            self.send_json(200, {
                "kind": "ZEPHYR_LIVE_HTTPS_CHALLENGE_V1",
                "nonce": state.nonce,
                "run_sha": state.run_sha,
                "source_sha": state.source_sha,
                "expires_at_unix": int(state.started + TTL_SECONDS),
            })

        def do_POST(self):
            if self.path != "/ack" or not state.valid():
                self.send_json(404, {"error": "closed"})
                return
            try:
                raw_size = self.headers.get("Content-Length", "")
                if not raw_size.isdecimal():
                    raise ValueError("missing length")
                size = int(raw_size)
                if size <= 0 or size > MAX_REQUEST_BYTES:
                    raise ValueError("request size")
                body = json.loads(
                    self.rfile.read(size).decode("utf-8", errors="strict"),
                    object_pairs_hook=reject_duplicate_json_keys,
                )
                if not state.accept_ack(body):
                    raise ValueError("invalid acknowledgement")
                state.record(body)
            except (ValueError, UnicodeError, OSError, json.JSONDecodeError):
                self.send_json(400, {"error": "rejected"})
                return
            self.send_json(200, {
                "kind": "ZEPHYR_LIVE_HTTPS_ACK_RECEIVED_V1",
                "status": "PASS",
                "nonce_sha256": hashlib.sha256(state.nonce.encode()).hexdigest(),
            })

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-sha", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--ack-file", required=True)
    parser.add_argument("--port", type=int, default=18889)
    args = parser.parse_args()
    state = ChallengeState(args.run_sha, args.source_sha, args.ack_file)
    print("ZEPHYR_RUNNER_LIVE_CHALLENGE_READY=" + json.dumps({
        "kind": "ZEPHYR_LIVE_HTTP_ONLY",
        "run_sha": state.run_sha,
        "source_sha": state.source_sha,
        "port": args.port,
        "expires_at_unix": int(state.started + TTL_SECONDS),
    }, sort_keys=True), flush=True)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(state))
    server.daemon_threads = True
    server.serve_forever(poll_interval=0.25)


if __name__ == "__main__":
    main()
