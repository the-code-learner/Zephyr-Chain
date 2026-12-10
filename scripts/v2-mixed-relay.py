#!/usr/bin/env python3
"""Lab-only nonce-gated GH-a callback gateway for ONE real Fly VM signer.

Local 127.0.0.1 only; public WSS/HTTPS relay via pinned SSH host key.
Not a real-world operator attestation or production RPC. No private keys
or shell commands are ever accepted. Can only store fixed public filenames.
"""
import argparse
import hmac
import json
import os
from pathlib import Path
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys
import tempfile

KEY_KIND = "zephyr-v2-3github-1fly-public-roster-v1"
MODE = "three-gh-runner-vms-and-one-fly-machine-real-p256-signers-not-independent-operators"
ENDPOINTS = {
    "/v1/share": "fly-share.json",
    "/v1/ready": "fly-ready.json",
    "/v1/connected": "fly-connected.json",
    "/v1/height/1": "fly-height-1.json",
    "/v1/height/2": "fly-height-2.json",
    "/v1/proof/1": "fly-proof-1.json",
    "/v1/proof/2": "fly-proof-2.json",
    "/v1/fault/prepared": "fly-fault-prepared.json",
    "/v1/fault/stopped": "fly-fault-stopped.json",
    "/v1/fault/refused": "fly-fault-refused.json",
    "/v1/fault/restarted": "fly-fault-restarted.json",
    "/v1/fault/rejoined": "fly-fault-rejoined.json",
}
GET_FILES = {
    "/v1/genesis": "gh-shared-genesis.json",
    "/v1/pins": "gh-pins.json",
    "/v1/all-peers": "gh-all-peers.json",
    "/v1/all-connected": "gh-all-connected.json",
    "/v1/phase": "gh-phase.json",
    "/v1/fault/plan/prepared": "gh-fault-plan-prepared.json",
    "/v1/fault/plan/stopped": "gh-fault-plan-stopped.json",
    "/v1/fault/plan/refused": "gh-fault-plan-refused.json",
    "/v1/fault/plan/restarted": "gh-fault-plan-restarted.json",
    "/v1/fault/plan/rejoined": "gh-fault-plan-rejoined.json",
}
SHA = re.compile(r"[a-f0-9]{40}\Z")
NONCE = re.compile(r"[a-f0-9]{32}\Z")
HASH = re.compile(r"[a-f0-9]{64}\Z")
PEER = re.compile(r"[A-Za-z0-9]{36,64}\Z")
VM = re.compile(r"[a-f0-9]{10,36}\Z")
FQDN = re.compile(r"/dns4/[a-z0-9-]+\.tunnl\.gg/tcp/443/wss/p2p/[A-Za-z0-9]+\Z")


def strict_json(data):
    def pairs(items):
        obj = {}
        for key, value in items:
            if key in obj:
                raise ValueError("duplicate key")
            obj[key] = value
        return obj
    return json.loads(data, object_pairs_hook=pairs, parse_constant=lambda _: (
        _ for _ in ()).throw(ValueError("nonfinite JSON")))


def check_context(obj, args):
    assert isinstance(obj, dict)
    assert obj.get("host") == "d"
    assert obj.get("sourceSHA") == args.source_sha
    assert obj.get("runID") == args.run_id
    assert obj.get("runAttempt") == args.run_attempt
    assert obj.get("bootFingerprint") and HASH.fullmatch(obj["bootFingerprint"])


def validate(path, value, args):
    if path == "/v1/share":
        check_context(value, args)
        assert value.get("kind") == KEY_KIND
        assert value.get("provider") == "fly.io"
        assert value.get("nonce") == args.nonce
        assert value.get("mode") == "ephemeral-public-consensus-keys-only"
        assert len(value["validators"]) == 1
        pub = value["validators"][0]
        assert set(pub) == {"consensusPublicKey", "votingPower"}
        assert re.fullmatch(r"04[a-f0-9]{128}", pub["consensusPublicKey"])
        assert pub["votingPower"] == "100"
        assert VM.fullmatch(value.get("machineID", ""))
        assert re.fullmatch(r"zephyr-v2-mixed-[a-z0-9-]{5,46}",
                            value.get("appName", ""))
        assert re.fullmatch(r"[a-z]{3}", value.get("region", ""))
        assert re.fullmatch(r"[a-f0-9-]{36}", value.get("workerVersion", ""))
    elif path == "/v1/ready":
        check_context(value, args)
        assert value.get("mode") == MODE
        assert value.get("provider") == "fly.io"
        assert HASH.fullmatch(value.get("networkId", ""))
        assert HASH.fullmatch(value.get("validatorRoot", ""))
        assert len(value["peers"]) == 1
        peer = value["peers"][0]
        assert peer["role"] == "validator"
        assert PEER.fullmatch(peer["peerId"])
        assert FQDN.fullmatch(peer["wsAddress"])
    elif path == "/v1/connected":
        check_context(value, args)
        assert value.get("mode") == MODE
        assert value["remoteSignerVMs"] == 3
        assert value["localSignerCount"] == 1
        assert value["locallyVerifiedConnections"] == 4
        assert len(value["peerIDs"]) == 5
    elif path in ("/v1/height/1", "/v1/height/2"):
        check_context(value, args)
        assert value.get("mode") == MODE
        assert value["height"] == int(path[-1])
        assert HASH.fullmatch(value["headerHash"])
        assert value["provider"] == "fly.io"
        assert value["quorumAtLeast"] == 3
        assert value["oneLocalSignerQCVerified"] is True
        assert value["independentOperatorCustody"] is False
    elif path in ("/v1/proof/1", "/v1/proof/2"):
        assert value["Header"]["Height"] == int(path[-1])
        assert len(value["Certificate"]["Votes"]) >= 3
    elif path.startswith("/v1/fault/"):
        validate_fly_fault_receipt(path, value, args)
    else:
        raise AssertionError("unknown endpoint")


# A Fly receipt is never executable code, a private key, a journal, or a PID.
# Strict exact public field sets prevent accidentally exporting host-private data.
FAULT_COMMON = {
    "host", "sourceSHA", "runID", "runAttempt", "mode", "phase",
    "provider", "bootFingerprint", "previousHeight", "previousHeaderHash",
    "independentOperatorCustody", "realCrossProviderFaultProven",
}
FAULT_PHASE_FIELDS = {
    "prepared": {"scheduledProposer", "certifiedTipBeforeFault"},
    "stopped": {"stoppedSigner", "eligibleProposerPreserved"},
    "refused": {"stoppedSigner", "attemptedPropose", "noQuorum503",
                "liveVotingPower", "quorumRequired", "heightStayedTwo"},
    "restarted": {"stoppedSigner", "originalJournalReopened",
                  "originalTransportPeerIDPreserved",
                  "recoveredHistoryNotMisrepresentedAsLiveQC", "heightStayedTwo"},
    "rejoined": {"stoppedSigner", "fiveOriginalPeerIDsReauthenticated",
                 "heightStayedTwo"},
}


def validate_fly_fault_receipt(path, value, args):
    phase = path.rsplit("/", 1)[-1]
    assert phase in FAULT_PHASE_FIELDS
    assert isinstance(value, dict)
    assert set(value) == FAULT_COMMON | FAULT_PHASE_FIELDS[phase], (
        "unexpected field in Fly public proof; no private data can cross relay")
    check_context(value, args)
    assert value["mode"] == MODE
    assert value["phase"] == phase
    assert value["provider"] == "fly.io"
    assert value["previousHeight"] == 2
    assert HASH.fullmatch(value["previousHeaderHash"])
    assert value["independentOperatorCustody"] is False
    assert value["realCrossProviderFaultProven"] is False
    if phase == "prepared":
        assert type(value["scheduledProposer"]) is bool
        assert value["certifiedTipBeforeFault"] is True
    else:
        assert value["stoppedSigner"] is True
        if phase == "stopped":
            assert value["eligibleProposerPreserved"] is True
        if phase == "refused":
            assert value["attemptedPropose"] is False
            assert value["noQuorum503"] is False
            assert type(value["liveVotingPower"]) is int and value["liveVotingPower"] == 2
            assert type(value["quorumRequired"]) is int and value["quorumRequired"] == 3
            assert value["heightStayedTwo"] is True
        if phase == "restarted":
            assert value["originalJournalReopened"] is True
            assert value["originalTransportPeerIDPreserved"] is True
            assert value["recoveredHistoryNotMisrepresentedAsLiveQC"] is True
            assert value["heightStayedTwo"] is True
        if phase == "rejoined":
            assert value["fiveOriginalPeerIDsReauthenticated"] is True
            assert value["heightStayedTwo"] is True


def atomic_store(root, fixed_filename, value):
    path = root / fixed_filename
    if path.exists() or path.is_symlink():
        assert strict_json(path.read_text()) == value, (
            "first Fly VM responder already fixed this public evidence; deny equivocation")
        return
    with tempfile.NamedTemporaryFile(mode="w", dir=root, prefix=".public-",
                                     suffix=".tmp", delete=False) as f:
        name = f.name
        json.dump(value, f, sort_keys=True, separators=(",", ":"))
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    try:
        # A concurrent duplicate first write may race; always use exclusive link.
        os.link(name, path)
    except FileExistsError:
        assert strict_json(path.read_text()) == value, "concurrent inconsistent evidence"
    finally:
        os.unlink(name)


def create_server(args):
    root = Path(args.private_root)
    assert root.is_absolute() and root.is_dir()
    assert root.stat().st_mode & 0o077 == 0
    assert SHA.fullmatch(args.source_sha) and NONCE.fullmatch(args.nonce)
    assert re.fullmatch(r"[a-f0-9]{64}",args.callback_secret)
    assert re.fullmatch(r"[1-9][0-9]{0,17}", args.run_id)
    assert re.fullmatch(r"[1-9][0-9]{0,6}", args.run_attempt)
    assert 1 <= args.port <= 65535

    class Handler(BaseHTTPRequestHandler):
        server_version = "ZephyrEphemeralPublicFlyCallback/1"
        sys_version = ""

        def log_message(self, fmt, *values):
            # Avoid logging authorization challenge, public relay URLs or raw
            # messages; tests and private GH logs need only endpoint categories.
            return

        def send_json(self, status, value):
            data = (json.dumps(value, separators=(",", ":"), sort_keys=True) +
                    "\n").encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def authorized(self):
            return (hmac.compare_digest(self.headers.get("X-Zephyr-Nonce", ""), args.nonce)
                    and hmac.compare_digest(
                        self.headers.get("X-Zephyr-Callback-Secret", ""),
                        args.callback_secret))

        def do_GET(self):
            if not self.authorized():
                return self.send_json(403, {"error": "authorization-denied"})
            name = GET_FILES.get(self.path)
            if not name:
                return self.send_json(404, {"error": "not-found"})
            path = root / name
            if not path.is_file() or path.is_symlink():
                return self.send_json(409, {"state": "not-ready"})
            if path.stat().st_size > 128*1024:
                return self.send_json(500, {"error": "public-evidence-overflow"})
            try:
                return self.send_json(200, strict_json(path.read_text()))
            except Exception:
                return self.send_json(500, {"error": "invalid-public-data"})

        def do_POST(self):
            if not self.authorized():
                return self.send_json(403, {"error": "authorization-denied"})
            name = ENDPOINTS.get(self.path)
            if name is None:
                return self.send_json(404, {"error": "not-found"})
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self.send_json(415, {"error": "json-required"})
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 128*1024:
                    return self.send_json(413, {"error": "payload-limit"})
                obj = strict_json(self.rfile.read(size))
                validate(self.path, obj, args)
                atomic_store(root, name, obj)
            except Exception:
                return self.send_json(409, {"error": "invalid-or-conflicting-public-evidence"})
            self.send_json(200, {"state": "received-fly-public-evidence",
                                 "endpoint": self.path, "newKeysExported": False})

    return ThreadingHTTPServer(("127.0.0.1", args.port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private-root", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--callback-secret", required=True)
    parser.add_argument("--port", type=int, default=19876)
    args = parser.parse_args()
    server = create_server(args)
    print("ZEPHYR_MIXED_GH_A_CALLBACK_GATEWAY_READY=YES", flush=True)
    try:
        server.serve_forever(poll_interval=0.1)
    finally:
        server.server_close()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("ZEPHYR MIXED GH-FLY CALLBACK GATEWAY FAILED:",
              type(exc).__name__, file=sys.stderr)
        sys.exit(1)
