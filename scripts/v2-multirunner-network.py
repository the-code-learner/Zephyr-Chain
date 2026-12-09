#!/usr/bin/env python3
"""Strictly ephemeral V2 2+2 GitHub-runner live libp2p WebSocket devnet.

Each GitHub job generates and keeps its OWN P-256 signing keys. The only
cross-job artifacts are public keys, genesis pins, libp2p PeerIDs/address
rendezvous, QC snapshots and public finality checks. A free temporary
SSH reverse tunnel provides outbound-created WSS ingress to each peer.
This tests separate GitHub runner VMs, NOT physical operator independence,
not native cross-host QUIC, and never an approved mainnet.
"""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time
from urllib.parse import urlparse


PUBLIC_FIELDS = {
    "version", "chainName", "genesisUnix", "initialShardCount",
    "maxShardCount", "nativeSymbol", "validators", "allocations",
}
TUNNEL_RE = re.compile(r'https://([a-z0-9-]+\.tunnl\.gg)(?:["/\s]|$)')
HOSTS = {"a", "b"}
KEYS_PER_RUNNER = 2


def fail(message):
    raise AssertionError(message)


def dump(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, sort_keys=True, indent=2) + "\n")


def load(path):
    return json.loads(Path(path).read_text())


def check_context(obj, host):
    assert obj["host"] == host
    assert obj["sourceSHA"] == os.environ["GITHUB_SHA"]
    assert obj["runID"] == os.environ["GITHUB_RUN_ID"]
    assert obj["runAttempt"] == os.environ["GITHUB_RUN_ATTEMPT"]


def context(host):
    return {
        "host": host,
        "sourceSHA": os.environ["GITHUB_SHA"],
        "runID": os.environ["GITHUB_RUN_ID"],
        "runAttempt": os.environ["GITHUB_RUN_ATTEMPT"],
    }


def boot_fingerprint():
    # Identifies *virtual kernels* (not physical hardware). Never publish
    # a raw machine-id, UUID, hostname, IP address or runner auth token.
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    assert re.fullmatch(r"[a-f0-9-]{36}", boot)
    return hashlib.sha256(boot.encode("ascii")).hexdigest()


def own(work):
    return load(work / "private-manifest.json")


def local_spec(work, host):
    result = []
    for i, node in enumerate(own(work)["validators"][:KEYS_PER_RUNNER]):
        result.append({
            "index": i if host == "a" else i + KEYS_PER_RUNNER,
            "keyFile": node["keyFile"],
            "dataDir": node["dataDir"],
            "journalDir": node["journalDir"],
        })
    return result


def control(path, method, endpoint, payload=None):
    connection = http.client.HTTPConnection("localhost", timeout=27)
    connection.sock = socket.socket(socket.AF_UNIX)
    connection.sock.settimeout(27)
    connection.sock.connect(str(path))
    try:
        body = json.dumps(payload) if payload is not None else None
        connection.request(method, endpoint, body=body,
                           headers={"Content-Type": "application/json"} if body else {})
        reply = connection.getresponse()
        raw = reply.read()
        try:
            result = json.loads(raw)
        except ValueError:
            result = {"error": raw.decode(errors="replace")[:200]}
        return reply.status, result
    finally:
        connection.close()


def assert_public_genesis(genesis, expected_count):
    assert set(genesis) == PUBLIC_FIELDS
    assert genesis["allocations"] == []
    assert genesis["chainName"] == "github-v2-lab-devnet"
    assert len(genesis["validators"]) == expected_count
    keys = [v["consensusPublicKey"] for v in genesis["validators"]]
    assert len(set(keys)) == len(keys)
    assert all(
        set(v) == {"consensusPublicKey", "votingPower"}
        and re.fullmatch(r"04[a-f0-9]{128}", v["consensusPublicKey"])
        and v["votingPower"] == "100"
        for v in genesis["validators"]
    )


def prepare(args):
    work = Path(args.work)
    assert work.is_absolute() and work.is_dir()
    assert work.stat().st_mode & 0o077 == 0
    fixture_dir = work / "fixture"
    raw = subprocess.check_output([
        args.fixture, "-acknowledge-lab-only", "-dir", str(fixture_dir),
        "-validators", "4",
    ], text=True, timeout=30)
    manifest = json.loads(raw)
    assert manifest["mode"] == "ephemeral-ci-keys-not-mainnet"
    assert len(manifest["validators"]) == 4
    dump(work / "private-manifest.json", manifest)
    genesis = load(manifest["genesisFile"])
    assert_public_genesis(genesis, 4)
    output = {
        **context(args.host),
        "mode": "ephemeral-public-consensus-keys-only",
        "validators": genesis["validators"][:KEYS_PER_RUNNER],
        "bootFingerprint": boot_fingerprint(),
    }
    dump(args.share, output)
    print(f"PASS: runner {args.host} generated local-only private signing keys, exported 2 public keys")


def assemble(args):
    work = Path(args.work)
    us = load(args.own_share)
    other_host = "b" if args.host == "a" else "a"
    remote = load(args.other_share)
    check_context(us, args.host)
    check_context(remote, other_host)
    assert us["mode"] == remote["mode"] == "ephemeral-public-consensus-keys-only"
    assert us["bootFingerprint"] != remote["bootFingerprint"], (
        "GitHub jobs share a VM boot ID; independent runner VM cannot be claimed"
    )
    assert len(us["validators"]) == len(remote["validators"]) == 2

    initial = load(own(work)["genesisFile"])
    assert_public_genesis(initial, 4)
    assert initial["validators"][:2] == us["validators"]
    combined = (
        us["validators"] + remote["validators"] if args.host == "a"
        else remote["validators"] + us["validators"]
    )
    genesis = {**initial, "validators": combined}
    assert_public_genesis(genesis, 4)
    dump(work / "shared-genesis.json", genesis)
    anchors = json.loads(subprocess.check_output([
        args.anchors, "-acknowledge-lab-only",
        "-genesis", str(work / "shared-genesis.json"),
    ], text=True, timeout=10))
    assert anchors["mode"] == "ephemeral-two-runner-devnet-not-mainnet"
    assert all(re.fullmatch(r"[a-f0-9]{64}", anchors[k])
               for k in ("networkId", "validatorRoot"))
    dump(work / "private-pins.json", anchors)
    dump(Path(args.evidence) / "public-genesis.json", genesis)
    dump(Path(args.evidence) / "public-pins.json", anchors)
    print(f"PASS: runner {args.host} independently derived canonical shared 2+2 genesis and pins")


def spawn(work, name, cmd):
    log = (work / f"{name}.log").open("w")
    proc = subprocess.Popen(
        cmd, stdout=log, stderr=subprocess.STDOUT, text=True,
        start_new_session=True, close_fds=True,
    )
    log.close()
    with (work / "pids.txt").open("a") as out:
        out.write(str(proc.pid) + "\n")
    return proc


def await_ready(work, name, proc, expected, timeout=45):
    deadline = time.monotonic() + timeout
    path = work / f"{name}.log"
    while time.monotonic() < deadline:
        lines = path.read_text().splitlines()
        for line in lines:
            if line.startswith("{"):
                value = json.loads(line)
                if value.get("mode") == expected:
                    assert proc.poll() is None
                    return value
        if proc.poll() is not None:
            fail(f"{name} exited with code {proc.returncode}; log tail={str(lines)[-500:]}")
        time.sleep(0.25)
    fail(f"{name} had no JSON ready event before deadline")


def await_tunnel(work, name, proc, timeout=90):
    deadline = time.monotonic() + timeout
    path = work / f"{name}.log"
    while time.monotonic() < deadline:
        found = TUNNEL_RE.findall(path.read_text())
        if found:
            host = found[-1]
            assert host.endswith(".tunnl.gg")
            assert proc.poll() is None
            return host
        if proc.poll() is not None:
            fail(f"{name} tunnel stopped before ready; exit={proc.returncode}; diagnostic={path.read_text()[-1800:]}")
        time.sleep(0.35)
    fail(f"{name} reverse SSH tunnel did not supply a public WSS URL")


def launch(args):
    work = Path(args.work)
    pins = load(work / "private-pins.json")
    genesis = work / "shared-genesis.json"
    records = []
    processes = []
    roles = [(0, "validator"), (1, "validator")]
    if args.host == "b":
        roles.append((2, "observer"))
    for i, role in roles:
        port = 19210 + i
        state = (Path(local_spec(work, args.host)[i]["dataDir"])
                 if role == "validator" else work / "observer")
        control_name = (
            "lab-control.sock" if role == "validator"
            else "lab-observer-status.sock"
        )
        common = [
            "-genesis", str(genesis),
            "-expected-network-id", pins["networkId"],
            "-expected-validator-root", pins["validatorRoot"],
            "-data-dir", str(state),
            "-listen", f"/ip4/127.0.0.1/tcp/{port}/ws",
            "-lab-control-socket", str(state / control_name),
        ]
        if role == "validator":
            cfg = local_spec(work, args.host)[i]
            cmd = [
                args.validator, "-acknowledge-lab-only", *common,
                "-signing-journal-dir", cfg["journalDir"],
                "-private-key-der", cfg["keyFile"],
            ]
        else:
            cmd = [args.observer, *common]
        name = f"node-{i}"
        proc = spawn(work, name, cmd)
        processes.append((name, proc))
    for i, role in roles:
        proc = processes[i][1]
        ready = await_ready(work, f"node-{i}", proc,
                            "observer-only" if role == "observer"
                            else "lab-validator-not-mainnet")
        assert ready["networkId"] == pins["networkId"]
        assert ready["validatorRoot"] == pins["validatorRoot"]
        assert ready["finalizedHeight"] == 0
        assert f"/ip4/127.0.0.1/tcp/{19210+i}/ws/p2p/{ready['peerId']}" in ready["addresses"]
        records.append({
            "role": role,
            "peerId": ready["peerId"],
            "localAddress": f"/ip4/127.0.0.1/tcp/{19210+i}/ws/p2p/{ready['peerId']}",
        })
    for i, role in roles:
        # SSH reverse-tunnel authentication: the server's published
        # ED25519 fingerprint is checked by the workflow before startup.
        proc = spawn(work, f"tunnel-{i}", [
            "ssh", "-n", "-T",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={args.ssh_known_hosts}",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=20",
            "-o", "ServerAliveCountMax=3",
            "-R", f"80:127.0.0.1:{19210+i}",
            "proxy.tunnl.gg", "output=json",
        ])
        processes.append((f"tunnel-{i}", proc))
    for i, role in roles:
        host = await_tunnel(work, f"tunnel-{i}", processes[3+i if args.host == "b" else 2+i][1])
        records[i]["wsAddress"] = f"/dns4/{host}/tcp/443/wss/p2p/{records[i]['peerId']}"
    assert len({r["wsAddress"] for r in records}) == len(records)
    result = {
        **context(args.host),
        "mode": "live-two-runner-websocket-lab-not-native-quic",
        "bootFingerprint": boot_fingerprint(),
        "networkId": pins["networkId"],
        "validatorRoot": pins["validatorRoot"],
        "peers": records,
    }
    dump(args.rendezvous, result)
    dump(Path(args.evidence) / f"rendezvous-{args.host}.json", result)
    print(f"PASS: runner {args.host} started {len(roles)} local V2 peers with pinned WSS tunnel rendezvous")


def validate_rendezvous(args, local, other):
    other_host = "b" if args.host == "a" else "a"
    check_context(local, args.host)
    check_context(other, other_host)
    assert local["mode"] == other["mode"] == "live-two-runner-websocket-lab-not-native-quic"
    assert local["bootFingerprint"] != other["bootFingerprint"]
    assert local["networkId"] == other["networkId"]
    assert local["validatorRoot"] == other["validatorRoot"]
    assert len(local["peers"]) == (2 if args.host == "a" else 3)
    assert len(other["peers"]) == (3 if args.host == "a" else 2)
    assert [p["role"] for p in local["peers"][:2]] == ["validator", "validator"]
    assert [p["role"] for p in other["peers"][:2]] == ["validator", "validator"]
    peers = local["peers"] + other["peers"]
    assert sum(p["role"] == "observer" for p in peers) == 1
    assert len({p["peerId"] for p in peers}) == 5
    assert len({p["wsAddress"] for p in peers}) == 5
    for p in peers:
        assert re.fullmatch(r"/dns4/[a-z0-9-]+\.tunnl\.gg/tcp/443/wss/p2p/[A-Za-z0-9]+", p["wsAddress"])
    return peers


def connect(args):
    local = load(args.local_rendezvous)
    remote = load(args.remote_rendezvous)
    all_peers = validate_rendezvous(args, local, remote)
    local_paths = [Path(p["dataDir"]) / "lab-control.sock"
                   for p in local_spec(Path(args.work), args.host)]
    own_peers = local["peers"]
    for i, path in enumerate(local_paths):
        addr_list = (
            [p["localAddress"] for j, p in enumerate(own_peers[:2]) if j != i]
            + [p["wsAddress"] for p in remote["peers"]]
        )
        # Host b's local observer has no signer key, and is reached locally.
        if args.host == "b":
            addr_list.append(own_peers[2]["localAddress"])
        assert len(addr_list) == 4
        deadline = time.monotonic() + 105
        last = None
        while time.monotonic() < deadline:
            try:
                code, obj = control(path, "POST", "/connect", {"peers": addr_list})
                last = (code, obj)
                if code == 200 and obj.get("connectedPeers") == 4:
                    break
            except (OSError, TimeoutError) as err:
                last = str(err)
            time.sleep(2)
        else:
            fail(f"runner {args.host} validator {i} did not connect 4 pinned libp2p peers: {last}")
    result = {
        **context(args.host),
        "bootFingerprint": local["bootFingerprint"],
        "peerIDs": [p["peerId"] for p in all_peers],
        "transport": "SSH reverse-tunneled WSS with libp2p peer identity; not native QUIC",
        "locallyVerifiedConnections": 2,
        "remoteRunnerValidators": 2,
    }
    dump(args.connected, result)
    print(f"PASS: runner {args.host} authenticated all four libp2p peers for both local validators")


def height(args):
    work = Path(args.work)
    local = load(args.local_rendezvous)
    remote = load(args.remote_rendezvous)
    validate_rendezvous(args, local, remote)
    other_connected = load(args.other_connected)
    check_context(other_connected, "b" if args.host == "a" else "a")
    assert other_connected["bootFingerprint"] == remote["bootFingerprint"]
    paths = [Path(n["dataDir"]) / "lab-control.sock"
             for n in local_spec(work, args.host)]
    observer = work / "observer" / "lab-observer-status.sock"
    proposer = []
    for i, path in enumerate(paths):
        # Both GitHub runner jobs execute independently. A real scheduled
        # proposer on the OTHER VM may have committed the target height
        # before this VM reads its proposer schedule. Accept that race
        # ONLY if our own validator already authenticated the exact
        # target-height signed QC; never accept an unchecked height jump.
        current_code, current = control(path, "GET", "/status")
        if (current_code == 200 and current.get("height") == args.height
                and current.get("qcVerified") is True
                and current.get("voteCount", 0) >= 3):
            continue
        code, result = control(path, "GET", "/scheduled-proposer")
        assert code == 200, (code, result)
        if result.get("height") == args.height + 1:
            committed_code, committed = control(path, "GET", "/status")
            assert (committed_code == 200
                    and committed.get("height") == args.height
                    and committed.get("qcVerified") is True
                    and committed.get("voteCount", 0) >= 3), (
                "ahead-of-target schedule without matching independently signed QC",
                i, result, committed,
            )
            continue
        assert result.get("height") == args.height, result
        if result.get("scheduled") is True:
            proposer.append(i)
    assert len(proposer) <= 1
    signed = None
    if proposer:
        code, result = control(paths[proposer[0]], "POST", "/propose")
        assert code == 200 and result.get("qcVerified") is True, (
            args.host, args.height, code, result
        )
        assert result["height"] == args.height
        assert result["voteCount"] >= 3, (
            "2 validators per runner implies signed 3/4 QC necessarily "
            "includes a validator from the other runner"
        )
        assert result["snapshot"]["Certificate"]["Height"] == args.height
        signed = result

    # A non-proposing runner must learn a genuinely certified commit
    # through authenticated libp2p and not from the controller artifact.
    deadline = time.monotonic() + 80
    states = []
    obs = {}
    while time.monotonic() < deadline:
        states = [control(path, "GET", "/status") for path in paths]
        if args.host == "b":
            obs_code, obs = control(observer, "GET", "/status")
        else:
            obs_code, obs = 200, {}
        if (
            all(code == 200 and val.get("height") == args.height
                and val.get("qcVerified") is True
                and val.get("voteCount", 0) >= 3 for code, val in states)
            and states[0][1].get("headerHash") == states[1][1].get("headerHash")
            and (args.host == "a" or (obs_code == 200
                 and obs.get("height") == args.height
                 and obs.get("headerHash") == states[0][1]["headerHash"]
                 and obs.get("isValidator") is False
                 and obs.get("qcVerified") is True
                 and obs.get("voteCount", 0) >= 3))
        ):
            break
        time.sleep(0.3)
    else:
        fail(f"runner {args.host} could not certify height {args.height}: {states}, observer={obs}")
    header = states[0][1]["headerHash"]
    assert re.fullmatch(r"[a-f0-9]{64}", header)
    if signed is not None:
        assert signed["headerHash"] == header
        dump(Path(args.evidence) / f"proof-{args.height}.json", signed["snapshot"])
    if args.height > 1:
        old = load(Path(args.evidence) / f"height-{args.height - 1}-{args.host}.json")
        assert old["headerHash"] != header
    result = {
        **context(args.host),
        "height": args.height,
        "headerHash": header,
        "quorumAtLeast": 3,
        "twoLocalValidatorsQCVerified": True,
        "observerOnRunnerBQCVerified": args.host == "b",
        "locallyScheduledProposer": bool(proposer),
        "bootFingerprint": local["bootFingerprint"],
        "libp2pAcrossDistinctRunnerVMs": True,
        "relayTransport": "SSH tunnel WSS, not direct QUIC",
    }
    dump(Path(args.evidence) / f"height-{args.height}-{args.host}.json", result)
    print(f"PASS: runner {args.host} independent local QC finality height={args.height}, hash={header[:16]}...")


def check_height(args):
    me = load(args.my_height)
    other = load(args.other_height)
    check_context(me, args.host)
    check_context(other, "b" if args.host == "a" else "a")
    assert me["height"] == other["height"] == args.height
    assert me["headerHash"] == other["headerHash"]
    assert me["bootFingerprint"] != other["bootFingerprint"]
    assert me["quorumAtLeast"] == other["quorumAtLeast"] == 3
    assert me["twoLocalValidatorsQCVerified"] is True
    assert other["twoLocalValidatorsQCVerified"] is True
    assert me["locallyScheduledProposer"] != other["locallyScheduledProposer"]
    print(f"PASS: both independent GitHub runner VMs finalized the SAME signed height {args.height}")


def cleanup(args):
    work = Path(args.work)
    file = work / "pids.txt"
    if file.exists():
        pids = []
        for line in file.read_text().splitlines():
            if line.isdigit():
                pids.append(int(line))
        for pid in reversed(pids):
            try:
                os.killpg(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        time.sleep(0.3)
        for pid in reversed(pids):
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    print("PASS: sent shutdown to all ephemeral local validators/observer/tunnels")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=[
        "prepare", "assemble", "launch", "connect", "height",
        "check-height", "cleanup",
    ])
    parser.add_argument("--host", choices=("a", "b"), required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--evidence")
    parser.add_argument("--fixture")
    parser.add_argument("--anchors")
    parser.add_argument("--validator")
    parser.add_argument("--observer")
    parser.add_argument("--ssh-known-hosts")
    parser.add_argument("--share")
    parser.add_argument("--own-share")
    parser.add_argument("--other-share")
    parser.add_argument("--local-rendezvous")
    parser.add_argument("--remote-rendezvous")
    parser.add_argument("--rendezvous")
    parser.add_argument("--connected")
    parser.add_argument("--other-connected")
    parser.add_argument("--my-height")
    parser.add_argument("--other-height")
    parser.add_argument("--height", type=int, choices=(1, 2, 3, 4, 5))
    args = parser.parse_args()
    if args.phase == "prepare":
        prepare(args)
    elif args.phase == "assemble":
        assemble(args)
    elif args.phase == "launch":
        launch(args)
    elif args.phase == "connect":
        connect(args)
    elif args.phase == "height":
        height(args)
    elif args.phase == "check-height":
        check_height(args)
    elif args.phase == "cleanup":
        cleanup(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("P0 TWO-RUNNER LIVE LIBP2P TEST FAILED:", exc, file=sys.stderr)
        sys.exit(1)
