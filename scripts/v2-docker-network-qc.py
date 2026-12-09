#!/usr/bin/env python3
"""Lab-only real QUIC finality across isolated Docker *network namespaces*.

All containers still share ONE GitHub runner/kernel/operator. No mainnet claim.
The controller talks to each node over its owner-only bind-mounted Unix socket.
"""
import argparse
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid


def docker(*args, timeout=40):
    return subprocess.run(
        ["docker", *map(str, args)], check=True, capture_output=True,
        text=True, timeout=timeout,
    ).stdout.strip()


def control(path, method, route, payload=None):
    connection = http.client.HTTPConnection("localhost", timeout=30)
    connection.sock = socket.socket(socket.AF_UNIX)
    connection.sock.settimeout(30)
    connection.sock.connect(str(path))
    try:
        body = json.dumps(payload) if payload is not None else None
        connection.request(
            method, route, body=body,
            headers={"Content-Type": "application/json"} if body else {},
        )
        reply = connection.getresponse()
        raw = reply.read()
        try:
            result = json.loads(raw)
        except ValueError:
            result = {"error": raw.decode(errors="replace")[:200]}
        return reply.status, result
    finally:
        connection.close()


def write_private(path, data):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def ready(container, timeout=40):
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        last = docker("logs", container)
        for line in last.splitlines():
            if line.startswith("{"):
                value = json.loads(line)
                if value.get("mode") in ("lab-validator-not-mainnet", "observer-only"):
                    return value
        status = json.loads(docker("inspect", "-f", "{{json .State}}", container))
        if not status["Running"]:
            raise AssertionError(f"container {container} exited before ready: {last[-800:]}")
        time.sleep(0.25)
    raise AssertionError(f"container {container} did not become ready: {last[-800:]}")


def await_height(controls, observer_socket, height, block_hash, quorum):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        states = [control(path, "GET", "/status") for path in controls]
        obs_code, observer = control(observer_socket, "GET", "/status")
        if (all(code == 200 and result.get("height") == height
                and result.get("headerHash") == block_hash
                and result.get("qcVerified") is True
                and result.get("voteCount", 0) >= quorum
                for code, result in states)
            and obs_code == 200 and observer.get("height") == height
            and observer.get("headerHash") == block_hash
            and observer.get("qcVerified") is True
            and observer.get("voteCount", 0) >= quorum
            and observer.get("isValidator") is False):
            return
        time.sleep(0.25)
    raise AssertionError(
        f"Docker QUIC replicas did not certify height={height}: "
        f"validators={states}, observer={observer}"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--observer-binary", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--evidence", required=True)
    args = parser.parse_args()
    evidence = Path(args.evidence).resolve()
    evidence.mkdir(parents=True, exist_ok=True)
    for binary in (args.binary, args.observer_binary):
        assert Path(binary).is_absolute() and Path(binary).is_file()
    fixture = json.loads(Path(args.manifest).read_text())
    nodes = fixture["validators"]
    assert fixture["mode"] == "ephemeral-ci-keys-not-mainnet"
    assert len(nodes) == 4, "start with a bounded 4-container network laboratory"
    assert len({n["keyFile"] for n in nodes}) == 4
    quorum = 3

    # Strictly publish only public validator keys, no signing files or paths.
    genesis = json.loads(Path(fixture["genesisFile"]).read_text())
    allowed = {"version", "chainName", "genesisUnix", "initialShardCount",
               "maxShardCount", "nativeSymbol", "validators", "allocations"}
    assert set(genesis) == allowed and genesis["allocations"] == []
    assert len(genesis["validators"]) == 4
    assert all(set(v) == {"consensusPublicKey", "votingPower"}
               for v in genesis["validators"])
    (evidence / "docker-lab-public-genesis.json").write_text(
        json.dumps(genesis, sort_keys=True))

    scope = "zephyr-v2-docker-" + uuid.uuid4().hex[:12]
    network = scope
    names = []
    network_created = False
    info = []
    ports = []
    state_dirs = []
    with tempfile.TemporaryDirectory(prefix="zephyr-docker-quic-") as root:
        private = Path(root)
        try:
            docker("network", "create", "--driver", "bridge", "--internal", network)
            network_created = True
            specimens = [(i, f"{scope}-validator-{i:02d}", node)
                         for i, node in enumerate(nodes)]
            specimens.append((4, f"{scope}-observer", None))
            for idx, name, node in specimens:
                home = private / f"private-{idx:02d}"
                home.mkdir(mode=0o700)
                write_private(home / "genesis.json", Path(fixture["genesisFile"]).read_bytes())
                is_observer = node is None
                if not is_observer:
                    write_private(home / "validator.der", Path(node["keyFile"]).read_bytes())
                state_dirs.append(home)
                exe = str(Path(args.observer_binary if is_observer else args.binary).resolve())
                port = 19000
                common = [
                    "--name", name, "--network", network,
                    "--label", f"zephyr.v2.lab.scope={scope}",
                    "--read-only",
                    "--tmpfs", "/tmp:rw,nosuid,nodev,size=16m,mode=1777",
                    "--security-opt", "no-new-privileges",
                    "--cap-drop", "ALL",
                    "--pids-limit", "128",
                    "--memory", "384m",
                    "--user", f"{os.getuid()}:{os.getgid()}",
                    "--env", "HOME=/tmp",
                    "--mount", f"type=bind,source={home},target=/lab",
                    "--mount", f"type=bind,source={exe},target=/bin/zephyr-v2-lab,readonly",
                    "--entrypoint", "/bin/zephyr-v2-lab",
                ]
                cmd = [
                    "-genesis", "/lab/genesis.json",
                    "-expected-network-id", fixture["networkId"],
                    "-expected-validator-root", fixture["validatorRoot"],
                    "-data-dir", "/lab/state",
                    "-listen", f"/ip4/0.0.0.0/udp/{port}/quic-v1",
                    "-lab-control-socket",
                    "/lab/state/lab-observer-status.sock" if is_observer
                    else "/lab/state/lab-control.sock",
                ]
                if not is_observer:
                    cmd = [
                        "-acknowledge-lab-only", *cmd,
                        "-signing-journal-dir", "/lab/journal",
                        "-private-key-der", "/lab/validator.der",
                    ]
                docker("run", "-d", *common, "alpine:3.22", *cmd)
                names.append(name)
                ports.append(port)

            for idx, name in enumerate(names):
                record = ready(name)
                assert record["networkId"] == fixture["networkId"]
                assert record["validatorRoot"] == fixture["validatorRoot"]
                assert record["finalizedHeight"] == 0
                assert record["mode"] == ("observer-only" if idx == 4
                                         else "lab-validator-not-mainnet")
                identity = json.loads(
                    docker("inspect", "-f", "{{json .NetworkSettings.Networks}}", name))
                assert network in identity
                ip = identity[network]["IPAddress"]
                assert ip and ip != "127.0.0.1"
                assert not json.loads(
                    docker("inspect", "-f", "{{json .HostConfig.PortBindings}}", name))
                ns = docker("exec", name, "readlink", "/proc/self/ns/net")
                assert ns.startswith("net:[")
                expected_address = (
                    f"/ip4/{ip}/udp/{ports[idx]}/quic-v1/p2p/{record['peerId']}"
                )
                assert expected_address in record["addresses"], (
                    f"node did not bind advertised Docker bridge IP: {record['addresses']}"
                )
                record["dockerIP"] = ip
                record["networkNamespace"] = ns
                record["pinnedQUICAddress"] = expected_address
                info.append(record)

            assert len({v["peerId"] for v in info}) == 5
            assert len({v["dockerIP"] for v in info}) == 5
            assert len({v["networkNamespace"] for v in info}) == 5
            host_ns = os.readlink("/proc/self/ns/net")
            assert all(v["networkNamespace"] != host_ns for v in info)
            controls = [home / "state" / "lab-control.sock"
                        for home in state_dirs[:4]]
            observer_socket = state_dirs[4] / "state" / "lab-observer-status.sock"
            code, status = control(observer_socket, "GET", "/status")
            assert (code, status) == (
                200, {"height": 0, "qcVerified": False, "isValidator": False}
            )
            addresses = [v["pinnedQUICAddress"] for v in info]
            for i, path in enumerate(controls):
                peers = [addr for j, addr in enumerate(addresses) if j != i]
                code, result = control(path, "POST", "/connect", {"peers": peers})
                assert code == 200 and result.get("connectedPeers") == 4, (
                    i, code, result
                )

            # The observer's QUIC connection is NOT a quorum vote.
            code, _ = control(controls[0], "POST", "/connect", {
                "peers": [addresses[1].split("/p2p/")[0]]
            })
            assert code == 400, "anonymous QUIC address accepted without pinned peer ID"

            hashes = {}
            for height in (1, 2):
                scheduled = []
                for i, path in enumerate(controls):
                    code, selected = control(path, "GET", "/scheduled-proposer")
                    assert code == 200 and selected.get("height") == height
                    if selected.get("scheduled") is True:
                        scheduled.append(i)
                assert len(scheduled) == 1, (height, scheduled)
                code, certified = control(controls[scheduled[0]], "POST", "/propose")
                assert code == 200 and certified.get("qcVerified") is True, (
                    height, code, certified
                )
                assert certified["height"] == height
                assert certified["voteCount"] >= quorum
                header_hash = certified["headerHash"]
                await_height(controls, observer_socket, height, header_hash, quorum)
                hashes[height] = header_hash
                (evidence / f"v2-height-{height}-snapshot.json").write_text(
                    json.dumps(certified["snapshot"], sort_keys=True))
            assert hashes[1] != hashes[2]

            # Full certificate and genesis must be accepted by separate Go
            # verifier; no control-plane "success" flag is a trust source.
            (evidence / "v2-finalized-snapshot.json").write_text(
                (evidence / "v2-height-2-snapshot.json").read_text())
            (evidence / "v2-docker-network-qc-summary.json").write_text(
                json.dumps({
                    "scope": "ONE GitHub runner/kernel; five Docker isolated network namespaces; signed QUIC QC; not multi-host",
                    "sameGitHubHost": True,
                    "independentPhysicalHosts": False,
                    "networkIsInternalDockerBridge": True,
                    "containers": 5,
                    "validators": 4,
                    "quorum": quorum,
                    "observerHasVotingKey": False,
                    "networkId": fixture["networkId"],
                    "validatorRoot": fixture["validatorRoot"],
                    "heightOneHeaderHash": hashes[1],
                    "heightTwoHeaderHash": hashes[2],
                    "proofsPendingIndependentVerifier": True,
                    "nodes": [{
                        "role": "observer" if i == 4 else "validator",
                        "peerId": v["peerId"], "dockerIP": v["dockerIP"],
                        "networkNamespace": v["networkNamespace"],
                    } for i, v in enumerate(info)],
                }, indent=2, sort_keys=True))
            print("PASS: real signed V2 QUIC QC for two heights over five distinct Docker network namespaces")
            print("PASS: exactly four validators, unkeyed observer, no anonymous peer, separate private key mounts")
        finally:
            # Exclude private fixture files, signer journals, state and
            # executable mount roots from every upload artifact.
            for name in names:
                try:
                    output = docker("logs", name, timeout=8)
                    (evidence / f"{name.rsplit('-', 1)[-1]}.container.log").write_text(
                        output[-40000:])
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    pass
            for name in reversed(names):
                subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=20)
            if network_created:
                subprocess.run(["docker", "network", "rm", network],
                               capture_output=True, timeout=30)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"V2 DOCKER QUIC NETWORK LAB FAILED: {error}", file=sys.stderr)
        sys.exit(1)
