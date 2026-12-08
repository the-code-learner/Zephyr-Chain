#!/usr/bin/env python3
"""Real same-host V2 QUIC or TCP 4/7-process signed QC lab; not production."""
import argparse
import http.client
import json
from pathlib import Path
import selectors
import socket
import subprocess
import sys
import time


def control(socket_path, method, endpoint, payload=None):
    conn = http.client.HTTPConnection("localhost", timeout=25)
    conn.sock = socket.socket(socket.AF_UNIX)
    conn.sock.settimeout(25)
    conn.sock.connect(socket_path)
    try:
        body = json.dumps(payload) if payload is not None else None
        conn.request(method, endpoint, body=body,
                     headers={"Content-Type": "application/json"} if body else {})
        response = conn.getresponse()
        raw = response.read()
        status = response.status
        try:
            obj = json.loads(raw)
        except ValueError:
            obj = {"error": raw.decode("utf-8", errors="replace")[:400]}
        return status, obj
    finally:
        conn.close()


def ready(proc, timeout=45):
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        if not selector.select(timeout):
            raise AssertionError(f"V2 process {proc.pid} had no ready event")
    line = proc.stdout.readline()
    if not line:
        raise AssertionError(f"V2 process {proc.pid} terminated at startup: {proc.poll()}")
    return json.loads(line)


def endpoint(info, transport="quic"):
    """Fail closed: do not accidentally report QUIC proof as a TCP result."""
    if transport not in ("quic", "tcp"):
        raise ValueError("unapproved lab transport")
    prefix = "/ip4/127.0.0.1/tcp/" if transport == "tcp" else "/ip4/127.0.0.1/udp/"
    for address in info["addresses"]:
        if not isinstance(address, str) or not address.startswith(prefix):
            continue
        if transport == "quic" and "/quic-v1/p2p/" not in address:
            continue
        if transport == "tcp" and "/p2p/" not in address:
            continue
        return address
    raise AssertionError(f"missing pinned loopback {transport} multiaddr: {info}")


def listen_for_node(node, transport):
    if transport == "tcp":
        # Restrict listening to loopback; real multi-provider ingress is NOT
        # part of this test. Each OS process still owns its own TCP socket.
        return "/ip4/127.0.0.1/tcp/0"
    if transport == "quic":
        return node["listen"]
    raise ValueError("unsupported transport")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--observer-binary", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--transport", choices=("quic", "tcp"), default="quic",
                        help="lab-only loopback transport; default preserves QUIC CI")
    args = parser.parse_args()
    evidence = Path(args.evidence)
    evidence.mkdir(parents=True, exist_ok=True)
    with open(args.manifest) as f:
        fixture = json.load(f)
    nodes = fixture["validators"]
    assert fixture["mode"] == "ephemeral-ci-keys-not-mainnet" and len(nodes) in (4, 7)
    count = len(nodes)
    quorum = (2 * count) // 3 + 1
    processes, handles, infos = [], [], []
    observer = None
    observer_log = None
    try:
        # Spawn all validator processes BEFORE waiting for any ready event.
        for node in nodes:
            socket_path = str(Path(node["dataDir"]) / "lab-control.sock")
            command = [
                args.binary, "-acknowledge-lab-only",
                "-genesis", fixture["genesisFile"],
                "-expected-network-id", fixture["networkId"],
                "-expected-validator-root", fixture["validatorRoot"],
                "-data-dir", node["dataDir"],
                "-signing-journal-dir", node["journalDir"],
                "-private-key-der", node["keyFile"],
                "-listen", listen_for_node(node, args.transport),
                "-lab-control-socket", socket_path,
            ]
            log = (evidence / f'qc-node-{node["index"]:02d}.stderr.log').open("w")
            handles.append(log)
            processes.append(subprocess.Popen(command, stdout=subprocess.PIPE,
                                             stderr=log, text=True, bufsize=1))
        for process in processes:
            info = ready(process)
            assert info["mode"] == "lab-validator-not-mainnet"
            assert info["networkId"] == fixture["networkId"]
            assert info["validatorRoot"] == fixture["validatorRoot"]
            assert info["finalizedHeight"] == 0
            infos.append(info)
        assert len({process.pid for process in processes}) == count
        assert len({info["peerId"] for info in infos}) == count

        # An independently running nonvoting observer has no signing key.
        observer_dir = str(Path(fixture["genesisFile"]).parent / "nonvoting-observer")
        observer_socket = str(Path(observer_dir) / "lab-observer-status.sock")
        observer_log = (evidence / "qc-nonvoting-observer.stderr.log").open("w")
        observer = subprocess.Popen([
            args.observer_binary,
            "-genesis", fixture["genesisFile"],
            "-expected-network-id", fixture["networkId"],
            "-expected-validator-root", fixture["validatorRoot"],
            "-data-dir", observer_dir,
            "-listen", ("/ip4/127.0.0.1/tcp/0" if args.transport == "tcp"
                        else "/ip4/127.0.0.1/udp/0/quic-v1"),
            "-lab-control-socket", observer_socket,
        ], stdout=subprocess.PIPE, stderr=observer_log, text=True, bufsize=1)
        observer_info = ready(observer)
        assert observer_info["mode"] == "observer-only", observer_info
        assert observer_info["networkId"] == fixture["networkId"]
        assert observer_info["validatorRoot"] == fixture["validatorRoot"]
        assert observer_info["peerId"] not in {info["peerId"] for info in infos}
        observer_address = endpoint(observer_info, args.transport)
        code, starting_observer = control(observer_socket, "GET", "/status")
        assert code == 200 and starting_observer == {
            "height": 0, "qcVerified": False, "isValidator": False
        }, (code, starting_observer)

        sockets = [str(Path(node["dataDir"]) / "lab-control.sock") for node in nodes]
        addresses = [endpoint(info, args.transport) for info in infos]
        for i, socket_path in enumerate(sockets):
            peers = [address for j, address in enumerate(addresses) if i != j] + [observer_address]
            status, result = control(socket_path, "POST", "/connect", {"peers": peers})
            assert status == 200 and result["connectedPeers"] == count, (i, status, result)

        # Negative case: no anonymous peers without /p2p identity proof.
        status, _ = control(sockets[0], "POST", "/connect",
                            {"peers": [("/ip4/127.0.0.1/tcp/19001" if args.transport == "tcp"
                                       else "/ip4/127.0.0.1/udp/19001/quic-v1")]})
        assert status == 400, "unbound peer address admitted"

        certified_by_height = {}
        observer_state = {}
        for target_height in (1, 2):
            certified = None
            for i, socket_path in enumerate(sockets):
                status, reply = control(socket_path, "POST", "/propose")
                if status == 409:
                    continue
                assert status == 200 and reply.get("qcVerified"), (target_height, i, status, reply)
                certified = reply
                break
            assert certified is not None, f"no scheduled proposer at height {target_height}"
            assert certified["height"] == target_height, certified
            assert certified["voteCount"] >= quorum, certified
            assert certified["snapshot"]["Certificate"]["Height"] == target_height
            header_hash = certified["headerHash"]

            # Each replica must independently QC-finalize at every height.
            deadline = time.monotonic() + 25
            final_states = []
            while time.monotonic() < deadline:
                final_states = [control(sock, "GET", "/status") for sock in sockets]
                if all(code == 200 and obj.get("height") == target_height and
                       obj.get("qcVerified") and obj.get("headerHash") == header_hash
                       for code, obj in final_states):
                    break
                time.sleep(.2)
            else:
                raise AssertionError(f"replicas diverged at height {target_height}: {final_states!r}")
            assert all(obj["voteCount"] >= quorum for code, obj in final_states)

            # The unkeyed observer separately verifies each certified commit.
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                code, observer_state = control(observer_socket, "GET", "/status")
                if (code == 200 and observer_state.get("qcVerified") and
                        observer_state.get("height") == target_height and
                        observer_state.get("headerHash") == header_hash and
                        observer_state.get("voteCount", 0) >= quorum and
                        observer_state.get("isValidator") is False):
                    break
                time.sleep(.2)
            else:
                raise AssertionError(
                    f"nonvoting observer missed height {target_height}: {code}, {observer_state}"
                )
            certified_by_height[target_height] = certified
            with (evidence / f"v2-height-{target_height}-snapshot.json").open("w") as output:
                json.dump(certified["snapshot"], output, sort_keys=True)

        assert certified_by_height[1]["headerHash"] != certified_by_height[2]["headerHash"]
        certified = certified_by_height[2]
        header_hash = certified["headerHash"]

        # Publish the COMPLETE signed certificate for a separate Go verifier.
        with (evidence / "v2-finalized-snapshot.json").open("w") as f:
            json.dump(certified["snapshot"], f, sort_keys=True)
        with (evidence / "v2-four-process-qc-summary.json").open("w") as f:
            json.dump({
                "scope": (
                    f"{count} libp2p {args.transport.upper()} validator OS processes "
                    "on ONE GitHub runner; real signed QC; no independent provider"
                ),
                "transport": args.transport,
                "physicalHostCount": 1,
                "independentOperators": False,
                "crossProviderP2P": False,
                "validatorCount": count,
                "minimumQuorumVotes": quorum,
                "commit": "use workflow artifact exact SHA",
                "networkId": fixture["networkId"],
                "validatorRoot": fixture["validatorRoot"],
                "height": 2,
                "headerHash": header_hash,
                "certifiedHeights": [1, 2],
                "heightOneHeaderHash": certified_by_height[1]["headerHash"],
                "voteCount": certified["voteCount"],
                "independentProcessIDs": [proc.pid for proc in processes],
                "independentPeerIDs": [info["peerId"] for info in infos],
                "allReplicasCommittedSameHeader": True,
                "independentNonvotingObserver": {
                    "processID": observer.pid,
                    "peerID": observer_info["peerId"],
                    "height": observer_state["height"],
                    "headerHash": observer_state["headerHash"],
                    "qcVerified": observer_state["qcVerified"],
                    "isValidator": observer_state["isValidator"],
                },
                "signedQCExternalVerifierRequired": True,
            }, f, indent=2, sort_keys=True)
        print(f"PASS: {count} V2 {args.transport.upper()} validator OS processes plus nonvoting observer finalized SAME signed-QC headers at heights 1 and 2 on ONE host")
    finally:
        if observer is not None and observer.poll() is None:
            observer.terminate()
        if observer is not None:
            try:
                observer.wait(timeout=10)
            except subprocess.TimeoutExpired:
                observer.kill()
                observer.wait(timeout=5)
            if observer.stdout:
                observer.stdout.close()
        if observer_log is not None:
            observer_log.close()
        for process in processes:
            if process.poll() is None:
                process.terminate()
        for process in processes:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            if process.stdout:
                process.stdout.close()
        for log in handles:
            log.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FOUR-PROCESS V2 QC FAILED: {exc}", file=sys.stderr)
        sys.exit(1)
