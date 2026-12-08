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


def inject_bounded_quorum_loss(sockets, addresses, observer_socket,
                               observer_address, count, quorum, evidence):
    """Isolate a real scheduled V2 proposer so its vote set cannot reach 2/3+1.

    This controls ONLY the proposer peer allowlist inside ONE host lab. It is
    not a physical network partition or an independent-cloud failure. All
    keys remain in their separate V2 processes with signing journals.
    """
    assert count in (4, 7) and quorum == 2 * count // 3 + 1
    scheduled = [control(sock, "GET", "/scheduled-proposer") for sock in sockets]
    winners = [i for i, (code, state) in enumerate(scheduled)
               if code == 200 and state == {"height": 3, "scheduled": True}]
    assert len(winners) == 1, f"not exactly one pinned height-3 proposer: {scheduled!r}"
    proposer_index = winners[0]
    other_indices = [i for i in range(count) if i != proposer_index]
    # The proposer keeps its own vote and <=quorum-2 remote votes;
    # mathematical upper bound = quorum-1, even if each remote signs.
    minority = [addresses[i] for i in other_indices[:quorum - 2]]
    assert len(minority) + 1 == quorum - 1
    code, reply = control(sockets[proposer_index], "POST", "/connect",
                          {"peers": minority})
    assert code == 200 and reply.get("connectedPeers") == quorum - 2, (
        "unable to restrict the genuine V2 proposer voting peer list", code, reply)

    code, refusal = control(sockets[proposer_index], "POST", "/propose")
    assert code == 503 and "insufficient signed QC quorum" in refusal.get("error", ""), (
        "a minority of signed voters illegally committed height 3", code, refusal)
    for i, sock in enumerate(sockets):
        code, current = control(sock, "GET", "/status")
        assert code == 200 and current.get("height") == 2 and current.get("qcVerified"), (
            "replica finalized the failed minority proposal", i, code, current)
    code, observer_state = control(observer_socket, "GET", "/status")
    assert code == 200 and observer_state.get("height") == 2 and observer_state.get("qcVerified"), (
        "nonvoting observer finalized a no-quorum block", code, observer_state)

    # Reconnect only the previously pinned peers. Retry the identical header
    # at the same height/round; durable signing guard MUST permit this exact
    # intent without authorizing any different header after a failed QC.
    full = [addresses[i] for i in other_indices] + [observer_address]
    code, reply = control(sockets[proposer_index], "POST", "/connect",
                          {"peers": full})
    assert code == 200 and reply.get("connectedPeers") == count, (
        "proposer could not restore pinned validator and observer peers", code, reply)
    code, resumed = control(sockets[proposer_index], "POST", "/propose")
    assert code == 200 and resumed.get("qcVerified") and resumed.get("height") == 3 and (
        resumed.get("voteCount", 0) >= quorum), (
        "true V2 quorum did not safely recover same-height signing intent", code, resumed)
    assert resumed["snapshot"]["Certificate"]["Height"] == 3
    committed_hash = resumed["headerHash"]
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        states = [control(sock, "GET", "/status") for sock in sockets]
        if all(code == 200 and value.get("height") == 3 and
               value.get("qcVerified") and value.get("headerHash") == committed_hash
               and value.get("voteCount", 0) >= quorum
               for code, value in states):
            break
        time.sleep(.2)
    else:
        raise AssertionError(f"V2 validators failed to converge after rejoining: {states!r}")
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        code, observer_state = control(observer_socket, "GET", "/status")
        if (code == 200 and observer_state.get("height") == 3 and
                observer_state.get("qcVerified") and
                observer_state.get("headerHash") == committed_hash and
                observer_state.get("voteCount", 0) >= quorum and
                observer_state.get("isValidator") is False):
            break
        time.sleep(.2)
    else:
        raise AssertionError("independent nonvoting observer missed recovered height-3 QC")
    with (evidence / "v2-height-3-recovered-snapshot.json").open("w") as output:
        json.dump(resumed["snapshot"], output, sort_keys=True)

    fault = {
        "kind": "ZEPHYR_V2_LAB_MINOR_QUORUM_LOSS_AND_REJOIN_V1",
        "status": "PASS",
        "scope": "single_github_runner_process_peer_allowlist_only_not_network_partition",
        "validatorCount": count,
        "physicalHostCount": 1,
        "providerCount": 1,
        "independentOperators": False,
        "scheduledProposerIndex": proposer_index,
        "heightAtFailedProposal": 2,
        "blockedFinalizationHeight": 3,
        "minimumQuorumVotes": quorum,
        "allowedRemoteVotersDuringLoss": len(minority),
        "maximumAvailableVotesDuringLoss": len(minority) + 1,
        "rejectedNoQuorum": True,
        "allValidatorsHeldHeightTwo": True,
        "observerHeldHeightTwo": True,
        "restoredFullPinnedPeerList": True,
        "recoveredSignedHeight": 3,
        "recoveredHeaderHash": committed_hash,
        "recoveredVoteCount": resumed["voteCount"],
        "independentNonvotingObserverConfirmed": True,
        "crossProviderConsensus": False,
        "certifiedBFTUnlockImplemented": False,
    }
    assert fault["maximumAvailableVotesDuringLoss"] < fault["minimumQuorumVotes"]
    with (evidence / "v2-quorum-loss-recovery.json").open("w") as output:
        json.dump(fault, output, indent=2, sort_keys=True)
    return resumed, observer_state, fault


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--observer-binary", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--transport", choices=("quic", "tcp"), default="quic",
                        help="lab-only loopback transport; default preserves QUIC CI")
    parser.add_argument("--fault-injection", action="store_true",
                        help="ONE-host proposer minority-votes and signed-QC height-3 recovery")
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

        recovered_fault = None
        recovered_observer_state = None
        if args.fault_injection:
            restored, recovered_observer_state, recovered_fault = inject_bounded_quorum_loss(
                sockets, addresses, observer_socket, observer_address,
                count, quorum, evidence)
            assert restored["height"] == 3 and restored["qcVerified"]
            assert restored["headerHash"] not in {
                certified_by_height[1]["headerHash"],
                certified_by_height[2]["headerHash"],
            }
            certified_by_height[3] = restored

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
                "faultInjection": recovered_fault,
                "recoveredNonvotingObserver": recovered_observer_state,
                "faultInjectionEnabled": args.fault_injection,
                "recoveredHeightThreeHeaderHash": (
                    certified_by_height[3]["headerHash"] if args.fault_injection else None),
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
        if args.fault_injection:
            print(f"PASS: ONE-host {count}-validator scheduled proposer failed with {quorum - 1} vote ceiling; after pinned rejoin committed REAL signed V2 height 3 with independent observer (NOT cross-provider)")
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
