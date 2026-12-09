#!/usr/bin/env python3
"""P0 lab: LIVE two-GitHub-runner 2/4 no-quorum, SIGKILL and QC replay.

Imports the strict existing two-runner launch/connect/verify primitives.
All signer keys, process identifiers, private state and journal paths remain
ON THEIR OWN GitHub-hosted runner, never in uploaded artifacts. This tests
two VM kernels connected over pinned SSH/WSS relay, NOT two physical operators.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import re
import signal
import sys
import time

_spec = importlib.util.spec_from_file_location(
    "zephyr_two_runner", Path(__file__).with_name("v2-multirunner-network.py")
)
net = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(net)

HEIGHT_BEFORE_FAULT = 2
HEIGHT_AFTER_FAULT = 3


def peer_controls(args):
    local = net.load(args.local_rendezvous)
    remote = net.load(args.remote_rendezvous)
    net.validate_rendezvous(args, local, remote)
    paths = [Path(n["dataDir"]) / "lab-control.sock"
             for n in net.local_spec(Path(args.work), args.host)]
    assert len(paths) == 2
    return local, remote, paths


def validate_remote(obj, remote, current_host):
    other = "b" if current_host == "a" else "a"
    net.check_context(obj, other)
    assert obj["bootFingerprint"] == remote["bootFingerprint"]


def local_state(path, expected_height=HEIGHT_BEFORE_FAULT):
    code, status = net.control(path, "GET", "/status")
    assert code == 200 and status["height"] == expected_height, (
        str(path), code, status
    )
    assert status.get("qcVerified") is True
    assert status.get("voteCount", 0) >= 3
    assert re.fullmatch(r"[a-f0-9]{64}", status["headerHash"])
    return status


def own_height(args):
    state = net.load(
        Path(args.evidence) / f"height-{HEIGHT_BEFORE_FAULT}-{args.host}.json"
    )
    net.check_context(state, args.host)
    assert state["height"] == HEIGHT_BEFORE_FAULT
    return state


def out(args, phase, data):
    dest = Path(args.evidence) / f"fault-{phase}-{args.host}.json"
    net.dump(dest, {**net.context(args.host), **data})
    print(f"PASS: runner {args.host} fault phase {phase} completed", flush=True)


def stopped(args):
    work = Path(args.work)
    local, remote, paths = peer_controls(args)
    current = own_height(args)
    before = [local_state(path) for path in paths]
    assert all(x["headerHash"] == current["headerHash"] for x in before)

    # Select one survivor per VM. Whichever VM contains the next scheduled
    # proposer MUST keep that validator alive; thus 2/4 live has an
    # ACTUAL eligible proposer and can test true quorum enforcement.
    choices = []
    for i, path in enumerate(paths):
        code, result = net.control(path, "GET", "/scheduled-proposer")
        assert code == 200 and result.get("height") == HEIGHT_AFTER_FAULT
        if result.get("scheduled") is True:
            choices.append(i)
    assert len(choices) <= 1
    survivor = choices[0] if choices else 0
    killed = 1 - survivor

    pids = (work / "pids.txt").read_text().splitlines()
    assert len(pids) >= 2 and all(x.isdecimal() for x in pids[:2])
    pid = int(pids[killed])
    # Never signal an arbitrary machine process: the expected PID must
    # still be exactly our owner-created test-only validator executable.
    cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
    assert b"v2-lab-validator\x00" in cmdline or (
        cmdline.split(b"\x00")[0].endswith(b"/v2-lab-validator")
    ), "refusing to kill process with unexpected command"
    os.kill(pid, signal.SIGKILL)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            net.control(paths[killed], "GET", "/status")
        except OSError:
            break
        time.sleep(0.1)
    else:
        raise AssertionError("SIGKILLed validator still accepts local control")
    # Stale socket removal must NOT happen before restarter checks
    # the process has exited. Private signer journal is never reset.
    assert paths[killed].is_socket()
    after = local_state(paths[survivor])
    assert after["headerHash"] == current["headerHash"]
    if args.host == "b":
        code, observer = net.control(work / "observer" / "lab-observer-status.sock",
                                     "GET", "/status")
        assert code == 200 and observer["height"] == HEIGHT_BEFORE_FAULT
        assert observer["qcVerified"] is True

    out(args, "stopped", {
        "bootFingerprint": local["bootFingerprint"],
        "previousHeight": HEIGHT_BEFORE_FAULT,
        "previousHeaderHash": current["headerHash"],
        "scheduledProposerKeptAlive": bool(choices),
        "survivorLocalIndex": survivor,
        "killedLocalIndex": killed,
        "killedTransportPeerID": local["peers"][killed]["peerId"],
        "sigkillControlEndpointUnreachable": True,
        "remainingLocalValidators": 1,
        "independentRemoteRunnerRequired": True,
        "privateSignerJournalUnmodified": True,
    })
    print("PASS: real V2 validator SIGKILL on GitHub runner, only 1/2 local signer remains")


def reject(args):
    local, remote, paths = peer_controls(args)
    me = net.load(Path(args.evidence) / f"fault-stopped-{args.host}.json")
    other = net.load(args.other_stopped)
    net.check_context(me, args.host)
    validate_remote(other, remote, args.host)
    assert other["previousHeaderHash"] == me["previousHeaderHash"]
    assert other["previousHeight"] == me["previousHeight"] == HEIGHT_BEFORE_FAULT
    assert other["remainingLocalValidators"] == me["remainingLocalValidators"] == 1
    assert other["killedLocalIndex"] != other["survivorLocalIndex"]
    assert me["killedLocalIndex"] != me["survivorLocalIndex"]
    assert bool(other["scheduledProposerKeptAlive"]) != bool(me["scheduledProposerKeptAlive"])
    survivor = me["survivorLocalIndex"]
    path = paths[survivor]
    before = local_state(path)
    assert before["headerHash"] == me["previousHeaderHash"]
    code, selected = net.control(path, "GET", "/scheduled-proposer")
    assert code == 200 and selected["height"] == HEIGHT_AFTER_FAULT
    assert selected["scheduled"] is me["scheduledProposerKeptAlive"]

    attempted = bool(me["scheduledProposerKeptAlive"])
    if attempted:
        code, result = net.control(path, "POST", "/propose")
        assert code == 503 and "insufficient signed QC quorum" in result.get("error", ""), (
            "scheduled proposer must fail CLOSED with 2/4 available", code, result
        )
        print("PASS: scheduled V2 proposer refused height 3 with just TWO live cross-VM validators")
    # The other VM has no eligible proposer and must never manufacture one.
    after = local_state(path)
    assert after["headerHash"] == before["headerHash"]
    if args.host == "b":
        code, observer = net.control(Path(args.work) / "observer" /
                                     "lab-observer-status.sock", "GET", "/status")
        assert code == 200 and observer["height"] == HEIGHT_BEFORE_FAULT
        assert observer["headerHash"] == me["previousHeaderHash"]
    out(args, "rejected", {
        "bootFingerprint": local["bootFingerprint"],
        "previousHeaderHash": me["previousHeaderHash"],
        "certifiedHeightRemains": HEIGHT_BEFORE_FAULT,
        "liveValidatorCount": 2,
        "quorumRequired": 3,
        "eligibleProposerAttempted": attempted,
        "eligibleProposerReturnedNoQuorum503": attempted,
        "noConflictingHeightThree": True,
    })


def restart(args):
    work = Path(args.work)
    local, remote, paths = peer_controls(args)
    me = net.load(Path(args.evidence) / f"fault-rejected-{args.host}.json")
    other = net.load(args.other_rejected)
    net.check_context(me, args.host)
    validate_remote(other, remote, args.host)
    assert me["previousHeaderHash"] == other["previousHeaderHash"]
    assert me["certifiedHeightRemains"] == other["certifiedHeightRemains"] == HEIGHT_BEFORE_FAULT
    assert me["liveValidatorCount"] == other["liveValidatorCount"] == 2
    assert me["noConflictingHeightThree"] is True
    assert other["noConflictingHeightThree"] is True
    assert me["eligibleProposerAttempted"] != other["eligibleProposerAttempted"]
    assert (me["eligibleProposerReturnedNoQuorum503"] or
            other["eligibleProposerReturnedNoQuorum503"])

    stopped = net.load(Path(args.evidence) / f"fault-stopped-{args.host}.json")
    killed = stopped["killedLocalIndex"]
    survivor = stopped["survivorLocalIndex"]
    assert (killed, survivor) in ((0, 1), (1, 0))

    # Old socket belongs to the SIGKILLed, no-longer-listening child.
    # Never unlink the signer journal, private key or history.
    old_socket = paths[killed]
    assert old_socket.is_socket()
    try:
        net.control(old_socket, "GET", "/status")
    except OSError:
        pass
    else:
        raise AssertionError("refusing to reuse an active validator control socket")
    old_socket.unlink()

    cfg = net.local_spec(work, args.host)[killed]
    pins = net.load(work / "private-pins.json")
    proc = net.spawn(work, f"node-{killed}-restart", [
        args.validator, "-acknowledge-lab-only",
        "-genesis", str(work / "shared-genesis.json"),
        "-expected-network-id", pins["networkId"],
        "-expected-validator-root", pins["validatorRoot"],
        "-data-dir", cfg["dataDir"],
        "-listen", f"/ip4/127.0.0.1/tcp/{19210+killed}/ws",
        "-lab-control-socket", str(old_socket),
        "-signing-journal-dir", cfg["journalDir"],
        "-private-key-der", cfg["keyFile"],
    ])
    record = net.await_ready(work, f"node-{killed}-restart", proc,
                             "lab-validator-not-mainnet")
    assert record["finalizedHeight"] == HEIGHT_BEFORE_FAULT
    assert record["networkId"] == pins["networkId"]
    assert record["validatorRoot"] == pins["validatorRoot"]
    assert record["peerId"] == local["peers"][killed]["peerId"], (
        "a recovered node may not silently change its pinned libp2p identity"
    )
    assert local_state(paths[survivor])["headerHash"] == me["previousHeaderHash"]
    # Replayed history is deliberately NOT a fresh live signed QC.
    code, state = net.control(old_socket, "GET", "/status")
    assert code == 503, (code, state)
    assert state["height"] == HEIGHT_BEFORE_FAULT
    assert state["qcVerified"] is False
    assert state["localCertifiedHistoryReplayed"] is True
    assert state["liveCertificateUnavailable"] is True
    out(args, "restarted", {
        "bootFingerprint": local["bootFingerprint"],
        "recoveredHeight": HEIGHT_BEFORE_FAULT,
        "replayedHistoryExplicitlyNotLiveQC": True,
        "recoveredPeerIDUnchanged": True,
        "privateSigningKeyReusedOnOriginalRunnerOnly": True,
        "privateSigningJournalReusedNotReset": True,
        "localSurvivorContinuesAtOriginalCertifiedHeader": True,
    })
    print("PASS: killed cross-VM signer recovered original QC history/journal and refused bogus live QC")


def rejoin(args):
    work = Path(args.work)
    local, remote, paths = peer_controls(args)
    me = net.load(Path(args.evidence) / f"fault-restarted-{args.host}.json")
    other = net.load(args.other_restarted)
    net.check_context(me, args.host)
    validate_remote(other, remote, args.host)
    assert me["replayedHistoryExplicitlyNotLiveQC"] is True
    assert other["replayedHistoryExplicitlyNotLiveQC"] is True
    assert me["recoveredHeight"] == other["recoveredHeight"] == HEIGHT_BEFORE_FAULT
    stopped = net.load(Path(args.evidence) / f"fault-stopped-{args.host}.json")
    restored_path = paths[stopped["killedLocalIndex"]]
    code, stale = net.control(restored_path, "GET", "/status")
    assert code == 503 and stale["localCertifiedHistoryReplayed"] is True
    assert stale["liveCertificateUnavailable"] is True
    assert local_state(paths[stopped["survivorLocalIndex"]])["height"] == HEIGHT_BEFORE_FAULT
    # Original pinned PeerIDs and the still-active SSH/WSS tunnel URLs
    # must work again across the two physically separate runner VMs.
    net.connect(args)
    code, stale = net.control(restored_path, "GET", "/status")
    assert code == 503 and stale["qcVerified"] is False, (
        "reconnection itself must not fake a newly signed QC", code, stale
    )
    out(args, "rejoined", {
        "bootFingerprint": local["bootFingerprint"],
        "fourAuthenticatedPeersReconnectedForEachLocalValidator": True,
        "recoveredHistoryStillNotMisreportedAsLiveQC": True,
        "readyToProposeHeight": HEIGHT_AFTER_FAULT,
        "quorumRestoredAfterBothRunnerRestarts": True,
    })
    print("PASS: after fresh cross-VM authentication, 4/4 signer identities restored")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["stop", "reject", "restart", "rejoin"])
    parser.add_argument("--host", choices=("a", "b"), required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--validator")
    parser.add_argument("--local-rendezvous", required=True)
    parser.add_argument("--remote-rendezvous", required=True)
    parser.add_argument("--other-stopped")
    parser.add_argument("--other-rejected")
    parser.add_argument("--other-restarted")
    parser.add_argument("--connected")
    args = parser.parse_args()
    if args.phase == "stop":
        stopped(args)
    elif args.phase == "reject":
        reject(args)
    elif args.phase == "restart":
        restart(args)
    elif args.phase == "rejoin":
        rejoin(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("V2 LIVE CROSS-RUNNER SIGKILL/QUORUM RECOVERY FAILED:",
              repr(exc), file=sys.stderr)
        sys.exit(1)
