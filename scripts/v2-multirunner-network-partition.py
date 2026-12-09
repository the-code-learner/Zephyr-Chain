#!/usr/bin/env python3
"""V2 live two-runner NETWORK-path partition/heal acceptance gate (lab only).

Keep all four protected V2 P-256 signer PROCESSES and both GitHub runner
VMs live. SIGKILL only the verified per-port anonymous SSH reverse-tunnel
processes that carry authenticated libp2p WSS streams across the VM
boundary. A scheduled proposer must refuse 2/4 below quorum. Relaunch
fresh host-key-pinned relay tunnels, exchange new public endpoints and
reauthenticate the SAME 5 libp2p PeerIDs to certify height five.

This is NOT native QUIC, physical host/provider outage, independent
operator custody, malicious multi-homed WAN proof or mainnet GO.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sys
import time

def import_script(filename, name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

net = import_script("v2-multirunner-network.py", "v2_multirunner_network_partition")
group = import_script("v2-multirunner-group-outage.py", "v2_multirunner_group_partition")
BASE_HEIGHT = 4
TARGET_HEIGHT = 5


def ready(args):
    local = net.load(args.local_rendezvous)
    remote = net.load(args.remote_rendezvous)
    net.validate_rendezvous(args, local, remote)
    return local, remote


def base(args):
    state = net.load(Path(args.evidence) / f"height-{BASE_HEIGHT}-{args.host}.json")
    net.check_context(state, args.host)
    assert state["height"] == BASE_HEIGHT
    assert state["twoLocalValidatorsQCVerified"] is True
    assert re.fullmatch(r"[a-f0-9]{64}", state["headerHash"])
    return state


def control_paths(args):
    configs = net.local_spec(Path(args.work), args.host)
    assert len(configs) == 2
    return [Path(p["dataDir"]) / "lab-control.sock" for p in configs]


def check_live_signers(args):
    work = Path(args.work)
    cfgs = net.local_spec(work, args.host)
    local, _ = ready(args)
    check = base(args)
    result = []
    for i, cfg in enumerate(cfgs):
        pid = group.live_validator_pid(work, args.host, cfg, args.validator)
        stat = Path(f"/proc/{pid}/stat").read_text()
        # Linux procfs stat field 22 (starttime) is index 19 after the
        # executable parenthesized comm (fields 1 and 2) is stripped.
        start_ticks = stat.rsplit(") ", 1)[1].split()[19]
        assert start_ticks.isdecimal()
        code, state = net.control(control_paths(args)[i], "GET", "/status")
        assert code == 200 and state.get("height") == BASE_HEIGHT, (code, state)
        assert state.get("qcVerified") is True
        assert state.get("voteCount", 0) >= 3
        assert state["headerHash"] == check["headerHash"]
        anonymous_anchor = hashlib.sha256(
            (local["bootFingerprint"] + "\0" + str(pid) + "\0" +
             start_ticks + "\0" + local["peers"][i]["peerId"]).encode()
        ).hexdigest()
        result.append(anonymous_anchor)
    assert len(set(result)) == 2
    if args.host == "b":
        code, state = net.control(work / "observer" / "lab-observer-status.sock",
                                  "GET", "/status")
        assert code == 200 and state.get("height") == BASE_HEIGHT
        assert state["headerHash"] == check["headerHash"]
        assert state["qcVerified"] is True
        assert state["isValidator"] is False
    return result


def tunnel_pids(args):
    # NEVER issue process signals unless /proc exactly matches an
    # SSH executable in this run's owner-created PIDs AND precise
    # remote port, server, pinned host-key path and strict option.
    ssh_exe = shutil.which("ssh")
    assert ssh_exe and Path(ssh_exe).is_file()
    work = Path(args.work)
    expect = 2 if args.host == "a" else 3
    target = {}
    for pid in group.read_pids(work):
        try:
            if not os.path.samefile(f"/proc/{pid}/exe", ssh_exe):
                continue
            raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
        cmd = raw.split(b"\0")
        for idx in range(expect):
            forward = f"80:127.0.0.1:{19210+idx}".encode()
            if (
                b"-R" in cmd and forward in cmd
                and b"proxy.tunnl.gg" in cmd
                and b"output=json" in cmd
                and b"StrictHostKeyChecking=yes" in cmd
                and f"UserKnownHostsFile={args.ssh_known_hosts}".encode() in cmd
            ):
                target.setdefault(idx, []).append(pid)
    assert set(target) == set(range(expect)), (
        "missing live strict-host-pinned SSH tunnel on one or more local listeners",
        sorted(target),
    )
    assert all(len(pids) == 1 for pids in target.values()), (
        "ambiguous duplicate SSH relay processes; refuse to signal",
        target,
    )
    return {i: pids[0] for i, pids in target.items()}


def emit(args, phase, **fields):
    local, remote = ready(args)
    obj = {
        **net.context(args.host),
        "bootFingerprint": local["bootFingerprint"],
        "previousHeight": BASE_HEIGHT,
        "previousHeaderHash": base(args)["headerHash"],
        "scope": "live WSS reverse-tunnel data path cut; both runner VMs and signers stay alive",
        **fields,
    }
    net.dump(Path(args.evidence) / f"partition-{phase}-{args.host}.json", obj)
    print(f"PASS: runner {args.host} WAN relay partition phase {phase}", flush=True)


def validate_remote(args, path, other_host, remote):
    result = net.load(path)
    net.check_context(result, other_host)
    assert result["bootFingerprint"] == remote["bootFingerprint"]
    assert result["previousHeight"] == BASE_HEIGHT
    assert result["previousHeaderHash"] == base(args)["headerHash"]
    assert result["scope"] == (
        "live WSS reverse-tunnel data path cut; both runner VMs and signers stay alive"
    )
    return result


def local_phase(args, phase):
    obj = net.load(Path(args.evidence) / f"partition-{phase}-{args.host}.json")
    local, _ = ready(args)
    net.check_context(obj, args.host)
    assert obj["bootFingerprint"] == local["bootFingerprint"]
    assert obj["previousHeaderHash"] == base(args)["headerHash"]
    return obj


def compare_anchors(me, other):
    assert isinstance(me, list) and isinstance(other, list)
    assert len(me) == len(other) == 2
    assert all(re.fullmatch(r"[a-f0-9]{64}", x) for x in me + other)
    assert len(set(me)) == len(set(other)) == 2
    assert set(me).isdisjoint(set(other))


def prepare(args):
    check_live_signers(args)
    local, _ = ready(args)
    chosen = []
    for i, path in enumerate(control_paths(args)):
        code, state = net.control(path, "GET", "/scheduled-proposer")
        assert code == 200 and state.get("height") == TARGET_HEIGHT, (code, state)
        if state.get("scheduled") is True:
            chosen.append(i)
    assert len(chosen) <= 1
    pids = tunnel_pids(args)
    emit(args, "prepared",
         validatorProcessAnchors=check_live_signers(args),
         activeRelayTunnelCount=len(pids),
         scheduledProposerOnRunner=bool(chosen),
         readyToRejectHeight=TARGET_HEIGHT,
         allValidatorProcessesRemainUp=True,
         publicPinnedPeerIDs=[p["peerId"] for p in local["peers"]])


def cut(args):
    local, remote = ready(args)
    me = local_phase(args, "prepared")
    other_host = "b" if args.host == "a" else "a"
    other = validate_remote(args, args.other_prepared, other_host, remote)
    compare_anchors(me["validatorProcessAnchors"],
                    other["validatorProcessAnchors"])
    assert me["scheduledProposerOnRunner"] != other["scheduledProposerOnRunner"]
    assert me["readyToRejectHeight"] == other["readyToRejectHeight"] == TARGET_HEIGHT
    assert me["activeRelayTunnelCount"] == len(local["peers"])
    assert other["activeRelayTunnelCount"] == len(remote["peers"])
    current = tunnel_pids(args)
    assert len(current) == len(local["peers"])
    assert check_live_signers(args) == me["validatorProcessAnchors"]
    # This cuts the ACTUAL existing WAN application data path instead
    # of stopping validators or only manipulating claimed evidence.
    for pid in current.values():
        os.kill(pid, signal.SIGKILL)
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        try:
            remaining = tunnel_pids(args)
        except AssertionError:
            remaining = {}
        if not remaining:
            break
        time.sleep(0.2)
    else:
        raise AssertionError("an outbound SSH relay remains live after SIGKILL")
    # Give broken SSH/TLS streams a bounded opportunity to close before
    # proposing a real invalid 2/4 QC on both isolated runner groups.
    time.sleep(2)
    assert check_live_signers(args) == me["validatorProcessAnchors"]
    emit(args, "cut",
         validatorProcessAnchors=me["validatorProcessAnchors"],
         killedRelayTunnelCount=len(current),
         remainingRelayTunnelCount=0,
         bothLocalValidatorProcessesStillAlive=True,
         oldPeerIdentityPinsUnchanged=True,
         newHeightNotProposedBeforeBothCutBarrier=True)


def deny(args):
    local, remote = ready(args)
    me = local_phase(args, "cut")
    other_host = "b" if args.host == "a" else "a"
    other = validate_remote(args, args.other_cut, other_host, remote)
    compare_anchors(me["validatorProcessAnchors"],
                    other["validatorProcessAnchors"])
    assert me["remainingRelayTunnelCount"] == other["remainingRelayTunnelCount"] == 0
    assert me["killedRelayTunnelCount"] + other["killedRelayTunnelCount"] == 5
    assert check_live_signers(args) == me["validatorProcessAnchors"]
    # tunnel_pids refuses when no tunnel can be found. This ensures we
    # have not restored the data path prior to the minority test.
    try:
        active = tunnel_pids(args)
    except AssertionError:
        active = {}
    assert not active, "a cross-runner SSH data path is still reachable"
    scheduled = []
    for i, path in enumerate(control_paths(args)):
        code, resp = net.control(path, "GET", "/scheduled-proposer")
        assert code == 200 and resp.get("height") == TARGET_HEIGHT, (code, resp)
        if resp.get("scheduled") is True:
            scheduled.append(i)
    assert len(scheduled) == (1 if me["host"] == args.host and
                             local_phase(args, "prepared")["scheduledProposerOnRunner"]
                             else 0)
    attempted = bool(scheduled)
    if attempted:
        code, resp = net.control(control_paths(args)[scheduled[0]], "POST", "/propose")
        assert code == 503 and "insufficient signed QC quorum" in resp.get("error", ""), (
            "live network partition must REFUSE the signed height-five QC",
            code, resp,
        )
        print("PASS: actual scheduled proposer rejected QC height 5 after WSS transport cut")
    assert check_live_signers(args) == me["validatorProcessAnchors"]
    emit(args, "denied",
         validatorProcessAnchors=me["validatorProcessAnchors"],
         allFourSignerProcessesStayAliveAcrossBothVMs=True,
         certifiedHeightRemains=BASE_HEIGHT,
         quorumRequired=3,
         isolatedGroupSignerCount=2,
         localScheduledProposerAttempted=attempted,
         localProposerReturnedNoQuorum503=attempted,
         noHeightFiveSignedQCWhilePartitioned=True)


def heal(args):
    local, remote = ready(args)
    me = local_phase(args, "denied")
    other_host = "b" if args.host == "a" else "a"
    other = validate_remote(args, args.other_denied, other_host, remote)
    assert me["noHeightFiveSignedQCWhilePartitioned"] is True
    assert other["noHeightFiveSignedQCWhilePartitioned"] is True
    assert me["localScheduledProposerAttempted"] != other["localScheduledProposerAttempted"]
    assert me["localProposerReturnedNoQuorum503"] != other["localProposerReturnedNoQuorum503"]
    compare_anchors(me["validatorProcessAnchors"],
                    other["validatorProcessAnchors"])
    assert check_live_signers(args) == me["validatorProcessAnchors"]
    assert not tunnel_pids_available(args)
    pin = Path(args.ssh_known_hosts)
    assert pin.is_file() and pin.stat().st_size > 0
    # Restart ONLY anonymous, strictly pinned SSH reverse tunnel
    # processes; NEVER recreate consensus signer processes/keys/journals.
    work = Path(args.work)
    peers = json.loads(json.dumps(local))
    processes = []
    for i, p in enumerate(peers["peers"]):
        proc = net.spawn(work, f"partition-heal-tunnel-{i}", [
            "ssh", "-n", "-T",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={pin}",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=20",
            "-o", "ServerAliveCountMax=3",
            "-R", f"80:127.0.0.1:{19210+i}",
            "proxy.tunnl.gg", "output=json",
        ])
        processes.append(proc)
    for i, proc in enumerate(processes):
        host = net.await_tunnel(work, f"partition-heal-tunnel-{i}", proc)
        fresh = f"/dns4/{host}/tcp/443/wss/p2p/{peers['peers'][i]['peerId']}"
        assert fresh != local["peers"][i]["wsAddress"], (
            "transport outage must use newly registered relay endpoint",
            i,
        )
        peers["peers"][i]["wsAddress"] = fresh
    assert len(tunnel_pids(args)) == len(peers["peers"])
    assert check_live_signers(args) == me["validatorProcessAnchors"]
    net.dump(args.healed_rendezvous, peers)
    net.dump(Path(args.evidence) / f"rendezvous-healed-{args.host}.json", peers)
    emit(args, "healed",
         validatorProcessAnchors=me["validatorProcessAnchors"],
         replacementRelayTunnelCount=len(peers["peers"]),
         oldWSRelayEndpointsAllChanged=True,
         allSignerProcessesUnchanged=True,
         allOriginalPeerIDsUnchanged=True,
         certifiedHeightRemains=BASE_HEIGHT)


def tunnel_pids_available(args):
    try:
        return bool(tunnel_pids(args))
    except AssertionError:
        return False


def rejoin(args):
    local, remote = ready(args)
    me = local_phase(args, "healed")
    other_host = "b" if args.host == "a" else "a"
    other = validate_remote(args, args.other_healed, other_host, remote)
    compare_anchors(me["validatorProcessAnchors"],
                    other["validatorProcessAnchors"])
    assert me["allSignerProcessesUnchanged"] is True
    assert other["allSignerProcessesUnchanged"] is True
    assert me["allOriginalPeerIDsUnchanged"] is True
    assert other["allOriginalPeerIDsUnchanged"] is True
    assert check_live_signers(args) == me["validatorProcessAnchors"]
    before = net.load(args.local_rendezvous)
    after = net.load(args.healed_rendezvous)
    remote_new = net.load(args.other_healed_rendezvous)
    net.validate_rendezvous(args, after, remote_new)
    assert [p["peerId"] for p in before["peers"]] == [
        p["peerId"] for p in after["peers"]
    ]
    assert [p["peerId"] for p in remote["peers"]] == [
        p["peerId"] for p in remote_new["peers"]
    ]
    assert all(old["wsAddress"] != new["wsAddress"]
               for old, new in zip(before["peers"], after["peers"]))
    assert all(old["wsAddress"] != new["wsAddress"]
               for old, new in zip(remote["peers"], remote_new["peers"]))
    # Connect actively to the freshly issued host-key-pinned SSH/WSS
    # endpoints while maintaining original libp2p identity pins.
    args.local_rendezvous = args.healed_rendezvous
    args.remote_rendezvous = args.other_healed_rendezvous
    net.connect(args)
    assert check_live_signers(args) == me["validatorProcessAnchors"]
    emit(args, "rejoined",
         validatorProcessAnchors=me["validatorProcessAnchors"],
         newRelayEndpointsAuthenticated=True,
         originalSignerProcessesKeptAlive=True,
         originalPrivateKeysAndJournalsNeverRestarted=True,
         originalLibp2pPeerIDsPreserved=True,
         nextCertifiedHeight=TARGET_HEIGHT)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=[
        "prepare", "cut", "deny", "heal", "rejoin",
    ])
    parser.add_argument("--host", choices=("a", "b"), required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--validator", required=True)
    parser.add_argument("--ssh-known-hosts", required=True)
    parser.add_argument("--local-rendezvous", required=True)
    parser.add_argument("--remote-rendezvous", required=True)
    parser.add_argument("--other-prepared")
    parser.add_argument("--other-cut")
    parser.add_argument("--other-denied")
    parser.add_argument("--other-healed")
    parser.add_argument("--healed-rendezvous")
    parser.add_argument("--other-healed-rendezvous")
    parser.add_argument("--connected")
    args = parser.parse_args()
    if args.phase == "prepare":
        prepare(args)
    elif args.phase == "cut":
        cut(args)
    elif args.phase == "deny":
        deny(args)
    elif args.phase == "heal":
        heal(args)
    elif args.phase == "rejoin":
        rejoin(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("P0 TWO-RUNNER LIVE WSS NETWORK-PARTITION LAB FAILED:",
              repr(exc), file=sys.stderr)
        sys.exit(1)
