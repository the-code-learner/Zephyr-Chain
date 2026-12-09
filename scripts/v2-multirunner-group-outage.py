#!/usr/bin/env python3
"""P0 V2 lab: stop ALL signer processes on one of two live GitHub runner VMs.

This is a full *validator-group* outage on a VM, not a shutdown of the
actual hypervisor/cloud-provider host. The other runner stays connected
to a non-voting observer and must REFUSE the fourth signed block with
only 2/4 signers. Signer DER keys, journals, PIDs and Unix sockets NEVER
leave their owner runner. The third runner independently verifies the
public QC+failure proof artifacts. No mainnet authority is claimed.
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

PREVIOUS_HEIGHT = 3
NEW_HEIGHT = 4


def checkpoint(args):
    record = net.load(
        Path(args.evidence) / f"height-{PREVIOUS_HEIGHT}-{args.host}.json"
    )
    net.check_context(record, args.host)
    assert record["height"] == PREVIOUS_HEIGHT
    assert record["twoLocalValidatorsQCVerified"] is True
    assert re.fullmatch(r"[a-f0-9]{64}", record["headerHash"])
    return record


def control_paths(work, host):
    configs = net.local_spec(work, host)
    assert len(configs) == 2
    return [Path(cfg["dataDir"]) / "lab-control.sock" for cfg in configs]


def current(path):
    code, value = net.control(path, "GET", "/status")
    assert code == 200 and value.get("height") == PREVIOUS_HEIGHT, (code, value)
    assert value.get("qcVerified") is True
    assert value.get("voteCount", 0) >= 3
    assert re.fullmatch(r"[a-f0-9]{64}", value["headerHash"])
    return value


def paused_socket(path):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        try:
            net.control(path, "GET", "/status")
        except OSError:
            assert path.is_socket(), f"expected dead socket inode {path.name}"
            return
        time.sleep(0.1)
    raise AssertionError("SIGKILL validator still serves protected local control socket")


def read_pids(work):
    path = work / "pids.txt"
    assert path.is_file()
    return [int(x) for x in path.read_text().splitlines() if x.isdecimal()]


def live_validator_pid(work, host, cfg, binary):
    found = []
    for pid in read_pids(work):
        try:
            if not os.path.samefile(f"/proc/{pid}/exe", binary):
                continue
            cmd = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
        def flag_value(flag):
            needle = flag.encode()
            return cmd[cmd.index(needle) + 1] if needle in cmd[:-1] else None
        if (
            flag_value("-data-dir") == os.fsencode(cfg["dataDir"])
            and flag_value("-private-key-der") == os.fsencode(cfg["keyFile"])
            and flag_value("-signing-journal-dir") == os.fsencode(cfg["journalDir"])
            and b"-acknowledge-lab-only" in cmd
        ):
            found.append(pid)
    assert len(found) == 1, (
        "validator group fault refuses ambiguous/unidentified signer PID",
        host, cfg["index"], len(found),
    )
    return found[0]


def verify_public(args, obj, host, expected_boot):
    net.check_context(obj, host)
    assert obj["bootFingerprint"] == expected_boot
    assert obj["previousHeight"] == PREVIOUS_HEIGHT
    assert obj["previousHeaderHash"] == checkpoint(args)["headerHash"]


def load_remote(args, attr, remote, host):
    obj = net.load(getattr(args, attr))
    verify_public(args, obj, host, remote["bootFingerprint"])
    return obj


def emit(args, phase, **data):
    local = net.load(args.local_rendezvous)
    result = {
        **net.context(args.host),
        "bootFingerprint": local["bootFingerprint"],
        "previousHeight": PREVIOUS_HEIGHT,
        "previousHeaderHash": checkpoint(args)["headerHash"],
        "scope": "all validator processes on one GitHub VM, not physical host outage",
        **data,
    }
    net.dump(Path(args.evidence) / f"group-{phase}-{args.host}.json", result)
    print(f"PASS: runner {args.host} V2 full-validator-group fault phase {phase}")


def prepare(args):
    work = Path(args.work)
    _, remote, paths = get_rendezvous(args)
    chk = checkpoint(args)
    choices = []
    for i, path in enumerate(paths):
        assert current(path)["headerHash"] == chk["headerHash"]
        code, result = net.control(path, "GET", "/scheduled-proposer")
        assert code == 200 and result.get("height") == NEW_HEIGHT, (code, result)
        if result.get("scheduled") is True:
            choices.append(i)
    assert len(choices) <= 1
    if args.host == "b":
        code, obs = net.control(work / "observer" / "lab-observer-status.sock",
                                "GET", "/status")
        assert code == 200 and obs["height"] == PREVIOUS_HEIGHT
        assert obs.get("qcVerified") is True
        assert obs["headerHash"] == chk["headerHash"]
    emit(args, "prepared",
         scheduledProposerOnRunner=bool(choices),
         scheduledProposerLocalIndex=choices[0] if choices else None,
         validatorGroupOnline=2,
         observerOnRunnerBAlive=args.host == "b")


def get_rendezvous(args):
    work = Path(args.work)
    local = net.load(args.local_rendezvous)
    remote = net.load(args.remote_rendezvous)
    net.validate_rendezvous(args, local, remote)
    return local, remote, control_paths(work, args.host)


def isolate(args):
    local, remote, paths = get_rendezvous(args)
    me = net.load(Path(args.evidence) / f"group-prepared-{args.host}.json")
    other = load_remote(args, "other_prepared", remote,
                        "b" if args.host == "a" else "a")
    net.check_context(me, args.host)
    assert me["bootFingerprint"] == local["bootFingerprint"]
    assert me["scheduledProposerOnRunner"] != other["scheduledProposerOnRunner"]
    assert me["validatorGroupOnline"] == other["validatorGroupOnline"] == 2
    offline = not me["scheduledProposerOnRunner"]

    if offline:
        configs = net.local_spec(Path(args.work), args.host)
        kill_pids = [
            live_validator_pid(Path(args.work), args.host, cfg, args.validator)
            for cfg in configs
        ]
        assert len(set(kill_pids)) == 2
        for pid in kill_pids:
            os.kill(pid, signal.SIGKILL)
        for path in paths:
            paused_socket(path)
        # SSH reverse-tunnels and remote nonvoting observer stay ACTIVE,
        # but their listener backends cannot sign after group SIGKILL.
        print("PASS: entire live validator group (two protected signers) SIGKILLed on one VM")
    else:
        assert all(current(p)["headerHash"] == me["previousHeaderHash"] for p in paths)

    if args.host == "b":
        code, obs = net.control(Path(args.work) / "observer" /
                                "lab-observer-status.sock", "GET", "/status")
        assert code == 200 and obs["height"] == PREVIOUS_HEIGHT
        assert obs["headerHash"] == me["previousHeaderHash"]
        assert obs.get("isValidator") is False
    emit(args, "isolated",
         thisRunnerLostAllValidators=offline,
         survivorProposerRunner=not offline,
         liveValidatorCountOnThisRunner=0 if offline else 2,
         stoppedValidatorControlEndpointsUnreachable=offline,
         existingCertifiedTipPreserved=True,
         observerUnkeyedAndStillUp=args.host == "b")


def refuse(args):
    local, remote, paths = get_rendezvous(args)
    me = net.load(Path(args.evidence) / f"group-isolated-{args.host}.json")
    other = load_remote(args, "other_isolated", remote,
                        "b" if args.host == "a" else "a")
    net.check_context(me, args.host)
    assert me["thisRunnerLostAllValidators"] != other["thisRunnerLostAllValidators"]
    assert me["liveValidatorCountOnThisRunner"] + other["liveValidatorCountOnThisRunner"] == 2
    assert other["existingCertifiedTipPreserved"] is True
    assert me["existingCertifiedTipPreserved"] is True
    if me["thisRunnerLostAllValidators"]:
        for path in paths:
            paused_socket(path)
    else:
        for path in paths:
            assert current(path)["headerHash"] == me["previousHeaderHash"]
        local_proposers = []
        for i, path in enumerate(paths):
            code, result = net.control(path, "GET", "/scheduled-proposer")
            assert code == 200 and result.get("height") == NEW_HEIGHT
            if result.get("scheduled") is True:
                local_proposers.append(i)
        assert len(local_proposers) == 1
        code, result = net.control(paths[local_proposers[0]], "POST", "/propose")
        assert code == 503 and "insufficient signed QC quorum" in result.get("error", ""), (
            "full remote VM signer-group loss MUST block QC with just 2/4",
            code, result,
        )
        for path in paths:
            assert current(path)["headerHash"] == me["previousHeaderHash"]
        print("PASS: real surviving proposer rejected height FOUR with 2/4 signed voting power")
    if args.host == "b":
        code, obs = net.control(Path(args.work) / "observer" /
                                "lab-observer-status.sock", "GET", "/status")
        assert code == 200 and obs["height"] == PREVIOUS_HEIGHT
        assert obs["headerHash"] == me["previousHeaderHash"]
    emit(args, "refused",
         signerCountAcrossBothVMs=2,
         quorumRequired=3,
         noFourthCertifiedBlockDuringFullGroupOutage=True,
         eligibleProposerAttempted=not me["thisRunnerLostAllValidators"],
         eligibleProposerReturnedNoQuorum503=not me["thisRunnerLostAllValidators"])


def restore(args):
    local, remote, paths = get_rendezvous(args)
    me = net.load(Path(args.evidence) / f"group-refused-{args.host}.json")
    other = load_remote(args, "other_refused", remote,
                        "b" if args.host == "a" else "a")
    net.check_context(me, args.host)
    assert other["signerCountAcrossBothVMs"] == me["signerCountAcrossBothVMs"] == 2
    assert other["noFourthCertifiedBlockDuringFullGroupOutage"] is True
    assert me["noFourthCertifiedBlockDuringFullGroupOutage"] is True
    assert other["eligibleProposerAttempted"] != me["eligibleProposerAttempted"]
    assert other["eligibleProposerReturnedNoQuorum503"] != me["eligibleProposerReturnedNoQuorum503"]
    stopped_group = not me["eligibleProposerAttempted"]
    recovered = []
    if stopped_group:
        cfgs = net.local_spec(Path(args.work), args.host)
        for i, path in enumerate(paths):
            paused_socket(path)
            # Original process is dead; never alter durable journal.
            path.unlink()
            cfg = cfgs[i]
            pins = net.load(Path(args.work) / "private-pins.json")
            proc = net.spawn(Path(args.work), f"group-node-{i}-recovered", [
                args.validator, "-acknowledge-lab-only",
                "-genesis", str(Path(args.work) / "shared-genesis.json"),
                "-expected-network-id", pins["networkId"],
                "-expected-validator-root", pins["validatorRoot"],
                "-data-dir", cfg["dataDir"],
                "-listen", f"/ip4/127.0.0.1/tcp/{19210 + i}/ws",
                "-lab-control-socket", str(path),
                "-signing-journal-dir", cfg["journalDir"],
                "-private-key-der", cfg["keyFile"],
            ])
            info = net.await_ready(Path(args.work), f"group-node-{i}-recovered",
                                   proc, "lab-validator-not-mainnet")
            assert info["finalizedHeight"] == PREVIOUS_HEIGHT
            assert info["networkId"] == pins["networkId"]
            assert info["validatorRoot"] == pins["validatorRoot"]
            assert info["peerId"] == local["peers"][i]["peerId"]
            code, state = net.control(path, "GET", "/status")
            assert code == 503 and state.get("height") == PREVIOUS_HEIGHT, (
                code, state
            )
            assert state.get("qcVerified") is False
            assert state.get("localCertifiedHistoryReplayed") is True
            assert state.get("liveCertificateUnavailable") is True
            recovered.append(i)
        assert recovered == [0, 1]
    else:
        assert all(current(p)["headerHash"] == me["previousHeaderHash"] for p in paths)
    emit(args, "restored",
         wholeValidatorGroupOriginallyOffline=stopped_group,
         recoveredValidatorCount=len(recovered),
         originalTwoPeerIDsPreserved=True,
         originalTwoPrivateSigningJournalsReused=True,
         recoveredQCAtPreviousHeightNotFalselyLive=True)


def rejoin(args):
    local, remote, paths = get_rendezvous(args)
    me = net.load(Path(args.evidence) / f"group-restored-{args.host}.json")
    other = load_remote(args, "other_restored", remote,
                        "b" if args.host == "a" else "a")
    net.check_context(me, args.host)
    assert sorted([me["recoveredValidatorCount"],
                   other["recoveredValidatorCount"]]) == [0, 2]
    assert me["originalTwoPeerIDsPreserved"] is True
    assert other["originalTwoPeerIDsPreserved"] is True
    assert me["originalTwoPrivateSigningJournalsReused"] is True
    assert other["originalTwoPrivateSigningJournalsReused"] is True
    if me["wholeValidatorGroupOriginallyOffline"]:
        for path in paths:
            code, state = net.control(path, "GET", "/status")
            assert code == 503 and state["localCertifiedHistoryReplayed"] is True
    else:
        assert all(current(p)["headerHash"] == me["previousHeaderHash"] for p in paths)
    # No new keys or rendezvous: identical transport identities must
    # reconnect over the same surviving pinned WSS tunnels.
    net.connect(args)
    if me["wholeValidatorGroupOriginallyOffline"]:
        for path in paths:
            code, state = net.control(path, "GET", "/status")
            assert code == 503 and state.get("qcVerified") is False
    emit(args, "rejoined",
         bothRunnerVMsRestoredToFourValidatorIdentities=True,
         allOriginalFourPinnedPeersAuthenticated=True,
         recoveredHistoryNotFakedAsLiveQC=True,
         nextCertifiedHeight=NEW_HEIGHT)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=[
        "prepare", "isolate", "refuse", "restore", "rejoin",
    ])
    parser.add_argument("--host", choices=("a", "b"), required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--validator")
    parser.add_argument("--local-rendezvous", required=True)
    parser.add_argument("--remote-rendezvous", required=True)
    parser.add_argument("--other-prepared")
    parser.add_argument("--other-isolated")
    parser.add_argument("--other-refused")
    parser.add_argument("--other-restored")
    parser.add_argument("--connected")
    args = parser.parse_args()
    if args.phase == "prepare":
        prepare(args)
    elif args.phase == "isolate":
        isolate(args)
    elif args.phase == "refuse":
        refuse(args)
    elif args.phase == "restore":
        restore(args)
    elif args.phase == "rejoin":
        rejoin(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("P0 TWO-RUNNER FULL VM VALIDATOR GROUP OUTAGE LAB FAILED:",
              repr(exc), file=sys.stderr)
        sys.exit(1)
