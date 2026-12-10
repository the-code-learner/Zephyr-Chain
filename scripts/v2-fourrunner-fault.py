#!/usr/bin/env python3
"""Real P0 4-VM V2 proposer-preserving TWO-host SIGKILL and journal recovery.

Strictly devnet-only, four GitHub-hosted CI VMs (ONE operator/provider).
No signer keys, private files, PID values or journals enter public artifacts.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import signal
import sys
import time

# The reviewed four-VM network driver is a hyphenated executable module.
# Import it by the exact sibling filename, not by a Python package name.
_spec = importlib.util.spec_from_file_location(
    "zephyr_v2_four_vm_network", Path(__file__).resolve().parent / "v2-fourrunner-network.py")
if _spec is None or _spec.loader is None:
    raise RuntimeError("approved four-VM V2 network driver unavailable")
net = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(net)


HEIGHT_BEFORE = 2
HEIGHT_AFTER = 3
HOSTS = tuple("abcd")


def context(args):
    own, all_hosts, peers = net.rendezvous(args)
    old = net.base.load(Path(args.evidence) / f"height-2-{args.host}.json")
    net.check_record(old, args.host, net.MODE)
    assert old["height"] == HEIGHT_BEFORE
    assert old["oneLocalSignerQCVerified"] is True
    assert old["quorumAtLeast"] == 3
    assert old["bootFingerprint"] == own["bootFingerprint"]
    return own, all_hosts, peers, old["headerHash"]


def socket(args):
    return Path(net.private_signer(Path(args.work))["dataDir"]) / "lab-control.sock"


def live_tip(args, header):
    code, state = net.base.control(socket(args), "GET", "/status")
    assert code == 200 and state.get("height") == HEIGHT_BEFORE, (code, state)
    assert state.get("headerHash") == header
    assert state.get("qcVerified") is True
    assert state.get("voteCount", 0) >= 3
    return state


def unresponsive(path):
    assert path.is_socket(), "SIGKILLed validator's old Unix socket must still exist"
    until = time.monotonic() + 8
    while time.monotonic() < until:
        try:
            net.base.control(path, "GET", "/status")
        except OSError:
            return
        time.sleep(0.1)
    raise AssertionError("SIGKILLed V2 process still accepts local socket requests")


def own_pid(args):
    work = Path(args.work)
    cfg = net.private_signer(work)
    expected_binary = os.path.realpath(args.validator)
    matches = []
    for value in (work / "pids.txt").read_text().splitlines():
        if not value.isdecimal():
            continue
        pid = int(value)
        try:
            if os.path.realpath(f"/proc/{pid}/exe") != expected_binary:
                continue
            cmd = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue

        def flag_value(flag):
            needle = flag.encode()
            return cmd[cmd.index(needle) + 1] if needle in cmd[:-1] else None

        if (b"-acknowledge-lab-only" in cmd
                and flag_value("-data-dir") == os.fsencode(cfg["dataDir"])
                and flag_value("-signing-journal-dir") == os.fsencode(cfg["journalDir"])
                and flag_value("-private-key-der") == os.fsencode(cfg["keyFile"])):
            matches.append(pid)
    assert len(matches) == 1, (
        "refuse to signal ambiguous/missing signer PID or another process", len(matches))
    return matches[0]


def record(args, phase, **fields):
    own, _all_hosts, _peers, previous = context(args)
    if phase != "prepared":
        prepared = net.base.load(Path(args.evidence) / f"fault-prepared-{args.host}.json")
        net.check_record(prepared, args.host, net.MODE)
        assert prepared["previousHeaderHash"] == previous
        proposer = prepared["scheduledProposer"]
    else:
        proposer = fields.pop("scheduledProposer")
    document = {
        **net.base.context(args.host),
        "mode": net.MODE,
        "phase": phase,
        "bootFingerprint": own["bootFingerprint"],
        "previousHeight": HEIGHT_BEFORE,
        "previousHeaderHash": previous,
        "scheduledProposer": proposer,
        "sameGitHubOperator": True,
        "independentOperatorCustody": False,
        **fields,
    }
    net.base.dump(Path(args.evidence) / f"fault-{phase}-{args.host}.json", document)
    print(f"PASS: four-VM P0 fault phase={phase}, host={args.host}, public-only receipt")


def stage(args, phase):
    own, peers, _all, previous = context(args)
    me = net.base.load(Path(args.evidence) / f"fault-{phase}-{args.host}.json")
    documents = {args.host: me}
    assert len(args.other_stage) == 3, "three remote GitHub VM stage receipts required"
    for path in args.other_stage:
        item = net.base.load(path)
        host = item.get("host", "")
        assert host in HOSTS and host not in documents
        documents[host] = item
    assert set(documents) == set(HOSTS)
    assert len({doc["bootFingerprint"] for doc in documents.values()}) == 4
    for host, doc in documents.items():
        net.check_record(doc, host, net.MODE)
        assert doc["phase"] == phase
        assert doc["previousHeight"] == HEIGHT_BEFORE
        assert doc["previousHeaderHash"] == previous
        assert doc["bootFingerprint"] == peers[host]["bootFingerprint"]
        assert doc["sameGitHubOperator"] is True
        assert doc["independentOperatorCustody"] is False
        assert type(doc["scheduledProposer"]) is bool
    proposers = [h for h in HOSTS if documents[h]["scheduledProposer"]]
    assert len(proposers) == 1, "there must be exactly ONE real V2 scheduled proposer"
    proposer = proposers[0]
    # Preserve the eligible proposer: killing it would test only an absent
    # proposer, not an actual 2/4 quorum refusal.
    killed = tuple(h for h in HOSTS if h != proposer)[:2]
    assert len(killed) == 2 and proposer not in killed
    if phase != "prepared":
        assert {h for h in HOSTS if documents[h]["stoppedSigner"]} == set(killed)
        for h in HOSTS:
            assert type(documents[h]["stoppedSigner"]) is bool
    if phase in ("refused", "restarted", "rejoined"):
        if phase == "refused":
            assert {h for h in HOSTS if documents[h]["attemptedPropose"]} == {proposer}
            assert {h for h in HOSTS if documents[h]["noQuorum503"]} == {proposer}
            assert all(d["heightStayedTwo"] is True for d in documents.values())
        elif phase == "restarted":
            assert {h for h in HOSTS if documents[h]["originalJournalReopened"]} == set(killed)
            assert all(d["heightStayedTwo"] is True for d in documents.values())
            assert all(d["recoveredHistoryNotMisrepresentedAsLiveQC"] is True
                       for d in documents.values())
        else:
            assert all(d["allFivePeerIDsReauthenticated"] is True for d in documents.values())
            assert all(d["heightStayedTwo"] is True for d in documents.values())
    return documents, proposer, killed, previous


def prepare(args):
    _, _, _, previous = context(args)
    live_tip(args, previous)
    code, scheduled = net.base.control(socket(args), "GET", "/scheduled-proposer")
    assert code == 200 and scheduled.get("height") == HEIGHT_AFTER, (code, scheduled)
    assert type(scheduled.get("scheduled")) is bool
    if args.host == "d":
        obs = Path(args.work) / "observer" / "lab-observer-status.sock"
        status, body = net.base.control(obs, "GET", "/status")
        assert status == 200 and body["height"] == HEIGHT_BEFORE
        assert body["headerHash"] == previous and body["isValidator"] is False
    record(args, "prepared", scheduledProposer=scheduled["scheduled"],
           certifiedTipBeforeFault=True, observerStillUnkeyed=(args.host == "d"))


def stop(args):
    _, proposer, victims, previous = stage(args, "prepared")
    assert live_tip(args, previous)
    killed = args.host in victims
    if killed:
        pid = own_pid(args)
        os.kill(pid, signal.SIGKILL)
        unresponsive(socket(args))
        assert not Path(f"/proc/{pid}/cmdline").exists() or (
            b"v2-lab-validator" not in Path(f"/proc/{pid}/cmdline").read_bytes())
    else:
        live_tip(args, previous)
    if args.host == "d":
        status, observer = net.base.control(
            Path(args.work) / "observer" / "lab-observer-status.sock", "GET", "/status")
        assert status == 200 and observer["height"] == HEIGHT_BEFORE
        assert observer["headerHash"] == previous and observer["isValidator"] is False
    record(args, "stopped", stoppedSigner=killed, eligibleProposerPreserved=(proposer not in victims),
           twoDistinctRunnerSignersStopped=True,  expectedLiveVotingPower=2)


def refuse(args):
    _, proposer, victims, previous = stage(args, "stopped")
    killed = args.host in victims
    attempted = args.host == proposer
    if killed:
        unresponsive(socket(args))
    else:
        live_tip(args, previous)
        if attempted:
            status, body = net.base.control(socket(args), "POST", "/propose")
            assert status == 503 and "insufficient signed QC quorum" in body.get("error", ""), (
                "the REAL eligible V2 proposer must refuse 2/4 signatures", status, body)
        live_tip(args, previous)
    record(args, "refused", stoppedSigner=killed,
           attemptedPropose=attempted, noQuorum503=attempted,
           liveVotingPower=2, quorumRequired=3,
           heightStayedTwo=True, noConflictingHeightThree=True)


def restart(args):
    documents, proposer, victims, previous = stage(args, "refused")
    assert documents[proposer]["noQuorum503"] is True
    killed = args.host in victims
    if killed:
        unresponsive(socket(args))
        socket(args).unlink()  # only dead UNIX socket; private journal untouched
        work = Path(args.work)
        cfg = net.private_signer(work)
        pins = net.base.load(work / "private-pins.json")
        proc = net.base.spawn(work, f"node-restarted-{args.host}", [
            args.validator, "-acknowledge-lab-only",
            "-genesis", str(work / "shared-genesis.json"),
            "-expected-network-id", pins["networkId"],
            "-expected-validator-root", pins["validatorRoot"],
            "-data-dir", cfg["dataDir"],
            "-listen", "/ip4/127.0.0.1/tcp/19220/ws",
            "-lab-control-socket", str(socket(args)),
            "-signing-journal-dir", cfg["journalDir"],
            "-private-key-der", cfg["keyFile"],
        ])
        info = net.base.await_ready(
            work, f"node-restarted-{args.host}", proc, "lab-validator-not-mainnet")
        own, _, _, _ = context(args)
        assert info["peerId"] == own["peers"][0]["peerId"]
        assert info["networkId"] == pins["networkId"]
        assert info["validatorRoot"] == pins["validatorRoot"]
        assert info["finalizedHeight"] == HEIGHT_BEFORE
        code, historical = net.base.control(socket(args), "GET", "/status")
        assert code == 503 and historical["height"] == HEIGHT_BEFORE
        assert historical["qcVerified"] is False
        assert historical["localCertifiedHistoryReplayed"] is True
        assert historical["liveCertificateUnavailable"] is True
    else:
        live_tip(args, previous)
    record(args, "restarted", stoppedSigner=killed,
           originalJournalReopened=killed, originalSignerKeyReusedOnlyOnOwnVM=killed,
           originalTransportPeerIDPreserved=True,
           recoveredHistoryNotMisrepresentedAsLiveQC=True, heightStayedTwo=True)


def rejoin(args):
    _, proposer, victims, previous = stage(args, "restarted")
    killed = args.host in victims
    if killed:
        code, before = net.base.control(socket(args), "GET", "/status")
        assert code == 503 and before["qcVerified"] is False
    else:
        live_tip(args, previous)
    net.connect(args)
    if killed:
        code, recovered = net.base.control(socket(args), "GET", "/status")
        assert code == 503 and recovered["height"] == HEIGHT_BEFORE
        assert recovered["qcVerified"] is False
        assert recovered["localCertifiedHistoryReplayed"] is True
    else:
        live_tip(args, previous)
    record(args, "rejoined", stoppedSigner=killed,
           allFivePeerIDsReauthenticated=True,
           originalSigningJournalRetained=True, heightStayedTwo=True)


def height3(args):
    _, _proposer, _victims, _previous = stage(args, "rejoined")
    args.height = HEIGHT_AFTER
    assert len(args.other_connected) == 3
    net.height(args)


def check_height3(args):
    args.height = HEIGHT_AFTER
    net.check_height(args)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=(
        "prepare", "stop", "refuse", "restart", "rejoin", "height3", "check-height3"))
    parser.add_argument("--host", choices=HOSTS, required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--validator")
    parser.add_argument("--local-rendezvous", required=True)
    parser.add_argument("--remote-rendezvous", action="append", default=[])
    parser.add_argument("--other-stage", action="append", default=[])
    parser.add_argument("--connected")
    parser.add_argument("--other-connected", action="append", default=[])
    parser.add_argument("--my-height")
    parser.add_argument("--other-height", action="append", default=[])
    args = parser.parse_args()
    {
        "prepare": prepare, "stop": stop, "refuse": refuse,
        "restart": restart, "rejoin": rejoin,
        "height3": height3, "check-height3": check_height3,
    }[args.phase](args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("P0 FOUR GITHUB VM SIGNER SIGKILL, 2/4 NO-QUORUM AND RESTORE FAILED:",
              repr(exc), file=sys.stderr)
        sys.exit(1)
