#!/usr/bin/env python3
"""Fail-closed, public-only PREPARATION for real GH(abc)+Fly(d) V2 SIGKILL.

This is source and adversarial policy, NOT itself an executed Fly fault test.
Only the four original host-local validator processes may perform SIGKILL,
recovery, and signing; this module never exports their keys or journals.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import sys
import time

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "zephyr_mixed_fault_network", _HERE / "v2-mixed-provider-network.py")
if _spec is None or _spec.loader is None:
    raise RuntimeError("approved mixed-provider V2 runtime missing")
net = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(net)

HOSTS = tuple("abcd")
PREVIOUS_HEIGHT = 2
FAULT_HEIGHT = 3
PHASES = ("prepared", "stopped", "refused", "restarted", "rejoined")


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def context(host):
    require(host in HOSTS, "unrecognized real VM host")
    return net.base.context(host)


def read(path):
    p = Path(path)
    require(p.is_file() and not p.is_symlink() and 0 < p.stat().st_size <= 32768,
            "receipt must be a small regular public file")

    def unique(pairs):
        record = {}
        for name, value in pairs:
            require(name not in record, "duplicate public JSON key")
            record[name] = value
        return record

    def finite(_constant):
        raise RuntimeError("nonfinite public JSON number")

    obj = json.loads(p.read_text(encoding="utf-8"),
                     object_pairs_hook=unique, parse_constant=finite)
    require(isinstance(obj, dict), "public JSON must be object")
    return obj


def signer_socket(work):
    return Path(net.private_signer(Path(work))["dataDir"]) / "lab-control.sock"


def status(work, expected_hash):
    code, state = net.base.control(signer_socket(work), "GET", "/status")
    require(code == 200 and state.get("height") == PREVIOUS_HEIGHT,
            "original live V2 signer is not certified at h2")
    require(state.get("headerHash") == expected_hash and
            state.get("qcVerified") is True and
            type(state.get("voteCount")) is int and state["voteCount"] >= 3,
            "real h2 certified hash/signatures changed")
    return state


def h2_anchor(host, evidence):
    path = Path(evidence) / f"height-{PREVIOUS_HEIGHT}-{host}.json"
    item = read(path)
    net.check_record(item, host, net.MODE)
    require(item.get("height") == PREVIOUS_HEIGHT and
            item.get("oneLocalSignerQCVerified") is True and
            item.get("quorumAtLeast") == 3 and
            re.fullmatch(r"[a-f0-9]{64}", item.get("headerHash", "")),
            "genuine h2 QC absent; cannot run live fault")
    return item


def host_fingerprint(host, work):
    # The original GH peer public share lives outside the owner-private root;
    # Fly d keeps its own share under its private ephemeral root.
    path = (Path(work) / "peer-d.json" if host == "d" else
            Path(f"peer-share-{host}") / "peers.json")
    own = read(path)
    net.check_record(own, host, net.MODE)
    require(own.get("provider") == ("fly.io" if host == "d" else "github-actions"),
            "wrong host provider provenance")
    require(len(own.get("peers", [])) == (2 if host == "c" else 1),
            "signed roster/observer topology changed")
    return own["bootFingerprint"]


def receipt(host, work, evidence, phase, **fields):
    old = h2_anchor(host, evidence)
    doc = {
        **context(host), "mode": net.MODE, "phase": phase,
        "provider": "fly.io" if host == "d" else "github-actions",
        "bootFingerprint": host_fingerprint(host, work),
        "previousHeight": PREVIOUS_HEIGHT,
        "previousHeaderHash": old["headerHash"],
        "independentOperatorCustody": False,
        "realCrossProviderFaultProven": False,
        **fields,
    }
    out = Path(evidence) / f"fault-{phase}-{host}.json"
    net.base.dump(out, doc)
    print(f"PASS: public-only GH/Fly {host} fault stage {phase} prepared", flush=True)


def victims(proposer):
    """Fly d plus ONE GH non-proposer, keeping real GH proposer alive.

    Refuse to fake a no-quorum result by killing scheduled proposer d.
    A full live harness must normally certify an additional height first.
    """
    require(proposer in "abc", "Fly is scheduled proposer: certify another normal height first")
    return ["d", next(h for h in "abc" if h != proposer)]


def validate_stage(records, phase, plan=None):
    """Validate all four source/run/host-pinned public receipts, fail closed."""
    require(phase in PHASES and isinstance(records, dict) and set(records) == set(HOSTS),
            "four original host receipts required")
    anchors, boots = set(), set()
    for host in HOSTS:
        item = records[host]
        require(isinstance(item, dict), "receipt must be object")
        require(all(item.get(k) == v for k, v in context(host).items()),
                "source/run/attempt/host replay")
        require(item.get("phase") == phase and item.get("mode") == net.MODE,
                "fault phase or signed V2 network mode differs")
        require(item.get("provider") == ("fly.io" if host == "d" else "github-actions"),
                "Fly fourth host replaced by GitHub impostor")
        fp = item.get("bootFingerprint")
        require(isinstance(fp, str) and re.fullmatch(r"[a-f0-9]{64}", fp),
                "real VM boot identity missing")
        boots.add(fp)
        require(item.get("previousHeight") == PREVIOUS_HEIGHT and
                isinstance(item.get("previousHeaderHash"), str) and
                re.fullmatch(r"[a-f0-9]{64}", item["previousHeaderHash"]),
                "h2 certified tip not anchored")
        anchors.add(item["previousHeaderHash"])
        require(item.get("independentOperatorCustody") is False and
                item.get("realCrossProviderFaultProven") is False,
                "cannot prematurely claim independent operator or live fault")
    require(len(boots) == 4 and len(anchors) == 1,
            "four distinct kernels and same certified h2 tip required")
    if phase == "prepared":
        proposers = [h for h in HOSTS if records[h].get("scheduledProposer") is True]
        require(len(proposers) == 1 and
                all(type(records[h].get("scheduledProposer")) is bool for h in HOSTS),
                "exactly one genuine scheduled proposer required")
        proposer = proposers[0]
        killed = victims(proposer)
        require(all(records[h].get("certifiedTipBeforeFault") is True for h in HOSTS),
                "h2 live QC not verified by each host")
    else:
        require(isinstance(plan, dict) and plan.get("phase") == PHASES[PHASES.index(phase)-1],
                "immediately preceding global barrier required")
        require(plan.get("sourceSHA") == context("a")["sourceSHA"] and
                plan.get("runID") == context("a")["runID"] and
                plan.get("runAttempt") == context("a")["runAttempt"],
                "foreign fault plan")
        require(plan.get("previousHeaderHash") in anchors and
                plan.get("bootFingerprints") == {h: records[h]["bootFingerprint"] for h in HOSTS},
                "plan cannot switch certified tip or VM kernels")
        proposer = plan.get("proposer")
        killed = victims(proposer)
        require(plan.get("victims") == killed, "victims not GH nonproposer plus Fly signer")
        require(all(records[h].get("stoppedSigner") is (h in killed) for h in HOSTS),
                "wrong exact physical signer victims")
        if phase in ("refused", "restarted", "rejoined"):
            require(all(records[h].get("heightStayedTwo") is True for h in HOSTS),
                    "h3 finalized despite real 2-of-4 expected voting power")
        if phase == "stopped":
            require(all(records[h].get("eligibleProposerPreserved") is True for h in HOSTS),
                    "scheduled proposer was killed, invalid no-quorum test")
        elif phase == "refused":
            require(all(records[h].get("liveVotingPower") == 2 and
                        records[h].get("quorumRequired") == 3 for h in HOSTS),
                    "2/4 quorum accounting inconsistent")
            require({h for h in HOSTS if records[h].get("attemptedPropose") is True} == {proposer} and
                    {h for h in HOSTS if records[h].get("noQuorum503") is True} == {proposer},
                    "real live eligible proposer must observe HTTP503")
        elif phase == "restarted":
            require(all(records[h].get("recoveredHistoryNotMisrepresentedAsLiveQC") is True
                        and records[h].get("originalTransportPeerIDPreserved") is True
                        for h in HOSTS), "cold journal replay incorrectly treated as live QC")
            require({h for h in HOSTS if records[h].get("originalJournalReopened") is True}
                    == set(killed), "only two original host-local private journals may reopen")
        elif phase == "rejoined":
            require(all(records[h].get("fiveOriginalPeerIDsReauthenticated") is True
                        for h in HOSTS), "original live libp2p Noise peers not restored")
    return {
        **context("a"), "mode": net.MODE, "phase": phase,
        "previousHeight": PREVIOUS_HEIGHT, "previousHeaderHash": next(iter(anchors)),
        "proposer": proposer, "victims": killed,
        "bootFingerprints": {h: records[h]["bootFingerprint"] for h in HOSTS},
        "realCrossProviderFaultProven": False,
    }


def plan_for(args, required_phase):
    obj = read(args.plan)
    require(obj.get("phase") == required_phase, "wrong or stale stage barrier")
    require(all(obj.get(k) == v for k, v in context("a").items()), "foreign plan")
    require(obj.get("victims") == victims(obj.get("proposer")),
            "invalid physical two-provider victim selection")
    require(obj.get("bootFingerprints", {}).get(args.host)
            == host_fingerprint(args.host, args.work), "original VM identity changed")
    require(obj.get("previousHeaderHash") == h2_anchor(args.host, args.evidence)["headerHash"],
            "certified predecessor tip changed")
    return obj


def exact_pid(work, validator):
    private = net.private_signer(Path(work))
    expected = os.path.realpath(validator)
    matches = []
    pids = Path(work) / "pids.txt"
    require(pids.is_file() and not pids.is_symlink(), "private PID inventory absent")
    for raw in pids.read_text().splitlines():
        if not raw.isdecimal():
            continue
        pid = int(raw)
        try:
            if os.path.realpath(f"/proc/{pid}/exe") != expected:
                continue
            cmd = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\x00")
        except (OSError, PermissionError):
            continue
        def value(flag):
            b = flag.encode()
            return cmd[cmd.index(b)+1] if b in cmd[:-1] else None
        if (b"-acknowledge-lab-only" in cmd and
                value("-data-dir") == os.fsencode(private["dataDir"]) and
                value("-signing-journal-dir") == os.fsencode(private["journalDir"]) and
                value("-private-key-der") == os.fsencode(private["keyFile"])):
            matches.append(pid)
    require(len(matches) == 1,
            "must target exactly one verified original signer, never an arbitrary PID")
    return matches[0]


def unreachable(path):
    require(path.is_socket(), "dead original signer Unix socket missing")
    for _ in range(60):
        try:
            net.base.control(path, "GET", "/status")
        except OSError:
            return
        time.sleep(0.1)
    raise RuntimeError("SIGKILLed signer still accepts requests")


def stage(args):
    host, work = args.host, Path(args.work)
    old = h2_anchor(host, args.evidence)
    if args.phase == "prepared":
        status(work, old["headerHash"])
        code, choice = net.base.control(signer_socket(work), "GET", "/scheduled-proposer")
        require(code == 200 and choice.get("height") == FAULT_HEIGHT and
                type(choice.get("scheduled")) is bool,
                "must independently identify actual h3 proposer")
        if host == "c":
            code, observer = net.base.control(work / "observer" / "lab-observer-status.sock",
                                              "GET", "/status")
            require(code == 200 and observer.get("height") == 2 and
                    observer.get("headerHash") == old["headerHash"] and
                    observer.get("isValidator") is False, "nonvoting GH observer invalid")
        receipt(host, work, args.evidence, "prepared",
                scheduledProposer=choice["scheduled"], certifiedTipBeforeFault=True)
        return
    required_phase = {"stopped":"prepared", "refused":"stopped",
                      "restarted":"refused", "rejoined":"restarted"}[args.phase]
    plan = plan_for(args, required_phase)
    is_victim = host in plan["victims"]
    socket = signer_socket(work)
    if args.phase == "stopped":
        status(work, old["headerHash"])
        if is_victim:
            require(args.validator is not None, "original validator binary required")
            os.kill(exact_pid(work, args.validator), signal.SIGKILL)
            unreachable(socket)
        else:
            status(work, old["headerHash"])
        receipt(host, work, args.evidence, "stopped", stoppedSigner=is_victim,
                eligibleProposerPreserved=plan["proposer"] not in plan["victims"])
        return
    if args.phase == "refused":
        attempted = host == plan["proposer"]
        if is_victim:
            unreachable(socket)
        else:
            status(work, old["headerHash"])
            if attempted:
                code, result = net.base.control(socket, "POST", "/propose")
                require(code == 503 and
                        "insufficient signed QC quorum" in result.get("error", ""),
                        "LIVE h3 proposer did not refuse two distinct provider signer outage")
            status(work, old["headerHash"])
        receipt(host, work, args.evidence, "refused", stoppedSigner=is_victim,
                attemptedPropose=attempted, noQuorum503=attempted,
                liveVotingPower=2, quorumRequired=3, heightStayedTwo=True)
        return
    if args.phase == "restarted":
        if is_victim:
            unreachable(socket)
            require(args.validator is not None, "original validator binary required")
            socket.unlink()
            cfg = net.private_signer(work)
            pins = read(work / "private-pins.json")
            process = net.base.spawn(work, f"node-restarted-{host}", [
                args.validator, "-acknowledge-lab-only",
                "-genesis", str(work / "shared-genesis.json"),
                "-expected-network-id", pins["networkId"],
                "-expected-validator-root", pins["validatorRoot"],
                "-data-dir", cfg["dataDir"], "-listen", "/ip4/127.0.0.1/tcp/19220/ws",
                "-lab-control-socket", str(socket),
                "-signing-journal-dir", cfg["journalDir"],
                "-private-key-der", cfg["keyFile"],
            ])
            ready = net.base.await_ready(work, f"node-restarted-{host}",
                                         process, "lab-validator-not-mainnet")
            own = read(work / f"peer-{host}.json")
            require(ready["peerId"] == own["peers"][0]["peerId"] and
                    ready["networkId"] == pins["networkId"] and
                    ready["validatorRoot"] == pins["validatorRoot"] and
                    ready["finalizedHeight"] == 2, "original key/peer/genesis lost on restart")
            code, replay = net.base.control(socket, "GET", "/status")
            require(code == 503 and replay.get("height") == 2 and
                    replay.get("qcVerified") is False and
                    replay.get("localCertifiedHistoryReplayed") is True and
                    replay.get("liveCertificateUnavailable") is True,
                    "historical QC incorrectly represented as a fresh live QC")
        else:
            status(work, old["headerHash"])
        receipt(host, work, args.evidence, "restarted", stoppedSigner=is_victim,
                originalJournalReopened=is_victim, originalTransportPeerIDPreserved=True,
                recoveredHistoryNotMisrepresentedAsLiveQC=True, heightStayedTwo=True)
        return
    if args.phase == "rejoined":
        if is_victim:
            code, replay = net.base.control(socket, "GET", "/status")
            require(code == 503 and replay.get("qcVerified") is False,
                    "stale history cannot silently become live after restart")
        else:
            status(work, old["headerHash"])
        require(args.local_rendezvous and len(args.remote_rendezvous) == 3
                and args.connected, "original exact P2P roster required to rejoin")
        net.connect(argparse.Namespace(
            host=host, work=str(work), local_rendezvous=args.local_rendezvous,
            remote_rendezvous=args.remote_rendezvous, connected=args.connected))
        receipt(host, work, args.evidence, "rejoined", stoppedSigner=is_victim,
                fiveOriginalPeerIDsReauthenticated=True, heightStayedTwo=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=(*PHASES, "gate"))
    parser.add_argument("--host", choices=HOSTS)
    parser.add_argument("--work")
    parser.add_argument("--evidence")
    parser.add_argument("--validator")
    parser.add_argument("--plan")
    parser.add_argument("--gate-phase", choices=PHASES)
    parser.add_argument("--stage-record", action="append", default=[])
    parser.add_argument("--output")
    parser.add_argument("--local-rendezvous")
    parser.add_argument("--remote-rendezvous", action="append", default=[])
    parser.add_argument("--connected")
    args = parser.parse_args()
    if args.phase == "gate":
        require(args.gate_phase and args.output and len(args.stage_record) == 4,
                "four host public receipts required for a global stage gate")
        records = {}
        for file in args.stage_record:
            r = read(file)
            host = r.get("host")
            require(host in HOSTS and host not in records, "duplicate/unknown VM")
            records[host] = r
        before = read(args.plan) if args.gate_phase != "prepared" else None
        plan = validate_stage(records, args.gate_phase, before)
        net.base.dump(args.output, plan)
    else:
        require(args.host and args.work and args.evidence,
                "host-private runtime and public evidence required")
        stage(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("ZEPHYR TWO-PROVIDER SIGKILL PRECONDITION DENIED:",
              type(exc).__name__, file=sys.stderr)
        sys.exit(1)
