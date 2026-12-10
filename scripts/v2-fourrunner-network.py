#!/usr/bin/env python3
"""Four REAL, separate GitHub runner VMs, one protected V2 P-256 signer each.

Source/run/attempt pinned PUBLIC coordination over GitHub Actions artifacts.
Five live libp2p Noise WSS peers (four signers plus unkeyed observer).
This is a non-production ephemeral laboratory. Each CI runner is operated
by the SAME GitHub organization, so independent OPERATOR custody is FALSE.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "original_v2_multirunner_helpers", _HERE / "v2-multirunner-network.py")
if _spec is None or _spec.loader is None:
    raise RuntimeError("original lab utilities unavailable")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

HOSTS = tuple("abcd")
MODE = "four-separate-gh-runner-vms-one-signer-each-not-independent-operators"
KEY_MODE = "ephemeral-public-consensus-keys-only"


def check_record(value, host, mode):
    assert isinstance(value, dict) and value.get("host") == host, "forged host role"
    for field in ("sourceSHA", "runID", "runAttempt"):
        assert value.get(field) == base.context(host)[field], "cross-run or cross-SHA replay"
    assert value.get("mode") == mode
    assert re.fullmatch(r"[a-f0-9]{64}", value.get("bootFingerprint", ""))
    return value


def private_signer(work):
    manifest = base.load(work / "private-manifest.json")
    assert manifest["mode"] == "ephemeral-ci-keys-not-mainnet"
    assert len(manifest["validators"]) == 4
    node = manifest["validators"][0]
    assert all(Path(node[k]).is_absolute() for k in ("keyFile", "dataDir", "journalDir"))
    return node


def prepare(args):
    work = Path(args.work)
    assert work.is_absolute() and work.is_dir()
    assert work.stat().st_mode & 0o077 == 0
    manifest = json.loads(subprocess.check_output([
        args.fixture, "-acknowledge-lab-only",
        "-dir", str(work / "fixture"), "-validators", "4",
    ], text=True, timeout=30))
    assert manifest["mode"] == "ephemeral-ci-keys-not-mainnet"
    assert len(manifest["validators"]) == 4
    base.dump(work / "private-manifest.json", manifest)
    genesis = base.load(manifest["genesisFile"])
    base.assert_public_genesis(genesis, 4)
    public = {
        **base.context(args.host), "mode": KEY_MODE,
        "bootFingerprint": base.boot_fingerprint(),
        # Three additional fixture keys stay LOCAL but are never launched.
        "validators": genesis["validators"][:1],
    }
    base.dump(args.share, public)
    print(f"PASS: runner {args.host} generated one separately journaled V2 signer key (public only exported)")


def shares(args):
    us = check_record(base.load(args.own_share), args.host, KEY_MODE)
    records = {args.host: us}
    assert len(args.other_share) == 3, "three other independent VM shares required"
    for path in args.other_share:
        other = base.load(path)
        host = other.get("host", "")
        assert host in HOSTS and host not in records, "duplicate or unknown public signer host"
        records[host] = check_record(other, host, KEY_MODE)
    assert set(records) == set(HOSTS)
    assert len({r["bootFingerprint"] for r in records.values()}) == 4, (
        "FOUR distinct GitHub VM boot fingerprints required"
    )
    for r in records.values():
        assert len(r["validators"]) == 1
        key = r["validators"][0]
        assert set(key) == {"consensusPublicKey", "votingPower"}
        assert re.fullmatch(r"04[a-f0-9]{128}", key["consensusPublicKey"])
        assert key["votingPower"] == "100"
    keys = [records[h]["validators"][0] for h in HOSTS]
    assert len({v["consensusPublicKey"] for v in keys}) == 4, "duplicated P-256 signer custody"
    return records, keys


def assemble(args):
    work = Path(args.work)
    records, keys = shares(args)
    initial = base.load(base.load(work / "private-manifest.json")["genesisFile"])
    base.assert_public_genesis(initial, 4)
    assert initial["validators"][0] == records[args.host]["validators"][0]
    genesis = {**initial, "validators": keys}
    base.assert_public_genesis(genesis, 4)
    base.dump(work / "shared-genesis.json", genesis)
    anchors = json.loads(subprocess.check_output([
        args.anchors, "-acknowledge-lab-only", "-genesis",
        str(work / "shared-genesis.json"),
    ], text=True, timeout=15))
    assert all(re.fullmatch(r"[a-f0-9]{64}", anchors.get(k, ""))
               for k in ("networkId", "validatorRoot"))
    base.dump(work / "private-pins.json", anchors)
    base.dump(Path(args.evidence) / "public-genesis.json", genesis)
    base.dump(Path(args.evidence) / "public-pins.json", anchors)
    base.dump(Path(args.evidence) / "four-gh-hosts-public.json", {
        **base.context(args.host), "mode": MODE,
        "bootFingerprints": {h: records[h]["bootFingerprint"] for h in HOSTS},
        "localSignerCount": 1, "operatorIndependenceProven": False,
    })
    print("PASS: four distinct GitHub VM boots and four signer public keys agree on exact genesis")


def launch(args):
    work = Path(args.work)
    pins = base.load(work / "private-pins.json")
    genesis = work / "shared-genesis.json"
    private = private_signer(work)
    roles = [(0, "validator")] + ([(1, "observer")] if args.host == "d" else [])
    processes = []
    records = []
    for i, role in roles:
        state = (Path(private["dataDir"]) if role == "validator" else work / "observer")
        common = [
            "-genesis", str(genesis), "-expected-network-id", pins["networkId"],
            "-expected-validator-root", pins["validatorRoot"],
            "-data-dir", str(state), "-listen", f"/ip4/127.0.0.1/tcp/{19220+i}/ws",
            "-lab-control-socket", str(state / (
                "lab-control.sock" if role == "validator" else "lab-observer-status.sock")),
        ]
        if role == "validator":
            command = [args.validator, "-acknowledge-lab-only", *common,
                       "-signing-journal-dir", private["journalDir"],
                       "-private-key-der", private["keyFile"]]
        else:
            command = [args.observer, *common]
        processes.append(base.spawn(work, f"node-{i}", command))
    for i, role in roles:
        ready = base.await_ready(work, f"node-{i}", processes[i],
                                 "lab-validator-not-mainnet" if role == "validator"
                                 else "observer-only")
        assert ready["networkId"] == pins["networkId"]
        assert ready["validatorRoot"] == pins["validatorRoot"]
        assert ready["finalizedHeight"] == 0
        addr = f"/ip4/127.0.0.1/tcp/{19220+i}/ws/p2p/{ready['peerId']}"
        assert addr in ready["addresses"]
        records.append({"role": role, "peerId": ready["peerId"], "localAddress": addr})
    for i, _role in roles:
        command = [
            "ssh", "-n", "-T", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o",
            f"UserKnownHostsFile={args.ssh_known_hosts}",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=20", "-o", "ServerAliveCountMax=3",
            "-R", f"80:127.0.0.1:{19220+i}",
            "proxy.tunnl.gg", "output=json",
        ]
        processes.append(base.spawn(work, f"tunnel-{i}", command))
    for i, _role in roles:
        host = base.await_tunnel(work, f"tunnel-{i}", processes[len(roles)+i])
        records[i]["wsAddress"] = f"/dns4/{host}/tcp/443/wss/p2p/{records[i]['peerId']}"
    assert len({p["wsAddress"] for p in records}) == len(records)
    result = {
        **base.context(args.host), "mode": MODE, "bootFingerprint": base.boot_fingerprint(),
        "networkId": pins["networkId"], "validatorRoot": pins["validatorRoot"],
        "peers": records,
    }
    base.dump(args.rendezvous, result)
    base.dump(Path(args.evidence) / f"rendezvous-{args.host}.json", result)
    print(f"PASS: GH VM {args.host} protected signer and optional unkeyed observer live")


def rendezvous(args):
    own = check_record(base.load(args.local_rendezvous), args.host, MODE)
    assert len(args.remote_rendezvous) == 3
    records = {args.host: own}
    for path in args.remote_rendezvous:
        r = base.load(path)
        host = r.get("host", "")
        assert host in HOSTS and host not in records
        records[host] = check_record(r, host, MODE)
    assert set(records) == set(HOSTS)
    assert len({r["bootFingerprint"] for r in records.values()}) == 4
    assert len({r["networkId"] for r in records.values()}) == 1
    assert len({r["validatorRoot"] for r in records.values()}) == 1
    for host in HOSTS:
        roles = [p["role"] for p in records[host]["peers"]]
        assert roles == (["validator", "observer"] if host == "d" else ["validator"])
    peers = [p for host in HOSTS for p in records[host]["peers"]]
    assert len(peers) == 5
    assert len({p["peerId"] for p in peers}) == 5
    assert len({p["wsAddress"] for p in peers}) == 5
    for p in peers:
        assert re.fullmatch(
            r"/dns4/[a-z0-9-]+\.tunnl\.gg/tcp/443/wss/p2p/[A-Za-z0-9]+",
            p["wsAddress"])
    return own, records, peers


def connect(args):
    work = Path(args.work)
    own, records, peers = rendezvous(args)
    remote_peers = [p for host in HOSTS if host != args.host
                    for p in records[host]["peers"]]
    if args.host == "d":
        # The observer is local to d and only has an owner-only Unix status socket.
        remote_peers += [own["peers"][1]]
    assert len(remote_peers) == 4
    addr_list = [p["localAddress"] if p in own["peers"] else p["wsAddress"]
                 for p in remote_peers]
    control_path = Path(private_signer(work)["dataDir"]) / "lab-control.sock"
    deadline = time.monotonic() + 120
    last = None
    while time.monotonic() < deadline:
        try:
            code, result = base.control(control_path, "POST", "/connect", {"peers": addr_list})
            last = (code, result)
            if code == 200 and result.get("connectedPeers") == 4:
                break
        except (OSError, TimeoutError) as err:
            last = str(err)
        time.sleep(2)
    else:
        raise AssertionError(f"GitHub VM {args.host} could not authenticate 4 real P2P peers: {last}")
    result = {
        **base.context(args.host), "mode": MODE,
        "bootFingerprint": own["bootFingerprint"],
        "peerIDs": sorted(p["peerId"] for p in peers),
        "remoteSignerVMs": 3, "localSignerCount": 1,
        "locallyVerifiedConnections": 4,
    }
    base.dump(args.connected, result)
    print(f"PASS: runner {args.host} authenticated all three other VMs plus observer over WSS")


def connected_barrier(args, peers):
    assert len(args.other_connected) == 3
    records = {}
    for path in args.other_connected:
        r = base.load(path)
        host = r.get("host", "")
        assert host in HOSTS and host != args.host and host not in records
        check_record(r, host, MODE)
        assert r["locallyVerifiedConnections"] == 4
        assert r["remoteSignerVMs"] == 3
        assert r["localSignerCount"] == 1
        assert r["peerIDs"] == sorted(p["peerId"] for p in peers)
        records[host] = r
    assert set(records) == set(HOSTS) - {args.host}
    assert len({r["bootFingerprint"] for r in records.values()}) == 3


def height(args):
    work = Path(args.work)
    own, _records, peers = rendezvous(args)
    connected_barrier(args, peers)
    path = Path(private_signer(work)["dataDir"]) / "lab-control.sock"
    observer = work / "observer" / "lab-observer-status.sock"
    proposer = False
    current_code, current = base.control(path, "GET", "/status")
    if not (current_code == 200 and current.get("height") == args.height
            and current.get("qcVerified") is True
            and current.get("voteCount", 0) >= 3):
        code, proposed = base.control(path, "GET", "/scheduled-proposer")
        assert code == 200
        if proposed.get("height") == args.height + 1:
            code2, current2 = base.control(path, "GET", "/status")
            assert code2 == 200 and current2.get("height") == args.height
            assert current2.get("qcVerified") is True
        else:
            assert proposed.get("height") == args.height
            if proposed.get("scheduled") is True:
                proposer = True
                code, result = base.control(path, "POST", "/propose")
                assert code == 200 and result.get("qcVerified") is True, (code, result)
                assert result.get("height") == args.height
                assert result.get("voteCount", 0) >= 3
                base.dump(Path(args.evidence) / f"proof-{args.height}.json", result["snapshot"])
    deadline = time.monotonic() + 95
    state = None
    while time.monotonic() < deadline:
        code, result = base.control(path, "GET", "/status")
        if args.host == "d":
            observer_code, observer_state = base.control(observer, "GET", "/status")
        else:
            observer_code, observer_state = 200, {}
        if code == 200 and result.get("height") == args.height and \
           result.get("qcVerified") is True and result.get("voteCount", 0) >= 3 and \
           (args.host != "d" or (
               observer_code == 200 and observer_state.get("height") == args.height
               and observer_state.get("headerHash") == result.get("headerHash")
               and observer_state.get("isValidator") is False
               and observer_state.get("qcVerified") is True
               and observer_state.get("voteCount", 0) >= 3)):
            state = result
            break
        time.sleep(0.35)
    if state is None:
        raise AssertionError(f"runner {args.host} did not verify signed QC at h{args.height}")
    h = state["headerHash"]
    assert re.fullmatch(r"[a-f0-9]{64}", h)
    if args.height > 1:
        old = base.load(Path(args.evidence) / f"height-{args.height-1}-{args.host}.json")
        assert old["headerHash"] != h
    receipt = {
        **base.context(args.host), "mode": MODE, "height": args.height,
        "headerHash": h, "quorumAtLeast": 3,
        "oneLocalSignerQCVerified": True,
        "observerOnRunnerDQCVerified": args.host == "d",
        "locallyScheduledProposer": proposer,
        "bootFingerprint": own["bootFingerprint"],
        "libp2pAcrossFourDistinctRunnerVMs": True,
        "independentOperatorCustody": False,
    }
    base.dump(Path(args.evidence) / f"height-{args.height}-{args.host}.json", receipt)
    print(f"PASS: GH VM {args.host} signed QCs at h{args.height}, hash={h[:16]}...")


def check_height(args):
    me = check_record(base.load(args.my_height), args.host, MODE)
    others = {}
    assert len(args.other_height) == 3
    for path in args.other_height:
        o = base.load(path)
        host = o.get("host", "")
        assert host in HOSTS and host != args.host and host not in others
        others[host] = check_record(o, host, MODE)
    assert set(others) == set(HOSTS) - {args.host}
    rec = {**others, args.host: me}
    assert len({v["bootFingerprint"] for v in rec.values()}) == 4
    assert {v["height"] for v in rec.values()} == {args.height}
    assert len({v["headerHash"] for v in rec.values()}) == 1
    assert all(v["quorumAtLeast"] == 3 and v["oneLocalSignerQCVerified"] is True
               and v["libp2pAcrossFourDistinctRunnerVMs"] is True
               and v["independentOperatorCustody"] is False
               for v in rec.values())
    assert sum(v["observerOnRunnerDQCVerified"] for v in rec.values()) == 1
    assert sum(v["locallyScheduledProposer"] for v in rec.values()) == 1
    print(f"PASS: all FOUR VM kernels independently observed identical signed V2 QC h{args.height}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=[
        "prepare", "assemble", "launch", "connect", "height", "check-height", "cleanup"])
    parser.add_argument("--host", required=True, choices=HOSTS)
    parser.add_argument("--work", required=True)
    for k in ("evidence", "fixture", "anchors", "validator", "observer",
              "ssh-known-hosts", "share", "own-share", "local-rendezvous",
              "rendezvous", "connected", "my-height"):
        parser.add_argument("--" + k)
    for k in ("other-share", "remote-rendezvous", "other-connected", "other-height"):
        parser.add_argument("--" + k, action="append", default=[])
    parser.add_argument("--height", type=int, choices=(1, 2))
    args = parser.parse_args()
    dispatch = {
        "prepare": prepare, "assemble": assemble, "launch": launch,
        "connect": connect, "height": height, "check-height": check_height,
        "cleanup": base.cleanup,
    }
    dispatch[args.phase](args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("P0 FOUR-RUNNER REAL V2 QC LAB FAILED:", exc, file=sys.stderr)
        sys.exit(1)
