#!/usr/bin/env python3
"""GitHub runner A-only coordinator for a genuine cross-provider V2 lab.

No Fly token or CORTEX resources; only GitHub public artifacts and the
owner-private nonce callback directory, with independently pinned Go genesis.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sys
import time

_HERE=Path(__file__).resolve().parent
_spec=importlib.util.spec_from_file_location(
    "zephyr_mixed_gh_network",_HERE/"v2-mixed-provider-network.py")
if _spec is None or _spec.loader is None:
    raise RuntimeError("approved Zephyr mixed V2 network driver missing")
net=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(net)
BOOTSTRAP=_HERE/"v2-mixed-provider-bootstrap.py"
FINGERPRINT="SHA256:5uQ6VobmUpY4wyMmm5jnAwFtt3aX06WYDDM4ER+2WUw"
_fault_spec=importlib.util.spec_from_file_location(
    "zephyr_mixed_fault_coordination",_HERE/"v2-mixed-cross-provider-fault.py")
if _fault_spec is None or _fault_spec.loader is None:
    raise RuntimeError("approved GH/Fly two-provider fault policy unavailable")
fault=importlib.util.module_from_spec(_fault_spec)
_fault_spec.loader.exec_module(fault)


def required(x,msg):
    if not x:
        raise AssertionError(msg)


def barrier(path,timeout=195):
    path=Path(path)
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        if path.is_file() and not path.is_symlink() and path.stat().st_size>8:
            return net.base.load(path)
        time.sleep(1.0)
    raise RuntimeError(f"source-bound real Fly public evidence not received: {path.name}")


def exact(obj,host,kind):
    required(isinstance(obj,dict),"public receipt is not JSON object")
    required(obj.get("host")==host,"wrong provider host")
    for field,v in net.base.context(host).items():
        required(obj.get(field)==v,"run/SHA/attempt replay")
    if kind=="network":
        required(obj.get("mode")==net.MODE,"wrong V2 network mode")
        required(obj.get("provider")==("fly.io" if host=="d"
                                     else "github-actions"),"wrong provider")
        required(re.fullmatch(r"[a-f0-9]{64}",obj.get("bootFingerprint","")),
                 "missing real virtual kernel fingerprint")


def start(args):
    root=Path(args.work)
    required(root.is_absolute() and root.is_dir() and
             root.stat().st_mode & 0o077==0,"not own private GH A directory")
    challenge=secrets.token_hex(16)
    callback_secret=secrets.token_hex(32)
    secret_path=root/"callback-secret.txt"
    secret_path.write_text(callback_secret+"\n")
    secret_path.chmod(0o600)
    net.base.dump(root/"challenge.json",{
        **net.base.context("a"),"nonce":challenge,
        "purpose":"ephemeral-3GH-1Fly-mainnet-NO-GO"})
    gateway=net.base.spawn(root,"gh-fly-gateway",[
        sys.executable,str(_HERE/"v2-mixed-relay.py"),
        "--private-root",str(root/"gateway"),"--source-sha",os.environ["GITHUB_SHA"],
        "--run-id",os.environ["GITHUB_RUN_ID"],
        "--run-attempt",os.environ["GITHUB_RUN_ATTEMPT"],
        "--nonce",challenge,"--callback-secret",callback_secret,
        "--port","19876",
    ])
    log=root/"gh-fly-gateway.log"
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        if log.exists() and "ZEPHYR_MIXED_GH_A_CALLBACK_GATEWAY_READY=YES" in log.read_text():
            break
        required(gateway.poll() is None,"GH A callback server terminated")
        time.sleep(.25)
    else:
        raise RuntimeError("owner-only GH A callback gateway did not become ready")
    known=Path(args.ssh_known_hosts)
    required(known.is_file(),"missing pinned relay SSH known hosts")
    tunnel=net.base.spawn(root,"gh-fly-gateway-relay",[
        "ssh","-n","-T","-o","BatchMode=yes","-o",
        "StrictHostKeyChecking=yes","-o",f"UserKnownHostsFile={known}",
        "-o","ExitOnForwardFailure=yes",
        "-o","ServerAliveInterval=20","-o","ServerAliveCountMax=3",
        "-R","80:127.0.0.1:19876","proxy.tunnl.gg","output=json",
    ])
    host=net.base.await_tunnel(root,"gh-fly-gateway-relay",tunnel)
    required(re.fullmatch(r"[a-z0-9-]{4,80}\.tunnl\.gg",host),
             "relay host must be SSH-pin-backed .tunnl.gg")
    challenge_json={**net.base.load(root/"challenge.json"),"relayHost":host}
    net.base.dump(Path(args.public)/"challenge.json",challenge_json)
    print("PASS: GH A fresh nonce-gated callback HTTPS relay, SSH host pinned",flush=True)


def put_genesis(args):
    root=Path(args.work)
    public=Path(args.public)
    gateway=root/"gateway"
    source=public/"public-mixed-genesis.json"
    pins=public/"public-mixed-pins.json"
    need=net.base.load(source)
    net.base.assert_public_genesis(need,4)
    keys=need["validators"]
    required(len({v["consensusPublicKey"] for v in keys})==4,
             "duplicate P-256 voting key in mixed genesis")
    expected=net.base.load(public/"fly-control-plane.json")
    share=barrier(gateway/"fly-share.json")
    exact(share,"d","share")
    required(share["provider"]=="fly.io","GH fourth VM misrepresented as Fly")
    for fld,att in (
        ("appName","appName"),("machineID","machineID"),
        ("region","region"),("workerVersion","workerVersion")):
        required(share[fld]==expected[att],
                 "Fly guest not bound to independently Worker-GET verified Machine")
    required(expected["sourceSHA"]==os.environ["GITHUB_SHA"],
             "Cloudflare Fly API receipt source mismatch")
    required(expected["runID"]==os.environ["GITHUB_RUN_ID"],
             "Cloudflare Fly API receipt GH run mismatch")
    required(keys[3]==share["validators"][0],
             "fourth protected P-256 signer was not generated on Fly")
    for src,dst in [(source,gateway/"gh-shared-genesis.json"),
                    (pins,gateway/"gh-pins.json")]:
        required(not dst.exists(),"genesis immutable once published to Fly")
        shutil.copyfile(src,dst)
    print("PASS: GH and REAL Fly VM now use same canonical Go genesis/network pins",flush=True)


def all_peers(args):
    root=Path(args.work)
    gateway=root/"gateway"
    records={}
    for host in "abc":
        value=net.base.load(Path(args.peer_dir)/f"peer-{host}.json")
        exact(value,host,"network")
        records[host]=value
    fly=barrier(gateway/"fly-ready.json")
    exact(fly,"d","network")
    records["d"]=fly
    required(len({v["bootFingerprint"] for v in records.values()})==4,
             "four distinct VM kernels not proven")
    required(len({v["networkId"] for v in records.values()})==1 and
             len({v["validatorRoot"] for v in records.values()})==1,
             "GH and Fly have different V2 anchors")
    peers=[p for host in "abcd" for p in records[host]["peers"]]
    required(len(peers)==5 and len({p["peerId"] for p in peers})==5,
             "not five distinct Noise libp2p peer identities")
    assert [p["role"] for p in records["c"]["peers"]]==["validator","observer"]
    assert [p["role"] for p in records["d"]["peers"]]==["validator"]
    net.base.dump(gateway/"gh-all-peers.json",records)
    shutil.copyfile(gateway/"fly-ready.json",Path(args.public)/"fly-ready.json")
    print("PASS: 3 GitHub VM boots + 1 Fly Machine boot and FIVE Noise peers",flush=True)


def all_connected(args):
    root=Path(args.work)
    gateway=root/"gateway"
    records={}
    for host in "abc":
        value=net.base.load(Path(args.connected_dir)/f"connected-{host}.json")
        exact(value,host,"connected")
        records[host]=value
    fly=barrier(gateway/"fly-connected.json")
    exact(fly,"d","connected")
    records["d"]=fly
    expected=[p["peerId"] for host in "abcd"
              for p in net.base.load(gateway/"gh-all-peers.json")[host]["peers"]]
    assert len(set(expected))==5
    for host in "abcd":
        r=records[host]
        assert r["mode"]==net.MODE
        assert r["locallyVerifiedConnections"]==4
        assert r["remoteSignerVMs"]==3
        assert r["localSignerCount"]==1
        assert r["peerIDs"]==sorted(expected)
    net.base.dump(gateway/"gh-all-connected.json",records)
    shutil.copyfile(gateway/"fly-connected.json",Path(args.public)/"fly-connected.json")
    net.base.dump(gateway/"gh-phase.json",{"height":1,"done":False,"abort":False})
    print("PASS: 4/4 authenticated libp2p GH/Fly connectivity receipts before h1",flush=True)


def check_height(args,height):
    root=Path(args.work)
    gateway=root/"gateway"
    records={}
    for host in "abc":
        record=net.base.load(Path(args.height_dir)/f"height-{height}-{host}.json")
        exact(record,host,"height")
        records[host]=record
    fly=barrier(gateway/f"fly-height-{height}.json")
    exact(fly,"d","height")
    records["d"]=fly
    required(all(r["height"]==height and r["quorumAtLeast"]==3 and
                 r["oneLocalSignerQCVerified"] is True for r in records.values()),
             "real V2 certified h%d missing" % height)
    required(len({r["headerHash"] for r in records.values()})==1,
             "cross-provider V2 Byzantine fork/conflicting QC")
    required(sum(r["locallyScheduledProposer"] for r in records.values())==1,
             "exactly one real scheduled proposer required")
    required(sum(r["observerOnRunnerCQCVerified"] for r in records.values())==1,
             "real nonvoting GH observer must certify signed V2 QC")
    required(len({r["bootFingerprint"] for r in records.values()})==4,
             "four distinct VM kernel receipts required at both heights")
    if height==2:
        first=net.base.load(Path(args.public)/"height-1-a.json")
        required(first["headerHash"]!=records["a"]["headerHash"],
                 "V2 height-two must not reuse height-one hash")
    shutil.copyfile(gateway/f"fly-height-{height}.json",
                    Path(args.public)/f"height-{height}-d.json")
    flyproof=gateway/f"fly-proof-{height}.json"
    if flyproof.is_file():
        snapshot=net.base.load(flyproof)
        assert snapshot["Header"]["Height"]==height
        assert len(snapshot["Certificate"]["Votes"])>=3
        shutil.copyfile(flyproof,Path(args.public)/f"proof-{height}.json")
    if records["d"]["locallyScheduledProposer"]:
        required(flyproof.is_file(),"Fly scheduled proposer omitted actual QC snapshot")
    else:
        required(not flyproof.exists(),"Fly cannot forge non-proposer snapshot")
    if height==1:
        # Keep Fly at h1 until B and C have independently checked the
        # exact four signed QC receipts and published h1-checked barriers.
        net.base.dump(gateway/"gh-height-1-validated.json",
                      {"height":1,"headerHash":records["a"]["headerHash"]})
    else:
        if os.environ.get("ZEPHYR_V2_LIVE_CROSS_PROVIDER_FAULT")=="1":
            # Never complete the Fly VM before the real two-provider fault.
            net.base.dump(gateway/"gh-phase.json",
                          {"height":2,"done":False,"abort":False,
                           "faultMode":True,"faultStage":"prepared"})
        else:
            net.base.dump(gateway/"gh-phase.json",
                          {"height":2,"done":True,"abort":False})
    print(f"PASS: REAL 3GH +1Fly V2 h{height}: four independently observed >=3/4 signed QCs",
          flush=True)



def advance_two(args):
    gateway=Path(args.work)/"gateway"
    h1=net.base.load(gateway/"gh-height-1-validated.json")
    assert h1["height"]==1 and re.fullmatch(r"[a-f0-9]{64}",h1["headerHash"])
    for host in "bc":
        receipt=net.base.load(Path(args.height_dir)/f"h1checked-{host}.json")
        exact(receipt,host,"height-check")
        assert receipt["height"]==1 and receipt["headerHash"]==h1["headerHash"]
        assert receipt["fourProviderReceiptQuorumVerified"] is True
    net.base.dump(gateway/"gh-phase.json",
                  {"height":2,"done":False,"abort":False})
    print("PASS: h2 unblocked only after Fly and ALL 3 GH VM h1 QC barriers",flush=True)


def fault_stage(args):
    """GH-a only: bind all four original VM receipts before opening NEXT phase.

    Local unit tests exercise public provenance policy only; this procedure does
    not itself prove a live Fly SIGKILL, signed h3, or independent operators.
    """
    required(os.environ.get("ZEPHYR_V2_LIVE_CROSS_PROVIDER_FAULT")=="1",
             "fault orchestration must be explicit, never baseline h1/h2")
    stage=args.fault_stage
    required(stage in fault.PHASES, "unsupported Fly two-provider phase")
    gateway=Path(args.work)/"gateway"
    published=net.base.load(gateway/"gh-all-peers.json")
    required(isinstance(published,dict) and set(published)==set("abcd"),
             "original four GH/Fly VM signed genesis roster missing")
    old=net.base.load(Path(args.public)/"height-2-a.json")
    exact(old,"a","height")
    required(old.get("height")==2 and old.get("oneLocalSignerQCVerified") is True
             and re.fullmatch(r"[a-f0-9]{64}",old.get("headerHash","")),
             "original genuine signed h2 unavailable")
    records={}
    for host in "abc":
        item=fault.read(Path(args.fault_dir)/f"fault-{stage}-{host}.json")
        records[host]=item
    fly=barrier(gateway/f"fly-fault-{stage}.json")
    records["d"]=fly
    for host,receipt in records.items():
        required(receipt.get("bootFingerprint")==published[host].get("bootFingerprint"),
                 "original VM replaced between authentic h2 QC and fault phase")
        required(receipt.get("previousHeaderHash")==old["headerHash"],
                 "original certified h2 tip changed during cross-provider fault")
    prev=None
    if stage!="prepared":
        earlier=fault.PHASES[fault.PHASES.index(stage)-1]
        prev=fault.read(gateway/f"gh-fault-plan-{earlier}.json")
        required(prev.get("phase")==earlier,
                 "missing immutable previous GH signed-h2 fault barrier")
    plan=fault.validate_stage(records,stage,prev)
    target=gateway/f"gh-fault-plan-{stage}.json"
    required(not target.exists(), "fault stage cannot equivocate after publication")
    net.base.dump(target,plan)
    net.base.dump(Path(args.public)/f"fault-plan-{stage}.json",plan)
    next_index=fault.PHASES.index(stage)+1
    next_stage=(fault.PHASES[next_index]
                if next_index<len(fault.PHASES) else "h3")
    net.base.dump(gateway/"gh-phase.json",
                  {"height":2 if next_stage!="h3" else 3,
                   "done":False,"abort":False,
                   "faultMode":True,"faultStage":next_stage})
    print(f"PASS: four original GH/Fly boot fingerprints, signed h2, and "
          f"public-only {stage} barrier; next={next_stage}",flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase",choices=("start","genesis","peers","connected","height1","advance2","height2","fault-stage"))
    parser.add_argument("--work",required=True)
    parser.add_argument("--public",required=True)
    parser.add_argument("--ssh-known-hosts")
    parser.add_argument("--peer-dir")
    parser.add_argument("--connected-dir")
    parser.add_argument("--height-dir")
    parser.add_argument("--fault-stage",choices=fault.PHASES)
    parser.add_argument("--fault-dir")
    args=parser.parse_args()
    assert os.environ.get("GITHUB_REPOSITORY")=="the-code-learner/Zephyr-Chain"
    assert re.fullmatch(r"[a-f0-9]{40}",os.environ["GITHUB_SHA"])
    assert re.fullmatch(r"[1-9][0-9]{0,17}",os.environ["GITHUB_RUN_ID"])
    assert re.fullmatch(r"[1-9][0-9]{0,6}",os.environ["GITHUB_RUN_ATTEMPT"])
    root=Path(args.work)
    assert root.is_absolute() and root.is_dir()
    assert root.stat().st_mode & 0o077 == 0
    if args.phase=="start":
        (root/"gateway").mkdir(mode=0o700,exist_ok=False)
        start(args)
    elif args.phase=="genesis":put_genesis(args)
    elif args.phase=="fault-stage":fault_stage(args)
    elif args.phase=="peers":all_peers(args)
    elif args.phase=="connected":all_connected(args)
    elif args.phase=="height1":check_height(args,1)
    elif args.phase=="advance2":advance_two(args)
    else:check_height(args,2)


if __name__=="__main__":
    try: main()
    except Exception as exc:
        print("ZEPHYR 3GH + 1FLY LIVE 3/4 CHECKPOINT DENIED:",
              type(exc).__name__, file=sys.stderr)
        sys.exit(1)
