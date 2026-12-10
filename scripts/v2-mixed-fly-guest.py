#!/usr/bin/env python3
"""Fly Machine side of a true 3 GitHub VM + 1 Fly VM ephemeral V2 signer lab.

Runs ONLY after a source/run/nonce-pinned Cloudflare Worker Fly launch. No
GitHub/Fly/Cloudflare secrets are read or installed on the VM. One public
P-256 signer share is sent to GitHub runner A's nonce-fenced TLS callback;
private DER, journal and consensus state never leave the Fly VM.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "zephyr_mixed_guest_network", HERE / "v2-mixed-provider-network.py")
if _spec is None or _spec.loader is None:
    raise RuntimeError("approved GH/Fly V2 network driver unavailable")
net = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(net)
BOOTSTRAP = HERE / "v2-mixed-provider-bootstrap.py"
RELAY_FINGERPRINT = "SHA256:5uQ6VobmUpY4wyMmm5jnAwFtt3aX06WYDDM4ER+2WUw"


def require(condition, why):
    if not condition:
        raise RuntimeError(why)


def gateway(args, method, endpoint, payload=None, maximum=100000):
    url = "https://" + args.relay_host + "/v1/" + endpoint
    require(re.fullmatch(r"[a-z0-9-]{4,80}\.tunnl\.gg", args.relay_host),
            "only pinned SSH-relay-hostname accepted")
    raw = json.dumps(payload, sort_keys=True).encode() if payload is not None else None
    req = urllib.request.Request(
        url, data=raw, method=method,
        headers={
            "X-Zephyr-Nonce": args.nonce,
            "X-Zephyr-Callback-Secret": args.callback_secret,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "Zephyr-Fly-P256-Devnet-Guest/1",
        })
    last = None
    for _ in range(75):
        try:
            with urllib.request.urlopen(req, timeout=7) as res:
                require(res.status == 200, "relay response must be 200")
                result = res.read(maximum+1)
                require(len(result) <= maximum, "gateway response too large")
                return json.loads(result)
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError,
                ConnectionError) as err:
            last = type(err).__name__  # do not leak public challenge URL/nonce
        time.sleep(2)
    raise RuntimeError(f"GH-a ephemeral relay never served validated {endpoint}: {last}")


def build_pair(root, name):
    output = root / name
    subprocess.run(["go", "build", "-trimpath", "-o", str(output),
                    "./cmd/" + name], cwd=HERE.parent, timeout=180, check=True,
                   stdout=subprocess.DEVNULL)
    require(output.is_file() and os.access(output, os.X_OK), "Go V2 build failed")
    return output


def local_private_setup(root, args, fixture):
    machine = os.getenv("FLY_MACHINE_ID", "")
    region = os.getenv("FLY_REGION", "")
    require(re.fullmatch(r"[a-f0-9]{10,36}", machine),
            "Fly guest must have genuine FLY_MACHINE_ID environment")
    require(re.fullmatch(r"[a-z]{3}", region),
            "Fly guest must have real FLY_REGION")
    if os.getenv("FLY_APP_NAME"):
        require(os.getenv("FLY_APP_NAME") == args.fly_app,
                "guest Fly app environment must match Worker-owned app")
    share = root / "fly-only-public-share.json"
    subprocess.run([
        sys.executable, str(BOOTSTRAP), "export-share",
        "--source-sha", args.source_sha,
        "--run-id", args.run_id,
        "--run-attempt", args.run_attempt,
        "--nonce", args.nonce,
        "--host", "d", "--fixture", str(fixture),
        "--private-root", str(root), "--public-share", str(share),
        "--fly-app", args.fly_app, "--fly-machine", machine,
        "--fly-region", region, "--worker-version", args.worker_version,
    ], timeout=75, check=True, stdout=subprocess.DEVNULL)
    public = net.base.load(share)
    assert public["provider"] == "fly.io" and public["machineID"] == machine
    assert len(public["validators"]) == 1
    gateway(args, "POST", "share", public)
    print("PASS: genuine Fly Machine local P-256 private key generated; ONLY public share posted",
          flush=True)
    return public


def shared_genesis(root, args, public, anchors):
    genesis = gateway(args, "GET", "genesis")
    pins = gateway(args, "GET", "pins")
    net.base.assert_public_genesis(genesis, 4)
    require(genesis["validators"][3] == public["validators"][0],
            "Fly local signer public key not exactly 4th validator in genesis")
    gpath = root / "shared-genesis.json"
    net.base.dump(gpath, genesis)
    actual = json.loads(subprocess.check_output([
        str(anchors), "-acknowledge-lab-only", "-genesis", str(gpath)],
        text=True, timeout=15))
    require(pins["networkId"] == actual["networkId"] and
            pins["validatorRoot"] == actual["validatorRoot"],
            "canonical independent V2 Go anchors differ from GH signer set")
    net.base.dump(root / "private-pins.json", actual)
    print("PASS: Fly signer pinned identical real Go V2 NetworkID and ValidatorRoot",flush=True)


def known_relay(root):
    known = root / "known-hosts"
    with known.open("w") as out:
        subprocess.run(["ssh-keyscan", "-T", "15", "-t", "ed25519",
                        "proxy.tunnl.gg"], stdout=out, stderr=subprocess.DEVNULL,
                       timeout=20, check=True)
    fingerprints = subprocess.check_output(
        ["ssh-keygen", "-lf", str(known), "-E", "sha256"], text=True, timeout=10)
    require(RELAY_FINGERPRINT in fingerprints,
            "Fly outbound SSH relay host key differs from previously reviewed pin")
    return known


def record_all(root, args, name, obj):
    require(set(obj) == set("abcd"), "exactly 3 GitHub hosts plus Fly")
    for host in "abcd":
        other = obj[host]
        assert other["host"] == host
        assert other["sourceSHA"] == args.source_sha
        assert other["runID"] == args.run_id
        assert other["runAttempt"] == args.run_attempt
        assert other["mode"] == net.MODE
        assert other["bootFingerprint"]
        net.base.dump(root / f"{name}-{host}.json", other)
    assert len({obj[h]["bootFingerprint"] for h in "abcd"}) == 4


def online(root, args, validator, public, ssh_known_hosts):
    evidence = root / "fly-only-public-evidence"
    evidence.mkdir()
    peer_file = root / "peer-d.json"
    procargs = argparse.Namespace(
        host="d", work=str(root), evidence=str(evidence),
        validator=str(validator), observer=None,
        ssh_known_hosts=str(ssh_known_hosts), rendezvous=str(peer_file))
    net.launch(procargs)
    own = net.base.load(peer_file)
    assert own["provider"] == "fly.io"
    assert own["bootFingerprint"] == public["bootFingerprint"]
    gateway(args, "POST", "ready", own)
    peers = gateway(args, "GET", "all-peers")
    record_all(root, args, "peer", peers)
    require(peers["d"] == own, "Fly own libp2p Noise PeerID changed during rendezvous")
    remote = [str(root / f"peer-{h}.json") for h in "abc"]
    con_file = root / "connected-d.json"
    net.connect(argparse.Namespace(
        host="d",work=str(root),
        local_rendezvous=str(peer_file),remote_rendezvous=remote,
        connected=str(con_file)))
    connected = net.base.load(con_file)
    gateway(args,"POST","connected",connected)
    all_connected=gateway(args,"GET","all-connected")
    record_all(root,args,"connected",all_connected)
    print("PASS: Fly V2 signer authenticated three distinct GH VM validators plus unkeyed observer",
          flush=True)
    for height in (1,2):
        deadline=time.monotonic()+210
        while time.monotonic()<deadline:
            phase=gateway(args,"GET","phase")
            if phase.get("height")==height:
                break
            if phase.get("abort") is True:
                raise RuntimeError("GH consensus coordinator aborted safely")
            time.sleep(2)
        else:
            raise RuntimeError("GH mainnet-gated h%d consensus barrier absent" % height)
        net.height(argparse.Namespace(
            host="d",work=str(root),evidence=str(evidence),height=height,
            local_rendezvous=str(peer_file),remote_rendezvous=remote,
            other_connected=[str(root/f"connected-{h}.json") for h in "abc"]))
        rec=net.base.load(evidence / f"height-{height}-d.json")
        gateway(args,"POST",f"height/{height}",rec)
        proof=evidence/f"proof-{height}.json"
        if proof.exists():
            gateway(args,"POST",f"proof/{height}",net.base.load(proof))
        print(f"PASS: genuine Fly Machine observer-checked real signed V2 QC h{height}",
              flush=True)
    deadline=time.monotonic()+180
    while time.monotonic()<deadline:
        phase=gateway(args,"GET","phase")
        if phase.get("done") is True:
            print("PASS: Fly two-provider signed V2 h1/h2 experiment finished",flush=True)
            return
        if phase.get("abort") is True:
            raise RuntimeError("GH supervisor aborted after signed QC")
        time.sleep(3)
    raise RuntimeError("GH supervisor never independently acknowledged final certified QC")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase",choices=("run",))
    parser.add_argument("--source-sha",required=True)
    parser.add_argument("--run-id",required=True)
    parser.add_argument("--run-attempt",required=True)
    parser.add_argument("--nonce",required=True)
    parser.add_argument("--callback-secret",required=True)
    parser.add_argument("--relay-host",required=True)
    parser.add_argument("--fly-app",required=True)
    parser.add_argument("--worker-version",required=True)
    args=parser.parse_args()
    require(re.fullmatch(r"[a-f0-9]{40}",args.source_sha) is not None,
            "exact GitHub SHA required")
    require(re.fullmatch(r"[a-f0-9]{32}",args.nonce) is not None,"nonce")
    require(re.fullmatch(r"[a-f0-9]{64}",args.callback_secret) is not None,
            "private callback authentication required")
    require(re.fullmatch(r"[a-f0-9-]{36}",args.worker_version) is not None,"worker UUID")
    require(re.fullmatch(r"zephyr-v2-mixed-[0-9]+-[a-f0-9]{8}",args.fly_app) is not None,
            "Zephyr-only Fly app")
    # The reviewed V2 network driver pins EVERY public receipt to GitHub's
    # actual workflow identity, including on the external Fly machine.
    os.environ["GITHUB_SHA"] = args.source_sha
    os.environ["GITHUB_RUN_ID"] = args.run_id
    os.environ["GITHUB_RUN_ATTEMPT"] = args.run_attempt
    root=Path(tempfile.mkdtemp(prefix="zephyr-fly-v2-one-"))
    root.chmod(0o700)
    try:
        fixture=build_pair(root,"v2-lab-fixture")
        anchors=build_pair(root,"v2-lab-anchors")
        validator=build_pair(root,"v2-lab-validator")
        public=local_private_setup(root,args,fixture)
        shared_genesis(root,args,public,anchors)
        known=known_relay(root)
        online(root,args,validator,public,known)
    finally:
        try:
            net.base.cleanup(argparse.Namespace(host="d",work=str(root)))
        except Exception:
            pass
        shutil.rmtree(root,ignore_errors=True)
        print("PASS: Fly ephemeral private key, journal and signer VM state destroyed",
              flush=True)


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print("ZEPHYR FLY PHYSICAL V2 SIGNER NOT CERTIFIED:",
              type(exc).__name__, file=sys.stderr)
        sys.exit(1)
