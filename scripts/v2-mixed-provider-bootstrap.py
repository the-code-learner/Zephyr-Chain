#!/usr/bin/env python3
"""P0 strict public-key/bootstrap contract for 3 GitHub VM signers + 1 Fly VM signer.

This is a ROSTER preparation tool, NOT a provider attestation verifier, Fly
launcher, live consensus lab, or mainnet GO. Public control-plane fields
are consistency claims; independently authenticated API evidence is required
before a physical cross-provider quorum can be reported.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "zephyr_mixed_v2_fixture_helpers", HERE / "v2-multirunner-network.py")
if _spec is None or _spec.loader is None:
    raise RuntimeError("approved Zephyr V2 lab helper unavailable")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

HOSTS = tuple("abcd")
GITHUB = frozenset("abc")
FLY = "d"
KIND = "zephyr-v2-3github-1fly-public-roster-v1"
MODE = "ephemeral-public-consensus-keys-only"
ATTEST_KIND = "zephyr-cloudflare-fly-machine-control-plane-receipt-v1"
COMMON = {
    "kind", "mode", "host", "provider", "sourceSHA", "runID", "runAttempt",
    "nonce", "bootFingerprint", "validators",
}
FLY_EXTRA = {"appName", "machineID", "region", "workerVersion"}
ATTEST_KEYS = {
    "kind", "sourceSHA", "runID", "runAttempt", "nonce", "appName",
    "machineID", "region", "workerVersion", "appCreatedHTTP",
    "machineCreatedHTTP", "machineState",
}


def strict_json(path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), "public JSON must be a regular, non-symlink file")
    require(0 < path.stat().st_size <= 65536, "public JSON exceeds strict maximum size")

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON key {key!r}")
            result[key] = value
        return result

    def reject_constant(value):
        raise ValueError("nonfinite JSON value is forbidden: " + value)

    return json.loads(path.read_text(encoding="utf-8"),
                      object_pairs_hook=pairs, parse_constant=reject_constant)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def full(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def context(args):
    require(full(r"[a-f0-9]{40}", args.source_sha), "exact Git commit SHA required")
    require(full(r"[1-9][0-9]{0,18}", args.run_id), "GitHub run ID required")
    require(full(r"[1-9][0-9]{0,6}", args.run_attempt), "GitHub run attempt required")
    require(full(r"[a-f0-9]{32}", args.nonce), "fresh run-specific challenge nonce required")
    return {"sourceSHA": args.source_sha, "runID": args.run_id,
            "runAttempt": args.run_attempt, "nonce": args.nonce}


def ensure_public_key(validator):
    require(type(validator) is dict and set(validator) ==
            {"consensusPublicKey", "votingPower"}, "one canonical public validator required")
    require(full(r"04[a-f0-9]{128}", validator["consensusPublicKey"]),
            "uncompressed P-256 public key must have exact encoding")
    require(validator["votingPower"] == "100", "balanced fixed lab voting power only")


def fly_machine_data(app, machine, region, version):
    require(full(r"zephyr-v2-mixed-[a-z0-9-]{5,46}", app), "Fly app must be Zephyr-owned prefix")
    require(full(r"[a-f0-9]{10,36}", machine), "Fly machine ID must match Fly Machine syntax")
    require(full(r"[a-z]{3}", region), "Fly region code required")
    require(full(r"[a-f0-9]{8}-[a-f0-9-]{27,36}", version), "Worker version UUID required")
    return {"appName": app, "machineID": machine, "region": region,
            "workerVersion": version}


def check_share(share, host, expected):
    require(type(share) is dict and set(share) ==
            (COMMON | (FLY_EXTRA if host == FLY else set())),
            "unexpected/missing signer share field")
    require(share["kind"] == KIND and share["mode"] == MODE, "unapproved share schema/mode")
    require(share["host"] == host, "incorrect signer host identity")
    require(share["provider"] == ("fly.io" if host == FLY else "github-actions"),
            "host/provider confusion (four GitHub VMs never count as 3GH+Fly)")
    require(all(share[k] == v for k, v in expected.items()), "cross-source/run/nonce replay")
    require(full(r"[a-f0-9]{64}", share["bootFingerprint"]),
            "independent VM kernel boot fingerprint required")
    require(type(share["validators"]) is list and len(share["validators"]) == 1,
            "exactly one protected signer identity per VM required")
    ensure_public_key(share["validators"][0])
    if host == FLY:
        fly_machine_data(*(share[k] for k in ("appName", "machineID", "region",
                                              "workerVersion")))
    return share


def check_attestation(attestation, fly, expected):
    require(type(attestation) is dict and set(attestation) == ATTEST_KEYS,
            "Fly control-plane receipt exact schema required")
    require(attestation["kind"] == ATTEST_KIND, "unknown Fly control-plane receipt type")
    require(all(attestation[k] == v for k, v in expected.items()),
            "Fly D1 control-plane run/source/nonce mismatch")
    require(all(attestation[k] == fly[k] for k in FLY_EXTRA),
            "Fly control-plane app/machine/region/Worker version mismatch")
    require(type(attestation["appCreatedHTTP"]) is int and
            attestation["appCreatedHTTP"] == 201, "Fly app ownership unproven")
    require(type(attestation["machineCreatedHTTP"]) is int and
            attestation["machineCreatedHTTP"] in (200, 201),
            "Fly machine creation was not accepted")
    require(attestation["machineState"] in ("started", "running"),
            "Fly signer Machine not currently running in supplied control-plane receipt")
    return attestation


def export_share(args):
    expected = context(args)
    require(args.host in HOSTS, "invalid signer host")
    requested = Path(args.private_root)
    require(not requested.is_symlink(), "private signer root must not be a symlink")
    work = requested.resolve()
    require(work.is_dir() and not work.is_symlink() and
            work.stat().st_mode & 0o077 == 0,
            "private signer root must be owner-only directory")
    # The fixture creates 4 PRIVATE keys only on this VM, one of which is used;
    # neither fixture keys nor journals may ever be published by this CLI.
    raw = subprocess.check_output([
        args.fixture, "-acknowledge-lab-only", "-dir", str(work / "fixture"),
        "-validators", "4"], text=True, timeout=60)
    manifest = json.loads(raw)
    require(manifest["mode"] == "ephemeral-ci-keys-not-mainnet" and
            len(manifest["validators"]) == 4, "untrusted fixture binary")
    genesis = strict_json(manifest["genesisFile"])
    base.assert_public_genesis(genesis, 4)
    node = genesis["validators"][0]
    ensure_public_key(node)
    share = {
        **expected, "kind": KIND, "mode": MODE, "host": args.host,
        "provider": "fly.io" if args.host == FLY else "github-actions",
        "bootFingerprint": base.boot_fingerprint(), "validators": [node],
    }
    if args.host == FLY:
        share.update(fly_machine_data(args.fly_app, args.fly_machine,
                                      args.fly_region, args.worker_version))
    else:
        require(not any((args.fly_app, args.fly_machine, args.fly_region,
                         args.worker_version)), "Fly control-plane fields on GH VM")
    base.dump(args.public_share, share)
    # Private fixture never enters public share. Keep private manifest owner-only.
    base.dump(work / "private-manifest.json", manifest)
    print("ZEPHYR_V2_MIXED_PUBLIC_SIGNER_KEY_EXPORTED_ONLY, not a Fly provision or signed QC")


def assemble(args):
    expected = context(args)
    require(len(args.share) == 4, "four independent VM signer public shares required")
    received = {}
    for path in args.share:
        item = strict_json(path)
        host = item.get("host") if type(item) is dict else None
        require(host in HOSTS and host not in received, "duplicate/unknown signer host")
        received[host] = check_share(item, host, expected)
    require(set(received) == set(HOSTS), "require GH a/b/c + Fly d")
    boots = [received[h]["bootFingerprint"] for h in HOSTS]
    require(len(set(boots)) == 4, "four distinct kernel boot fingerprints required")
    keys = [received[h]["validators"][0] for h in HOSTS]
    require(len({x["consensusPublicKey"] for x in keys}) == 4,
            "duplicate signer key/unauthorized vote identity")
    fly = received[FLY]
    attest = strict_json(args.fly_attestation)
    check_attestation(attest, fly, expected)

    template = strict_json(args.genesis_template)
    base.assert_public_genesis(template, 4)
    require(template["validators"][0] ==
            received[args.local_host]["validators"][0],
            "refuse genesis template not bound to local protected signer")
    genesis = {**template, "validators": keys}
    base.assert_public_genesis(genesis, 4)
    # Hashes/anchors must come from the REAL Go canonical genesis/validator-root
    # implementation, not a Python approximation of consensus encoding.
    output = Path(args.public_genesis)
    require(output.resolve() != Path(args.genesis_template).resolve(),
            "cannot overwrite the local fixture genesis template")
    base.dump(output, genesis)
    anchors = json.loads(subprocess.check_output([
        args.anchors, "-acknowledge-lab-only", "-genesis", str(output)],
        text=True, timeout=30))
    require(type(anchors) is dict and
            all(full(r"[a-f0-9]{64}", anchors.get(k)) for k in
                ("networkId", "validatorRoot")),
            "Go V2 canonical genesis anchors failed")
    base.dump(args.public_pins, anchors)

    summary = {
        **expected, "kind": KIND, "providerTopologyClaim": {
            "github-actions": ["a", "b", "c"], "fly.io": ["d"],
        },
        "flyMachineID": fly["machineID"], "flyAppName": fly["appName"],
        "cloudflareWorkerVersion": fly["workerVersion"],
        "validatorCount": 4, "distinctPublicSignerKeys": 4,
        "distinctVMKernelClaims": 4,
        "genesisSHA256": hashlib.sha256(
            output.read_bytes()).hexdigest(),
        "networkId": anchors["networkId"],
        "validatorRoot": anchors["validatorRoot"],
        "operatorIndependenceProven": False,
        "providerMachineOriginCryptographicallyAttested": False,
        "liveFlyMachineIndependentlyQueriedHere": False,
        "realCrossProviderLibp2pVerified": False,
        "crossProviderSignedQCVerified": False,
        "mainnetGO": False,
        "scope": "public-boot-roster-only-no-remote-provider-attestation-or-live-finality",
    }
    base.dump(args.public_summary, summary)
    print("PASS: fail-closed 3GH+1Fly V2 PUBLIC ROSTER and canonical Go genesis anchors")
    print("UNPROVEN: physical provider origin, cross-provider signed finality, operator independence")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("export-share", "assemble"))
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--host", choices=HOSTS)
    parser.add_argument("--fixture")
    parser.add_argument("--private-root")
    parser.add_argument("--public-share")
    parser.add_argument("--fly-app")
    parser.add_argument("--fly-machine")
    parser.add_argument("--fly-region")
    parser.add_argument("--worker-version")
    parser.add_argument("--share", action="append", default=[])
    parser.add_argument("--local-host", choices=HOSTS)
    parser.add_argument("--fly-attestation")
    parser.add_argument("--genesis-template")
    parser.add_argument("--anchors")
    parser.add_argument("--public-genesis")
    parser.add_argument("--public-pins")
    parser.add_argument("--public-summary")
    args = parser.parse_args()
    if args.phase == "export-share":
        require(all((args.host, args.fixture, args.private_root, args.public_share)),
                "export requires host, fixture, owner-only private-root and public-share")
        export_share(args)
    else:
        require(all((args.local_host, args.genesis_template, args.fly_attestation,
                     args.anchors, args.public_genesis, args.public_pins,
                     args.public_summary)), "assemble requires Go anchors and output paths")
        assemble(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("ZEPHYR V2 3GH+1FLY PUBLIC BOOTSTRAP CONTRACT FAILED:",
              repr(exc), file=sys.stderr)
        sys.exit(1)
