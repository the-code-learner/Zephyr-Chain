#!/usr/bin/env python3
"""Real same-host V2 QUIC or TCP 4/7-process signed QC lab; not production."""
import argparse
import http.client
import os
import signal
import shutil
import hashlib
import stat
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



def capture_certified_state_for_rollback(state_dir, socket_path):
    """Make an explicitly private, bounded h3 snapshot of mutable state only.

    The test harness calls this ONLY while the owning V2 process is dead,
    after SIGKILL and stale lab socket cleanup, before the next height-four
    proposal. It NEVER snapshots signer keys/journals or external anchors.
    """
    state = Path(state_dir)
    info = state.lstat()
    assert state.is_absolute() and state.resolve() == state
    assert stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
    assert not stat.S_IMODE(info.st_mode) & 0o077
    assert Path(socket_path) == state / "lab-control.sock"
    snapshot = state.with_name(state.name + ".rollback-h3-lab-snapshot")
    assert not snapshot.exists() and snapshot.parent == state.parent
    seen, length = 0, 0
    for base, directories, filenames in os.walk(state, followlinks=False):
        for name in directories + filenames:
            p = Path(base) / name
            kind = p.lstat()
            assert kind.st_uid == os.geteuid()
            assert stat.S_ISREG(kind.st_mode) or stat.S_ISDIR(kind.st_mode), (
                "no symlinks, sockets, devices or other untrusted rollback file types", p)
            seen += 1
            if stat.S_ISREG(kind.st_mode):
                length += kind.st_size
            assert seen <= 2048 and length <= 128 << 20, (
                "unbounded private certified-history snapshot refused", seen, length)
    assert (state / "certified-history.log").is_file()
    assert (state / "global-commit.journal").is_file()
    assert (state / "observer-session-started").is_file()
    shutil.copytree(state, snapshot, symlinks=True)
    assert (snapshot / "certified-history.log").is_file()
    assert (snapshot / "global-commit.journal").is_file()
    return snapshot


def reject_full_directory_rollback_with_external_anchor(
        process, node, socket_path, prior_snapshot, command, anchor_path):
    """Prove ONE same-host local high-water survives mutable h3 disk rollback.

    The real height-four validator must first complete and fsync a signed QC.
    The private anchor remains at height four OUTSIDE the rollback directory.
    After SIGKILL, replace only the mutable local state with a coherent
    before-h4 version, then attempt the same P-256 signer startup. Any
    successful listener/startup is a critical failure of this experiment.
    """
    assert process.poll() is None, "rollback victim already died"
    anchor = Path(anchor_path)
    anchor_info = anchor.lstat()
    assert anchor.is_absolute() and anchor.resolve() == anchor
    assert anchor_info.st_uid == os.geteuid() and stat.S_ISREG(anchor_info.st_mode)
    assert stat.S_IMODE(anchor_info.st_mode) == 0o600
    if not anchor.read_bytes():
        raise AssertionError("no monotonic anchor record before rollback")
    anchor_hash = hashlib.sha256(anchor.read_bytes()).hexdigest()
    process.kill()
    process.wait(timeout=12)
    assert process.returncode == -signal.SIGKILL, "rollback test did not crash real signer"
    if process.stdout:
        process.stdout.close()
    mutable = Path(node["dataDir"])
    control_path = Path(socket_path)
    assert control_path == mutable / "lab-control.sock"
    owner = mutable.lstat()
    socket_info = control_path.lstat()
    assert stat.S_ISDIR(owner.st_mode) and not stat.S_IMODE(owner.st_mode) & 0o077
    assert owner.st_uid == os.geteuid() and stat.S_ISSOCK(socket_info.st_mode)
    assert socket_info.st_uid == os.geteuid() and stat.S_IMODE(socket_info.st_mode) == 0o600
    with socket.socket(socket.AF_UNIX) as probe:
        probe.settimeout(.4)
        try:
            probe.connect(str(control_path))
        except (ConnectionRefusedError, FileNotFoundError):
            pass
        else:
            raise AssertionError("cannot replace live lab control socket")
    control_path.unlink()
    post_height_four = mutable.with_name(mutable.name + ".post-h4-snapshot")
    assert not post_height_four.exists()
    mutable.rename(post_height_four)
    assert not mutable.exists()
    shutil.copytree(prior_snapshot, mutable, symlinks=True)
    assert hashlib.sha256(anchor.read_bytes()).hexdigest() == anchor_hash
    attempt = subprocess.run(
        command, capture_output=True, text=True, timeout=30, check=False)
    if attempt.returncode == 0 or attempt.stdout.strip():
        raise AssertionError("coherent local history rollback started untrusted validator")
    # Specifically bind the refusal to the external high-water ancestor,
    # rather than accepting an unrelated bad path, parse error or journal
    # lock failure as an antirollback proof.
    expected = "untrusted or unproven external finalized checkpoint"
    if ("v2 lab validator startup refused:" not in attempt.stderr or
            expected not in attempt.stderr.lower()):
        raise AssertionError(
            "rollback was not denied by its independent local checkpoint floor: " +
            attempt.stderr[-400:])
    return {
        "kind": "ZEPHYR_V2_LAB_LOCAL_EXTERNAL_ANCHOR_ROLLBACK_FENCE_V1",
        "status": "PASS",
        "scope": "one_github_vm_only_separate_local_high_water_not_independent_operator",
        "restoredMutableStateHeight": 3,
        "externalLocalHighWaterHeight": 4,
        "samePreCrashSignerKeyAndJournal": True,
        "sameHostProviderCount": 1,
        "postH4RollbackStartupRefused": True,
        "refusalWasAnchorOrCertifiedRecovery": True,
        "separateLocalAnchorSHA256": anchor_hash,
        "externallyMonotonicWitnessProven": False,
        "wholePhysicalVolumeRollbackProtected": False,
        "independentOperatorCustody": False,
        "externalSignedOperatorWitnessVerified": False,
        "certifiedBFTUnlockImplemented": False,
    }


def reject_coupled_local_rollback_against_operator_checkpoint(
        process, node, socket_path, prior_snapshot, command, anchor_path,
        anchor_h3_bytes, fixture, committed, evidence):
    """Rollback BOTH mutable state and local h/w, fence with operator-pinned h4.

    The only independent component here is the *trust input's location*:
    all test bits run on ONE GitHub VM and the operator provides the hash.
    This does NOT establish an independently operated remote publisher.
    """
    assert process.poll() is None
    local_anchor = Path(anchor_path)
    anchor_info = local_anchor.lstat()
    assert stat.S_ISREG(anchor_info.st_mode) and stat.S_IMODE(anchor_info.st_mode) == 0o600
    assert anchor_info.st_uid == os.geteuid() and 0 < len(anchor_h3_bytes) <= 1 << 20
    h4_anchor = local_anchor.read_bytes()
    assert h4_anchor != anchor_h3_bytes, "local high-water never advanced to height four"
    assert 0 < len(h4_anchor) <= 1 << 20
    public = {
        "headerHash": committed["headerHash"],
        "height": 4,
        "networkId": fixture["networkId"],
        "validatorRoot": fixture["validatorRoot"],
    }
    # Go json.Marshal(pinnedPublicCheckpoint) yields exactly this ASCII,
    # lexicographically ordered and WITHOUT trailing newline.
    raw = json.dumps(public, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    checkpoint_path = local_anchor.with_name(local_anchor.stem + "-pinned-h4.json")
    assert not checkpoint_path.exists() and checkpoint_path.parent == local_anchor.parent
    fd = os.open(str(checkpoint_path),
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as target:
        target.write(raw)
        target.flush()
        os.fsync(target.fileno())
    cp_pin = hashlib.sha256(raw).hexdigest()
    assert hashlib.sha256(checkpoint_path.read_bytes()).hexdigest() == cp_pin

    process.kill()
    process.wait(timeout=12)
    assert process.returncode == -signal.SIGKILL
    if process.stdout:
        process.stdout.close()
    mutable = Path(node["dataDir"])
    control_path = Path(socket_path)
    assert control_path == mutable / "lab-control.sock"
    owner = mutable.lstat()
    endpoint_info = control_path.lstat()
    assert stat.S_ISDIR(owner.st_mode) and owner.st_uid == os.geteuid()
    assert not stat.S_IMODE(owner.st_mode) & 0o077
    assert stat.S_ISSOCK(endpoint_info.st_mode)
    assert endpoint_info.st_uid == os.geteuid() and stat.S_IMODE(endpoint_info.st_mode) == 0o600
    with socket.socket(socket.AF_UNIX) as probe:
        probe.settimeout(.4)
        try:
            probe.connect(str(control_path))
        except (ConnectionRefusedError, FileNotFoundError):
            pass
        else:
            raise AssertionError("coupled rollback cannot unlink live Unix control endpoint")
    control_path.unlink()

    # Deliberately perform the attack the previous stage did NOT simulate:
    # coherent mutable-dir rollback AND the entire local anchor file rollback
    # to the matching old height. No trusted external pin is modified.
    old_tree = mutable.with_name(mutable.name + ".post-h4-coupled-rollback")
    assert not old_tree.exists() and not mutable.is_symlink()
    mutable.rename(old_tree)
    shutil.copytree(prior_snapshot, mutable, symlinks=True)
    with local_anchor.open("r+b", buffering=0) as anchor_file:
        anchor_file.truncate(0)
        anchor_file.write(anchor_h3_bytes)
        anchor_file.flush()
        os.fsync(anchor_file.fileno())
    assert local_anchor.read_bytes() == anchor_h3_bytes
    assert hashlib.sha256(checkpoint_path.read_bytes()).hexdigest() == cp_pin

    # The independently supplied public PIN must be the cause of the
    # denial. The now-coherent h3 local history and h3 anchor alone
    # cannot prove the previously finalized height-four successor.
    pinned_command = command + [
        "-trusted-checkpoint-json", str(checkpoint_path),
        "-trusted-checkpoint-sha256", cp_pin,
    ]
    failed = subprocess.run(
        pinned_command, capture_output=True, text=True, timeout=30, check=False)
    expected = "untrusted or unproven external finalized checkpoint"
    if failed.returncode == 0 or failed.stdout.strip() or (
            "v2 lab validator startup refused:" not in failed.stderr or
            expected not in failed.stderr.lower()):
        raise AssertionError(
            "coherent h3 local anchor+state rollback was NOT fenced by operator pin: " +
            failed.stderr[-400:])
    receipt = {
        "kind": "ZEPHYR_V2_LAB_OPERATOR_PINNED_PUBLIC_H4_CHECKPOINT_FENCE_V1",
        "status": "PASS",
        "scope": "one_github_vm_only_out_of_band_digest_pinned_by_same_operator_not_remote_custody",
        "validatorCount": len(fixture["validators"]),
        "providerCount": 1,
        "physicalHostCount": 1,
        "mutatedLocalStateRestoredHeight": 3,
        "mutatedLocalHighWaterRestoredHeight": 3,
        "trustedOperatorPublicCheckpointHeight": 4,
        "trustedOperatorCheckpointSHA256": cp_pin,
        "trustedOperatorCheckpointHash": public["headerHash"],
        "hadLocallyCertifiedSignedHeightFour": True,
        "samePrivateSigningKeyAndProtectedJournal": True,
        "rejectedPinnedExternalAncestorMismatch": True,
        "externallyMonotonicWitnessProven": False,
        "independentOperatorCustody": False,
        "productionRemoteWitnessAuthenticated": False,
        "globallyEnforcedSignerFloor": False,
        "certifiedBFTUnlockImplemented": False,
    }
    with (evidence / "v2-operator-public-pin-coupled-rollback-refusal.json").open("w") as out:
        json.dump(receipt, out, sort_keys=True, indent=2)
    return receipt


def restart_validator_and_finalize_height_four(
        processes, handles, infos, nodes, sockets, addresses,
        observer_socket, observer_address, fixture, binary, transport,
        evidence, count, quorum, abrupt_crash=False, anchor_path=None,
        rollback_proof=False, coupled_anchor_rollback_proof=False):
    """Restart ONE actual signer OS process from QC history and journal.

    Crucially, a verified local historical replay MUST NOT be represented as
    a fresh in-memory QC. After a true process restart, require that signer
    to vote on an independently verified fresh height-four block.
    ONE GitHub host, no independent-witness freshness or operator separation.
    """
    import base64

    index = count - 1
    old = processes[index]
    old_pid = old.pid
    old_peer = infos[index]["peerId"]
    assert old.poll() is None, "cannot claim restart of an already-dead validator"
    if abrupt_crash:
        old.kill()  # SIGKILL: no signal handler, no graceful fsync or socket cleanup.
    else:
        old.terminate()
    try:
        old.wait(timeout=12)
    except subprocess.TimeoutExpired:
        old.kill()
        old.wait(timeout=5)
    assert old.returncode is not None
    if abrupt_crash:
        assert old.returncode == -signal.SIGKILL, "unexpected crash mode"
    if old.stdout:
        old.stdout.close()
    handles[index].close()
    node = nodes[index]
    socket_path = sockets[index]
    stale_socket_cleaned = False
    if abrupt_crash:
        # The private Unix lab-control socket is unlinked by a graceful
        # Go shutdown, but not by SIGKILL.  Never remove an arbitrary
        # file/path: refuse if the exact owner-only socket and private
        # state directory identities do not match the caller's fixture.
        parent = Path(node["dataDir"])
        sock = Path(socket_path)
        parent_info = parent.lstat()
        sock_info = sock.lstat()
        assert sock == parent / "lab-control.sock"
        assert parent.resolve() == parent and parent_info.st_uid == os.geteuid()
        assert stat.S_ISDIR(parent_info.st_mode) and not (parent_info.st_mode & 0o077)
        assert stat.S_ISSOCK(sock_info.st_mode) and sock_info.st_uid == os.geteuid()
        assert stat.S_IMODE(sock_info.st_mode) == 0o600
        # The original listener died with its only owner process; a live
        # socket owned by any unrelated server is NEVER admissible.
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(.4)
            try:
                probe.connect(socket_path)
            except (ConnectionRefusedError, FileNotFoundError):
                pass
            else:
                raise AssertionError("SIGKILL lab socket is still actively served")
        sock.unlink()
        stale_socket_cleaned = True
    rollback_snapshot = None
    anchor_h3_bytes = None
    if rollback_proof:
        assert abrupt_crash and anchor_path is not None, (
            "full mutable-dir rollback requires separately located local floor")
        rollback_snapshot = capture_certified_state_for_rollback(
            node["dataDir"], socket_path)
        if coupled_anchor_rollback_proof:
            anchor_file = Path(anchor_path)
            anchor_info = anchor_file.lstat()
            assert stat.S_ISREG(anchor_info.st_mode)
            assert stat.S_IMODE(anchor_info.st_mode) == 0o600
            anchor_h3_bytes = anchor_file.read_bytes()
            assert 0 < len(anchor_h3_bytes) <= 1 << 20
    command = [
        binary, "-acknowledge-lab-only", "-genesis", fixture["genesisFile"],
        "-expected-network-id", fixture["networkId"],
        "-expected-validator-root", fixture["validatorRoot"],
        "-data-dir", node["dataDir"],
        "-signing-journal-dir", node["journalDir"],
        "-private-key-der", node["keyFile"],
        "-listen", listen_for_node(node, transport),
        "-lab-control-socket", socket_path,
    ]
    if anchor_path is not None:
        command.extend(["-external-anchor", anchor_path])
    log = (evidence / f'qc-node-{node["index"]:02d}-RESTART.stderr.log').open("w")
    handles[index] = log
    replacement = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=log, text=True, bufsize=1)
    processes[index] = replacement
    info = ready(replacement, timeout=60)
    assert info["mode"] == "lab-validator-not-mainnet"
    assert info["networkId"] == fixture["networkId"]
    assert info["validatorRoot"] == fixture["validatorRoot"]
    assert info["peerId"] == old_peer, (
        "restart silently replaced the persisted libp2p operator transport identity",
        old_peer, info["peerId"])
    assert info["finalizedHeight"] == 3, (
        "crash/restart did not QC-replay height-three certified history", info)
    assert replacement.pid != old_pid
    status_code, historical = control(socket_path, "GET", "/status")
    assert status_code == 503 and historical == {
        "height": 3,
        "qcVerified": False,
        "localCertifiedHistoryReplayed": True,
        "liveCertificateUnavailable": True,
    }, ("restarted validator falsely advertised fresh finality", status_code, historical)
    code, schedule = control(socket_path, "GET", "/scheduled-proposer")
    assert code == 200 and schedule["height"] == 4, (
        "restarted validator forgot the last locally certified height", code, schedule)

    # Discard former ephemeral TCP/QUIC socket addresses and redial only
    # the persisted authenticated PeerID at its new exact local multiaddr.
    infos[index] = info
    addresses[index] = endpoint(info, transport)
    for i, socket_path in enumerate(sockets):
        pinned = [address for j, address in enumerate(addresses) if j != i]
        pinned.append(observer_address)
        code, result = control(socket_path, "POST", "/connect", {"peers": pinned})
        assert code == 200 and result.get("connectedPeers") == count, (
            "failed to authenticate/rejoin restarted lab signer", i, code, result)

    scheduled = [control(sock, "GET", "/scheduled-proposer") for sock in sockets]
    winners = [i for i, (code, obj) in enumerate(scheduled)
               if code == 200 and obj == {"height": 4, "scheduled": True}]
    assert len(winners) == 1, (
        "recovery did not resolve exactly one scheduled height-four proposer", scheduled)
    proposer = winners[0]
    code, committed = control(sockets[proposer], "POST", "/propose")
    assert code == 200 and committed.get("height") == 4 and (
        committed.get("qcVerified") and committed.get("voteCount", 0) >= quorum), (
        "recovered V2 validator did not rejoin a live signed height-four QC",
        code, committed)
    assert committed["snapshot"]["Certificate"]["Height"] == 4
    expected_public = json.load(open(fixture["genesisFile"]))["validators"][index]["consensusPublicKey"]
    votes = committed["snapshot"]["Certificate"]["Votes"]
    assert any(base64.b64decode(v["PublicKey"], validate=True).hex() == expected_public
               for v in votes), (
        "height-four QC finalized WITHOUT an actual vote by the restarted signer")
    header_hash = committed["headerHash"]
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        observed = [control(sock, "GET", "/status") for sock in sockets]
        if all(code == 200 and obj.get("height") == 4 and obj.get("qcVerified") and
               obj.get("headerHash") == header_hash and
               obj.get("voteCount", 0) >= quorum for code, obj in observed):
            break
        time.sleep(.2)
    else:
        raise AssertionError(f"all 4/7 validator replicas did not restore fresh QC: {observed!r}")
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        code, final_observer = control(observer_socket, "GET", "/status")
        if (code == 200 and final_observer.get("height") == 4 and
                final_observer.get("qcVerified") and
                final_observer.get("headerHash") == header_hash and
                final_observer.get("voteCount", 0) >= quorum and
                final_observer.get("isValidator") is False):
            break
        time.sleep(.2)
    else:
        raise AssertionError("nonvoting observer missed live signed QC after true process restart")

    with (evidence / "v2-height-4-after-true-process-restart.json").open("w") as output:
        json.dump(committed["snapshot"], output, sort_keys=True)
    rollback_receipt = None
    if rollback_proof:
        assert rollback_snapshot is not None and anchor_path is not None
        if coupled_anchor_rollback_proof:
            assert anchor_h3_bytes is not None
            rollback_receipt = reject_coupled_local_rollback_against_operator_checkpoint(
                replacement, node, socket_path, rollback_snapshot, command, anchor_path,
                anchor_h3_bytes, fixture, committed, evidence)
        else:
            rollback_receipt = reject_full_directory_rollback_with_external_anchor(
                replacement, node, socket_path, rollback_snapshot, command, anchor_path)
            with (evidence / "v2-local-external-anchor-rollback-refusal.json").open("w") as out:
                json.dump(rollback_receipt, out, sort_keys=True, indent=2)
    receipt = {
        "kind": "ZEPHYR_V2_ONE_HOST_REAL_SIGNER_PROCESS_RESTART_V1",
        "status": "PASS",
        "scope": "one_github_host_local_qc_history_replay_and_new_signed_commit_only",
        "validatorCount": count,
        "providerCount": 1,
        "physicalHostCount": 1,
        "restartedValidatorIndex": index,
        "previousPID": old_pid,
        "restartedPID": replacement.pid,
        "restartMode": "SIGKILL" if abrupt_crash else "SIGTERM",
        "staleOwnerOnlyLabSocketCleaned": stale_socket_cleaned,
        "persistedPinnedPeerID": old_peer,
        "replayedLocalHeight": 3,
        "recoveredStatusHTTP": status_code,
        "replayedStatusExplicitlyNotLiveQC": True,
        "scheduledHeightAfterRestart": 4,
        "newVerifiedSignedHeight": 4,
        "newCertifiedHeaderHash": header_hash,
        "newQCIncludesRestartedKey": True,
        "newQCVoteCount": committed["voteCount"],
        "independentNonvotingObserverConfirmed": True,
        "separateOperatorCustody": False,
        "independentPhysicalHosts": False,
        "externallyMonotonicWitnessProven": False,
        "rollbackAttempt": rollback_receipt,
        "certifiedBFTUnlockImplemented": False,
    }
    with (evidence / "v2-true-process-restart-recovery.json").open("w") as output:
        json.dump(receipt, output, indent=2, sort_keys=True)
    return committed, final_observer, receipt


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
    parser.add_argument("--restart-recovery", action="store_true",
                        help="after fault recovery, restart an actual validator OS process and require signed height 4")
    parser.add_argument("--abrupt-crash-recovery", action="store_true",
                        help="SIGKILL instead of SIGTERM; strictly clean stale owner-only lab control socket")
    parser.add_argument("--external-anchor-root",
                        help="separate private absolute local high-water directory; cannot prove independent custody")
    parser.add_argument("--rollback-proof", action="store_true",
                        help="force h3 coherent mutable-disk rollback after h4 and require local high-water rejection")
    parser.add_argument("--coupled-anchor-rollback-proof", action="store_true",
                        help="rollback BOTH mutable state and local anchor; require separate public SHA-pinned h4 floor")
    args = parser.parse_args()
    if args.restart_recovery and not args.fault_injection:
        parser.error("--restart-recovery requires --fault-injection and signed height 3")
    if args.abrupt_crash_recovery and not args.restart_recovery:
        parser.error("--abrupt-crash-recovery requires --restart-recovery")
    if args.rollback_proof and (not args.external_anchor_root or
                                not args.abrupt_crash_recovery):
        parser.error("--rollback-proof requires --external-anchor-root and --abrupt-crash-recovery")
    if args.coupled_anchor_rollback_proof and not args.rollback_proof:
        parser.error("--coupled-anchor-rollback-proof requires --rollback-proof")
    evidence = Path(args.evidence)
    evidence.mkdir(parents=True, exist_ok=True)
    with open(args.manifest) as f:
        fixture = json.load(f)
    nodes = fixture["validators"]
    assert fixture["mode"] == "ephemeral-ci-keys-not-mainnet" and len(nodes) in (4, 7)
    count = len(nodes)
    quorum = (2 * count) // 3 + 1
    anchor_paths = None
    if args.external_anchor_root:
        root = Path(args.external_anchor_root)
        if not root.is_absolute() or str(root) != str(root.resolve(strict=False)):
            raise ValueError("external local anchor path must be canonical absolute")
        root.mkdir(mode=0o700, parents=False, exist_ok=True)
        pinned = root.lstat()
        if not stat.S_ISDIR(pinned.st_mode) or stat.S_IMODE(pinned.st_mode) != 0o700 or (
                pinned.st_uid != os.geteuid()):
            raise ValueError("external local anchor root must be owner-only directory")
        anchor_paths = [str(root / f"qc-high-water-{i:02d}.anchor") for i in range(count)]
        for node, location in zip(nodes, anchor_paths):
            relative = os.path.relpath(location, node["dataDir"])
            if relative == "." or not relative.startswith(".."+os.sep):
                raise ValueError("high-water anchor must be outside mutable validator data")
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
            if anchor_paths is not None:
                command.extend(["-external-anchor", anchor_paths[node["index"]]])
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

        restored_restart = None
        restarted_observer_state = None
        if args.restart_recovery:
            restarted, restarted_observer_state, restored_restart = (
                restart_validator_and_finalize_height_four(
                    processes, handles, infos, nodes, sockets, addresses,
                    observer_socket, observer_address, fixture, args.binary,
                    args.transport, evidence, count, quorum,
                    abrupt_crash=args.abrupt_crash_recovery,
                    anchor_path=anchor_paths[count - 1] if anchor_paths else None,
                    rollback_proof=args.rollback_proof,
                    coupled_anchor_rollback_proof=args.coupled_anchor_rollback_proof))
            assert restarted["height"] == 4 and restarted["qcVerified"]
            assert restarted["headerHash"] not in {
                certified_by_height[1]["headerHash"],
                certified_by_height[2]["headerHash"],
                certified_by_height[3]["headerHash"],
            }
            certified_by_height[4] = restarted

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
                "restartRecoveryEnabled": args.restart_recovery,
                "fullMutableDirectoryRollbackProofEnabled": args.rollback_proof,
                "coupledAnchorRollbackProofEnabled": args.coupled_anchor_rollback_proof,
                "separateLocalAnchorEnabled": anchor_paths is not None,
                "localHighWaterIndependentOperator": False,
                "abruptCrashRecoveryEnabled": args.abrupt_crash_recovery,
                "restartedValidator": restored_restart,
                "restartedNonvotingObserver": restarted_observer_state,
                "recoveredHeightFourHeaderHash": (
                    certified_by_height[4]["headerHash"] if args.restart_recovery else None),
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
        if args.restart_recovery:
            mode = "SIGKILL" if args.abrupt_crash_recovery else "SIGTERM"
            print(f"PASS: ONE-host {count} validator actual {mode} OS restart, recovered QC history at 3 with HTTP 503 no-live-QC fencing, then fresh signed height-4 QC INCLUDING restarted key and independent observer")
        if args.rollback_proof:
            if args.coupled_anchor_rollback_proof:
                print(f"PASS: ONE-host {count} V2 signer BOTH local data and high-water returned to h3; separately SHA-pinned operator h4 checkpoint refused replay. Not a real remote witness.")
            else:
                print(f"PASS: ONE-host {count} protected validator full mutable h3 directory rollback refused after h4 because separately stored LOCAL high-water anchor advanced; not independent witness custody")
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
