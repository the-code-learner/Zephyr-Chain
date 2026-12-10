#!/usr/bin/env python3
"""Offline relay attack checks, only localhost sockets, no GH/Fly/CF network."""
import argparse
import importlib.util
import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

HERE=Path(__file__).resolve().parent
_spec=importlib.util.spec_from_file_location(
    "zephyr_mixed_local_relay",HERE/"v2-mixed-relay.py")
relay=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(relay)

SHA="d7f032198913a2a67da0735065f56b4b217dfd34"
NONCE="abcdef0123456789abcdef0123456789"
CALLBACK_SECRET="b"*64
ARGS=dict(source_sha=SHA,nonce=NONCE,
          run_id="48531092968",run_attempt="1")
MODE="three-gh-runner-vms-and-one-fly-machine-real-p256-signers-not-independent-operators"
BOOT="a"*64
KEY="04"+"a"*128

class LocalRelayNegativeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="zephyr-gateway-test-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.root.chmod(0o700)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        args=argparse.Namespace(**ARGS,callback_secret=CALLBACK_SECRET,
                                private_root=str(self.root),port=port)
        self.server=relay.create_server(args)
        t=threading.Thread(target=self.server.serve_forever,
                           kwargs={"poll_interval":0.05},daemon=True)
        t.start()
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.server_close)
        self.host=f"http://127.0.0.1:{port}"

    def request(self,path,body=None,nonce=NONCE,callback_secret=CALLBACK_SECRET,
                content_type="application/json"):
        data=json.dumps(body).encode() if body is not None else None
        r=urllib.request.Request(
            self.host+path,data=data,
            headers={"X-Zephyr-Nonce":nonce,
                     "X-Zephyr-Callback-Secret":callback_secret,
                     "Content-Type":content_type},method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(r,timeout=4) as resp:
                return resp.status,json.loads(resp.read())
        except urllib.error.HTTPError as ex:
            return ex.code,json.loads(ex.read())

    def share(self):
        return {
            "host":"d","sourceSHA":SHA,"runID":ARGS["run_id"],
            "runAttempt":ARGS["run_attempt"],"nonce":NONCE,
            "kind":"zephyr-v2-3github-1fly-public-roster-v1",
            "mode":"ephemeral-public-consensus-keys-only",
            "provider":"fly.io","bootFingerprint":BOOT,
            "validators":[{"consensusPublicKey":KEY,"votingPower":"100"}],
            "machineID":"8d96717c962618",
            "appName":"zephyr-v2-mixed-48531092968-abcdef01",
            "region":"iad",
            "workerVersion":"0fc4c8dd-5e83-4054-ae95-a5291c2b592d",
        }

    def fly_fault(self, phase):
        record = {
            "host": "d", "sourceSHA": SHA, "runID": ARGS["run_id"],
            "runAttempt": ARGS["run_attempt"], "mode": MODE,
            "phase": phase, "provider": "fly.io", "bootFingerprint": BOOT,
            "previousHeight": 2, "previousHeaderHash": "a"*64,
            "independentOperatorCustody": False,
            "realCrossProviderFaultProven": False,
        }
        stages = {
            "prepared": {"scheduledProposer":False,"certifiedTipBeforeFault":True},
            "stopped": {"stoppedSigner":True,"eligibleProposerPreserved":True},
            "refused": {"stoppedSigner":True,"attemptedPropose":False,
                        "noQuorum503":False,"liveVotingPower":2,
                        "quorumRequired":3,"heightStayedTwo":True},
            "restarted": {"stoppedSigner":True,"originalJournalReopened":True,
                          "originalTransportPeerIDPreserved":True,
                          "recoveredHistoryNotMisrepresentedAsLiveQC":True,
                          "heightStayedTwo":True},
            "rejoined": {"stoppedSigner":True,
                         "fiveOriginalPeerIDsReauthenticated":True,
                         "heightStayedTwo":True},
        }
        return {**record,**stages[phase]}

    def test_all_five_real_fly_fault_public_receipts_accept_exact_and_idempotent(self):
        for phase in ("prepared","stopped","refused","restarted","rejoined"):
            with self.subTest(phase=phase):
                entry=self.fly_fault(phase)
                for _ in range(2):
                    self.assertEqual(self.request("/v1/fault/"+phase,entry)[0],200)
                self.assertEqual(relay.strict_json(
                    (self.root/f"fly-fault-{phase}.json").read_text()),entry)

    def test_fault_public_receipts_denied_if_private_details_leak(self):
        for phase in ("prepared","stopped","refused","restarted","rejoined"):
            with self.subTest(phase=phase):
                entry=self.fly_fault(phase)
                for secret in ("pid","privateKey","journalPath","callbackSecret"):
                    altered={**entry,secret:"DO_NOT_EXPORT"}
                    self.assertEqual(self.request("/v1/fault/"+phase,altered)[0],409)
                self.assertFalse((self.root/f"fly-fault-{phase}.json").exists())

    def test_fly_fault_receipt_rejects_replayed_run_and_host(self):
        entry=self.fly_fault("stopped")
        for changed in (
            {"runID":"other"}, {"runAttempt":"2"}, {"sourceSHA":"0"*40},
            {"host":"c"}, {"provider":"github-actions"},
            {"previousHeaderHash":"bad"},
            {"previousHeight":1}, {"realCrossProviderFaultProven":True},
            {"independentOperatorCustody":True}, {"phase":"refused"},
            {"stoppedSigner":False}, {"eligibleProposerPreserved":False},
        ):
            with self.subTest(changed=changed):
                self.assertEqual(self.request("/v1/fault/stopped",
                                             {**entry,**changed})[0],409)
        self.assertFalse((self.root/"fly-fault-stopped.json").exists())

    def test_fly_fault_live_2of4_has_no_faked_proposer_503(self):
        entry=self.fly_fault("refused")
        for changed in (
            {"noQuorum503":True}, {"attemptedPropose":True},
            {"liveVotingPower":3}, {"quorumRequired":2},
            {"liveVotingPower":True}, {"heightStayedTwo":False},
        ):
            with self.subTest(changed=changed):
                self.assertEqual(self.request("/v1/fault/refused",
                                             {**entry,**changed})[0],409)
        self.assertFalse((self.root/"fly-fault-refused.json").exists())

    def test_fly_stale_journal_cannot_be_accepted_as_live_v2_cert(self):
        entry=self.fly_fault("restarted")
        for field in ("originalJournalReopened","originalTransportPeerIDPreserved",
                      "recoveredHistoryNotMisrepresentedAsLiveQC"):
            with self.subTest(field=field):
                self.assertEqual(self.request("/v1/fault/restarted",
                                             {**entry,field:False})[0],409)
        self.assertFalse((self.root/"fly-fault-restarted.json").exists())

    def test_fly_fault_first_write_cannot_equivocate(self):
        entry=self.fly_fault("prepared")
        self.assertEqual(self.request("/v1/fault/prepared",entry)[0],200)
        changed={**entry,"scheduledProposer":True}
        self.assertEqual(self.request("/v1/fault/prepared",changed)[0],409)

    def test_gh_fault_stage_plan_is_nonce_and_secret_protected_get_only(self):
        path="/v1/fault/plan/refused"
        self.assertEqual(self.request(path)[0],409)
        self.assertEqual(self.request(path,callback_secret="0"*64)[0],403)
        proof={"phase":"refused","proposer":"b",
               "victims":["d","a"],"realCrossProviderFaultProven":False}
        (self.root/"gh-fault-plan-refused.json").write_text(json.dumps(proof))
        code,value=self.request(path)
        self.assertEqual((code,value),(200,proof))
        self.assertEqual(self.request(path,callback_secret="0"*64)[0],403)
        self.assertEqual(self.request(path,body={"any":"write"})[0],404)

    def test_valid_fly_public_share_and_exact_retry(self):
        data=self.share()
        for _ in range(2):
            code,body=self.request("/v1/share",data)
            self.assertEqual(code,200,body)
        self.assertEqual(relay.strict_json(
            (self.root/"fly-share.json").read_text()),data)

    def test_public_challenge_nonce_alone_cannot_authorize_fly_guest(self):
        data=self.share()
        self.assertEqual(self.request("/v1/share",data,callback_secret="")[0],403)
        self.assertEqual(self.request("/v1/genesis",callback_secret="")[0],403)
        self.assertFalse((self.root/"fly-share.json").exists())

    def test_wrong_private_callback_secret_refuses_forged_proofs(self):
        self.assertEqual(self.request("/v1/share",self.share(),
                                      callback_secret="0"*64)[0],403)
        self.assertFalse((self.root/"fly-share.json").exists())

    def test_no_challenge_refuses_GET_or_POST(self):
        self.assertEqual(self.request("/v1/share",self.share(),nonce="bad")[0],403)
        self.assertEqual(self.request("/v1/genesis",nonce="bad")[0],403)
        self.assertFalse((self.root/"fly-share.json").exists())

    def test_fly_share_from_GH_provider_refused(self):
        data=self.share()
        data["provider"]="github-actions"
        self.assertEqual(self.request("/v1/share",data)[0],409)

    def test_replayed_gh_sha_run_attempt_or_nonce_refused(self):
        for changes in ({"sourceSHA":"0"*40},{"runID":"999"},
                        {"runAttempt":"2"},{"nonce":"0"*32}):
            with self.subTest(changes=changes):
                data={**self.share(),**changes}
                self.assertEqual(self.request("/v1/share",data)[0],409)
        self.assertFalse((self.root/"fly-share.json").exists())

    def test_invalid_fly_vm_machine_id_refused(self):
        data=self.share()
        data["machineID"]="../cortex"
        self.assertEqual(self.request("/v1/share",data)[0],409)

    def test_two_fly_machine_public_keys_equivocation_denied(self):
        data=self.share()
        self.assertEqual(self.request("/v1/share",data)[0],200)
        data["validators"][0]["consensusPublicKey"]="04"+"b"*128
        self.assertEqual(self.request("/v1/share",data)[0],409)

    def test_duplicate_json_keys_denied_not_last_wins(self):
        raw=(json.dumps(self.share())[:-1]+',"host":"d"}').encode()
        req=urllib.request.Request(
            self.host+"/v1/share",data=raw,method="POST",
            headers={"X-Zephyr-Nonce":NONCE,"X-Zephyr-Callback-Secret":CALLBACK_SECRET,
                     "Content-Type":"application/json"})
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(req,timeout=3)
        self.assertEqual(caught.exception.code,409)

    def test_public_evidence_file_becomes_available_after_gh_supervisor_write(self):
        self.assertEqual(self.request("/v1/genesis")[0],409)
        (self.root/"gh-shared-genesis.json").write_text(json.dumps({"hello":"world"}))
        code,x=self.request("/v1/genesis")
        self.assertEqual(code,200)
        self.assertEqual(x,{"hello":"world"})

    def test_unknown_paths_and_content_types_denied(self):
        self.assertEqual(self.request("/v1/arbitrary",self.share())[0],404)
        self.assertEqual(self.request("/v1/share",self.share(),
                                      content_type="text/plain")[0],415)

    def test_fly_ready_requires_real_noise_wss_peer_id_shape(self):
        obj={
            "host":"d","sourceSHA":SHA,"runID":ARGS["run_id"],
            "runAttempt":ARGS["run_attempt"],"mode":MODE,
            "provider":"fly.io","bootFingerprint":BOOT,
            "networkId":"1"*64,"validatorRoot":"2"*64,
            "peers":[{
                "role":"validator","peerId":"A"*52,
                "wsAddress":"/dns4/ephemeral.tunnl.gg/tcp/443/wss/p2p/"+"A"*52,
            }],
        }
        self.assertEqual(self.request("/v1/ready",obj)[0],200)
        obj["peers"][0]["wsAddress"]="http://127.0.0.1/secrets"
        self.assertEqual(self.request("/v1/ready",obj)[0],409)

    def test_real_qc_receipt_refuses_missing_3of4_requirement(self):
        obj={
            "host":"d","sourceSHA":SHA,"runID":ARGS["run_id"],
            "runAttempt":ARGS["run_attempt"],"mode":MODE,
            "provider":"fly.io","bootFingerprint":BOOT,
            "height":1,"headerHash":"a"*64,"quorumAtLeast":2,
            "oneLocalSignerQCVerified":True,"independentOperatorCustody":False,
        }
        self.assertEqual(self.request("/v1/height/1",obj)[0],409)
        obj["quorumAtLeast"]=3
        self.assertEqual(self.request("/v1/height/1",obj)[0],200)

if __name__=="__main__":
    unittest.main(verbosity=2)
