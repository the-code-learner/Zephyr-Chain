#!/usr/bin/env python3
"""Synthetic GH-a / Fly-d fault barrier policy tests, NOT physical crash evidence."""
import argparse
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "zephyr_mixed_supervisor_fault_stage", HERE / "v2-mixed-gh-coordinator.py")
coord = importlib.util.module_from_spec(spec)
spec.loader.exec_module(coord)
fault=coord.fault


class GHAFaultStage(unittest.TestCase):
    def setUp(self):
        self.old = {k:os.environ.get(k) for k in (
            "GITHUB_REPOSITORY","GITHUB_SHA","GITHUB_RUN_ID",
            "GITHUB_RUN_ATTEMPT","ZEPHYR_V2_LIVE_CROSS_PROVIDER_FAULT")}
        os.environ.update({
            "GITHUB_REPOSITORY":"the-code-learner/Zephyr-Chain",
            "GITHUB_SHA":"a"*40, "GITHUB_RUN_ID":"48560148947",
            "GITHUB_RUN_ATTEMPT":"1",
            "ZEPHYR_V2_LIVE_CROSS_PROVIDER_FAULT":"1",
        })
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.work=self.root/"private"
        self.public=self.root/"public"
        self.stage_dir=self.root/"public-phases"
        self.gateway=self.work/"gateway"
        self.gateway.mkdir(parents=True)
        self.work.chmod(0o700)
        self.public.mkdir()
        self.stage_dir.mkdir()
        self.hash="b"*64
        self.boots={h:format(i+1,"064x") for i,h in enumerate("abcd")}
        coord.net.base.dump(self.gateway/"gh-all-peers.json", {
            h:{"bootFingerprint":self.boots[h]} for h in "abcd"})
        coord.net.base.dump(self.public/"height-2-a.json", {
            **fault.context("a"),"height":2, "headerHash":self.hash,
            "oneLocalSignerQCVerified":True})
        self.args=argparse.Namespace(
            work=str(self.work), public=str(self.public),
            fault_dir=str(self.stage_dir), fault_stage="prepared")
        self.addCleanup(self.restore_env)

    def restore_env(self):
        for key,value in self.old.items():
            if value is None:
                os.environ.pop(key,None)
            else:
                os.environ[key]=value

    def phase_receipts(self,phase):
        prepared={
            "prepared":lambda h:{"scheduledProposer":h=="b",
                                   "certifiedTipBeforeFault":True},
            "stopped":lambda h:{"stoppedSigner":h in ("a","d"),
                                  "eligibleProposerPreserved":True},
            "refused":lambda h:{"stoppedSigner":h in ("a","d"),
                                  "attemptedPropose":h=="b",
                                  "noQuorum503":h=="b",
                                  "liveVotingPower":2,"quorumRequired":3,
                                  "heightStayedTwo":True},
            "restarted":lambda h:{"stoppedSigner":h in ("a","d"),
                                    "originalJournalReopened":h in ("a","d"),
                                    "originalTransportPeerIDPreserved":True,
                                    "recoveredHistoryNotMisrepresentedAsLiveQC":True,
                                    "heightStayedTwo":True},
            "rejoined":lambda h:{"stoppedSigner":h in ("a","d"),
                                   "fiveOriginalPeerIDsReauthenticated":True,
                                   "heightStayedTwo":True},
        }
        receipts={}
        for h in "abcd":
            receipts[h]={
                **fault.context(h),"phase":phase,"mode":coord.net.MODE,
                "provider":"fly.io" if h=="d" else "github-actions",
                "bootFingerprint":self.boots[h],
                "previousHeight":2,"previousHeaderHash":self.hash,
                "independentOperatorCustody":False,
                "realCrossProviderFaultProven":False,
                **prepared[phase](h),
            }
        return receipts

    def publish(self,phase,mutations=None):
        self.args.fault_stage=phase
        records=self.phase_receipts(phase)
        for h,fields in (mutations or {}).items():
            records[h].update(fields)
        for h in "abc":
            coord.net.base.dump(self.stage_dir/f"fault-{phase}-{h}.json",records[h])
        coord.net.base.dump(self.gateway/f"fly-fault-{phase}.json",records["d"])
        return records

    def test_all_five_original_vm_barriers_published_in_order(self):
        for index,phase in enumerate(fault.PHASES):
            self.publish(phase)
            coord.fault_stage(self.args)
            value=coord.net.base.load(self.gateway/f"gh-fault-plan-{phase}.json")
            self.assertEqual(value["victims"],["d","a"])
            self.assertEqual(value["proposer"],"b")
            self.assertEqual(value["phase"],phase)
            self.assertFalse(value["realCrossProviderFaultProven"])
            self.assertEqual(value,coord.net.base.load(
                self.public/f"fault-plan-{phase}.json"))
            next_stage=(fault.PHASES[index+1]
                        if index+1<len(fault.PHASES) else "h3")
            state=coord.net.base.load(self.gateway/"gh-phase.json")
            self.assertEqual(state["faultStage"],next_stage)
            self.assertFalse(state["done"])
            self.assertTrue(state["faultMode"])

    def test_refuses_any_stage_without_explicit_nonproduction_optin(self):
        self.publish("prepared")
        os.environ["ZEPHYR_V2_LIVE_CROSS_PROVIDER_FAULT"]="0"
        with self.assertRaisesRegex(AssertionError,"explicit"):
            coord.fault_stage(self.args)
        self.assertFalse((self.gateway/"gh-fault-plan-prepared.json").exists())

    def test_fault_requires_real_genuine_h2_receipt(self):
        self.publish("prepared")
        h2=self.public/"height-2-a.json"
        old=coord.net.base.load(h2)
        old["oneLocalSignerQCVerified"]=False
        coord.net.base.dump(h2,old)
        with self.assertRaisesRegex(AssertionError,"signed h2 unavailable"):
            coord.fault_stage(self.args)
        self.assertFalse((self.gateway/"gh-fault-plan-prepared.json").exists())

    def test_fly_original_boot_must_not_change(self):
        self.publish("prepared",{"d":{"bootFingerprint":"f"*64}})
        with self.assertRaisesRegex(AssertionError,"original VM replaced"):
            coord.fault_stage(self.args)

    def test_github_original_h2_certified_tip_must_not_change(self):
        self.publish("prepared",{"a":{"previousHeaderHash":"c"*64}})
        with self.assertRaisesRegex(AssertionError,"certified h2 tip changed"):
            coord.fault_stage(self.args)

    def test_cannot_execute_stopped_before_verified_prepared(self):
        self.publish("stopped")
        with self.assertRaises((FileNotFoundError,RuntimeError)):
            coord.fault_stage(self.args)
        self.assertFalse((self.gateway/"gh-fault-plan-stopped.json").exists())

    def test_fly_scheduled_proposer_must_not_be_killed(self):
        self.publish("prepared",{"b":{"scheduledProposer":False},
                                 "d":{"scheduledProposer":True}})
        with self.assertRaisesRegex(RuntimeError,"certify another normal height"):
            coord.fault_stage(self.args)

    def test_cross_phase_replay_rejected_after_prepared_plan(self):
        self.publish("prepared")
        coord.fault_stage(self.args)
        self.publish("stopped",{"d":{"sourceSHA":"e"*40}})
        with self.assertRaisesRegex(RuntimeError,"replay"):
            coord.fault_stage(self.args)

    def test_no_republishing_even_matching_original_plan(self):
        self.publish("prepared")
        coord.fault_stage(self.args)
        with self.assertRaisesRegex(AssertionError,"cannot equivocate"):
            coord.fault_stage(self.args)


if __name__=="__main__":
    unittest.main(verbosity=2)
