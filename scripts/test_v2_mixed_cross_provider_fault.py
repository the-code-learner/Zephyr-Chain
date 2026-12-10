#!/usr/bin/env python3
"""P0 policy negatives: two-provider proposer-preserving SIGKILL and replay gates."""
import copy
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "zephyr_two_provider_fault", HERE / "v2-mixed-cross-provider-fault.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class TwoProviderFaultPolicy(unittest.TestCase):
    def setUp(self):
        self.previous = {k:os.environ.get(k) for k in (
            "GITHUB_SHA","GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT")}
        os.environ.update({
            "GITHUB_SHA":"a"*40, "GITHUB_RUN_ID":"48553089753",
            "GITHUB_RUN_ATTEMPT":"1",
        })
        self.head = "b"*64
        self.roster = {}
        for n,h in enumerate("abcd"):
            self.roster[h] = {
                **mod.context(h), "mode": mod.net.MODE,
                "phase": "prepared", "provider":
                    "fly.io" if h=="d" else "github-actions",
                "bootFingerprint": format(n+1,"064x"),
                "previousHeight": 2, "previousHeaderHash": self.head,
                "independentOperatorCustody": False,
                "realCrossProviderFaultProven": False,
                "scheduledProposer": h == "b",
                "certifiedTipBeforeFault": True,
            }

    def tearDown(self):
        for key,value in self.previous.items():
            if value is None:
                os.environ.pop(key,None)
            else:
                os.environ[key]=value

    def gate(self,phase="prepared",records=None,prior=None):
        return mod.validate_stage(self.roster if records is None else records,phase,prior)

    def advanced(self,phase,prior):
        records=copy.deepcopy(self.roster)
        for h,r in records.items():
            r["phase"]=phase
            r["stoppedSigner"]=h in prior["victims"]
            if phase == "stopped":
                r["eligibleProposerPreserved"]=True
            if phase in ("refused","restarted","rejoined"):
                r["heightStayedTwo"]=True
            if phase=="refused":
                r["attemptedPropose"]=h==prior["proposer"]
                r["noQuorum503"]=h==prior["proposer"]
                r["liveVotingPower"]=2
                r["quorumRequired"]=3
            if phase=="restarted":
                r["originalJournalReopened"]=h in prior["victims"]
                r["originalTransportPeerIDPreserved"]=True
                r["recoveredHistoryNotMisrepresentedAsLiveQC"]=True
            if phase=="rejoined":
                r["fiveOriginalPeerIDsReauthenticated"]=True
        return records

    def test_public_receipt_json_denies_duplicate_fields_and_nonfinite(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"receipt.json"
            path.write_text('{"host":"a","host":"d"}')
            with self.assertRaisesRegex(RuntimeError,"duplicate public JSON"):
                mod.read(path)
            path.write_text('{"height":NaN}')
            with self.assertRaisesRegex(RuntimeError,"nonfinite public JSON"):
                mod.read(path)
            path.write_text('["not-a-public-receipt"]')
            with self.assertRaisesRegex(RuntimeError,"must be object"):
                mod.read(path)

    def test_public_receipt_denies_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            original=Path(temp)/"original.json"
            original.write_text('{"host":"d"}')
            link=Path(temp)/"receipt.json"
            link.symlink_to(original)
            with self.assertRaisesRegex(RuntimeError,"regular public file"):
                mod.read(link)

    def test_prepared_requires_gh_proposer_and_fly_plus_gh_victim(self):
        plan=self.gate()
        self.assertEqual(plan["proposer"],"b")
        self.assertEqual(plan["victims"],["d","a"])
        self.assertFalse(plan["realCrossProviderFaultProven"])

    def test_refuses_fly_scheduled_proposer_until_next_normal_qc(self):
        self.roster["b"]["scheduledProposer"]=False
        self.roster["d"]["scheduledProposer"]=True
        with self.assertRaisesRegex(RuntimeError,"certify another normal height"):
            self.gate()

    def test_refuses_multiple_or_missing_scheduled_proposers(self):
        self.roster["a"]["scheduledProposer"]=True
        with self.assertRaisesRegex(RuntimeError,"exactly one"):
            self.gate()
        self.roster["a"]["scheduledProposer"]=False
        self.roster["b"]["scheduledProposer"]=False
        with self.assertRaisesRegex(RuntimeError,"exactly one"):
            self.gate()

    def test_disallows_fourth_gh_impostor(self):
        self.roster["d"]["provider"]="github-actions"
        with self.assertRaisesRegex(RuntimeError,"impostor"):
            self.gate()

    def test_disallows_duplicate_kernel(self):
        self.roster["d"]["bootFingerprint"]=self.roster["c"]["bootFingerprint"]
        with self.assertRaisesRegex(RuntimeError,"distinct kernels"):
            self.gate()

    def test_disallows_run_or_sha_replay(self):
        self.roster["d"]["runID"]="different"
        with self.assertRaisesRegex(RuntimeError,"replay"):
            self.gate()

    def test_disallows_private_rollback_tip(self):
        self.roster["c"]["previousHeaderHash"]="c"*64
        with self.assertRaisesRegex(RuntimeError,"certified h2 tip"):
            self.gate()

    def test_denies_nonbool_scheduled_vote(self):
        self.roster["a"]["scheduledProposer"]=0
        with self.assertRaisesRegex(RuntimeError,"exactly one"):
            self.gate()

    def test_denies_premature_real_fault_claim(self):
        self.roster["d"]["realCrossProviderFaultProven"]=True
        with self.assertRaisesRegex(RuntimeError,"prematurely claim"):
            self.gate()

    def test_denies_fake_external_operator_independence(self):
        self.roster["d"]["independentOperatorCustody"]=True
        with self.assertRaisesRegex(RuntimeError,"prematurely claim"):
            self.gate()

    def test_refuses_stopped_stage_without_prepared_barrier(self):
        values=self.advanced("stopped",self.gate())
        with self.assertRaisesRegex(RuntimeError,"immediately preceding"):
            self.gate("stopped", values)

    def test_stopped_stage_requires_original_two_different_providers(self):
        plan=self.gate()
        values=self.advanced("stopped",plan)
        new=self.gate("stopped",values,plan)
        self.assertEqual(new["phase"],"stopped")
        values["d"]["stoppedSigner"]=False
        with self.assertRaisesRegex(RuntimeError,"physical signer victims"):
            self.gate("stopped",values,plan)

    def test_stopped_denies_killed_proposer(self):
        plan=self.gate()
        values=self.advanced("stopped",plan)
        values["b"]["eligibleProposerPreserved"]=False
        with self.assertRaisesRegex(RuntimeError,"scheduled proposer"):
            self.gate("stopped",values,plan)

    def test_refused_requires_true_503_from_original_proposer(self):
        prepared=self.gate()
        stopped=self.gate("stopped",self.advanced("stopped",prepared),prepared)
        refused=self.advanced("refused",stopped)
        accepted=self.gate("refused",refused,stopped)
        self.assertEqual(accepted["phase"],"refused")
        refused["a"]["noQuorum503"]=True
        with self.assertRaisesRegex(RuntimeError,"HTTP503"):
            self.gate("refused",refused,stopped)

    def test_refused_denies_vote_power_misaccounting(self):
        prepared=self.gate()
        stopped=self.gate("stopped",self.advanced("stopped",prepared),prepared)
        refused=self.advanced("refused",stopped)
        refused["d"]["liveVotingPower"]=3
        with self.assertRaisesRegex(RuntimeError,"quorum accounting"):
            self.gate("refused",refused,stopped)

    def test_restarted_preserves_history_as_not_live_and_exact_original_journals(self):
        prepared=self.gate()
        stopped=self.gate("stopped",self.advanced("stopped",prepared),prepared)
        refused=self.gate("refused",self.advanced("refused",stopped),stopped)
        restarted=self.advanced("restarted",refused)
        accepted=self.gate("restarted",restarted,refused)
        self.assertEqual(accepted["phase"],"restarted")
        restarted["d"]["recoveredHistoryNotMisrepresentedAsLiveQC"]=False
        with self.assertRaisesRegex(RuntimeError,"journal replay"):
            self.gate("restarted",restarted,refused)

    def test_original_journal_cannot_be_claimed_reopened_on_survivor(self):
        prepared=self.gate()
        stopped=self.gate("stopped",self.advanced("stopped",prepared),prepared)
        refused=self.gate("refused",self.advanced("refused",stopped),stopped)
        restarted=self.advanced("restarted",refused)
        restarted["b"]["originalJournalReopened"]=True
        with self.assertRaisesRegex(RuntimeError,"original host-local"):
            self.gate("restarted",restarted,refused)

    def test_rejoin_requires_original_five_authenticated_peers(self):
        prepared=self.gate()
        stopped=self.gate("stopped",self.advanced("stopped",prepared),prepared)
        refused=self.gate("refused",self.advanced("refused",stopped),stopped)
        restarted=self.gate("restarted",self.advanced("restarted",refused),refused)
        rejoined=self.advanced("rejoined",restarted)
        self.assertEqual(self.gate("rejoined",rejoined,restarted)["phase"],"rejoined")
        rejoined["c"]["fiveOriginalPeerIDsReauthenticated"]=False
        with self.assertRaisesRegex(RuntimeError,"libp2p Noise peers"):
            self.gate("rejoined",rejoined,restarted)

    def test_replayed_plan_vm_or_height_mismatch_is_rejected(self):
        plan=self.gate()
        stopped=self.advanced("stopped",plan)
        copyplan=copy.deepcopy(plan)
        copyplan["bootFingerprints"]["d"]="0"*64
        with self.assertRaisesRegex(RuntimeError,"VM kernels"):
            self.gate("stopped",stopped,copyplan)
        copyplan=copy.deepcopy(plan)
        copyplan["previousHeaderHash"]="f"*64
        with self.assertRaisesRegex(RuntimeError,"certified tip"):
            self.gate("stopped",stopped,copyplan)


if __name__=="__main__":
    unittest.main()
