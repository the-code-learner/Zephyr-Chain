#!/usr/bin/env python3
"""Unit/adversarial tests for PUBLIC multi-provider roster, NOT a Fly deployment."""
import argparse
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "zephyr_mixed_v2_public_bootstrap", HERE / "v2-mixed-provider-bootstrap.py")
if _spec is None or _spec.loader is None:
    raise RuntimeError("approved Zephyr mixed bootstrap source missing")
bootstrap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bootstrap)

SHA = "67dbe861eb21e21f5773a6caafd7034132dfe93b"
RUN = "48416791470"
ATTEMPT = "1"
NONCE = "85a757eb92551945788b5d6c4502a8e9"
VERSION = "0fc4c8dd-5e83-4054-ae95-a5291c2b592d"
APP = "zephyr-v2-mixed-public-bootstrap-test"
MACHINE = "8d96717c962618"


class PublicRosterContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = os.environ.get("ZEPHYR_V2_LAB_FIXTURE")
        cls.anchors = os.environ.get("ZEPHYR_V2_LAB_ANCHORS")
        if not (cls.fixture and Path(cls.fixture).is_file()
                and cls.anchors and Path(cls.anchors).is_file()):
            raise RuntimeError("tests require REAL compiled Go V2 fixture and anchors binaries")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="zephyr-v2-mixed-public-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        private = self.root / "private"
        private.mkdir(mode=0o700)
        manifest = json.loads(subprocess.check_output([
            self.fixture, "-acknowledge-lab-only", "-dir",
            str(private / "fixture"), "-validators", "4"],
            text=True, timeout=30))
        self.template = Path(manifest["genesisFile"])
        template = bootstrap.strict_json(self.template)
        bootstrap.base.assert_public_genesis(template, 4)
        self.genesis = template
        self.shares = {}
        for i, host in enumerate("abcd"):
            data = {
                "kind": bootstrap.KIND, "mode": bootstrap.MODE,
                "host": host,
                "provider": "fly.io" if host == "d" else "github-actions",
                "sourceSHA": SHA, "runID": RUN,
                "runAttempt": ATTEMPT, "nonce": NONCE,
                # Synthetic test fingerprints are NOT independently verified VM boots.
                "bootFingerprint": ("%064x" % (i + 1)),
                "validators": [copy.deepcopy(template["validators"][i])],
            }
            if host == "d":
                data.update(appName=APP, machineID=MACHINE,
                            region="iad", workerVersion=VERSION)
            self.shares[host] = data
        self.attest = {
            "kind": bootstrap.ATTEST_KIND, "sourceSHA": SHA,
            "runID": RUN, "runAttempt": ATTEMPT, "nonce": NONCE,
            "appName": APP, "machineID": MACHINE, "region": "iad",
            "workerVersion": VERSION, "appCreatedHTTP": 201,
            "machineCreatedHTTP": 201, "machineState": "started",
        }
        self.paths = {}
        self.write()

    def write(self):
        for host, obj in self.shares.items():
            dest = self.root / f"share-{host}.json"
            dest.write_text(json.dumps(obj, sort_keys=True) + "\n")
            self.paths[host] = dest
        self.attest_path = self.root / "cloudflare-fly-control-plane.json"
        self.attest_path.write_text(json.dumps(self.attest, sort_keys=True) + "\n")

    def args(self):
        return argparse.Namespace(
            source_sha=SHA, run_id=RUN, run_attempt=ATTEMPT, nonce=NONCE,
            share=[str(self.paths[h]) for h in "abcd"], local_host="a",
            genesis_template=str(self.template),
            fly_attestation=str(self.attest_path),
            anchors=self.anchors,
            public_genesis=str(self.root / "public-mixed-genesis.json"),
            public_pins=str(self.root / "public-mixed-pins.json"),
            public_summary=str(self.root / "public-mixed-summary.json"),
        )

    def assert_rejected(self, reason):
        self.write()
        with self.assertRaises((ValueError, AssertionError, KeyError, TypeError),
                               msg=reason):
            bootstrap.assemble(self.args())

    def test_valid_synthetic_contract_produces_canonical_real_go_genesis_without_claiming_live_providers(self):
        bootstrap.assemble(self.args())
        output = bootstrap.strict_json(self.root / "public-mixed-genesis.json")
        pins = bootstrap.strict_json(self.root / "public-mixed-pins.json")
        summary = bootstrap.strict_json(self.root / "public-mixed-summary.json")
        self.assertEqual(len(output["validators"]), 4)
        self.assertEqual(output["validators"],
                         [self.shares[h]["validators"][0] for h in "abcd"])
        self.assertEqual(summary["validatorRoot"], pins["validatorRoot"])
        self.assertEqual(summary["networkId"], pins["networkId"])
        self.assertEqual(summary["providerTopologyClaim"],
                         {"github-actions": ["a", "b", "c"], "fly.io": ["d"]})
        for forbidden_bool in ("operatorIndependenceProven",
                               "providerMachineOriginCryptographicallyAttested",
                               "liveFlyMachineIndependentlyQueriedHere",
                               "realCrossProviderLibp2pVerified",
                               "crossProviderSignedQCVerified", "mainnetGO"):
            self.assertIs(summary[forbidden_bool], False, forbidden_bool)
        for public in (self.root / "public-mixed-genesis.json",
                       self.root / "public-mixed-summary.json",
                       self.root / "public-mixed-pins.json"):
            self.assertNotIn("private-key", public.read_text())
            self.assertNotIn("journalDir", public.read_text())

    def test_fly_signer_cannot_be_a_fourth_github_runner(self):
        self.shares["d"]["provider"] = "github-actions"
        self.assert_rejected("four GitHub runners not a second cloud provider")

    def test_github_signer_cannot_be_claimed_fly(self):
        self.shares["c"]["provider"] = "fly.io"
        self.assert_rejected("third GitHub signer masquerades as Fly")

    def test_no_two_signer_provider_conflation(self):
        args = self.args()
        args.share = args.share[:2]
        with self.assertRaises(ValueError):
            bootstrap.assemble(args)

    def test_duplicate_signer_key_refused(self):
        self.shares["d"]["validators"] = copy.deepcopy(self.shares["a"]["validators"])
        self.assert_rejected("the same signer key cannot represent two VMs")

    def test_duplicate_vm_kernel_refused(self):
        self.shares["d"]["bootFingerprint"] = self.shares["b"]["bootFingerprint"]
        self.assert_rejected("same VM boot cannot be two physical VM claims")

    def test_fly_share_wrong_run_nonce_refused(self):
        self.shares["d"]["nonce"] = "0" * 32
        self.assert_rejected("replayed public Fly signer across separate runs")

    def test_gh_share_wrong_exact_commit_refused(self):
        self.shares["a"]["sourceSHA"] = "0" * 40
        self.assert_rejected("wrong exact Git source")

    def test_gh_share_wrong_run_attempt_refused(self):
        self.shares["b"]["runAttempt"] = "2"
        self.assert_rejected("attempt replay")

    def test_cloudflare_receipt_must_match_exact_machine(self):
        self.attest["machineID"] = "e" * 14
        self.assert_rejected("cannot borrow unrelated Fly VM receipt")

    def test_cloudflare_receipt_must_match_exact_worker_version(self):
        self.attest["workerVersion"] = "11111111-2222-3333-4444-555555555555"
        self.assert_rejected("CORTEX Worker versions can change independently")

    def test_fly_control_plane_receipt_must_be_currently_started(self):
        self.attest["machineState"] = "stopped"
        self.assert_rejected("historical stopped Fly VM is not a live signer")

    def test_fly_control_plane_app_must_be_proven_owned(self):
        self.attest["appCreatedHTTP"] = 409
        self.assert_rejected("do not adopt or delete other applications")

    def test_fly_control_plane_machine_must_be_proven_created(self):
        self.attest["machineCreatedHTTP"] = 403
        self.assert_rejected("failed Fly machine cannot count as a signer")

    def test_fly_control_plane_cannot_be_a_cortex_app(self):
        self.shares["d"]["appName"] = "cortex-model-main"
        self.attest["appName"] = "cortex-model-main"
        self.assert_rejected("Fly resource never adopts CORTEX app")

    def test_unexpected_provider_field_refused(self):
        self.shares["a"]["operatorIndependenceProven"] = True
        self.assert_rejected("self-asserted independent custody cannot override contract")

    def test_missing_fly_machine_identity_refused(self):
        del self.shares["d"]["machineID"]
        self.assert_rejected("Fly VM must have one exact machine identity")

    def test_fly_machine_id_must_match_api_shape(self):
        self.shares["d"]["machineID"] = "../../wrong"
        self.attest["machineID"] = "../../wrong"
        self.assert_rejected("Fly ID path traversal")

    def test_cloudflare_receipt_wrong_run_refused(self):
        self.attest["runID"] = "48416791471"
        self.assert_rejected("historical D1 jobs cannot be used for new GH run")

    def test_duplicate_json_keys_refused_even_when_same_value(self):
        self.paths["a"].write_text('{"host":"a","host":"a"}\n')
        with self.assertRaises(ValueError):
            bootstrap.assemble(self.args())

    def test_trailing_json_and_nonfinite_refused(self):
        self.paths["d"].write_text('{"host":"d"} trailing')
        with self.assertRaises(json.JSONDecodeError):
            bootstrap.assemble(self.args())
        self.paths["d"].write_text('{"nonce":NaN}')
        with self.assertRaises(ValueError):
            bootstrap.assemble(self.args())

    def test_local_private_genesis_must_belong_to_local_protected_signer(self):
        args = self.args()
        args.local_host = "b"
        with self.assertRaises(ValueError):
            bootstrap.assemble(args)

    def test_nonce_and_source_format_are_closed(self):
        args = self.args()
        args.nonce = "not-a-challenge"
        with self.assertRaises(ValueError):
            bootstrap.assemble(args)
        args = self.args()
        args.source_sha = "main"
        with self.assertRaises(ValueError):
            bootstrap.assemble(args)

    def test_no_private_genesis_overwrite(self):
        args = self.args()
        args.public_genesis = str(self.template)
        with self.assertRaises(ValueError):
            bootstrap.assemble(args)


    def test_real_ephemeral_gh_signer_share_export_never_publishes_private_material(self):
        protected = self.root / "protected-actual-export"
        protected.mkdir(mode=0o700)
        outfile = self.root / "public-share-from-real-go-keys.json"
        args = argparse.Namespace(
            source_sha=SHA, run_id=RUN, run_attempt=ATTEMPT, nonce=NONCE,
            host="a", fixture=self.fixture, private_root=str(protected),
            public_share=str(outfile), fly_app=None, fly_machine=None,
            fly_region=None, worker_version=None,
        )
        bootstrap.export_share(args)
        public = bootstrap.strict_json(outfile)
        self.assertEqual(public["host"], "a")
        self.assertEqual(public["provider"], "github-actions")
        self.assertEqual(len(public["validators"]), 1)
        self.assertNotIn("keyFile", outfile.read_text())
        self.assertNotIn("journalDir", outfile.read_text())
        self.assertNotIn("private-key", outfile.read_text())
        self.assertTrue((protected / "private-manifest.json").is_file())
        self.assertEqual(protected.stat().st_mode & 0o077, 0)
        self.assertNotEqual(public["validators"][0]["consensusPublicKey"], "")

    def test_private_export_symlink_alias_refused_before_any_key_creation(self):
        protected = self.root / "real-private"
        protected.mkdir(mode=0o700)
        fake = self.root / "private-alias"
        fake.symlink_to(protected, target_is_directory=True)
        args = argparse.Namespace(
            source_sha=SHA, run_id=RUN, run_attempt=ATTEMPT, nonce=NONCE,
            host="d", fixture=self.fixture, private_root=str(fake),
            public_share=str(self.root / "fake-fly.json"),
            fly_app=APP, fly_machine=MACHINE, fly_region="iad",
            worker_version=VERSION,
        )
        with self.assertRaises(ValueError):
            bootstrap.export_share(args)
        self.assertFalse((protected / "fixture").exists())

    def test_public_share_symlink_input_refused(self):
        target = self.paths["a"]
        alias = self.root / "alias-of-share-a.json"
        alias.symlink_to(target)
        with self.assertRaises(ValueError):
            bootstrap.strict_json(alias)

    def test_oversized_public_fly_control_plane_receipt_refused(self):
        self.attest_path.write_text("{}" + " " * 65536)
        with self.assertRaises(ValueError):
            bootstrap.assemble(self.args())


if __name__ == "__main__":
    unittest.main(verbosity=2)
