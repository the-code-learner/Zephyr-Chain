#!/usr/bin/env python3
"""Regression for LIVE Fly d signer versus GH c nonvoting V2 observer.

No provider credentials, Fly Machine, GitHub artifact, or real validator key
needed: tests the exact host-specific signed QC acceptance predicate.
"""
import importlib.util
from pathlib import Path
import unittest

SOURCE = Path(__file__).resolve().parent / "v2-mixed-provider-network.py"
spec = importlib.util.spec_from_file_location("zephyr_mixed_v2_network_check", SOURCE)
assert spec is not None and spec.loader is not None
network = importlib.util.module_from_spec(spec)
spec.loader.exec_module(network)


def signed(height=1, **change):
    return {"height": height, "headerHash": "1" * 64,
            "qcVerified": True, "voteCount": 4, **change}


def observer(height=1, **change):
    return {"height": height, "headerHash": "1" * 64,
            "qcVerified": True, "voteCount": 4, "isValidator": False, **change}


class RealHostBoundV2QC(unittest.TestCase):
    def assert_ready(self, host, expected, code=200, state=None,
                     obs_code=200, obs=None, height=1):
        actual = network.verified_signed_qc_for_host(
            host, height, code, signed() if state is None else state,
            obs_code, obs)
        self.assertIs(actual, expected)

    def test_all_three_gh_validators_have_synthetic_certified_qc(self):
        for host in "ab":
            with self.subTest(host=host):
                self.assert_ready(host, True)

    def test_fly_d_must_not_own_gh_c_nonvoting_observer(self):
        # Historic real four-machine experiment h1 FAIL: while the Fly
        # validator had certified the quorum, its VM lacked GH c's
        # local observer Unix socket. The old predicate rejected Fly.
        self.assert_ready("d", True, obs_code=503, obs={})

    def test_real_gh_c_requires_separate_nonvoting_observer(self):
        self.assert_ready("c", True, obs=observer())

    def test_gh_c_missing_observer_is_rejected(self):
        self.assert_ready("c", False)

    def test_gh_c_wrong_observer_hash_rejected(self):
        self.assert_ready("c", False, obs=observer(headerHash="2" * 64))

    def test_gh_c_noncertified_observer_rejected(self):
        self.assert_ready("c", False, obs=observer(qcVerified=False))

    def test_gh_c_validator_must_not_masquerade_as_observer(self):
        self.assert_ready("c", False, obs=observer(isValidator=True))

    def test_gh_c_stale_observer_height_rejected(self):
        self.assert_ready("c", False, obs=observer(height=0))

    def test_gh_c_observer_503_rejected(self):
        self.assert_ready("c", False, obs_code=503, obs=observer())

    def test_gh_c_observer_minor_quorum_rejected(self):
        self.assert_ready("c", False, obs=observer(voteCount=2))

    def test_all_hosts_reject_2_of_4_votes(self):
        for host in "abcd":
            with self.subTest(host=host):
                self.assert_ready(host, False, state=signed(voteCount=2),
                                  obs=observer())

    def test_all_hosts_reject_unsigned_status(self):
        for host in "abcd":
            with self.subTest(host=host):
                self.assert_ready(host, False, state=signed(qcVerified=False),
                                  obs=observer())

    def test_all_hosts_reject_old_or_new_height(self):
        for height in (0, 2):
            for host in "abcd":
                with self.subTest(height=height, host=host):
                    self.assert_ready(host, False, state=signed(height=height),
                                      obs=observer())

    def test_all_hosts_reject_wrong_header_encoding(self):
        for host in "abcd":
            with self.subTest(host=host):
                self.assert_ready(host, False, state=signed(headerHash="oldhash"),
                                  obs=observer())

    def test_all_hosts_reject_unavailable_signer(self):
        for host in "abcd":
            with self.subTest(host=host):
                self.assert_ready(host, False, code=503, obs=observer())

    def test_unknown_host_rejected_without_observer(self):
        self.assert_ready("z", False)

    def test_bool_vote_count_cannot_bypass_quorum(self):
        self.assert_ready("d", False, state=signed(voteCount=True))

    def test_malformed_status_rejected(self):
        for host in "abcd":
            with self.subTest(host=host):
                result = network.verified_signed_qc_for_host(host, 1, 200, None)
                self.assertIs(result, False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
