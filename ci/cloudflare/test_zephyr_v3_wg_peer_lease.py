#!/usr/bin/env python3
"""Offline SQLite/D1-shape security checks. NEVER calls Fly, Cloudflare or CORTEX.

These tests model the *administrative* exact-original-run WireGuard peer lease
that a future audited V3 Fly 6PN controller must reserve BEFORE any provider
GraphQL peer mutation. Passing them is not provider proof, key custody, BFT or
a license to add/remove a peer. Python's SQLite checks D1-compatible SQL.
"""
import base64
import pathlib
import sqlite3
import unittest

HERE = pathlib.Path(__file__).resolve().parent
PARENT = (HERE / "zephyr-v3-fly-d1.sql").read_text(encoding="utf-8")
LEASE = (HERE / "zephyr-v3-fly-wg-peer-lease-d1.sql").read_text(encoding="utf-8")

SHA = "a" * 40


def client_key(byte):
    return base64.b64encode(bytes([byte]) * 32).decode("ascii")


def identity(run="701", attempt="1", nonce=None):
    if nonce is None:
        nonce = "b" * 32 if run == "701" else "c" * 32
    scope = "-".join((SHA[:12], run[-10:], attempt[-6:], nonce[:16]))
    lease_id = run + "-" + attempt + "-" + nonce[:16]
    return {
        "lease_id": lease_id,
        "app_job_id": lease_id,
        "source_sha": SHA,
        "run_id": run,
        "run_attempt": attempt,
        "nonce": nonce,
        "client_pubkey": client_key(7 if run == "701" else 8),
        "network": "zephyr-v3-6pn-" + scope,
        "peer_name": "zephyr-v3-wg-" + scope,
        "state": "RESERVED",
        "revision": 1,
        "created_ms": 1_000_100,
        "deadline_ms": 1_500_000,
        "last_phase_ms": 1_000_100,
    }


class OriginalRunPeerLeaseTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(PARENT + "\n" + LEASE)
        # Repeated additive migration must not destroy or reset D1 state.
        self.db.executescript(LEASE)

    def tearDown(self):
        self.assertEqual(self.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.db.close()

    def parent(self, row, state="RUNNING"):
        self.db.execute(
            "INSERT INTO zephyr_v3_fly_jobs "
            "(id,source_sha,run_id,attempt,nonce,app_name,state,created_ms,deadline_ms) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                row["app_job_id"], row["source_sha"], row["run_id"],
                row["run_attempt"], row["nonce"],
                "zephyr-v3-fly-" + row["run_id"][-10:] + "-" + row["nonce"][:8],
                state, 1_000_000, 1_700_000,
            ),
        )

    def reserve(self, row):
        names = list(row)
        return self.db.execute(
            "INSERT INTO zephyr_v3_fly_wg_peer_leases (" + ",".join(names)
            + ") VALUES (" + ",".join("?" for _ in names) + ")",
            tuple(row.values()),
        )

    def move(self, row, before, revision, after, phase_ms, **evidence):
        values = {
            "state": after,
            "revision": revision + 1,
            "last_phase_ms": phase_ms,
            **evidence,
        }
        columns = list(values)
        return self.db.execute(
            "UPDATE zephyr_v3_fly_wg_peer_leases SET "
            + ",".join(name + "=?" for name in columns)
            + " WHERE lease_id=? AND state=? AND revision=?",
            tuple(values.values()) + (row["lease_id"], before, revision),
        ).rowcount

    def state(self, row):
        return self.db.execute(
            "SELECT state,revision FROM zephyr_v3_fly_wg_peer_leases WHERE lease_id=?",
            (row["lease_id"],),
        ).fetchone()

    def expect_refused(self, fn):
        with self.assertRaises(sqlite3.IntegrityError):
            fn()

    def test_strict_successful_one_shot_add_readback_and_revoke_readback(self):
        row = identity()
        self.parent(row)
        self.reserve(row)
        self.assertEqual(self.state(row), ("RESERVED", 1))
        self.assertEqual(self.move(row, "RESERVED", 1, "ADD_UNCERTAIN", 1_000_120), 1)
        self.assertEqual(
            self.move(row, "ADD_UNCERTAIN", 2, "ACTIVE", 1_000_130,
                      active_readback_ms=1_000_140, gateway_pubkey=client_key(9)), 1
        )
        self.assertEqual(self.move(row, "ACTIVE", 3, "REVOKE_PENDING", 1_000_150), 1)
        self.assertEqual(
            self.move(row, "REVOKE_PENDING", 4, "REVOKED", 1_000_160,
                      removed_readback_ms=1_000_170), 1
        )
        self.assertEqual(self.state(row), ("REVOKED", 5))
        self.db.execute(
            "UPDATE zephyr_v3_fly_jobs SET state='CLEANED' WHERE id=?",
            (row["app_job_id"],),
        )
        self.expect_refused(lambda: self.db.execute(
            "DELETE FROM zephyr_v3_fly_wg_peer_leases WHERE lease_id=?",
            (row["lease_id"],),
        ))
        self.expect_refused(lambda: self.move(row, "REVOKED", 5, "RESERVED", 1_000_180))

    def test_ambiguous_add_or_failed_remove_blocks_every_other_peer(self):
        a, b = identity(), identity("702")
        # Fault injection: remove the OLD app-only one-live-job constraint to
        # prove this NEW WG peer fence independently rejects cross-run races.
        # The real production schema has BOTH layers enabled.
        self.db.execute("DROP INDEX zephyr_v3_one_active")
        self.parent(a)
        self.parent(b)
        self.reserve(a)
        self.assertEqual(self.move(a, "RESERVED", 1, "ADD_UNCERTAIN", 1_000_120), 1)
        self.expect_refused(lambda: self.reserve(b))
        self.assertEqual(self.move(a, "ADD_UNCERTAIN", 2, "REVOKE_PENDING", 1_000_130), 1)
        self.expect_refused(lambda: self.reserve(b))
        self.expect_refused(lambda: self.db.execute(
            "UPDATE zephyr_v3_fly_jobs SET state='CLEANED' WHERE id=?", (a["app_job_id"],)
        ))
        self.assertEqual(
            self.move(a, "REVOKE_PENDING", 3, "REVOKED", 1_000_140,
                      removed_readback_ms=1_000_150), 1
        )
        self.reserve(b)
        self.assertEqual(self.state(b), ("RESERVED", 1))

    def test_replay_client_public_key_refused_even_after_revoke(self):
        a, b = identity(), identity("702")
        self.parent(a)
        self.reserve(a)
        self.move(a, "RESERVED", 1, "ADD_UNCERTAIN", 1_000_120)
        self.move(a, "ADD_UNCERTAIN", 2, "REVOKE_PENDING", 1_000_130)
        self.move(a, "REVOKE_PENDING", 3, "REVOKED", 1_000_140,
                  removed_readback_ms=1_000_150)
        self.db.execute(
            "UPDATE zephyr_v3_fly_jobs SET state='CLEANED' WHERE id=?",
            (a["app_job_id"],),
        )
        self.parent(b)
        b["client_pubkey"] = a["client_pubkey"]
        self.expect_refused(lambda: self.reserve(b))

    def test_must_have_exact_active_original_app_and_immutable_scope(self):
        a = identity()
        self.expect_refused(lambda: self.reserve(a))  # absent parent
        self.parent(a, "CLEANED")
        self.expect_refused(lambda: self.reserve(a))  # old source smoke cannot be hijacked
        self.db.execute(
            "UPDATE zephyr_v3_fly_jobs SET state='RUNNING' WHERE id=?", (a["app_job_id"],)
        )
        for field, value in (
            ("network", "default"), ("peer_name", "cortex-wg"),
            ("source_sha", "f" * 40), ("nonce", "e" * 32),
            ("lease_id", "unrelated-run"), ("client_pubkey", "nonsense"),
            ("client_pubkey", "!" * 43 + "="),
            ("client_pubkey", client_key(0)),
            ("deadline_ms", 2_000_000),
        ):
            modified = dict(a, **{field: value})
            self.expect_refused(lambda row=modified: self.reserve(row))
        self.reserve(a)
        for field, value in (
            ("network", "default"), ("client_pubkey", client_key(11)),
            ("run_id", "702"), ("deadline_ms", 1_200_000),
            ("source_sha", "e" * 40),
        ):
            self.expect_refused(lambda f=field, v=value: self.db.execute(
                "UPDATE zephyr_v3_fly_wg_peer_leases SET " + f + "=?,"
                "revision=revision+1,last_phase_ms=1000120 WHERE lease_id=?",
                (v, a["lease_id"]),
            ))

    def test_no_skip_direct_active_malformed_gateway_or_rollback(self):
        a = identity()
        self.parent(a)
        self.reserve(a)
        self.expect_refused(lambda: self.move(
            a, "RESERVED", 1, "ACTIVE", 1_000_120,
            active_readback_ms=1_000_130, gateway_pubkey=client_key(9)
        ))
        self.assertEqual(self.move(a, "RESERVED", 1, "ADD_UNCERTAIN", 1_000_120), 1)
        self.assertEqual(self.move(a, "RESERVED", 1, "ADD_UNCERTAIN", 1_000_120), 0)
        self.expect_refused(lambda: self.move(
            a, "ADD_UNCERTAIN", 2, "ACTIVE", 1_000_130,
            active_readback_ms=1_000_140, gateway_pubkey=a["client_pubkey"]
        ))
        self.expect_refused(lambda: self.move(
            a, "ADD_UNCERTAIN", 2, "ACTIVE", 1_000_130,
            active_readback_ms=1_000_140, gateway_pubkey="bad"
        ))
        self.expect_refused(lambda: self.move(
            a, "ADD_UNCERTAIN", 2, "ACTIVE", 1_000_130,
            active_readback_ms=1_000_140, gateway_pubkey="!" * 43 + "="
        ))
        self.expect_refused(lambda: self.move(
            a, "ADD_UNCERTAIN", 2, "ACTIVE", 1_000_130,
            active_readback_ms=1_000_140, gateway_pubkey=client_key(0)
        ))
        self.expect_refused(lambda: self.move(
            a, "ADD_UNCERTAIN", 2, "ACTIVE", 1_000_130,
            gateway_pubkey=client_key(9)
        ))
        self.expect_refused(lambda: self.move(
            a, "ADD_UNCERTAIN", 2, "ACTIVE", 1_000_130,
            active_readback_ms=1_000_110, gateway_pubkey=client_key(9)
        ))
        self.assertEqual(self.state(a), ("ADD_UNCERTAIN", 2))
        self.expect_refused(lambda: self.move(a, "ADD_UNCERTAIN", 2, "RESERVED", 1_000_130))

    def test_expired_peer_cannot_admit_but_must_revoke_after_ttl(self):
        # Admission timeouts MUST block uncertain repeat writes, but cannot
        # disable revocation/recovery after a WAN outage exceeds 12 minutes.
        a = identity()
        self.parent(a)
        self.reserve(a)
        self.expect_refused(lambda: self.move(
            a, "RESERVED", 1, "ADD_UNCERTAIN", 1_500_001
        ))
        self.assertEqual(self.state(a), ("RESERVED", 1))
        self.move(a, "RESERVED", 1, "ADD_UNCERTAIN", 1_000_120)
        self.expect_refused(lambda: self.move(
            a, "ADD_UNCERTAIN", 2, "ACTIVE", 1_500_001,
            gateway_pubkey=client_key(9), active_readback_ms=1_500_002
        ))
        self.assertEqual(self.state(a), ("ADD_UNCERTAIN", 2))
        # A previously uncertain provider ADD is still potentially LIVE
        # when time has expired. Original controller must revoke on recovery
        # even if a new provision attempt is forbidden.
        self.assertEqual(
            self.move(a, "ADD_UNCERTAIN", 2, "REVOKE_PENDING", 1_900_000), 1
        )
        self.assertEqual(
            self.move(a, "REVOKE_PENDING", 3, "REVOKED", 2_000_000,
                      removed_readback_ms=2_000_100), 1
        )
        self.db.execute(
            "UPDATE zephyr_v3_fly_jobs SET state='CLEANUP_PENDING' WHERE id=?",
            (a["app_job_id"],),
        )
        self.db.execute(
            "UPDATE zephyr_v3_fly_jobs SET state='CLEANED' WHERE id=?",
            (a["app_job_id"],),
        )
        self.assertEqual(self.state(a), ("REVOKED", 4))

    def test_active_peer_can_revoke_long_after_lease_expiry(self):
        a = identity()
        self.parent(a)
        self.reserve(a)
        self.move(a, "RESERVED", 1, "ADD_UNCERTAIN", 1_000_120)
        self.move(a, "ADD_UNCERTAIN", 2, "ACTIVE", 1_000_130,
                  active_readback_ms=1_000_140, gateway_pubkey=client_key(9))
        self.expect_refused(lambda: self.db.execute(
            "UPDATE zephyr_v3_fly_jobs SET state='CLEANUP_PENDING' WHERE id=?",
            (a["app_job_id"],),
        ))
        self.move(a, "ACTIVE", 3, "REVOKE_PENDING", 1_900_000)
        self.move(a, "REVOKE_PENDING", 4, "REVOKED", 2_000_000,
                  removed_readback_ms=2_000_100)
        self.db.execute(
            "UPDATE zephyr_v3_fly_jobs SET state='CLEANUP_PENDING' WHERE id=?",
            (a["app_job_id"],),
        )
        self.assertEqual(self.state(a), ("REVOKED", 5))

    def test_never_finalize_parent_app_without_verified_peer_absence(self):
        a = identity()
        self.parent(a)
        self.reserve(a)
        self.expect_refused(lambda: self.db.execute(
            "UPDATE zephyr_v3_fly_jobs SET state='CLEANED' WHERE id=?", (a["app_job_id"],)
        ))
        self.expect_refused(lambda: self.db.execute(
            "UPDATE zephyr_v3_fly_jobs SET state='CLEANUP_PENDING' WHERE id=?",
            (a["app_job_id"],)
        ))
        self.move(a, "RESERVED", 1, "ADD_UNCERTAIN", 1_000_120)
        self.move(a, "ADD_UNCERTAIN", 2, "ACTIVE", 1_000_130,
                  active_readback_ms=1_000_140, gateway_pubkey=client_key(9))
        self.expect_refused(lambda: self.db.execute(
            "UPDATE zephyr_v3_fly_jobs SET state='CLEANED' WHERE id=?", (a["app_job_id"],)
        ))
        self.move(a, "ACTIVE", 3, "REVOKE_PENDING", 1_000_150)
        self.expect_refused(lambda: self.db.execute(
            "UPDATE zephyr_v3_fly_jobs SET state='CLEANED' WHERE id=?", (a["app_job_id"],)
        ))
        self.expect_refused(lambda: self.move(a, "REVOKE_PENDING", 4, "REVOKED", 1_000_160))
        self.expect_refused(lambda: self.move(
            a, "REVOKE_PENDING", 4, "REVOKED", 1_000_160,
            removed_readback_ms=1_000_100
        ))
        self.move(a, "REVOKE_PENDING", 4, "REVOKED", 1_000_160,
                  removed_readback_ms=1_000_170)
        self.db.execute(
            "UPDATE zephyr_v3_fly_jobs SET state='CLEANUP_PENDING' WHERE id=?",
            (a["app_job_id"],),
        )
        self.db.execute(
            "UPDATE zephyr_v3_fly_jobs SET state='CLEANED' WHERE id=?", (a["app_job_id"],)
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
