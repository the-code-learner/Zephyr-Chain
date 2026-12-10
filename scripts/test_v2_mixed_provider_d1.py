#!/usr/bin/env python3
"""Offline ONLY: verify Zephyr Fly D1 SQL doesn't affect CORTEX/other jobs."""
import sqlite3
from pathlib import Path
import unittest

SQL = (Path(__file__).resolve().parent.parent /
       "ci/cloudflare/zephyr-fly-mixed-d1.sql")
TABLE = "compute_zephyr_fly_mixed_v1"
COLS = ("id", "state", "source_sha", "run_id", "run_attempt", "nonce",
        "app_name", "region", "worker_version", "trial_count",
        "created_ms", "expires_ms")


def sample(**changes):
    values = {
        "id": "zephyr-v2-mixed-0123456789abcdef",
        "state": "RUNNING",
        "source_sha": "67dbe861eb21e21f5773a6caafd7034132dfe93b",
        "run_id": 48416791470, "run_attempt": 1,
        "nonce": "85a757eb92551945788b5d6c4502a8e9",
        "app_name": "zephyr-v2-mixed-runcase-012345",
        "region": "iad",
        "worker_version": "0fc4c8dd-5e83-4054-ae95-a5291c2b592d",
        "trial_count": 1, "created_ms": 1796900000000,
        "expires_ms": 1796900300000,
    }
    values.update(changes)
    return tuple(values[k] for k in COLS)


class FlyMixedD1Isolation(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(SQL.read_text())
        self.insert = (f"INSERT INTO {TABLE}(" + ",".join(COLS) +
                       ") VALUES (" + ",".join("?" for _ in COLS) + ")")

    def add(self, **fields):
        self.db.execute(self.insert, sample(**fields))

    def test_only_zephyr_table_created_not_cortex(self):
        tables = self.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        self.assertEqual(tables, [(TABLE,)])
        self.assertEqual(self.db.execute(f"SELECT COUNT(*) FROM {TABLE}").fetchone()[0], 0)

    def test_only_one_isolated_live_fly_machine_slot(self):
        self.add()
        record = self.db.execute(
            f"SELECT id,app_name,state,trial_count FROM {TABLE}").fetchone()
        self.assertEqual(record, (
            "zephyr-v2-mixed-0123456789abcdef",
            "zephyr-v2-mixed-runcase-012345", "RUNNING", 1,
        ))

    def test_cortex_app_denied(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.add(app_name="cortex-live")
        self.assertEqual(self.db.execute(f"SELECT COUNT(*) FROM {TABLE}").fetchone()[0], 0)

    def test_fly_app_longer_than_63_denied(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.add(app_name="zephyr-v2-mixed-"+"x"*55)

    def test_job_id_of_unrelated_project_denied(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.add(id="cortex-queue-0000000000000000")

    def test_duplicate_run_attempt_across_distinct_fly_apps_denied(self):
        self.add()
        with self.assertRaises(sqlite3.IntegrityError):
            self.add(id="zephyr-v2-mixed-ffffffffffffffff",
                     app_name="zephyr-v2-mixed-another-run-1234")

    def test_duplicate_fly_app_across_different_runs_denied(self):
        self.add()
        with self.assertRaises(sqlite3.IntegrityError):
            self.add(id="zephyr-v2-mixed-ffffffffffffffff",
                     run_id=48416791471)

    def test_two_fly_machine_create_attempts_denied(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.add(trial_count=2)

    def test_unrecognized_job_state_denied(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.add(state="CORTEX_RUNNING")

    def test_source_sha_nonce_and_worker_version_must_be_full_length(self):
        for fields in ({"source_sha": "main"}, {"nonce": "short"},
                       {"worker_version": "v174"}):
            with self.subTest(fields=fields):
                with self.assertRaises(sqlite3.IntegrityError):
                    self.add(**fields)

    def test_run_id_run_attempt_and_expiry_must_be_valid(self):
        for fields in ({"run_id": 0}, {"run_attempt": 0},
                       {"run_attempt": 100000}, {"expires_ms": -1}):
            with self.subTest(fields=fields):
                with self.assertRaises(sqlite3.IntegrityError):
                    self.add(**fields)

    def test_only_zephyr_index_names_created(self):
        indexes = [row[0] for row in self.db.execute(
            "SELECT name FROM sqlite_master WHERE type='index'"
            " AND name NOT LIKE 'sqlite_autoindex_%'")]
        self.assertEqual(sorted(indexes), [
            "idx_zephyr_fly_mixed_run_attempt",
            "idx_zephyr_fly_mixed_state_expiry",
        ])


if __name__ == "__main__":
    unittest.main(verbosity=2)
