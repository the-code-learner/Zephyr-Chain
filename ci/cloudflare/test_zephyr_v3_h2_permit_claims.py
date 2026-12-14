"""SQLite-equivalent source-only contract for future D1 one-use H2 permits.

This test never connects to Cloudflare and cannot establish Go ML-DSA
verification, GitHub OIDC authenticity or provider-backed durability.
"""

import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path


SCHEMA = Path(__file__).with_name('zephyr-v3-h2-deployment-permit-claims.sql')
COLUMNS = (
    'permit_sha256', 'source_sha', 'source_run', 'source_attempt',
    'source_requester_sha256', 'deployment_sha', 'deployment_run',
    'deployment_attempt', 'deployment_requester_sha256',
    'operator_authority_sha256', 'source_enrollment_sha256',
    'source_packet_sha256', 'valid_from_unix', 'valid_until_unix',
    'claimed_unix',
)
INSERT = ('INSERT INTO zephyr_v3_h2_deployment_permit_claims (' +
          ','.join(COLUMNS) + ') VALUES (' +
          ','.join('?' for _ in COLUMNS) + ') ON CONFLICT DO NOTHING')


def claim_values(deployment_run='67890', **changes):
    row = dict(
        permit_sha256='1' * 64, source_sha='a' * 40,
        source_run='12345', source_attempt='1',
        source_requester_sha256='2' * 64,
        deployment_sha='a' * 40, deployment_run=deployment_run,
        deployment_attempt='1', deployment_requester_sha256='3' * 64,
        operator_authority_sha256='4' * 64,
        source_enrollment_sha256='5' * 64, source_packet_sha256='6' * 64,
        valid_from_unix=1800000000, valid_until_unix=1800000600,
        claimed_unix=1800000001,
    )
    row.update(changes)
    return tuple(row[k] for k in COLUMNS)


class TestV3H2PermitOneTimeSQLiteContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = str(Path(self.temp.name) / 'dedicated-zephyr-v3-only.db')
        with sqlite3.connect(self.path) as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.executescript(SCHEMA.read_text(encoding='utf8'))

    def connect(self):
        return sqlite3.connect(self.path, timeout=10, isolation_level=None)

    def test_exact_permit_cannot_be_consumed_twice_or_rearmed_by_new_signature(self):
        with self.connect() as db:
            self.assertEqual(db.execute(INSERT, claim_values()).rowcount, 1)
            self.assertEqual(db.execute(INSERT, claim_values()).rowcount, 0)
        with self.connect() as restarted:
            self.assertEqual(restarted.execute(INSERT, claim_values()).rowcount, 0)
            self.assertEqual(restarted.execute(INSERT, claim_values(
                permit_sha256='7' * 64, deployment_requester_sha256='8' * 64,
            )).rowcount, 0)
            self.assertEqual(restarted.execute('SELECT count(*) FROM zephyr_v3_h2_deployment_permit_claims').fetchone()[0], 1)

    def test_concurrent_distinct_connections_only_one_wins(self):
        count = 8
        barrier = threading.Barrier(count)
        results = []
        errors = []
        lock = threading.Lock()

        def attempt():
            try:
                with self.connect() as db:
                    barrier.wait(timeout=10)
                    won = db.execute(INSERT, claim_values()).rowcount
                with lock:
                    results.append(won)
            except BaseException as e:
                with lock:
                    errors.append(e)

        workers = [threading.Thread(target=attempt) for _ in range(count)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=15)
        self.assertFalse(any(worker.is_alive() for worker in workers))
        self.assertFalse(errors, errors)
        self.assertEqual(sorted(results), [0] * (count - 1) + [1])

    def test_foreign_provenance_expiry_and_weak_hashes_fail_closed(self):
        cases = (
            {'source_sha': 'b' * 40},
            {'source_run': '67890'},
            {'source_attempt': '01'},
            {'deployment_attempt': '0'},
            {'operator_authority_sha256': '3' * 64},
            {'source_requester_sha256': '3' * 64},
            {'operator_authority_sha256': '2' * 64},
            {'permit_sha256': 'f' * 63 + 'Z'},
            {'permit_sha256': 'f' * 63},
            {'source_packet_sha256': '6' * 63 + 'G'},
            {'valid_until_unix': 1800001201},
            {'valid_until_unix': 1799999999},
            {'claimed_unix': 1800000600},
            {'claimed_unix': 1799999969},
            {'claimed_unix': 'not-an-integer'},
        )
        with self.connect() as db:
            for i, altered in enumerate(cases):
                with self.subTest(case=i, altered=altered):
                    with self.assertRaises(sqlite3.IntegrityError):
                        db.execute(INSERT, claim_values(**altered))
            self.assertEqual(db.execute('SELECT count(*) FROM zephyr_v3_h2_deployment_permit_claims').fetchone()[0], 0)

    def test_committed_claim_is_append_only_and_crash_before_commit_does_not_claim(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.execute(INSERT, claim_values())
        db.rollback()  # crash/rollback before commit: no durable claim
        db.close()
        with self.connect() as durable:
            self.assertEqual(durable.execute(INSERT, claim_values()).rowcount, 1)
            for statement in (
                'UPDATE zephyr_v3_h2_deployment_permit_claims SET claimed_unix=1800000002',
                'DELETE FROM zephyr_v3_h2_deployment_permit_claims',
            ):
                with self.assertRaises(sqlite3.IntegrityError):
                    durable.execute(statement)
            self.assertEqual(durable.execute('SELECT count(*) FROM zephyr_v3_h2_deployment_permit_claims').fetchone()[0], 1)


if __name__ == '__main__':
    unittest.main()
