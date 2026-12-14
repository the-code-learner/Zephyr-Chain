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

    def test_replace_and_upsert_cannot_overwrite_committed_claim(self):
        table = 'zephyr_v3_h2_deployment_permit_claims'
        plain_insert = INSERT.removesuffix(' ON CONFLICT DO NOTHING')
        replace = plain_insert.replace('INSERT INTO', 'INSERT OR REPLACE INTO', 1)
        replace_alias = plain_insert.replace('INSERT INTO', 'REPLACE INTO', 1)
        upsert = plain_insert + ' ON CONFLICT DO UPDATE SET claimed_unix=excluded.claimed_unix'
        initial = claim_values()
        with self.connect() as db:
            self.assertEqual(db.execute(INSERT, initial).rowcount, 1)
        # Test both modes explicitly; SQLite's implicit conflict delete
        # can skip DELETE triggers when recursive_triggers is disabled.
        for recursive in (0, 1):
            with self.connect() as db:
                db.execute(f'PRAGMA recursive_triggers={recursive}')
                for statement in (replace, replace_alias, upsert):
                    for altered in (
                        claim_values(claimed_unix=1800000002),
                        claim_values(deployment_run='67891', claimed_unix=1800000002),
                        claim_values(permit_sha256='7' * 64, deployment_requester_sha256='8' * 64),
                    ):
                        with self.subTest(recursive=recursive, sql=statement, values=altered):
                            self.assertEqual(db.execute(statement, altered).rowcount, 0)
                            self.assertEqual(db.execute(f'SELECT {",".join(COLUMNS)} FROM {table}').fetchall(), [initial])
        # Do not accidentally prohibit a genuinely distinct permit/scope.
        fresh = claim_values(deployment_run='67891', permit_sha256='7' * 64)
        with self.connect() as db:
            self.assertEqual(db.execute(INSERT, fresh).rowcount, 1)
            self.assertEqual(db.execute(f'SELECT count(*) FROM {table}').fetchone()[0], 2)
            # A REPLACE that collides with TWO different existing rows
            # must leave both untouched, rather than implicitly deleting either.
            cross = claim_values(deployment_run='67891', claimed_unix=1800000002)
            self.assertEqual(db.execute(replace, cross).rowcount, 0)
            rows = db.execute(f'SELECT {",".join(COLUMNS)} FROM {table} ORDER BY permit_sha256').fetchall()
            self.assertEqual(rows, [initial, fresh])

    def test_parallel_distinct_permits_same_deployment_cannot_replace_winner(self):
        count = 8
        barrier = threading.Barrier(count)
        results = []
        errors = []
        lock = threading.Lock()
        replace = INSERT.replace('INSERT INTO', 'INSERT OR REPLACE INTO', 1).removesuffix(' ON CONFLICT DO NOTHING')

        def attempt(i):
            try:
                candidate = claim_values(permit_sha256=f'{i + 1:064x}')
                with self.connect() as db:
                    db.execute('PRAGMA recursive_triggers=OFF')
                    barrier.wait(timeout=10)
                    won = db.execute(replace, candidate).rowcount
                with lock:
                    results.append((won, candidate))
            except BaseException as e:
                with lock:
                    errors.append(e)

        workers = [threading.Thread(target=attempt, args=(i,)) for i in range(count)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=15)
        self.assertFalse(any(worker.is_alive() for worker in workers))
        self.assertFalse(errors, errors)
        self.assertEqual(sorted(won for won, _ in results), [0] * (count - 1) + [1])
        winner = next(candidate for won, candidate in results if won == 1)
        with self.connect() as db:
            self.assertEqual(db.execute(
                f'SELECT {",".join(COLUMNS)} FROM zephyr_v3_h2_deployment_permit_claims'
            ).fetchall(), [winner])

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
