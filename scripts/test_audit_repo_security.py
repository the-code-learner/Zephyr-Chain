"""Negative controls for the reproducible whole-tree Zephyr source inventory."""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from scripts import audit_repo_security as audit


class RepositoryBoundaryAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.files = {
            "SECURITY.md": "# Security Policy\nZephyr is pre-production software.\n",
            "docs/mainnet-security-release-gates.md": "# Mainnet\nStatus: NO-GO\n",
            "internal/security/launchgate/launchgate.go": "package launchgate\n// ErrMainnetRequiresPQC\n",
            "internal/api/server.go": "package api\n// launchgate.Check(\n",
            "v3/pq-go127/go.mod": "module example/v3/pq-go127\n\ngo 1.27.0\n",
            "v3/pq-go127/pqwire/evidence.go": 'package pqwire\nimport "crypto/mldsa"\n',
            "v3/pq-go127/pqwire/classical_refusal_test.go": 'package pqwire\nimport "crypto/ecdsa"\n',
            "internal/v2/consensus/legacy.go": 'package consensus\nimport "crypto/ecdsa"\n',
        }
        self.write_files()

    def write_files(self) -> None:
        for name, value in self.files.items():
            dest = self.root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(value, encoding="utf-8")

    def scan(self) -> dict:
        return audit.scan(self.root, sorted(self.files))

    def test_complete_source_inventory_is_deterministic_and_mainnet_is_no_go(self) -> None:
        first = self.scan()
        second = self.scan()
        self.assertEqual(first, second)
        self.assertEqual(first["tracked_files"], len(self.files))
        self.assertEqual(first["policy_violations"], [])
        self.assertFalse(first["mainnet_authorized"])
        item = next(i for i in first["files"] if i["path"] == "SECURITY.md")
        self.assertEqual(item["sha256"], hashlib.sha256(self.files["SECURITY.md"].encode()).hexdigest())
        self.assertEqual(first["category_counts"]["go_source"], 4)

    def test_classical_key_import_is_allowed_in_v2_and_adversarial_test_only(self) -> None:
        self.assertEqual(self.scan()["policy_violations"], [])
        self.files["v3/pq-go127/pqwire/evidence.go"] += 'import "crypto/ecdsa"\n'
        self.write_files()
        self.assertTrue(any("classical signing" in v for v in self.scan()["policy_violations"]))

    def test_aliased_dot_blank_and_raw_classical_go_imports_are_rejected(self) -> None:
        declarations = (
            'import alias "crypto/ecdsa"',
            'import _ "crypto/ed25519"',
            'import . "crypto/elliptic"',
            'import check `crypto/rsa`',
        )
        for declaration in declarations:
            with self.subTest(declaration=declaration):
                self.files["v3/pq-go127/pqwire/evidence.go"] = "package pqwire\n" + declaration + "\n"
                self.write_files()
                self.assertTrue(
                    any("classical signing" in v for v in self.scan()["policy_violations"]),
                    declaration,
                )

    def test_classical_signer_function_in_v3_production_is_rejected(self) -> None:
        self.files["v3/pq-go127/pqwire/evidence.go"] += "func unsafe() { elliptic.P256() }\n"
        self.write_files()
        self.assertTrue(any("classical signing" in v for v in self.scan()["policy_violations"]))

    def test_explicit_classical_p256_ecdh_key_agreement_is_rejected_in_v3(self) -> None:
        self.files["v3/pq-go127/pqwire/evidence.go"] += (
            "func classicalHandshake() { _ = ecdh.P256() }\n"
        )
        self.write_files()
        self.assertTrue(
            any("classical signing" in v for v in self.scan()["policy_violations"])
        )

    def test_v3_unverified_tls_is_rejected(self) -> None:
        self.files["v3/pq-go127/pqwire/evidence.go"] += "var unsafe = tls.Config{InsecureSkipVerify: true}\n"
        self.write_files()
        self.assertTrue(any("TLS verification" in v for v in self.scan()["policy_violations"]))

    def test_missing_release_guard_and_no_go_are_fail_closed(self) -> None:
        self.files["docs/mainnet-security-release-gates.md"] = "# Mainnet\nGO\n"
        self.files["internal/api/server.go"] = "package api\n"
        self.write_files()
        violations = self.scan()["policy_violations"]
        self.assertTrue(any("docs/mainnet-security-release-gates.md" in v for v in violations))
        self.assertTrue(any("internal/api/server.go" in v for v in violations))

    def test_missing_tracked_file_is_fail_closed(self) -> None:
        (self.root / "SECURITY.md").unlink()
        report = self.scan()
        self.assertTrue(any("missing" in v and "SECURITY.md" in v for v in report["policy_violations"]))

    def test_oversized_file_is_fail_closed(self) -> None:
        self.files["v3/pq-go127/pqwire/evidence.go"] = "A" * (audit.MAX_FILE_BYTES + 1)
        self.write_files()
        report = self.scan()
        self.assertTrue(any("exceeds" in v for v in report["policy_violations"]))


if __name__ == "__main__":
    unittest.main()
