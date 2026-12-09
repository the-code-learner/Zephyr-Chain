"""Adversarial local entrypoint admission tests; no Fly credentials/network."""
import os
from pathlib import Path
import subprocess
import unittest

ENTRYPOINT = Path(__file__).with_name("entrypoint.sh")


def admission(app="zephyr-v2-lab-20261209", optin="1",
              sha="a" * 40, run_id="1234", nonce="b" * 32):
    # /usr/local/bin/zephyr-v2-ws-probe is absent in this unittest VM,
    # so a passing admission reaches exec (127) and never opens a port.
    e = dict(os.environ, FLY_APP_NAME=app, ZEPHYR_FLY_LAB_ENABLE=optin,
             ZEPHYR_RUN_SHA=sha, ZEPHYR_RUN_ID=run_id, ZEPHYR_NONCE=nonce)
    r = subprocess.run(["sh", str(ENTRYPOINT)], env=e, capture_output=True,
                       text=True, timeout=5)
    return r.returncode, r.stderr


class EntrypointTests(unittest.TestCase):
    def test_strict_valid_lab_admission_reaches_missing_binary(self):
        code, message = admission()
        self.assertNotEqual(code, 64, message)

    def test_never_admit_cortex_mainnet_or_hostname_spoofing(self):
        for app in ("cortex-24b", "zephyr-mainnet", "zephyr-v2-lab-",
                    "zephyr-v2-lab-good.evil", "ZEPHYR-v2-lab-demo"):
            with self.subTest(app=app):
                code, _ = admission(app=app)
                self.assertEqual(code, 64)

    def test_optin_and_source_provenance(self):
        for kwargs in ({"optin": "0"}, {"sha": "a" * 39},
                       {"sha": "A" * 40}, {"run_id": "0"},
                       {"run_id": "-1"}, {"nonce": "x" * 32},
                       {"nonce": "b" * 31}):
            with self.subTest(kwargs=kwargs):
                code, _ = admission(**kwargs)
                self.assertEqual(code, 64)


if __name__ == "__main__":
    unittest.main()
