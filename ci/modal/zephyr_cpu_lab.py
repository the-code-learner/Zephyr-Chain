"""Isolated Zephyr CPU lab for Modal; never imports or changes CORTEX apps.

Run only from a reviewed, exact-SHA Zephyr checkout. This app runs a bounded
offline Go 1.27 ML-DSA regression and Python reference tests. No GPUs, secrets
or direct blockchain networking are used inside the Modal container.

Provider-side financial limits are separate from these finite execution limits.
"""
import hashlib
import json
import re
import subprocess
from pathlib import Path

import modal

APP = modal.App("zephyr-v3-cpu-regression")
REMOTE_ROOT = Path("/opt/zephyr")
SOURCE_FILES = (
    "experiments/pq-go127/go.mod",
    "experiments/pq-go127/main.go",
    "experiments/pq-go127/main_test.go",
    "experiments/pq-go127/pqwire/evidence.go",
    "experiments/pq-go127/pqwire/evidence_fuzz_test.go",
    "experiments/pq-go127/pqwire/evidence_test.go",
    "experiments/pq-go127/pqwire/quorum.go",
    "experiments/pq-go127/pqwire/quorum_test.go",
    "experiments/pq-go127/pqwire/roster.go",
    "experiments/pq-go127/pqwire/roster_test.go",
    "scripts/experiments/pq_capacity_budget.py",
    "scripts/experiments/shard_topology_model.py",
    "scripts/experiments/test_pq_capacity_budget.py",
    "scripts/experiments/test_shard_topology_model.py",
)
IMAGE = (
    modal.Image.from_registry("golang:1.27.4-bookworm", add_python="3.13")
    .add_local_dir(
        "experiments/pq-go127",
        "/opt/zephyr/experiments/pq-go127",
        copy=True,
        ignore=["**/__pycache__", "**/*.pyc"],
    )
    .add_local_dir(
        "scripts/experiments",
        "/opt/zephyr/scripts/experiments",
        copy=True,
        ignore=["**/__pycache__", "**/*.pyc"],
    )
)


def manifest(root: Path) -> str:
    """Bind the remote baked files to the exact local checkout, by content."""
    # Modal's add_local_dir copies the WHOLE subtree, not only SOURCE_FILES.
    # A changed/new Go or Python file could otherwise execute without
    # changing the manifest digest. Refuse all unreviewed baked-in files.
    observed = set()
    for source_root in ("experiments/pq-go127", "scripts/experiments"):
        directory = root / source_root
        if not directory.is_dir() or directory.is_symlink():
            raise RuntimeError("Zephyr Modal source root missing or symlinked")
        for path in directory.rglob("*"):
            if path.is_symlink():
                raise RuntimeError("Zephyr Modal source symlink refused")
            relative_path = path.relative_to(root)
            if path.is_dir():
                continue
            # These are the exact ignored paths in IMAGE.add_local_dir.
            if "__pycache__" in relative_path.parts or path.suffix == ".pyc":
                continue
            if not path.is_file():
                raise RuntimeError("unsupported Zephyr Modal source entry")
            observed.add(relative_path.as_posix())
    expected = set(SOURCE_FILES)
    if len(expected) != len(SOURCE_FILES) or observed != expected:
        raise RuntimeError("Zephyr Modal source file roster changed; review and pin all new files")
    h = hashlib.sha256()
    for relative in SOURCE_FILES:
        p = root / relative
        if not p.is_file() or p.is_symlink():
            raise RuntimeError("Zephyr source file missing or symlinked: " + relative)
        data = p.read_bytes()
        if len(data) > 1024 * 1024:
            raise RuntimeError("Zephyr source file unexpectedly large")
        h.update(relative.encode("utf-8") + b"\0")
        h.update(len(data).to_bytes(8, "big") + data)
    return h.hexdigest()


@APP.function(image=IMAGE, cpu=1.0, memory=2048, timeout=240, retries=0)
def run_offline_regressions(source_sha: str) -> dict:
    import os

    if not re.fullmatch(r"[a-f0-9]{40}", source_sha):
        raise RuntimeError("invalid pinned Git SHA")
    observed = manifest(REMOTE_ROOT)
    env = os.environ.copy()
    env.update(GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off")
    checks = [
        ("go-version", ["go", "version"], "experiments/pq-go127", 20),
        ("go-vet", ["go", "vet", "./..."], "experiments/pq-go127", 90),
        ("go-ml-dsa-tests", ["go", "test", "-count=1", "-timeout=3m", "./..."],
         "experiments/pq-go127", 150),
        ("python-model-tests", ["python", "-m", "unittest", "discover",
         "-s", "scripts/experiments", "-p", "test_*.py", "-v"], ".", 50),
    ]
    outputs = {}
    for name, args, relative_dir, duration in checks:
        completed = subprocess.run(
            args, cwd=REMOTE_ROOT / relative_dir, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            encoding="utf-8", errors="replace", timeout=duration,
            check=False,
        )
        if completed.returncode != 0:
            # No credentials appear in the tested command arguments.
            raise RuntimeError(
                "Zephyr Modal test failed " + name +
                " exit=" + str(completed.returncode) +
                " diagnostics=" + completed.stdout[-2000:]
            )
        outputs[name] = hashlib.sha256(completed.stdout.encode()).hexdigest()
    return {
        "kind": "ZEPHYR_MODAL_CPU_GO127_REGRESSION_V1",
        "source_sha": source_sha,
        "manifest_sha256": observed,
        "checks": sorted(outputs),
        "log_sha256": outputs,
        "status": "PASS",
        "gpu_used": False,
        "qc_finality_proven": False,
        "independent_validator_custody_proven": False,
    }


@APP.local_entrypoint()
def main(source_sha: str, expected_manifest_sha256: str):
    if not re.fullmatch(r"[a-f0-9]{40}", source_sha):
        raise RuntimeError("source SHA must be exact 40-hex commit")
    if not re.fullmatch(r"[a-f0-9]{64}", expected_manifest_sha256):
        raise RuntimeError("manifest digest must be SHA-256")
    if manifest(Path.cwd()) != expected_manifest_sha256:
        raise RuntimeError("local checkout manifest mismatch")
    result = run_offline_regressions.remote(source_sha)
    if (result.get("source_sha") != source_sha
            or result.get("manifest_sha256") != expected_manifest_sha256
            or result.get("status") != "PASS"
            or result.get("gpu_used") is not False):
        raise RuntimeError("Modal returned an unverified/mismatched receipt")
    print("ZEPHYR_MODAL_CPU_RECEIPT_JSON=" +
          json.dumps(result, sort_keys=True, separators=(",", ":")))

