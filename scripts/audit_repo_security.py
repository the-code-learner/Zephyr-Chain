#!/usr/bin/env python3
"""Deterministic, fail-closed Zephyr source-boundary and entire-tree inventory.

This is a static inventory, NOT a source-code audit, SAST equivalence,
cryptographic proof, runtime security check, or release/mainnet authorization.
Never include source contents, environment variables or private material in
the report. Run within the checkout using only Python's standard library.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

CLASSICAL_GO_IMPORT = re.compile(
    r'''(?m)^\s*(?:import\s+)?(?:(?:[A-Za-z_][A-Za-z_0-9]*|\.)\s+)?["'`]crypto/(?:ecdsa|elliptic|ed25519|rsa)["'`]'''
)
CLASSICAL_GO_USAGE = re.compile(
    r'\b(?:ecdsa\.(?:Sign|Verify|GenerateKey)|elliptic\.P256\(|ecdh\.P256\(|ed25519\.(?:Sign|Verify|GenerateKey))'
)
UNVERIFIED_TLS = re.compile(r'\bInsecureSkipVerify\s*:\s*true\b')
RISK_PATTERNS = {
    "p256_mentions": re.compile(r'(?:\bP-256\b|\belliptic\.P256\(|\becdh\.P256\(|namedCurve\s*:\s*["\x27]P-256)'),
    "ed25519_mentions": re.compile(r'\bed25519\b'),
    "insecure_tls": re.compile(r'\bInsecureSkipVerify\s*:\s*true\b'),
    "http_url_literals": re.compile(r'http://'),
    "cortex_mentions": re.compile(r'\bCORTEX\b', re.IGNORECASE),
    "process_launches": re.compile(r'\bexec\.Command(?:Context)?\s*\('),
}
MAX_FILE_BYTES = 8 * 1024 * 1024

# Fly credentials belong exclusively to the Cloudflare-side administrative
# broker, NEVER GitHub Actions / the checked-in repository. GH runners obtain
# a short-lived GitHub OIDC identity, not a Fly API token. This is a lexical
# negative control (not an audit of GitHub secret settings or git history).
FLY_CREDENTIAL_ASSIGNMENT = re.compile(
    r'(?im)^\s*(?:export\s+)?(?:FLY_API_TOKEN|FLY_READONLY_TOKEN|'
    r'FLY_ACCESS_TOKEN|FLY_TOKEN|FLY_ORG_TOKEN)\s*(?::|=)'
)
FLY_SECRET_EXPRESSION = re.compile(
    r'(?i)\x24\{\{\s*(?:secrets|vars)\s*(?:\.\s*[a-z0-9_]*fly[a-z0-9_]*|'
    r"""\[\s*['"][a-z0-9_]*fly[a-z0-9_]*['"]\s*\])"""
)
GH_SECRET_EXPRESSION = re.compile(r'(?i)\x24\{\{\s*secrets\s*(?:\.|\[)')
FLY_API_BEARER = re.compile(r'(?i)FlyV1\s+fm2_[a-z0-9_-]{20,}')
# Restrict V3 GitHub workflows to the brokered administrative flow;
# direct provider interaction belongs in Cloudflare's trusted broker.
DIRECT_PROVIDER_COMMAND = re.compile(
    r'(?im)^\s*(?:sudo\s+)?(?:flyctl|fly)\s+(?:auth|deploy|machine|apps|'
    r'ips|wireguard|secrets|tokens)\b|https://api\.(?:machines\.dev|fly\.io)/(?:v1/|graphql)'
)
V3_GH_FLY_CONTROL_SCRIPTS = frozenset({
    "scripts/v3-gh-fly-controller.sh",
    "scripts/v3-gh-fly-direct-controller.sh",
    "scripts/v3-fly-6pn-readonly-capability.sh",
    "scripts/v3-gh-fly-peer-readonly.sh",
})


def github_fly_credential_policy(name: str, source: str) -> list[str]:
    """Fail closed on direct Fly API access or Fly-token acquisition in GH.

    Source text/secret values MUST NOT be included in violation reports.
    GitHub-issued ephemeral OIDC tokens are intentionally allowed.
    """
    workflow = name.startswith(".github/workflows/") and name.endswith((".yml", ".yaml"))
    v3_fly_workflow = workflow and name.rsplit("/", 1)[-1].startswith("v3-") and (
        "fly" in name.rsplit("/", 1)[-1])
    gh_control_script = name in V3_GH_FLY_CONTROL_SCRIPTS
    if not (workflow or gh_control_script):
        return []
    found: list[str] = []
    if FLY_CREDENTIAL_ASSIGNMENT.search(source) or FLY_SECRET_EXPRESSION.search(source):
        found.append(f"Fly credentials may not be introduced into GitHub workflow/script: {name}")
    if FLY_API_BEARER.search(source):
        found.append(f"Fly API bearer material prohibited in GitHub workflow/script: {name}")
    # V3 Fly workflows may use id-token:write for genuine GitHub OIDC,
    # but must NEVER read *any* GitHub Actions secret.
    if v3_fly_workflow and GH_SECRET_EXPRESSION.search(source):
        found.append(f"V3 Fly GitHub workflow must be OIDC-only, no GitHub secrets: {name}")
    if (v3_fly_workflow or gh_control_script) and DIRECT_PROVIDER_COMMAND.search(source):
        found.append(f"V3 GH control plane must use Cloudflare broker, not Fly API directly: {name}")
    return found



def git_paths(root: Path) -> list[str]:
    result = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        capture_output=True, check=True,
    )
    files = [p.decode("utf-8", "strict") for p in result.stdout.split(b"\x00") if p]
    if len(files) != len(set(files)):
        raise ValueError("duplicate tracked file paths")
    return sorted(files)


def category(path: str) -> str:
    if path.startswith(".github/workflows/"):
        return "workflows"
    if path.endswith("_test.go") or path.startswith("scripts/test_"):
        return "tests"
    if path.endswith(".go"):
        return "go_source"
    if path.startswith("apps/") or path.startswith("mobile/"):
        return "wallet_mobile"
    if path.startswith("docs/") or path.endswith(".md"):
        return "documentation"
    if path.startswith(("scripts/", "ci/")):
        return "ci_scripts"
    return "other"


def scan(root: Path, paths: list[str]) -> dict:
    violations: list[str] = []
    counts: dict[str, int] = {}
    risk: dict[str, dict[str, object]] = {}
    items: list[dict] = []
    for name in paths:
        path = root / name
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
            violations.append(f"tracked file is missing, symlinked or outside the checkout: {name}")
            continue
        data = path.read_bytes()
        if len(data) > MAX_FILE_BYTES:
            violations.append(f"tracked file exceeds bounded audit inventory limit: {name}")
            continue
        group = category(name)
        counts[group] = counts.get(group, 0) + 1
        items.append({
            "path": name,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "category": group,
        })
        if not (name.endswith((".go", ".py", ".ts", ".vue", ".js", ".mjs", ".sh", ".cjs")) or
                name.startswith(".github/workflows/")):
            continue
        source = data.decode("utf-8", "replace")
        violations.extend(github_fly_credential_policy(name, source))
        for code, pattern in RISK_PATTERNS.items():
            occurrences = len(pattern.findall(source))
            if occurrences:
                entry = risk.setdefault(code, {"count": 0, "files": []})
                entry["count"] += occurrences
                entry["files"].append(name)
        # ONLY production V3 implementation is a zero-classical-signing
        # boundary. Deliberate negative tests MUST be able to construct
        # invalid P-256/Ed25519 examples and are not blocked here.
        if name.startswith("v3/pq-go127/") and name.endswith(".go") and not name.endswith("_test.go"):
            if CLASSICAL_GO_IMPORT.search(source) or CLASSICAL_GO_USAGE.search(source):
                violations.append(f"classical signing imported/used by production V3 source: {name}")
            if UNVERIFIED_TLS.search(source):
                violations.append(f"TLS verification explicitly disabled in production V3 source: {name}")

    required = {
        "SECURITY.md": "pre-production",
        "docs/mainnet-security-release-gates.md": "NO-GO",
        "internal/security/launchgate/launchgate.go": "ErrMainnetRequiresPQC",
        "internal/api/server.go": "launchgate.Check(",
        "v3/pq-go127/go.mod": "go 1.27",
    }
    for name, marker in required.items():
        p = root / name
        if name not in paths or not p.is_file() or marker not in p.read_text(encoding="utf-8"):
            violations.append(f"missing release boundary marker in {name}")
    if not any(n.startswith("v3/pq-go127/pqwire/") and n.endswith(".go") and
               not n.endswith("_test.go") for n in paths):
        violations.append("no production V3 PQ wire source")

    return {
        "schema": "zephyr-source-boundary-inventory/1",
        "scope": "all tracked checkout files; static lexical source review only",
        "tracked_files": len(paths),
        "category_counts": dict(sorted(counts.items())),
        "files": items,
        "source_risk_indicators": dict(sorted(risk.items())),
        "policy_violations": sorted(violations),
        "mainnet_authorized": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        report = scan(root, git_paths(root))
    except (OSError, ValueError, subprocess.CalledProcessError, UnicodeDecodeError) as err:
        print(f"source boundary inventory FAILED CLOSED: {type(err).__name__}", file=sys.stderr)
        return 2
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"ZEPHYR source inventory: {report['tracked_files']} tracked paths; "
          f"{report['category_counts']}; policy violations={len(report['policy_violations'])}; "
          "MAINNET=NO-GO")
    for item in report["policy_violations"]:
        print(f"BLOCK: {item}", file=sys.stderr)
    return 1 if report["policy_violations"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
