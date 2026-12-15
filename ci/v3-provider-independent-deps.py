#!/usr/bin/env python3
"""Check the Go dependency closure of named portable V3 packages.

Source/test gate only, not a proof of runtime behavior or absence of all
provider-specific strings. The isolated Linux execution gate is separate.
"""
import json
import pathlib
import re
import sys

MODULE = "github.com/zephyr-chain/zephyr-chain/v3/pq-go127"
PORTABLE = {
    MODULE + "/pqwire",
    MODULE + "/cmd/zephyr-v3-verify",
    MODULE + "/cmd/zephyr-v3-peer-lab",
    MODULE + "/cmd/zephyr-v3-lab-signer",
    MODULE + "/cmd/zephyr-v3-floor-research",
    MODULE + "/cmd/zephyr-v3-validator-research",
    MODULE + "/cmd/zephyr-v3-enroll-research",
}


def check(raw):
    decoder = json.JSONDecoder()
    seen = set()
    while raw.strip():
        item, end = decoder.raw_decode(raw.lstrip())
        raw = raw.lstrip()[end:]
        if not isinstance(item, dict):
            raise ValueError("invalid go list record")
        path = item.get("ImportPath")
        if not isinstance(path, str) or not path or path in seen:
            raise ValueError("missing or duplicate package identity")
        if item.get("Error") or item.get("DepsErrors") or item.get("Incomplete"):
            raise ValueError("incomplete dependency closure: " + path)
        seen.add(path)
        if item.get("Standard") is True:
            if item.get("Module"):
                raise ValueError("standard library record has module: " + path)
            continue
        mod = item.get("Module")
        if (path not in PORTABLE or not isinstance(mod, dict)
                or mod.get("Path") != MODULE or mod.get("Main") is not True
                or mod.get("Replace")):
            raise ValueError("nonportable dependency: " + path)
    if not PORTABLE.issubset(seen):
        raise ValueError("missing portable package in closure")
    return len(seen)


def selftest():
    items = [{"ImportPath": p, "Module": {"Path": MODULE, "Main": True}}
             for p in sorted(PORTABLE)]
    items.append({"ImportPath": "crypto/mldsa", "Standard": True})
    encode = lambda values: "\n".join(map(json.dumps, values))
    assert check(encode(items)) == 8
    for extra in (
        {"ImportPath": "github.com/cloudflare/cloudflare-go", "Module": {"Path": "github.com/cloudflare/cloudflare-go"}},
        {"ImportPath": MODULE + "/cmd/zephyr-v3-gh-fly-direct", "Module": {"Path": MODULE, "Main": True}},
        {"ImportPath": "example.org/opaque", "Standard": True, "Module": {"Path": "example.org"}},
        {"ImportPath": "bad", "Incomplete": True},
        items[0],
    ):
        try:
            check(encode(items + [extra]))
        except ValueError:
            continue
        raise AssertionError("nonportable dependency accepted")
    try:
        check(encode(items[1:]))
    except ValueError:
        pass
    else:
        raise AssertionError("missing target accepted")


def check_cache(root):
    root = pathlib.Path(root)
    prefix = "cache/download/github.com/zephyr-chain/zephyr-chain/v3/pq-go127/@v"
    allowed_dirs = {str(p) for p in pathlib.PurePosixPath(prefix).parents}
    allowed_dirs.add(prefix)
    for path in root.rglob("*"):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise ValueError("unexpected module cache symlink: " + rel)
        if path.is_dir() and rel in allowed_dirs:
            continue
        if path.is_file() and re.fullmatch(re.escape(prefix) + r"/v[0-9]+\.[0-9]+\.[0-9]+-[0-9]{14}-[a-f0-9]{12}\.info", rel):
            print("Local self-module VCS metadata:", rel)
            continue
        raise ValueError("unexpected module cache entry: " + rel)
    print("V3 no downloaded module source or metadata PASS")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
        print("V3 portable dependency guard negative fixtures PASS")
    elif len(sys.argv) == 3 and sys.argv[1] == "--cache":
        check_cache(sys.argv[2])
    elif not sys.argv[1:]:
        count = check(sys.stdin.read())
        print(f"V3 portable dependency closure PASS: {count} packages")
    else:
        raise SystemExit("unexpected argument")
