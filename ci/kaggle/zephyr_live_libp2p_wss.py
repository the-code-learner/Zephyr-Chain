"""LAB ONLY: source-pinned Kaggle CPU -> ephemeral GitHub VM libp2p WSS.

This single-file notebook may run only with Cloudflare's exact approved repo,
path and Git commit provenance. It downloads an official SHA-256-pinned Go
toolchain, retrieves exactly that GitHub commit archive, compiles the
transport-only client and uses its authenticated libp2p WSS transport.

NO validator/wallet keys, GPU/TPU, Modal or cross-provider BFT/QC.
Do not classify as a provider PASS without an authenticated Kaggle stdout
receipt paired with the specific GitHub runner's verified receipt artifact.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import zipfile

REPO = "the-code-learner/Zephyr-Chain"
SOURCE_PATH = "ci/kaggle/zephyr_live_libp2p_wss.py"
GO_VERSION = "go1.26.6"
GO_URL = "https://go.dev/dl/go1.26.6.linux-amd64.tar.gz"
GO_SHA256 = "708effb774be8237570d0add163225abbdfaf4fca28b2611df167beba4feef89"
COMMENTS_URL = "https://api.github.com/repos/the-code-learner/Zephyr-Chain/issues/252/comments?per_page=100"
PREFIX = "ZEPHYR_LIVE_WSS_KAGGLE_CPU_V1="
PROBE_KIND = "ZEPHYR_V2_LAB_WS_TRANSPORT_V1"
LAB_SCOPE = "authenticated_libp2p_ws_transport_only_no_bft_or_independent_operator"
MAX_COMMENT_BYTES = 2 * 1024 * 1024
MAX_ARCHIVE_BYTES = 85 * 1024 * 1024
MAX_EXTRACT_BYTES = 310 * 1024 * 1024
MAX_WAIT_SECONDS = 180


def reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("ambiguous JSON")
        result[key] = value
    return result


def approved_sha(provenance):
    if (provenance.get("POSTMASTER_APPROVED_REPO") != REPO or
        provenance.get("POSTMASTER_SOURCE_PATH") != SOURCE_PATH):
        raise ValueError("Cloudflare-approved Kaggle source mismatch")
    sha = provenance.get("POSTMASTER_APPROVED_SHA")
    if not isinstance(sha, str) or re.fullmatch(r"[a-f0-9]{40}", sha) is None:
        raise ValueError("missing exact approved source SHA")
    return sha


class AllowlistedHTTPSRedirect(HTTPRedirectHandler):
    def __init__(self, allowed_hosts):
        self.allowed_hosts = frozenset(allowed_hosts)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # URLLib otherwise follows an unauthorized redirect BEFORE a caller
        # can inspect response.geturl(). Refuse before any network request.
        target = urlsplit(newurl)
        if (target.scheme != "https" or target.hostname not in self.allowed_hosts or
                target.username is not None or target.password is not None or
                target.port not in (None, 443)):
            raise RuntimeError("redirect outside pinned HTTPS host allowlist")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_limited(url, allowed_hosts, max_size, timeout=30, opener=None):
    if not isinstance(url, str):
        raise ValueError("HTTPS required")
    origin = urlsplit(url)
    if (origin.scheme != "https" or origin.hostname not in allowed_hosts or
            origin.username is not None or origin.password is not None or
            origin.port not in (None, 443)):
        raise ValueError("unapproved HTTPS download endpoint")
    request = Request(url, headers={"User-Agent": "zephyr-kaggle-lab-pinned-source/1"},
                      method="GET")
    checked_opener = opener or build_opener(AllowlistedHTTPSRedirect(allowed_hosts)).open
    with checked_opener(request, timeout=timeout) as response:
        observed = urlsplit(response.geturl())
        if (response.status != 200 or observed.scheme != "https" or
                observed.hostname not in allowed_hosts or
                observed.username is not None or observed.password is not None or
                observed.port not in (None, 443)):
            raise RuntimeError("unapproved redirect or HTTPS response")
        raw = response.read(max_size + 1)
    if len(raw) == 0 or len(raw) > max_size:
        raise RuntimeError("download exceeded strict byte budget")
    return raw


def verified_repo_archive(source_sha, fetcher=fetch_limited):
    if re.fullmatch(r"[a-f0-9]{40}", source_sha) is None:
        raise ValueError("source SHA invalid")
    # A GitHub-hosted CI runner may share the public REST 60/hour IP quota.
    # An anonymous commit API verification is therefore not reliable for
    # Kaggle (or GitHub public runners). The immutable full 40-hex commit in
    # the official codeload path is the trust anchor: do not use branches,
    # tags, main HEAD, unpinned redirects or anonymous REST quotas.
    return fetcher(
        "https://codeload.github.com/the-code-learner/Zephyr-Chain/zip/" + source_sha,
        {"codeload.github.com"}, MAX_ARCHIVE_BYTES, timeout=45)


def safe_unpack_zip(raw, root):
    root = Path(root)
    total = 0
    count = 0
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for info in archive.infolist():
            count += 1
            if count > 9000:
                raise RuntimeError("unbounded GitHub archive paths")
            parts = info.filename.split("/")
            if len(parts) < 2:
                continue
            relative = parts[1:]
            if any(part in ("", ".", "..") for part in relative if part) or (
                    not relative or relative[0] == ""):
                if info.is_dir():
                    continue
                raise RuntimeError("unsafe archive entry")
            if info.is_dir():
                continue
            if any(not part for part in relative):
                raise RuntimeError("unsafe archive member")
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode) or not (stat.S_ISREG(mode) or mode == 0):
                raise RuntimeError("untrusted archive symlink or device")
            if info.file_size < 0 or info.file_size > 12 * 1024 * 1024:
                raise RuntimeError("oversized source file")
            total += info.file_size
            if total > MAX_EXTRACT_BYTES:
                raise RuntimeError("unbounded source extraction")
            dest = root.joinpath(*relative)
            dest.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as inp, dest.open("xb") as out:
                data = inp.read(info.file_size + 1)
                if len(data) != info.file_size:
                    raise RuntimeError("source archive byte count mismatch")
                out.write(data)
    if not (root / "go.mod").is_file() or not (root / "go.sum").is_file():
        raise RuntimeError("approved Go source requires a checksum-locked module")
    if not (root / "cmd/v2-ws-probe/main.go").is_file():
        raise RuntimeError("expected transport-only Go client absent")


def safe_unpack_go(raw, root):
    if hashlib.sha256(raw).hexdigest() != GO_SHA256:
        raise RuntimeError("Go toolchain SHA-256 mismatch")
    root = Path(root)
    size = 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        for info in archive:
            parts = Path(info.name).parts
            if not parts or parts[0] != "go" or any(p in (".", "..") for p in parts):
                raise RuntimeError("unexpected Go toolchain archive path")
            if not (info.isfile() or info.isdir()):
                raise RuntimeError("Go toolchain symlink/device prohibited")
            if info.isdir():
                continue
            size += info.size
            if info.size < 0 or info.size > 64 * 1024 * 1024 or size > MAX_EXTRACT_BYTES:
                raise RuntimeError("oversized Go toolchain")
            dest = root.joinpath(*parts)
            dest.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(info) as inp, dest.open("xb") as out:
                shutil.copyfileobj(inp, out)
            os.chmod(dest, 0o700 if info.mode & 0o111 else 0o600)
    binary = root / "go/bin/go"
    if not binary.is_file():
        raise RuntimeError("verified Go toolchain binary absent")
    return str(binary)


def choose_rendezvous(comments, approved_source, now=None):
    now = time.time() if now is None else now
    if not isinstance(comments, list) or len(comments) > 100:
        raise ValueError("unbounded GitHub comment array")
    for comment in reversed(comments):
        if not isinstance(comment, dict) or not isinstance(comment.get("user"), dict):
            continue
        if comment["user"].get("login") != "github-actions[bot]":
            continue
        body = comment.get("body")
        if not isinstance(body, str) or not body.startswith(PREFIX):
            continue
        try:
            candidate = json.loads(body[len(PREFIX):], object_pairs_hook=reject_duplicate_keys)
        except (ValueError, TypeError):
            continue
        if not isinstance(candidate, dict) or set(candidate) != {
            "kind", "url", "run_sha", "run_id", "nonce", "server_peer_id",
            "network_id", "expires_at_unix",
        }:
            continue
        if (candidate.get("kind") != PROBE_KIND or
            candidate.get("run_sha") != approved_source or
            type(candidate.get("run_id")) is not int or candidate["run_id"] <= 0 or
            type(candidate.get("expires_at_unix")) is not int or
            not now < candidate["expires_at_unix"] <= now + 720):
            continue
        if not all(isinstance(candidate.get(k), str) for k in (
                "url", "nonce", "server_peer_id", "network_id")):
            continue
        if (re.fullmatch(r"[a-f0-9]{32}", candidate["nonce"]) is None or
            re.fullmatch(r"[a-f0-9]{64}", candidate["network_id"]) is None or
            re.fullmatch(r"[A-Za-z0-9]{36,64}", candidate["server_peer_id"]) is None):
            continue
        parsed = urlsplit(candidate["url"])
        if (parsed.scheme != "https" or parsed.username or parsed.password or
            parsed.port or parsed.path not in ("", "/") or
            parsed.query or parsed.fragment or not parsed.hostname or
            parsed.netloc != parsed.hostname or
            re.fullmatch(r"[a-z0-9-]{4,80}\.trycloudflare\.com", parsed.hostname) is None):
            continue
        return candidate
    return None


def wait_for_runner(source_sha, fetcher=fetch_limited, window=MAX_WAIT_SECONDS):
    deadline = time.monotonic() + min(window, MAX_WAIT_SECONDS)
    while time.monotonic() < deadline:
        raw = fetcher(COMMENTS_URL, {"api.github.com"}, MAX_COMMENT_BYTES, timeout=12)
        comments = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
        active = choose_rendezvous(comments, source_sha)
        if active is not None:
            return active
        time.sleep(8)
    raise RuntimeError("no live exact-SHA GitHub WSS peer within bounded interval")


def compile_probe(source_sha, root, fetcher=fetch_limited, target="./cmd/v2-ws-probe"):
    if target not in ("./cmd/v2-ws-probe", "./cmd/v2-cross-provider-votes",
                       "./cmd/v2-cross-provider-finality"):
        raise ValueError("unapproved signed-vote lab executable")
    root = Path(root)
    source = root / "source"
    source.mkdir(mode=0o700)
    safe_unpack_zip(verified_repo_archive(source_sha, fetcher), source)
    go_tool = shutil.which("go")
    if go_tool:
        observed = subprocess.run([go_tool, "version"], capture_output=True,
                                  text=True, timeout=10, check=False)
        if observed.returncode != 0 or GO_VERSION not in observed.stdout:
            go_tool = None
    if not go_tool:
        go_root = root / "toolchain"
        go_root.mkdir(mode=0o700)
        raw_go = fetcher(GO_URL, {"go.dev", "dl.google.com", "storage.googleapis.com"},
                         MAX_ARCHIVE_BYTES, timeout=65)
        go_tool = safe_unpack_go(raw_go, go_root)
    binary = str(root / "zephyr-ws-probe")
    env = os.environ.copy()
    env.update(GOTOOLCHAIN="local", GOFLAGS="-mod=readonly",
               GOPROXY="https://proxy.golang.org", GOSUMDB="sum.golang.org",
               GOCACHE=str(root / "go-build-cache"))
    built = subprocess.run(
        [go_tool, "build", "-trimpath", "-o", binary, target],
        cwd=source, env=env, capture_output=True, text=True, timeout=360,
        check=False,
    )
    if built.returncode != 0:
        raise RuntimeError("exact-source Go WSS build failed: " + built.stderr[-600:])
    return binary


def verify_live_peer(receipt, selection, source_sha):
    if not isinstance(receipt, dict) or set(receipt) != {
        "kind", "status", "scope", "run_sha", "run_id", "network_id",
        "server_peer_id", "client_peer_id", "nonce_sha256", "proof_sha256",
    }:
        raise ValueError("ambiguous WSS client result")
    if (receipt["kind"] != PROBE_KIND or receipt["status"] != "PASS" or
        receipt["scope"] != LAB_SCOPE or receipt["run_sha"] != source_sha or
        type(receipt["run_id"]) is not int or receipt["run_id"] != selection["run_id"] or
        receipt["server_peer_id"] != selection["server_peer_id"] or
        receipt["network_id"] != selection["network_id"]):
        raise RuntimeError("different source, P2P peer, network or protocol scope")
    nonce_hash = hashlib.sha256(selection["nonce"].encode()).hexdigest()
    proof = hashlib.sha256("\x00".join((
        "zephyr-live-ws-transport-v1", selection["nonce"], source_sha,
        str(selection["run_id"]), selection["network_id"],
        selection["server_peer_id"], receipt["client_peer_id"],
    )).encode()).hexdigest()
    if (receipt["nonce_sha256"] != nonce_hash or receipt["proof_sha256"] != proof or
        receipt["client_peer_id"] == selection["server_peer_id"]):
        raise RuntimeError("WSS challenge binding/peer uniqueness failed")
    return {
        "kind": "ZEPHYR_KAGGLE_CPU_REAL_LIBP2P_WSS_CLIENT_V1",
        "status": "PASS",
        "provider": "kaggle-cpu",
        "source_sha": source_sha,
        "run_sha": source_sha,
        "run_id": selection["run_id"],
        "network_id": receipt["network_id"],
        "server_peer_id": receipt["server_peer_id"],
        "client_peer_id": receipt["client_peer_id"],
        "nonce_sha256": nonce_hash,
        "proof_sha256": proof,
        "scope": "kaggle_cpu_to_github_vm_real_libp2p_wss_only_no_qc",
        "gpu_used": False,
    }


def run(provenance):
    sha = approved_sha(provenance)
    with tempfile.TemporaryDirectory(prefix="zephyr-kaggle-wss-") as directory:
        root = Path(directory)
        binary = compile_probe(sha, root)
        selected = wait_for_runner(sha)
        host = urlsplit(selected["url"]).hostname
        dial = "/dns4/" + host + "/tcp/443/wss/p2p/" + selected["server_peer_id"]
        args = [
            binary, "-acknowledge-lab-only", "-role", "client",
            "-run-sha", sha, "-run-id", str(selected["run_id"]),
            "-nonce", selected["nonce"], "-expected-peer-id",
            selected["server_peer_id"], "-dial", dial,
        ]
        client = subprocess.run(args, capture_output=True, text=True, timeout=40, check=False)
        if client.returncode != 0:
            raise RuntimeError("real Kaggle->GitHub libp2p WSS dial refused: " + client.stderr[-600:])
        matches = [line.split("=", 1)[1] for line in client.stdout.splitlines()
                   if line.startswith("ZEPHYR_LAB_WS_CLIENT_RECEIPT_JSON=")]
        if len(matches) != 1:
            raise RuntimeError("real WSS client receipt missing/ambiguous")
        received = json.loads(matches[0], object_pairs_hook=reject_duplicate_keys)
        return verify_live_peer(received, selected, sha)


if "POSTMASTER_APPROVED_SHA" in globals():
    result = run(globals())
    print("ZEPHYR_KAGGLE_CPU_LIVE_LIBP2P_WSS_RECEIPT_JSON=" +
          json.dumps(result, sort_keys=True, separators=(",", ":")))
