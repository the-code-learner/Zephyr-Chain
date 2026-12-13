#!/usr/bin/env bash
# Real Linux kernel WireGuard/TCP lab on ONE GitHub VM, never Fly/multi-host.
set -euo pipefail
[[ "$(printenv GITHUB_ACTIONS || true)" == true && "$(printenv RUNNER_ENVIRONMENT || true)" == github-hosted ]] || {
  echo 'NO-GO: requires original GitHub-hosted CI VM' >&2; exit 1;
}
for program in wg ip openssl python3 stat mktemp awk; do
  command -v "$program" >/dev/null || { echo 'NO-GO: missing WireGuard lab tool' >&2; exit 1; }
done
sudo -n true || { echo 'NO-GO: sudo network privileges missing' >&2; exit 1; }
umask 077
run="$(openssl rand -hex 4)"
[[ "$run" =~ ^[0-9a-f]{8}$ ]] || exit 1
nsA="z3a$run"; nsB="z3b$run"; vethA="v3a$run"; vethB="v3b$run"
[[ "$(printf %s "$nsA" | wc -c)" -le 15 ]] || exit 1
tmp="$(mktemp -d "$RUNNER_TEMP/zephyr-v3-two-netns.XXXXXXXX")"
keyA="/etc/wireguard/zephyr-v3-$run-a.key"
keyB="/etc/wireguard/zephyr-v3-$run-b.key"
haveA=0; haveB=0; haveVeth=0; haveRootA=0; haveRootB=0; serverPID=""; verified=0
cleanup() {
  local result=$?
  trap - EXIT INT TERM
  if [[ -n "$serverPID" ]]; then
    sudo -n kill "$serverPID" >/dev/null 2>&1 || true
    wait "$serverPID" >/dev/null 2>&1 || true
  fi
  if [[ "$haveA" == 1 ]]; then
    sudo -n ip netns delete "$nsA" || { echo 'P0 INCIDENT: first namespace not deleted' >&2; result=1; }
  fi
  if [[ "$haveB" == 1 ]]; then
    sudo -n ip netns delete "$nsB" || { echo 'P0 INCIDENT: second namespace not deleted' >&2; result=1; }
  fi
  if [[ "$haveVeth" == 1 ]]; then
    if ip link show "$vethA" >/dev/null 2>&1; then sudo -n ip link delete "$vethA" || result=1; fi
    if ip link show "$vethB" >/dev/null 2>&1; then sudo -n ip link delete "$vethB" || result=1; fi
  fi
  if [[ "$haveRootA" == 1 ]]; then sudo -n rm -f -- "$keyA" || result=1; fi
  if [[ "$haveRootB" == 1 ]]; then sudo -n rm -f -- "$keyB" || result=1; fi
  rm -f -- "$tmp"/a.key "$tmp"/b.key "$tmp"/a.pub "$tmp"/b.pub \
    "$tmp"/server.py "$tmp"/client.py "$tmp"/offline.py \
    "$tmp"/server.ready "$tmp"/server.log "$tmp"/tls-server.log || result=1
  if ! sudo -n rm -f -- "$tmp/tls-cert.pem"; then
    echo 'P0 INCIDENT: exact-owned netns lab public TLS pin not deleted' >&2
    result=1
  fi
  rmdir -- "$tmp" || result=1
  local nsAfter=""
  if ! nsAfter="$(sudo -n ip netns list)"; then
    echo 'P0 INCIDENT: cannot verify namespace teardown' >&2
    result=1
  elif printf '%s\n' "$nsAfter" | grep -Eq "^$nsA( |$)|^$nsB( |$)"; then
    echo 'P0 INCIDENT: runner still owns a lab network namespace' >&2
    result=1
  fi
  if [[ "$haveRootA" == 1 ]] && ! sudo -n test ! -e "$keyA"; then
    echo 'P0 INCIDENT: first private key still exists' >&2
    result=1
  fi
  if [[ "$haveRootB" == 1 ]] && ! sudo -n test ! -e "$keyB"; then
    echo 'P0 INCIDENT: second private key still exists' >&2
    result=1
  fi
  if [[ "$result" == 0 && "$verified" == 1 ]]; then
    echo 'PASS: both exact-owned namespaces, interface pair, ephemeral key files and isolated test routes are deleted or absent.'
  fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
wg genkey > "$tmp/a.key"
wg genkey > "$tmp/b.key"
wg pubkey < "$tmp/a.key" > "$tmp/a.pub"
wg pubkey < "$tmp/b.key" > "$tmp/b.pub"
[[ "$(stat -c '%a' "$tmp/a.key")" == 600 &&
   "$(stat -c '%a' "$tmp/b.key")" == 600 &&
   "$(cat "$tmp/a.pub")" != "$(cat "$tmp/b.pub")" ]] || {
  echo 'NO-GO: WireGuard key security or distinctness check failed' >&2; exit 1;
}
# GitHub Ubuntu AppArmor permits wg private-key reads in /etc/wireguard,
# not arbitrary RUNNER_TEMP; keep policy enabled, wipe exact files at EXIT.
if ! sudo -n test -d /etc/wireguard; then
  sudo -n install -d -m 0700 /etc/wireguard
fi
sudo -n test ! -e "$keyA" && sudo -n test ! -e "$keyB" || exit 1
haveRootA=1; sudo -n install -m 0600 "$tmp/a.key" "$keyA"
haveRootB=1; sudo -n install -m 0600 "$tmp/b.key" "$keyB"
[[ "$(sudo -n stat -c '%a' "$keyA")" == 600 &&
   "$(sudo -n stat -c '%a' "$keyB")" == 600 ]] || exit 1

sudo -n ip netns add "$nsA"; haveA=1
sudo -n ip netns add "$nsB"; haveB=1
sudo -n ip link add "$vethA" type veth peer name "$vethB"; haveVeth=1
sudo -n ip link set "$vethA" netns "$nsA"
sudo -n ip link set "$vethB" netns "$nsB"
sudo -n ip -n "$nsA" address add 192.0.2.1/30 dev "$vethA"
sudo -n ip -n "$nsB" address add 192.0.2.2/30 dev "$vethB"
for ns in "$nsA" "$nsB"; do sudo -n ip -n "$ns" link set lo up; done
sudo -n ip -n "$nsA" link set "$vethA" up
sudo -n ip -n "$nsB" link set "$vethB" up
sudo -n ip -n "$nsA" link add dev wg0 type wireguard
sudo -n ip -n "$nsB" link add dev wg0 type wireguard
# RFC5737 local underlay; the inner fdaa addresses are test-only, local
# namespaces. No default route, Fly API access, host route or public port.
sudo -n ip netns exec "$nsA" wg set wg0 private-key "$keyA" listen-port 51451 \
  peer "$(cat "$tmp/b.pub")" endpoint 192.0.2.2:51452 \
  allowed-ips fdaa:4321:0:1::2/128 persistent-keepalive 1
sudo -n ip netns exec "$nsB" wg set wg0 private-key "$keyB" listen-port 51452 \
  peer "$(cat "$tmp/a.pub")" endpoint 192.0.2.1:51451 \
  allowed-ips fdaa:4321:0:1::1/128 persistent-keepalive 1
sudo -n ip -n "$nsA" address add fdaa:4321:0:1::1/128 dev wg0
sudo -n ip -n "$nsB" address add fdaa:4321:0:1::2/128 dev wg0
sudo -n ip -n "$nsA" link set wg0 up
sudo -n ip -n "$nsB" link set wg0 up
sudo -n ip -n "$nsA" route add fdaa:4321:0:1::2/128 dev wg0
sudo -n ip -n "$nsB" route add fdaa:4321:0:1::1/128 dev wg0
[[ -z "$(sudo -n ip -n "$nsA" route show default)" &&
   -z "$(sudo -n ip -n "$nsB" route show default)" ]] || {
  echo 'NO-GO: lab namespace must not have a default host/internet route' >&2
  exit 1
}
cat > "$tmp/server.py" <<'PY'
import hashlib
import socket
import sys
from pathlib import Path
with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("fdaa:4321:0:1::2", 31453, 0, 0))
    listener.listen(1)
    listener.settimeout(40)
    Path(sys.argv[1]).touch()  # Listener really bound before the client probes.
    conn, _ = listener.accept()
    with conn:
        conn.settimeout(5)
        received = conn.recv(128)
        if received != b"zephyr-v3-wg-local-two-netns-v1":
            raise ValueError("unexpected WireGuard test payload")
        conn.sendall(hashlib.sha256(received).digest())
PY
cat > "$tmp/client.py" <<'PY'
import hashlib
import socket
import time
payload = b"zephyr-v3-wg-local-two-netns-v1"
for attempt in range(16):
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)
            s.connect(("fdaa:4321:0:1::2", 31453, 0, 0))
            s.sendall(payload)
            digest = b""
            while len(digest) < 32:
                chunk = s.recv(32 - len(digest))
                if not chunk:
                    raise RuntimeError("short tunnel response")
                digest += chunk
            if digest != hashlib.sha256(payload).digest():
                raise RuntimeError("invalid WireGuard TCP application reply")
            break
    except (OSError, TimeoutError):
        if attempt == 15:
            raise
        time.sleep(0.35)
else:
    raise RuntimeError("no tunnel")
PY
cat > "$tmp/offline.py" <<'PY'
import socket
# This negative control runs WHILE a real TCP server is listening inside B.
# With B's ONLY underlay veth down, no IPv6 TCP session may reach B over wg0.
try:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as client:
        client.settimeout(2.5)
        client.connect(("fdaa:4321:0:1::2", 31453, 0, 0))
except (OSError, TimeoutError):
    pass
else:
    raise SystemExit("NO-GO: partitioned WireGuard underlay still accepted TCP")
PY
sudo -n ip netns exec "$nsB" python3 "$tmp/server.py" "$tmp/server.ready" > "$tmp/server.log" 2>&1 &
serverPID=$!
for ((ready=0; ready<60; ready++)); do
  [[ -f "$tmp/server.ready" ]] && break
  sleep 0.1
done
[[ -f "$tmp/server.ready" ]] || {
  echo 'NO-GO: initial inner TCP listener was not ready' >&2; exit 1;
}
# The first connection must succeed BEFORE any injected network partition.
sudo -n ip netns exec "$nsA" python3 "$tmp/client.py" || {
  echo 'NO-GO: local WireGuard inner TCP transcript not verified' >&2; exit 1;
}
wait "$serverPID" || {
  echo 'NO-GO: isolated WireGuard server did not authenticate payload' >&2; exit 1;
}
serverPID=""
epoch="$(date +%s)"
for ns in "$nsA" "$nsB"; do
  handshake="$(sudo -n ip netns exec "$ns" wg show wg0 latest-handshakes)"
  seen="$(printf '%s\n' "$handshake" | awk 'NF==2{print $2}')"
  [[ "$seen" =~ ^[1-9][0-9]*$ ]] || {
    echo 'NO-GO: fresh WireGuard peer handshake absent' >&2; exit 1;
  }
  (( epoch >= seen && epoch - seen <= 60 )) || {
    echo 'NO-GO: stale WireGuard handshake' >&2; exit 1;
  }
  transfer="$(sudo -n ip netns exec "$ns" wg show wg0 transfer)"
  printf '%s\n' "$transfer" | awk 'NF==3 && $2>0 && $3>0{ok=1} END{exit !ok}' || {
    echo 'NO-GO: bidirectional encrypted tunnel bytes absent' >&2; exit 1;
  }
done
# Record both directions before the link fault: the recovered flow must
# transfer NEW real encrypted bytes, not replay cached handshake metadata.
read -r _ rxABefore txABefore <<< "$(sudo -n ip netns exec "$nsA" wg show wg0 transfer)"
read -r _ rxBBefore txBBefore <<< "$(sudo -n ip netns exec "$nsB" wg show wg0 transfer)"
for count in "$rxABefore" "$txABefore" "$rxBBefore" "$txBBefore"; do
  [[ "$count" =~ ^[0-9]+$ ]] || {
    echo 'NO-GO: invalid baseline WireGuard transfer counter' >&2; exit 1;
  }
done
# Prove the original local tunnel identity exists before and after the
# failure. Do NOT generate a replacement peer or import an unrelated key.
sudo -n ip netns exec "$nsA" wg show wg0 public-key | cmp -s - "$tmp/a.pub"
sudo -n ip netns exec "$nsB" wg show wg0 public-key | cmp -s - "$tmp/b.pub"
rm -f -- "$tmp/server.ready"
sudo -n ip netns exec "$nsB" python3 "$tmp/server.py" "$tmp/server.ready" > "$tmp/server.log" 2>&1 &
serverPID=$!
for ((ready=0; ready<60; ready++)); do
  [[ -f "$tmp/server.ready" ]] && break
  sleep 0.1
done
[[ -f "$tmp/server.ready" ]] || {
  echo 'NO-GO: partition negative control had no real listener' >&2; exit 1;
}
# Sever B's ONLY underlay, not the inner wg0. This forces an actual
# failed encrypted route while a real remote listener is still alive.
sudo -n ip -n "$nsB" link set dev "$vethB" down
sudo -n ip netns exec "$nsA" python3 "$tmp/offline.py" || {
  echo 'NO-GO: underlay partition did not refuse inner TCP' >&2; exit 1;
}
sudo -n ip -n "$nsB" link set dev "$vethB" up
sudo -n ip netns exec "$nsA" python3 "$tmp/client.py" || {
  echo 'NO-GO: same-key WireGuard route failed to recover after underlay restoration' >&2; exit 1;
}
wait "$serverPID" || {
  echo 'NO-GO: original-key recovered server rejected inner TCP' >&2; exit 1;
}
serverPID=""
read -r _ rxAAfter txAAfter <<< "$(sudo -n ip netns exec "$nsA" wg show wg0 transfer)"
read -r _ rxBAfter txBAfter <<< "$(sudo -n ip netns exec "$nsB" wg show wg0 transfer)"
for count in "$rxAAfter" "$txAAfter" "$rxBAfter" "$txBAfter"; do
  [[ "$count" =~ ^[0-9]+$ ]] || {
    echo 'NO-GO: invalid recovered WireGuard transfer counter' >&2; exit 1;
  }
done
(( rxAAfter > rxABefore && txAAfter > txABefore &&
   rxBAfter > rxBBefore && txBAfter > txBBefore )) || {
  echo 'NO-GO: recovered original peers did not exchange new encrypted traffic both ways' >&2; exit 1;
}
sudo -n ip netns exec "$nsA" wg show wg0 public-key | cmp -s - "$tmp/a.pub"
sudo -n ip netns exec "$nsB" wg show wg0 public-key | cmp -s - "$tmp/b.pub"
[[ "$(stat -c '%a' "$tmp/a.key")" == 600 &&
   "$(stat -c '%a' "$tmp/b.key")" == 600 &&
   -z "$(sudo -n ip -n "$nsA" route show default)" &&
   -z "$(sudo -n ip -n "$nsB" route show default)" ]] || {
  echo 'NO-GO: original local private keys or isolated routing changed on recovery' >&2; exit 1;
}
# A and B now exercise the real application's STRICT hybrid TLS and
# independently generated ML-DSA-65 signatures above the SAME recovered
# kernel WireGuard endpoints. No new tunnel, routing or peer keys.
[[ "${GITHUB_REPOSITORY:-}" == 'the-code-learner/Zephyr-Chain' &&
   "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ &&
   "${GITHUB_RUN_ID:-}" =~ ^[1-9][0-9]{0,17}$ &&
   "${GITHUB_RUN_ATTEMPT:-}" =~ ^[1-9][0-9]{0,17}$ ]] || {
  echo 'NO-GO: original source/run identity missing for V3 encrypted transcript' >&2
  exit 1
}
test_binary="$RUNNER_TEMP/zephyr-v3-netns-live.test"
[[ -f "$test_binary" && ! -L "$test_binary" && -x "$test_binary" ]] || {
  echo 'NO-GO: original Go1.27 V3 test executable missing' >&2
  exit 1
}
test ! -e "$tmp/tls-cert.pem" || exit 1
# Original isolated B process owns the short-lived TLS TEST private key
# solely in memory. A sees only the 0600 public certificate pinned from
# the same GH VM test directory; neither process logs its signing seeds.
sudo -n ip netns exec "$nsB" env \
  GITHUB_ACTIONS="$GITHUB_ACTIONS" RUNNER_ENVIRONMENT="$RUNNER_ENVIRONMENT" \
  GITHUB_REPOSITORY="$GITHUB_REPOSITORY" GITHUB_SHA="$GITHUB_SHA" \
  GITHUB_RUN_ID="$GITHUB_RUN_ID" GITHUB_RUN_ATTEMPT="$GITHUB_RUN_ATTEMPT" \
  RUNNER_TEMP="$RUNNER_TEMP" ZEPHYR_V3_NETNS_LAB_ROLE=server \
  ZEPHYR_V3_NETNS_CERT_PATH="$tmp/tls-cert.pem" \
  "$test_binary" -test.run '^TestV3ActualKernelWireGuardHybridMLDSANetns
echo 'PASS: live inner TCP server became unreachable during underlay partition and accepted genuine fresh TCP after the same WireGuard peer keys recovered.'
echo 'PASS: both original WireGuard kernel peer keys persisted and four encrypted RX/TX counters strictly increased across recovery.'
echo 'PASS: keys stayed distinct and runner-local; all UDP sockets and test addresses/routes were confined to isolated network namespaces.'
echo 'UNPROVEN: cross-host partitions, Fly WG peers, GH-Fly UDP, independent operator custody, live BFT PRECOMMIT/finality or PQ public WebPKI.'
echo 'MAINNET: NO-GO'
 \
  -test.timeout=25s -test.v > "$tmp/tls-server.log" 2>&1 &
serverPID=$!
for ((ready=0; ready<60; ready++)); do
  sudo -n test -s "$tmp/tls-cert.pem" && break
  sleep 0.1
done
sudo -n test -s "$tmp/tls-cert.pem" &&
  [[ "$(sudo -n stat -c '%a' "$tmp/tls-cert.pem")" == 600 ]] || {
  echo 'NO-GO: original B test-only TLS certificate pin absent or unsafe' >&2
  exit 1
}
sudo -n ip -n "$nsA" -6 route get fdaa:4321:0:1::2 |
  grep -Eq 'dev wg0( |$)' || {
  echo 'NO-GO: V3 hybrid app transcript could bypass original kernel WG' >&2
  exit 1
}
sudo -n ip netns exec "$nsA" env \
  GITHUB_ACTIONS="$GITHUB_ACTIONS" RUNNER_ENVIRONMENT="$RUNNER_ENVIRONMENT" \
  GITHUB_REPOSITORY="$GITHUB_REPOSITORY" GITHUB_SHA="$GITHUB_SHA" \
  GITHUB_RUN_ID="$GITHUB_RUN_ID" GITHUB_RUN_ATTEMPT="$GITHUB_RUN_ATTEMPT" \
  RUNNER_TEMP="$RUNNER_TEMP" ZEPHYR_V3_NETNS_LAB_ROLE=client \
  ZEPHYR_V3_NETNS_CERT_PATH="$tmp/tls-cert.pem" \
  "$test_binary" -test.run '^TestV3ActualKernelWireGuardHybridMLDSANetns
echo 'PASS: live inner TCP server became unreachable during underlay partition and accepted genuine fresh TCP after the same WireGuard peer keys recovered.'
echo 'PASS: both original WireGuard kernel peer keys persisted and four encrypted RX/TX counters strictly increased across recovery.'
echo 'PASS: keys stayed distinct and runner-local; all UDP sockets and test addresses/routes were confined to isolated network namespaces.'
echo 'UNPROVEN: cross-host partition/restart, Fly peer permission/creation/teardown, GH-Fly UDP, globally fenced signer custody, hybrid TLS, ML-DSA-65 signer identity or BFT finality.'
echo 'MAINNET: NO-GO'
 \
  -test.timeout=25s -test.v || {
  echo 'NO-GO: original netns A mutual ML-DSA/hybrid TLS session failed' >&2; exit 1;
}
wait "$serverPID" || {
  echo 'NO-GO: original netns B rejected actual signed hybrid TLS peer transcript' >&2; exit 1;
}
serverPID=""
grep -q 'PASS: namespace B generated independent ephemeral software keys' "$tmp/tls-server.log" || {
  echo 'NO-GO: original B ML-DSA/strict TLS verification proof absent' >&2; exit 1;
}
read -r _ rxATLS txATLS <<< "$(sudo -n ip netns exec "$nsA" wg show wg0 transfer)"
read -r _ rxBTLS txBTLS <<< "$(sudo -n ip netns exec "$nsB" wg show wg0 transfer)"
(( rxATLS > rxAAfter && txATLS > txAAfter &&
   rxBTLS > rxBAfter && txBTLS > txBAfter )) || {
  echo 'NO-GO: V3 TLS/ML-DSA exchange did not increase both actual kernel WireGuard encrypted counters' >&2; exit 1;
}
sudo -n ip netns exec "$nsA" wg show wg0 public-key | cmp -s - "$tmp/a.pub"
sudo -n ip netns exec "$nsB" wg show wg0 public-key | cmp -s - "$tmp/b.pub"
[[ -z "$(sudo -n ip -n "$nsA" route show default)" &&
   -z "$(sudo -n ip -n "$nsB" route show default)" ]] || {
  echo 'NO-GO: original netns route isolation lost during hybrid crypto session' >&2; exit 1;
}
echo 'PASS: distinct original OS processes exchanged real TLS1.3/X25519MLKEM768 + bilateral exporter-bound ML-DSA-65 over unchanged kernel WireGuard peers with new encrypted bidirectional traffic.'
verified=1
echo 'PASS: original GitHub runner made TWO genuine WireGuard kernel handshakes and authenticated bidirectional TCP over a tunnel between isolated Linux network namespaces.'
echo 'PASS: live inner TCP server became unreachable during underlay partition and accepted genuine fresh TCP after the same WireGuard peer keys recovered.'
echo 'PASS: both original WireGuard kernel peer keys persisted and four encrypted RX/TX counters strictly increased across recovery.'
echo 'PASS: keys stayed distinct and runner-local; all UDP sockets and test addresses/routes were confined to isolated network namespaces.'
echo 'UNPROVEN: cross-host partition/restart, Fly peer permission/creation/teardown, GH-Fly UDP, globally fenced signer custody, hybrid TLS, ML-DSA-65 signer identity or BFT finality.'
echo 'MAINNET: NO-GO'
