#!/usr/bin/env bash
# Real kernel test of the host-born UDP socket with a separate signer netns.
# Local RFC5737 underlay only. No Fly, no external traffic.
set -euo pipefail
umask 077
run="$(openssl rand -hex 6)"
[[ "$run" =~ ^[0-9a-f]{12}$ ]]
birth="z3b$run"; floor="z3f$run"; signer="z3n$run"; iface="z3w$run"
va="za$run"; vb="zb$run"
key="/etc/wireguard/zephyr-v3-$run.key"
other="/etc/wireguard/zephyr-v3-$run-floor.key"
tmp="$(mktemp -d "$RUNNER_TEMP/zephyr-host-born.XXXXXXXX")"
owned_birth=0; owned_floor=0; owned_signer=0; owned_key=0; owned_other=0; pid=''
cleanup(){
  local result=$?
  trap - EXIT INT TERM
  if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  if [[ "$owned_signer" == 1 ]]; then sudo -n ip netns del "$signer" || result=1; fi
  if [[ "$owned_birth" == 1 ]]; then sudo -n ip netns del "$birth" || result=1; fi
  if [[ "$owned_floor" == 1 ]]; then sudo -n ip netns del "$floor" || result=1; fi
  if [[ "$owned_key" == 1 ]]; then sudo -n rm -f -- "$key" || result=1; fi
  if [[ "$owned_other" == 1 ]]; then sudo -n rm -f -- "$other" || result=1; fi
  rm -rf -- "$tmp"
  local after
  after="$(sudo -n ip netns list)" || result=1
  if grep -Eq "^($birth|$floor|$signer)( |$)" <<< "$after"; then result=1; fi
  sudo -n test ! -e "$key" && sudo -n test ! -e "$other" || result=1
  if [[ "$result" == 0 ]]; then echo 'ZEPHYR_V3_HOST_BORN_WG_EXACT_TEARDOWN_PASS'; fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
wg genkey > "$tmp/client.key"
wg genkey > "$tmp/floor.key"
wg pubkey < "$tmp/client.key" > "$tmp/client.pub"
wg pubkey < "$tmp/floor.key" > "$tmp/floor.pub"
sudo -n test -d /etc/wireguard || sudo -n install -d -m 0700 /etc/wireguard
sudo -n test ! -e "$key" && sudo -n test ! -e "$other"
sudo -n install -m 600 "$tmp/client.key" "$key"; owned_key=1
sudo -n install -m 600 "$tmp/floor.key" "$other"; owned_other=1
sudo -n ip netns add "$birth"; owned_birth=1
sudo -n ip netns add "$floor"; owned_floor=1
sudo -n ip link add "$va" type veth peer name "$vb"
sudo -n ip link set "$va" netns "$birth"
sudo -n ip link set "$vb" netns "$floor"
sudo -n ip -n "$birth" addr add 192.0.2.1/30 dev "$va"
sudo -n ip -n "$floor" addr add 192.0.2.2/30 dev "$vb"
sudo -n ip -n "$birth" link set "$va" up
sudo -n ip -n "$floor" link set "$vb" up
sudo -n ip -n "$birth" link set lo up
sudo -n ip -n "$floor" link set lo up
sudo -n ip -n "$floor" link add dev wg0 type wireguard
sudo -n ip netns exec "$floor" wg set wg0 private-key "$other" listen-port 51820 peer "$(cat "$tmp/client.pub")" allowed-ips fdaa:4321:0:1::1/128
sudo -n ip -n "$floor" link set wg0 up
sudo -n ip netns exec "$floor" python3 "$PWD/scripts/v3-wan-wireguard-single-floor-route.py" wg0 fdaa:4321:0:1::2/120 fdaa:4321:0:1::1/128
# The underlay socket is born in birth; signer receives ONLY the moved WG device.
sudo -n ip netns exec "$birth" python3 "$PWD/scripts/v3-wan-wireguard-host-born.py" "$signer" "$iface" "$key" "$(cat "$tmp/client.pub")" "$(cat "$tmp/floor.pub")" 192.0.2.2:51820 fdaa:4321:0:1::1/120 fdaa:4321:0:1::2/128
owned_signer=1
if sudo -n ip netns exec "$birth" python3 "$PWD/scripts/v3-wan-wireguard-host-born.py" "$signer" "$iface" "$key" "$(cat "$tmp/client.pub")" "$(cat "$tmp/floor.pub")" 192.0.2.2:51820 fdaa:4321:0:1::1/120 fdaa:4321:0:1::2/128; then exit 1; fi
if sudo -n ip -n "$signer" route get 192.0.2.2 >/dev/null 2>&1; then exit 1; fi
if sudo -n ip -n "$signer" -6 route get fdaa:4321:0:1::3 >/dev/null 2>&1; then exit 1; fi
cat > "$tmp/server.py" <<'PY'
import socket
from pathlib import Path
import sys
with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
    s.bind(("fdaa:4321:0:1::2",19473))
    s.listen(1)
    s.settimeout(20)
    Path(sys.argv[1]).touch()
    conn, addr = s.accept()
    with conn:
        conn.settimeout(5)
        assert addr[0] == "fdaa:4321:0:1::1"
        assert conn.recv(32) == b"zephyr-host-born"
        conn.sendall(b"verified")
PY
sudo -n ip netns exec "$floor" python3 "$tmp/server.py" "$tmp/ready" & pid=$!
for i in $(seq 1 50); do [[ -f "$tmp/ready" ]] && break; sleep .1; done
[[ -f "$tmp/ready" ]]
sudo -n ip netns exec "$signer" python3 -c 'import socket; s=socket.create_connection(("fdaa:4321:0:1::2",19473),10); s.sendall(b"zephyr-host-born"); assert s.recv(8)==b"verified"; s.close()'
wait "$pid"; pid=''
sudo -n ip netns exec "$signer" wg show "$iface" public-key | cmp -s - "$tmp/client.pub"
sudo -n ip netns exec "$signer" wg show "$iface" latest-handshakes | awk 'NF==2 && $2>0{ok=1} END{exit !ok}'
sudo -n ip netns exec "$signer" wg show "$iface" transfer | awk 'NF==3 && $2>0 && $3>0{ok=1} END{exit !ok}'
echo 'ZEPHYR_V3_HOST_BORN_WG_ISOLATED_SIGNER_TCP_PASS'
