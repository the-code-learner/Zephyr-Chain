#!/usr/bin/env bash
# Zephyr V3 research: prove *only* GH runner WireGuard kernel/userspace readiness.
# No Fly resources, VPN peers, credentials, DNS, IPv6 public routes, CORTEX, or mainnet.
set -euo pipefail

if [[ "\${GITHUB_ACTIONS:-}" != "true" || "\${RUNNER_ENVIRONMENT:-}" != "github-hosted" ]]; then
  echo 'NO-GO: requires an original GitHub-hosted Actions VM, not a local/self-hosted runner' >&2
  exit 1
fi
for tool in wg ip mktemp cmp; do
  command -v "$tool" >/dev/null || { echo "NO-GO: missing tool $tool" >&2; exit 1; }
done
sudo -n true || { echo 'NO-GO: no noninteractive Linux network administration' >&2; exit 1; }

umask 077
dir="$(mktemp -d "\${RUNNER_TEMP:-/tmp}/zephyr-v3-wg-host.XXXXXXXX")"
iface="z3wg\${RANDOM}\${RANDOM}"
# Kernel interface name may not exceed 15 characters.
[[ \${#iface} -le 15 ]] || { echo 'NO-GO: invalid WireGuard probe interface' >&2; exit 1; }
created=0
cleanup() {
  if [[ "$created" == 1 ]]; then
    sudo -n ip link delete dev "$iface" >/dev/null 2>&1 || true
  fi
  rm -f -- "$dir/key" "$dir/public"
  rmdir -- "$dir" 2>/dev/null || true
}
trap cleanup EXIT

# Private key is runner-local, volatile, never sent to any provider or artifact.
# Validate WireGuard locally with ZERO peers configured and ZERO network routes.
wg genkey > "$dir/key"
wg pubkey < "$dir/key" > "$dir/public"
[[ "$(stat -c '%a' "$dir/key")" == 600 ]] || { echo 'NO-GO: key file mode' >&2; exit 1; }
sudo -n ip link add dev "$iface" type wireguard
created=1
sudo -n wg set "$iface" private-key "$dir/key" listen-port 0
sudo -n ip link set dev "$iface" up
sudo -n wg show "$iface" public-key | cmp -s - "$dir/public" || {
  echo 'NO-GO: WireGuard kernel key mismatch' >&2
  exit 1
}
[[ -z "$(sudo -n wg show "$iface" peers)" ]] || {
  echo 'NO-GO: unexpected peer configured' >&2
  exit 1
}
[[ -z "$(sudo -n wg show "$iface" endpoints)" ]] || {
  echo 'NO-GO: unexpected remote endpoint configured' >&2
  exit 1
}
echo 'PASS: GitHub-hosted runner can configure a local WireGuard interface; no remote peer, Fly API call or key artifact.'
echo 'UNPROVEN: Fly custom-network isolation, ephemeral peer creation/removal, UDP reachability, actual 6PN TCP, V3 TLS/ML-DSA handshake, independent operator custody and BFT.'
echo 'MAINNET: NO-GO'
