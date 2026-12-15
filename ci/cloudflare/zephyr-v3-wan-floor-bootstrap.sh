#!/bin/sh
# Disposable research floor only. No Fly credential, voter seed, or
# caller-supplied shell command. Fresh state required on every launch.
set -eu
umask 077
[ "$#" -eq 3 ]
bin=$1
state=$2
listen=$3
# The Machine launcher only passes its private address. Loopback is
# supported solely by the local executable integration test.
case "$listen" in
  '[fdaa:'*']:19473'|'127.0.0.1:0') ;;
  *) exit 1 ;;
esac
mkdir -m 700 "$state"
mkdir -m 700 "$state/floor" "$state/replay" "$state/identity"
decode_public() {
  value=$1
  bound=$2
  output=$3
  [ -n "$value" ] && [ "${#value}" -le "$bound" ]
  printf '%s' "$value" | base64 --decode > "$output"
  [ "$(base64 -w0 "$output")" = "$value" ]
}
decode_public "${ZEPHYR_WAN_INITIAL_B64:?}" 24000 "$state/initial.zar3"
decode_public "${ZEPHYR_WAN_HISTORY_B64:?}" 120000 "$state/history.json"
decode_public "${ZEPHYR_WAN_CLIENT_PUBLIC_B64:?}" 2604 "$state/client.pub"
unset ZEPHYR_WAN_INITIAL_B64 ZEPHYR_WAN_HISTORY_B64 ZEPHYR_WAN_CLIENT_PUBLIC_B64
"$bin/zephyr-v3-enroll-research" -operation enroll-floor -directory "$state/floor" \
  -expected "$state/initial.zar3" -history "$state/history.json"
"$bin/zephyr-v3-enroll-research" -operation generate-key -seed "$state/identity/responder.seed" > "$state/responder.pub"
# Disposable classical X.509 authentication layer ONLY; the pinned
# ML-DSA responder and hybrid TLS handshake remain mandatory.
openssl req -x509 -newkey ed25519 -nodes -days 1 -subj '/CN=zephyr-floor.invalid' \
  -addext 'subjectAltName=DNS:zephyr-floor.invalid' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -keyout "$state/identity/tls.key" -out "$state/tls.pem" >/dev/null 2>&1
chmod 600 "$state/identity/tls.key"
set -- -floor-dir "$state/floor" -expected "$state/initial.zar3" -client-public "$state/client.pub" \
  -responder-seed "$state/identity/responder.seed" -replay-dir "$state/replay" \
  -tls-cert "$state/tls.pem" -tls-key "$state/identity/tls.key"
"$bin/zephyr-v3-floor-research" "$@" -provision-replay
# Fixed public-only snapshot for an independently scoped provider exec.
# Atomic publication; no private key, history, environment or seed in the file.
printf '{"address":"%s","responderPublicB64":"%s","certificatePEMB64":"%s"}\n' \
  "$listen" "$(base64 -w0 "$state/responder.pub")" "$(base64 -w0 "$state/tls.pem")" > "$state/public-enrollment.tmp"
mv "$state/public-enrollment.tmp" "$state/public-enrollment.json"
# These public observations are NOT authenticated operator pins.
# Never adopt them from arbitrary provider logs or a network peer.
printf 'ZEPHYR_WAN_FLOOR_PUBLIC_UNVERIFIED %s %s\n' \
  "$(base64 -w0 "$state/responder.pub")" "$(base64 -w0 "$state/tls.pem")"
exec "$bin/zephyr-v3-floor-research" "$@" -listen "$listen"
