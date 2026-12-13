#!/usr/bin/env bash
# Signed original manual GH OIDC -> V3 controller -> private Fly broker.
# Complete saved CLIENT WireGuard peer readback only: zero provider mutation.
set -euo pipefail
[[ "$#" == 4 ]] || exit 2
phase="$1" nonce_file="$2" client_file="$3" response_file="$4"
case "$phase" in before-add|after-add|after-remove);; *) exit 2;; esac
[[ -f "$nonce_file" && ! -L "$nonce_file" &&
   -f "$client_file" && ! -L "$client_file" &&
   ! -e "$response_file" ]] || exit 2
[[ "$GITHUB_ACTIONS" == true && "$RUNNER_ENVIRONMENT" == github-hosted &&
  "$GITHUB_REPOSITORY" == 'the-code-learner/Zephyr-Chain' &&
  "$GITHUB_REF" == 'refs/heads/main' &&
  "$GITHUB_EVENT_NAME" == workflow_dispatch &&
  "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ &&
  "$GITHUB_RUN_ID" =~ ^[1-9][0-9]{0,17}$ &&
  "$GITHUB_RUN_ATTEMPT" =~ ^[1-9][0-9]{0,17}$ ]] || {
  echo 'NO-GO: requires original protected-main manual GitHub workflow' >&2
  exit 1
}
[[ -n "$ACTIONS_ID_TOKEN_REQUEST_URL" &&
   -n "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" &&
   "$ACTIONS_ID_TOKEN_REQUEST_URL" == https://* ]] || exit 1
nonce="$(cat -- "$nonce_file")"
[[ "$nonce" =~ ^[0-9a-f]{32}$ ]] || exit 2
# Fly can receive only the ORIGINAL GH client PUBLIC key, not the private.
python3 - "$client_file" <<'PY'
import base64
import pathlib
import sys
raw = pathlib.Path(sys.argv[1]).read_bytes()
if not raw.endswith(b"\n") or len(raw) != 45:
    raise SystemExit("NO-GO: noncanonical GH WireGuard client public key file")
try:
    key = base64.b64decode(raw[:-1], validate=True)
except Exception as exc:
    raise SystemExit("NO-GO: invalid WireGuard client key") from exc
if len(key) != 32 or not any(key) or base64.b64encode(key) != raw[:-1]:
    raise SystemExit("NO-GO: noncanonical or zero WireGuard client key")
PY

umask 077
tmp="$(mktemp -d "$RUNNER_TEMP/zephyr-v3-peer-readonly.XXXXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
curl --proto '=https' --max-time 20 -fsS \
  -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=zephyr-v3-fly-source-smoke-v1" \
  -o "$tmp/oidc.json"
jwt="$(jq -er '.value | select(type=="string")' "$tmp/oidc.json")"
[[ $(printf %s "$jwt" | wc -c) -ge 300 &&
   $(printf %s "$jwt" | wc -c) -le 14000 ]] || exit 2
client_key="$(cat -- "$client_file")"
jq -nc --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" \
  --arg attempt "$GITHUB_RUN_ATTEMPT" --arg nonce "$nonce" \
  --arg phase "$phase" --arg key "$client_key" \
  '{sourceSHA:$sha,runID:$run,runAttempt:$attempt,
    nonce:$nonce,phase:$phase,client_pubkey:$key}' > "$tmp/request.json"
unset client_key
status="$(curl --proto '=https' --max-time 38 -sS -X POST \
  -H "Authorization: Bearer $jwt" -H 'Content-Type: application/json' \
  --data-binary "@$tmp/request.json" -o "$tmp/response.json" -w '%{http_code}' \
  'https://zephyr-v3-fly-controller.partnerships-536.workers.dev/_zephyr/v3/fly/v1/peer-readonly')"
unset jwt
if [[ "$status" != 200 ]]; then
  reason="$(jq -r '.state // "UNCLASSIFIED"' "$tmp/response.json" 2>/dev/null || echo UNCLASSIFIED)"
  echo "NO-GO: exact original-run Fly peer inventory $phase HTTP $status, state $reason; zero Fly mutations." >&2
  exit 1
fi
jq -e --arg phase "$phase" '
  .protocol=="zephyr/v3/fly/source-only" and
  .source_only==true and
  .mainnet_authorized==false and
  .executed_bft_finality_verified==false and
  .fly_signer_authenticated==false and
  .independent_operators_verified==false and
  .direct_peer_hybrid_tls_verified==false and
  .original_gh_client_key_custody_verified==false and
  .actual_wireguard_udp_handshake_verified==false and
  .fly_resources_created==false and
  .fly_6pn_org_global_id_crosscheck_verified==true and
  .phase==$phase and
  (.client_pubkey==null) and
  (.gatewayWireGuardPublicKey==null) and
  (.app_name==null) and
  (.network==null) and
  (if $phase=="after-add" then
     .state=="ZEPHYR_V3_FLY_ORIGINAL_CLIENT_PEER_READBACK_VERIFIED" and
     .original_run_client_peer_readback_verified==true and
     .original_run_client_peer_absent_verified==false
   else
     .state=="ZEPHYR_V3_FLY_ORIGINAL_CLIENT_PEER_ABSENT_VERIFIED" and
     .original_run_client_peer_readback_verified==false and
     .original_run_client_peer_absent_verified==true
   end)' "$tmp/response.json" >/dev/null || {
  echo 'NO-GO: invalid or leaking original Fly peer inventory receipt' >&2
  exit 1
}
cp -- "$tmp/response.json" "$response_file"
echo 'PASS: signed original-run GitHub/D1/Fly exact client peer inventory phase verified; NO mutation, NO tunnel, MAINNET NO-GO.'
