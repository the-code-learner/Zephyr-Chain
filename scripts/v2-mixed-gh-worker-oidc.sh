#!/usr/bin/env bash
# OIDC-only GH Actions -> Cloudflare Worker Fly Machine controller.
# NO Fly token, Cloudflare token, service-account key or permanent secret.
# The token itself is NEVER written to any public artifact or stdout.
set -euo pipefail
if [[ $# -ne 5 ]]; then
  echo 'Usage: worker-github-oidc.sh start|status|cleanup 32-hex-nonce relay.tunnl.gg output.json owner-private-callback-secret-file' >&2
  exit 2
fi
action="$1" nonce="$2" relay="$3" outfile="$4" callback_file="$5"
[[ -f "$callback_file" && ! -L "$callback_file" ]] || exit 2
callback_secret="$(tr -d '\n' < "$callback_file")"
[[ "$callback_secret" =~ ^[a-f0-9]{64}$ ]] || exit 2
case "$action" in start|status|cleanup);; *) exit 2;; esac
[[ "$nonce" =~ ^[a-f0-9]{32}$ ]] || exit 2
[[ "$relay" =~ ^[a-z0-9-]{4,80}\.tunnl\.gg$ ]] || exit 2
[[ "${GITHUB_REPOSITORY:-}" == 'the-code-learner/Zephyr-Chain' ]] || exit 2
[[ "${GITHUB_REF:-}" == 'refs/heads/feature/p0-gh-fly-live-validator-coordination-20261210' ]] || exit 2
[[ "${GITHUB_EVENT_NAME:-}" == 'push' ]] || exit 2
[[ "${GITHUB_SHA:-}" =~ ^[a-f0-9]{40}$ ]] || exit 2
[[ "${GITHUB_RUN_ID:-}" =~ ^[1-9][0-9]{0,17}$ ]] || exit 2
[[ "${GITHUB_RUN_ATTEMPT:-}" =~ ^[1-9][0-9]{0,6}$ ]] || exit 2
[[ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" && -n "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]] || {
  echo 'GitHub OIDC environment untrusted/unavailable; no Fly launch' >&2
  exit 2
}
worker='https://postmaster-v10-kaggle-autolaunch.partnerships-536.workers.dev'
case "$worker" in https://postmaster-v10-kaggle-autolaunch.partnerships-536.workers.dev);; *) exit 2;; esac
umask 077
dir="$(dirname "$outfile")"
mkdir -p "$dir"
id_token_json="$(mktemp "$RUNNER_TEMP/zephyr-gh-oidc-response.XXXXXXXX")"
trap 'rm -f -- "$id_token_json"' EXIT
curl -fsS --max-time 15 \
  -H "Authorization: Bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" \
  -H 'Accept: application/json' \
  "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=zephyr-v2-fly-mixed-worker-v1" \
  -o "$id_token_json"
jwt="$(jq -er '.value | select(type=="string")' "$id_token_json")"
test "${#jwt}" -ge 200
test "${#jwt}" -le 14000
payload="$(jq -nc --arg sha "$GITHUB_SHA" \
  --arg id "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" \
  --arg nonce "$nonce" --arg relay "$relay" \
  --arg callbackSecret "$callback_secret" \
  '{sourceSHA:$sha,runID:$id,runAttempt:$attempt,nonce:$nonce,relayHost:$relay,callbackSecret:$callbackSecret}')"
# Do not log Authorization or response body even if invalid.
http="$(curl -sS --max-time 100 -o "$outfile" -w '%{http_code}' \
  -X POST -H "Authorization: Bearer $jwt" \
  -H 'Content-Type: application/json' \
  --data-binary "$payload" \
  "$worker/_zephyr/mixed/v1/$action")" || {
    echo 'Zephyr-only Worker OIDC transport unavailable; no operator secret displayed' >&2
    exit 1
  }
unset jwt payload callback_secret
jq -e --arg action "$action" '
  .state and .crossProviderSignedQCVerified == false and .mainnetGO == false
  and .operatorIndependenceProven == false
  and (if $action=="start" then
         .state=="FLY_MACHINE_CREATE_ACCEPTED" and .launchAuthorized==true
       elif $action=="status" then
         .state=="FLY_MACHINE_REAL_API_VERIFIED" and .liveFlyMachineVerified==true
         and .receipt.kind=="zephyr-cloudflare-fly-machine-control-plane-receipt-v1"
       else
         .state=="CLEANED" and .flyAppAbsent404Verified==true
       end)
' "$outfile" >/dev/null || {
  echo "Zephyr Cloudflare OIDC $action refused or not yet live (HTTP $http)" >&2
  exit 1
}
echo "PASS: Zephyr-only Cloudflare OIDC $action; NO Fly/Cloudflare secrets on GitHub"
