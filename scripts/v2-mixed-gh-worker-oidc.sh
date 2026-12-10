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
worker='https://zephyr-v2-mixed-oidc-gateway.partnerships-536.workers.dev'
case "$worker" in https://zephyr-v2-mixed-oidc-gateway.partnerships-536.workers.dev);; *) exit 2;; esac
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
# Publish only BOOLEAN OIDC claim/format comparisons, NEVER jwt, kid,
# signature, subject text, secret values or request tokens.
python3 - "$id_token_json" <<'PY'
import base64,json,sys,time
token=json.load(open(sys.argv[1]))["value"]
parts=token.split(".")
if len(parts)!=3: raise SystemExit("OIDC_DIAG_INVALID_SEGMENTS")
def decode(segment):
    return json.loads(base64.urlsafe_b64decode(segment+"="*(-len(segment)%4)))
header=decode(parts[0]);claims=decode(parts[1])
repo="the-code-learner/Zephyr-Chain"
ref="refs/heads/feature/p0-gh-fly-live-validator-coordination-20261210"
expect={
  "headerRS256":header.get("alg")=="RS256",
  "headerES256":header.get("alg")=="ES256",
  "issuer":claims.get("iss")=="https://token.actions.githubusercontent.com",
  "audience":claims.get("aud")=="zephyr-v2-fly-mixed-worker-v1",
  "repository":claims.get("repository")==repo,
  "repository_id":str(claims.get("repository_id"))=="1014484821",
  "owner_id":str(claims.get("repository_owner_id"))=="142033899",
  "visibility":claims.get("repository_visibility")=="public",
  "ref":claims.get("ref")==ref,
  "subjectLegacy":claims.get("sub")=="repo:"+repo+":ref:"+ref,
  "subjectImmutable":str(claims.get("sub","")).startswith("repo:the-code-learner@142033899/Zephyr-Chain@1014484821:ref:"),
  "workflow_ref":claims.get("workflow_ref")==repo+"/.github/workflows/v2-mixed-gh-fly-live.yml@"+ref,
  "event":claims.get("event_name")=="push",
  "sha":claims.get("sha")==__import__("os").environ["GITHUB_SHA"],
  "run_id":str(claims.get("run_id"))==__import__("os").environ["GITHUB_RUN_ID"],
  "attempt":str(claims.get("run_attempt"))==__import__("os").environ["GITHUB_RUN_ATTEMPT"],
  "iatInt":type(claims.get("iat")) is int,
  "nbfInt":type(claims.get("nbf")) is int,
  "expInt":type(claims.get("exp")) is int,
  "fresh":type(claims.get("iat")) is int and abs(time.time()-claims["iat"])<500,
  "expFresh":type(claims.get("exp")) is int and time.time()<claims["exp"]<=time.time()+900,
}
print("ZEPHYR_GH_OIDC_NON_SECRET_CLAIM_COMPARISONS="+json.dumps(expect,sort_keys=True))
PY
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
