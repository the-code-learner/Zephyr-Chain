#!/usr/bin/env bash
# OIDC-only GH runner -> isolated Cloudflare V3 receipt, public evidence only.
set -euo pipefail
[[ $# == 2 ]] || { echo 'usage: edge-receipt.sh input-public.json output-ack.json' >&2; exit 2; }
input="$1" ack="$2"
[[ -f "$input" && ! -L "$input" && ! -e "$ack" ]] || exit 2
[[ "$GITHUB_REPOSITORY" == 'the-code-learner/Zephyr-Chain' ]] || exit 2
[[ "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ && "$GITHUB_RUN_ID" =~ ^[1-9][0-9]*$ && "$GITHUB_RUN_ATTEMPT" =~ ^[1-9][0-9]*$ ]] || exit 2
[[ "$GITHUB_EVENT_NAME" == 'pull_request' || "$GITHUB_EVENT_NAME" == 'push' || "$GITHUB_EVENT_NAME" == 'workflow_dispatch' ]] || exit 2
[[ -n "$ACTIONS_ID_TOKEN_REQUEST_URL" && -n "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" ]] || { echo 'OIDC unavailable' >&2; exit 2; }
[[ "$ACTIONS_ID_TOKEN_REQUEST_URL" == https://* ]] || exit 2
[[ $(wc -c < "$input") -le 32768 ]] || exit 2
jq -e --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" '
  .commit_sha==$sha and .github_run_id==$run and .github_attempt==$attempt and
  (.slot|type=="number" and .>=0 and .<=3) and .production==false' "$input" >/dev/null
endpoint='https://zephyr-v3-oidc-edge.partnerships-536.workers.dev/_zephyr/v3/edge/v1/receipt'
umask 077
work="$(mktemp -d "$RUNNER_TEMP/zephyr-v3-oidc.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
curl --proto '=https' --max-time 20 -fsS \
  -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=zephyr-v3-cloudflare-edge-receipt-v1" \
  -o "$work/oidc.json"
jwt="$(jq -er '.value | select(type=="string")' "$work/oidc.json")"
[[ $(printf %s "$jwt" | wc -c) -ge 300 && $(printf %s "$jwt" | wc -c) -le 14000 ]] || exit 2
# Publish ONLY boolean admission diagnostics. No JWT, key ID, subject, or raw claims.
python3 - "$work/oidc.json" <<'PY'
import base64,json,os,sys,time
token=json.load(open(sys.argv[1]))["value"]
parts=token.split(".")
def unpack(s):
    return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s)%4)))
h=unpack(parts[0]); c=unpack(parts[1]); now=int(time.time())
ref=c.get("ref",""); repo="the-code-learner/Zephyr-Chain"
check={
 "header_rs256":h.get("alg")=="RS256",
 "issuer":c.get("iss")=="https://token.actions.githubusercontent.com",
 "audience":c.get("aud")=="zephyr-v3-cloudflare-edge-receipt-v1",
 "repository":c.get("repository")==repo,
 "repository_id":str(c.get("repository_id"))=="1014484821",
 "owner_id":str(c.get("repository_owner_id"))=="142033899",
 "visibility":c.get("repository_visibility")=="public",
 "runner_env":c.get("runner_environment")=="github-hosted",
 "sha":c.get("sha")==os.environ["GITHUB_SHA"],
 "run":str(c.get("run_id"))==os.environ["GITHUB_RUN_ID"],
 "attempt":str(c.get("run_attempt"))==os.environ["GITHUB_RUN_ATTEMPT"],
 "workflow":c.get("workflow_ref")==repo+"/.github/workflows/v3-cloudflare-edge-wan.yml@"+ref,
 "event":c.get("event_name") in ("push","pull_request","workflow_dispatch"),
 "ref":ref.startswith("refs/pull/") or ref=="refs/heads/main",
 "subject":str(c.get("sub","")).startswith("repo:"+repo+":") or str(c.get("sub","")).startswith("repo:the-code-learner@142033899/Zephyr-Chain@1014484821:"),
 "fresh":isinstance(c.get("iat"),int) and 0<=now-c["iat"]<=300,
 "expiry":isinstance(c.get("exp"),int) and now<c["exp"]<=now+900,
 "nbf":isinstance(c.get("nbf"),int) and c["nbf"]<=now+30,
 "iat_exp_order":isinstance(c.get("iat"),int) and isinstance(c.get("exp"),int) and c["exp"]>c["iat"],
 "kid_syntax":isinstance(h.get("kid"),str) and 1<=len(h["kid"])<=160 and all(v.isalnum() or v in "._-" for v in h["kid"]),
 "pr_ref_exact":c.get("event_name")!="pull_request" or __import__("re").fullmatch(r"refs/pull/[1-9][0-9]*/merge",ref) is not None,
}
print("ZEPHYR_V3_OIDC_BOOLEAN_ADMISSION_DIAGNOSTICS="+json.dumps(check,sort_keys=True))
PY
# Unlike curl's default negotiation, the exact request carrying OIDC is
# now sent by the Go1.27 client with TLS1.3/X25519MLKEM768-only group,
# same-connection negotiated TLS verification, verified WebPKI and no proxy
# or redirect. The public Cloudflare certificate chain is STILL classical.
[[ -n "${GITHUB_WORKSPACE:-}" && -d "$GITHUB_WORKSPACE/v3/pq-go127" ]] || exit 2
receipt_abs="$(realpath -- "$input")"
if ! printf '%s' "$jwt" | (
  cd "$GITHUB_WORKSPACE/v3/pq-go127"
  GOTOOLCHAIN=local go run ./cmd/zephyr-v3-edge-https \
    -receipt "$receipt_abs" -ack "$work/ack.json"
); then
  unset jwt
  echo 'Cloudflare V3 HTTPS request failed strict hybrid TLS/source policy; no accepted ACK' >&2
  exit 1
fi
unset jwt
digest="$(sha256sum "$input" | awk '{print $1}')"
slot="$(jq -er '.slot' "$input")"
jq -e --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" \
  --arg digest "$digest" --argjson slot "$slot" '
  .state=="ZEPHYR_V3_GITHUB_SIGNED_RECEIPT_TRANSPORTED" and
  .commit_sha==$sha and .github_run_id==$run and .github_attempt==$attempt and
  .slot==$slot and .receipt_sha256_hex==$digest and
  .verified_ml_dsa_by_worker==false and .executed_bft_finality_verified==false and
  .direct_peer_hybrid_tls_verified==false and .independent_provider_operators_verified==false and
  .durable_relay==false and .fly_enabled==false and .mainnet_authorized==false' "$work/ack.json" >/dev/null || {
  echo 'Cloudflare V3 digest/claims/evidence boundary mismatch' >&2; exit 1;
}
cp "$work/ack.json" "$ack"
echo "V3 PUBLIC SIGNED RECEIPT WAN-TRANSPORTED to Cloudflare by GH runner slot $slot; NO BFT FINALITY"
