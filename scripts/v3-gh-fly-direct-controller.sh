#!/usr/bin/env bash
# V3 direct GH↔Fly source-lab CONTROL PLANE ONLY via original private broker.
# No Fly token on GH, no Cloudflare relay of peer PREVOTE or signed WITNESS.
set -euo pipefail
[[ $# == 5 ]] || exit 2
action="$1"; nonce_file="$2"; cert_file="$3"; key_file="$4"; output="$5"
case "$action" in backend-capability|start|status|cleanup);; *) exit 2;; esac
[[ -f "$nonce_file" && ! -L "$nonce_file" && -f "$cert_file" && ! -L "$cert_file" &&
   -f "$key_file" && ! -L "$key_file" &&
   ! -e "$output" && -d "$RUNNER_TEMP" ]] || exit 2
[[ "$nonce_file" == "$RUNNER_TEMP/zephyr-v3-gh-fly-direct-nonce.txt" &&
   "$cert_file" == "$RUNNER_TEMP/zephyr-v3-gh-fly-direct-cert.pem" &&
   "$key_file" == "$RUNNER_TEMP/zephyr-v3-gh-fly-direct-key.pem" ]] || exit 2
[[ "$(stat -c '%a' "$nonce_file")" == 600 &&
   "$(stat -c '%a' "$cert_file")" == 600 &&
   "$(stat -c '%a' "$key_file")" == 600 ]] || exit 2
nonce="$(cat "$nonce_file")"; cert="$(base64 -w0 -- "$cert_file")"; key="$(base64 -w0 -- "$key_file")"
[[ "$nonce" =~ ^[0-9a-f]{32}$ &&
   "$cert" =~ ^[A-Za-z0-9+/]+={0,2}$ && "$key" =~ ^[A-Za-z0-9+/]+={0,2}$ &&
   ${#cert} -ge 300 && ${#cert} -le 6000 && ${#key} -ge 80 && ${#key} -le 6000 ]] || exit 2
[[ "$GITHUB_REPOSITORY" == 'the-code-learner/Zephyr-Chain' &&
   "$GITHUB_REF" == 'refs/heads/main' && "$GITHUB_EVENT_NAME" == workflow_dispatch &&
   "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ && "$GITHUB_RUN_ID" =~ ^[1-9][0-9]{0,17}$ &&
   "$GITHUB_RUN_ATTEMPT" =~ ^[1-9][0-9]{0,17}$ ]] || exit 2
[[ -n "$ACTIONS_ID_TOKEN_REQUEST_URL" && -n "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" &&
   "$ACTIONS_ID_TOKEN_REQUEST_URL" == https://* ]] || exit 2
umask 077
dir="$(mktemp -d "$RUNNER_TEMP/v3-gh-fly-direct-control.XXXXXXXX")"
trap 'rm -rf -- "$dir"; cert=""; key=""' EXIT
curl --proto '=https' --max-time 20 -fsS \
  -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=zephyr-v3-fly-source-smoke-v1" \
  -o "$dir/oidc.json"
jwt="$(jq -er '.value | select(type=="string")' "$dir/oidc.json")"
[[ $(printf %s "$jwt" | wc -c) -ge 300 &&
   $(printf %s "$jwt" | wc -c) -le 14000 ]] || exit 2
jq -nc --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" \
  --arg attempt "$GITHUB_RUN_ATTEMPT" --arg nonce "$nonce" --arg cert "$cert" --arg key "$key" \
  '{sourceSHA:$sha,runID:$run,runAttempt:$attempt,nonce:$nonce,mode:"direct",cert_b64:$cert,key_b64:$key}' \
  > "$dir/body.json"
endpoint="https://zephyr-v3-fly-controller.partnerships-536.workers.dev/_zephyr/v3/fly/v1/$action"
status="$(curl --proto '=https' --max-time 42 -sS -X POST \
  -H "Authorization: Bearer $jwt" -H 'Content-Type: application/json' \
  --data-binary "@$dir/body.json" -o "$dir/response.json" -w '%{http_code}' "$endpoint")"
unset jwt
if [[ "$status" != 200 ]]; then
  # Log only the strict public HTTP INTEGER (or null) and deletion BOOLEAN.
  # Never print the provider error body, source TLS PEM, Fly token, JWT,
  # exact machine JSON or any arbitrary echoed Cloudflare value.
  reason="$(jq -r '.state // "UNKNOWN"' "$dir/response.json" 2>/dev/null || echo UNKNOWN)"
  ip_provider_http_status="$(jq -r 'if (.ip_provider_http_status|type)=="number" and
    .ip_provider_http_status>=200 and .ip_provider_http_status<=599 then
    (.ip_provider_http_status|tostring) else "null" end' "$dir/response.json" 2>/dev/null || echo null)"
  ip_cleanup_404="$(jq -r '.app_cleanup_http_404_verified==true' "$dir/response.json" 2>/dev/null || echo false)"
  # Read only one explicitly allowlisted local diagnostic enum; never show
  # provider-supplied GraphQL text, token, app config, IP or TLS material.
  ip_failure_class="$(jq -r '
    .ip_failure_class as $v |
    if ($v|type)=="string" and
      (["GRAPHQL_NETWORK_UNAVAILABLE","GRAPHQL_REDIRECT_OR_HTTP",
        "GRAPHQL_BODY_INVALID","GRAPHQL_SCHEMA_MISMATCH",
        "GRAPHQL_AUTHORIZATION_DENIED","GRAPHQL_BILLING_OR_ACCOUNT",
        "GRAPHQL_IP_CAPACITY_OR_QUOTA","GRAPHQL_VALIDATION_REJECTED",
        "GRAPHQL_PROVIDER_ERROR","GRAPHQL_ALLOCATION_RESULT_UNVERIFIED",
        "GRAPHQL_APP_VISIBILITY_UNVERIFIED",
        "UNCLASSIFIED_PROVIDER_RESPONSE"] | index($v)) != null
    then $v else "UNCLASSIFIED_PROVIDER_RESPONSE" end' "$dir/response.json" 2>/dev/null || echo UNCLASSIFIED_PROVIDER_RESPONSE)"
  echo "NO-GO V3 GH Fly NESTED TLS CONTROL $action: HTTP $status; reason $reason; ip_provider_http_status=$ip_provider_http_status; ip_failure_class=$ip_failure_class; exact_app_cleanup_http_404_verified=$ip_cleanup_404" >&2
  exit 1
fi
jq -e --arg action "$action" '
  .protocol=="zephyr/v3/fly/source-only" and
  .source_only==true and .mainnet_authorized==false and
  .fly_signer_authenticated==false and
  .direct_peer_hybrid_tls_verified==false and
  .independent_operators_verified==false and
  .executed_bft_finality_verified==false and
  (if $action=="backend-capability" then
     .state=="ZEPHYR_V3_FLY_SHARED_BROKER_CAPABILITY_VERIFIED" and
     .shared_fly_broker_v3_verified==true and .fly_machine_launched==false and
     .fly_6pn_source_contract_v1_ready==true
   elif $action=="start" then
     .state=="ZEPHYR_V3_FLY_DIRECT_MACHINE_CREATED_API" and
     .machine_created_verified==true and
     .fly_raw_tcp_passthrough_configured==false and
     .fly_proxy_outer_tls_handler_configured==true and
     .fly_shared_v4_configured==true and
     (.app_name|test("^zephyr-v3-fly-[0-9]{1,10}-[0-9a-f]{8}$")) and
     .public_app_hostname == (.app_name + ".fly.dev") and
     (.machine_id|type=="string")
   elif $action=="status" then
     (.state=="ZEPHYR_V3_FLY_MACHINE_OBSERVED" or
      .state=="ZEPHYR_V3_FLY_SOURCE_EXIT_0_API_VERIFIED") and
     .machine_api_verified==true
   else
     .state=="FLY_V3_APP_ABSENT_404_VERIFIED" and .app_deleted_verified==true
   end)' "$dir/response.json" > /dev/null || {
  echo "NO-GO V3 Fly direct controller boundary violated for $action" >&2; exit 1;
}
cp -- "$dir/response.json" "$output"
echo "PASS: original Zephyr V3 GH OIDC administrative $action; NO Cloudflare data relay, NO mainnet."
