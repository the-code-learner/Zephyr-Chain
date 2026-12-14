#!/usr/bin/env bash
# Real WAN source-only GitHub original-VM PREVOTE -> Cloudflare D1 ->
# independent authentic ZPC3 polka -> same ORIGINAL GH VM PRECOMMIT.
# No Fly, no V2, no production key, no direct peer WebPKI/PQ attestation.
set -euo pipefail
[[ $# == 1 && ( "$1" == validator || "$1" == coordinator || "$1" == auditor ) ]] || exit 2
mode="$1"
[[ "$GITHUB_ACTIONS" == true && "$RUNNER_OS" == Linux ]] || exit 2
[[ "$GITHUB_REPOSITORY" == 'the-code-learner/Zephyr-Chain' ]] || exit 2
[[ "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ && "$GITHUB_RUN_ID" =~ ^[1-9][0-9]*$ &&
   "$GITHUB_RUN_ATTEMPT" =~ ^[1-9][0-9]*$ ]] || exit 2
[[ "$GITHUB_EVENT_NAME" == pull_request || "$GITHUB_EVENT_NAME" == push ||
   "$GITHUB_EVENT_NAME" == workflow_dispatch ]] || exit 2
[[ -n "$ACTIONS_ID_TOKEN_REQUEST_URL" && -n "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" ]] || exit 2
[[ "$ACTIONS_ID_TOKEN_REQUEST_URL" == https://* ]] || exit 2
[[ -n "$GITHUB_WORKSPACE" && -d "$GITHUB_WORKSPACE/v3/pq-go127" &&
   -d "$RUNNER_TEMP" ]] || exit 2
[[ "$PWD" == "$GITHUB_WORKSPACE/v3/pq-go127" ]] || exit 2
umask 077
mkdir -p "$GITHUB_WORKSPACE/public"
courier="$RUNNER_TEMP/zephyr-v3-cloudflare-live-courier"
evidence="$RUNNER_TEMP/zephyr-v3-live-evidence"
[[ -x "$courier" && -x "$evidence" ]] || exit 2
common=(-sha "$GITHUB_SHA" -run "$GITHUB_RUN_ID" -attempt "$GITHUB_RUN_ATTEMPT")
jwt=''
jwt_at=0
new_token() {
  # GH OIDC source itself remains classical GitHub HTTPS / RS256. The actual
  # bearer-credential public phase exchange uses Go TLS1.3/X25519MLKEM768.
  local now raw
  now="$(date +%s)"
  if [[ -n "$jwt" && $(( now - jwt_at )) -lt 100 ]]; then return 0; fi
  raw="$(curl --proto '=https' --max-time 20 -fsS \
     -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
     "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=zephyr-v3-cloudflare-live-polka-v1")"
  jwt="$(jq -er '.value | select(type=="string")' <<<"$raw")"
  [[ $(printf %s "$jwt" | wc -c) -ge 300 &&
     $(printf %s "$jwt" | wc -c) -le 14000 &&
     "$jwt" =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]] || exit 2
  jwt_at="$now"
  unset raw
}
phase_file() {
  local phase="$1" slot="$2"
  case "$phase" in
    prevote) printf '%s/public/validator-%s.json' "$GITHUB_WORKSPACE" "$slot";;
    polka) [[ "$slot" == 4 ]] || exit 2; printf '%s/public/polka.zpc3' "$GITHUB_WORKSPACE";;
    precommit) printf '%s/public/precommit-%s.zpq3' "$GITHUB_WORKSPACE" "$slot";;
    witness) printf '%s/public/polka-witness-%s.zpq3' "$GITHUB_WORKSPACE" "$slot";;
    *) exit 2;;
  esac
}
publish() {
  local phase="$1" slot="$2" file
  file="$(phase_file "$phase" "$slot")"
  new_token
  printf '%s' "$jwt" | "$courier" -action post -phase "$phase" -slot "$slot" \
    "${common[@]}" -in "$file"
}
poll() {
  local phase="$1" slot="$2" file count status transient_get_failures=0
  file="$(phase_file "$phase" "$slot")"
  [[ ! -e "$file" && ! -L "$file" ]] || {
    echo 'refused: already-present downloaded source evidence' >&2
    return 2
  }
  for (( count=0; count<145; count++ )); do
    new_token
    status=0
    printf '%s' "$jwt" | "$courier" -action get -phase "$phase" -slot "$slot" \
      "${common[@]}" -out "$file" || status=$?
    if [[ "$status" == 0 ]]; then
      test -s "$file"
      return 0
    fi
    if [[ "$status" == 5 ]]; then
      # The courier emits exit 5 ONLY on an exact-run READ-ONLY GET
      # that timed out on the network, or a 429/502/503/504 response
      # received over verified TLS1.3/X25519MLKEM768. It has NOT
      # authenticated, parsed or accepted a public vote. Two consecutive
      # failures are tolerable; a third fails closed. Unsafe TLS,
      # signature, source, role or POST failures never enter this branch.
      transient_get_failures=$((transient_get_failures + 1))
      if (( transient_get_failures > 2 )); then
        echo 'refused: repeated authenticated GET edge outages, no ML-DSA phase accepted' >&2
        return 1
      fi
      echo "V3 source-only verified-hybrid GET edge retry $transient_get_failures/2; no phase accepted" >&2
      sleep 3
      continue
    fi
    if [[ "$status" != 3 ]]; then
      echo 'refused: Cloudflare source-only relay returned anything except pending or verified data' >&2
      return 1
    fi
    transient_get_failures=0
    sleep 3
  done
  echo 'refused: timed out waiting for real remote public QC/phase' >&2
  return 1
}
receive_origins() {
  local self_slot="$1"
  for i in 0 1 2 3; do
    if [[ "$i" != "$self_slot" ]]; then poll prevote "$i"; fi
  done
}
case "$mode" in
  validator)
    slot="$GH_SLOT"
    [[ "$slot" =~ ^[0-3]$ ]] || exit 2
    seed="$RUNNER_TEMP/zephyr-v3-live-conditional-slot-$slot.key"
    # Both original private-key and local use-once marker are confined to
    # this VM; cleanup is not globally monotonic and is no attestation.
    trap 'rm -f -- "$seed" "$seed.precommit-reserved"; jwt=""' EXIT
    "$evidence" live-emit "${common[@]}" -slot "$slot" \
      -out "$(phase_file prevote "$slot")"
    publish prevote "$slot"
    receive_origins "$slot"
    poll polka 4
    "$evidence" live-precommit "${common[@]}" -slot "$slot" \
      -dir "$GITHUB_WORKSPACE/public" -qc "$(phase_file polka 4)" \
      -witness "$(phase_file witness "$slot")" \
      -out "$(phase_file precommit "$slot")"
    publish witness "$slot"
    publish precommit "$slot"
    echo "V3 WAN SOURCE LAB: original GH slot $slot published AUTHENTIC conditional PRECOMMIT after LIVE remote polka. No peer TLS."
    ;;
  coordinator)
    receive_origins -1
    "$evidence" live-polka "${common[@]}" -dir "$GITHUB_WORKSPACE/public" \
      -out "$(phase_file polka 4)"
    publish polka 4
    echo "V3 WAN SOURCE LAB: independent GH coordinator published genuine 3/4 signed ZPC3 through CF D1."
    ;;
  auditor)
    receive_origins -1
    poll polka 4
    for i in 0 1 2 3; do
      poll witness "$i"
      poll precommit "$i"
    done
    mkdir -p "$GITHUB_WORKSPACE/report"
    "$evidence" live-verify "${common[@]}" -dir "$GITHUB_WORKSPACE/public" \
      -qc "$(phase_file polka 4)" \
      -out "$GITHUB_WORKSPACE/report/v3-live-cloudflare-conditional-phase.json"
    jq -e '.mainnet_authorized==false and
      .original_key_conditional_polka_evidence_verified==true and
      .three_of_four_prevote_qc_verified==true and
      .two_of_four_prevote_qc_rejected==true and
      .three_of_four_precommit_qc_verified==true and
      .two_of_four_precommit_qc_rejected==true and
      .same_key_signed_polka_witnesses==4 and
      .executed_bft_finality_verified==false and
      .direct_peer_hybrid_tls_verified==false and
      .independent_provider_operators_verified==false' \
      "$GITHUB_WORKSPACE/report/v3-live-cloudflare-conditional-phase.json"
    # Genuine adversarial WAN write on a PREVIOUSLY STORED slot, using a
    # fresh valid same-source GitHub OIDC token. The relay MUST return
    # immutable HTTP 409; a mismatched JWT/TLS/404 is NOT a passed test.
    original="$RUNNER_TEMP/v3-original-public-prevote-0.json"
    mv -- "$GITHUB_WORKSPACE/public/validator-0.json" "$original"
    jq '.linux_boot_id="ffffffff-ffff-ffff-ffff-ffffffffffff"' "$original" \
      > "$GITHUB_WORKSPACE/public/validator-0.json"
    new_token
    status=0
    printf '%s' "$jwt" | "$courier" -action post -phase prevote -slot 0 \
      "${common[@]}" -in "$GITHUB_WORKSPACE/public/validator-0.json" || status=$?
    [[ "$status" == 4 ]] || {
      echo 'CRITICAL: live D1 immutable signed PREVOTE overwrite was not authentically refused with 409' >&2
      exit 1
    }
    rm -f -- "$GITHUB_WORKSPACE/public/validator-0.json"
    poll prevote 0
    cmp -s -- "$original" "$GITHUB_WORKSPACE/public/validator-0.json" || {
      echo 'CRITICAL: D1 original ML-DSA PREVOTE changed after attempted equivocation' >&2
      exit 1
    }
    echo 'PASS: REAL WAN D1 duplicate slot 409 refusal; authenticated GET proves original signed bytes unchanged.'
    echo 'V3 LIVE CLOUDFLARE SOURCE LAB VERIFIED: 4 GH original VM keys, real independent polka, 3/4 phase QCs and 4 signed QC witnesses. NO mainnet.'
    ;;
esac
jwt=''
