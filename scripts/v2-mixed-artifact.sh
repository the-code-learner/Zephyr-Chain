#!/usr/bin/env bash
# Shared-run PUBLIC artifact barrier for slow external Fly VM cold builds.
# Bounds wait <= 480 seconds; only read-only GH API, no private signer keys.
set -euo pipefail
if [[ $# -ne 2 || -z ${GH_TOKEN:-} || -z ${GITHUB_RUN_ID:-} ||
      -z ${GITHUB_REPOSITORY:-} ]]; then
  echo 'GitHub token/run scope and exact two arguments required' >&2
  exit 2
fi
artifact="$1" dest="$2"
[[ "$artifact" =~ ^v2-mixed-[a-zA-Z0-9._-]{8,180}$ ]] || exit 2
[[ "$dest" != *".."* ]] || exit 2
mkdir -p "$dest"
deadline=$((SECONDS + 480))
while (( SECONDS < deadline )); do
  if gh run download "$GITHUB_RUN_ID" --repo "$GITHUB_REPOSITORY" \
      --name "$artifact" --dir "$dest" >/dev/null 2>&1; then
    echo "PASS: same-run authenticated PUBLIC GH/Fly barrier $artifact"
    exit 0
  fi
  sleep 4
done
echo "ERROR: GH/Fly public artifact barrier expired without quorum: $artifact" >&2
exit 1
