#!/usr/bin/env bash
# Pull an already-uploaded PUBLIC artifact from a concurrently running
# separate GitHub Actions job. Never place signing keys in those artifacts.
set -euo pipefail
if [[ $# -ne 2 || -z ${GH_TOKEN:-} || -z ${GITHUB_RUN_ID:-} || -z ${GITHUB_REPOSITORY:-} ]]; then
  echo "GitHub run identity and exactly one public artifact required" >&2
  exit 2
fi
artifact="$1"
dest="$2"
mkdir -p "$dest"
deadline=$((SECONDS + 200))
while (( SECONDS < deadline )); do
  if gh run download "$GITHUB_RUN_ID" --repo "$GITHUB_REPOSITORY" \
      --name "$artifact" --dir "$dest" >/dev/null 2>&1; then
    echo "PASS: downloaded peer PUBLIC artifact $artifact"
    exit 0
  fi
  sleep 3
done
echo "ERROR: peer artifact unavailable in same GitHub run: $artifact" >&2
exit 1
