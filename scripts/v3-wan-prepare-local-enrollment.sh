#!/usr/bin/env bash
# Prepare a disposable original-run enrollment using a LOCAL voter seed
# and separately supplied public genesis pin/history. No network or provider.
# Caller owns the private work directory and its final cleanup.
set -euo pipefail
set -C
umask 077
[[ "$#" == 5 ]] || { echo 'NO-GO: enrollment inputs required' >&2; exit 1; }
enroll="$1"; work="$2"; pin="$3"; history="$4"; voter="$5"
[[ -f "$enroll" && ! -L "$enroll" && -x "$enroll" &&
   -d "$work" && ! -L "$work" &&
   "$(stat -c '%a:%u' -- "$work")" == "700:$(id -u)" &&
   -z "$(find "$work" -mindepth 1 -maxdepth 1 -print -quit)" ]] || {
  echo 'NO-GO: exact private empty enrollment directory and executable required' >&2; exit 1;
}
# The public identity is derived from the existing local voter; no seed
# is copied to the output directory or passed to public preparation.
"$enroll" -operation public-key -seed "$voter" > "$work/voter.pub"
"$enroll" -operation prepare-record -genesis-pin "$pin" -history "$history" \
  -voter-public "$work/voter.pub" > "$work/initial.zar3"
# Only after independent genesis/roster verification, create the new
# client seed exclusively in the private directory. No seed export.
"$enroll" -operation generate-key -seed "$work/client.seed" > "$work/client.pub"
"$enroll" -operation public-key -seed "$work/client.seed" > "$work/client.readback"
cmp -s "$work/client.pub" "$work/client.readback"
! cmp -s "$work/voter.pub" "$work/client.pub"
rm -- "$work/client.readback"
"$enroll" -operation prepare-wan-material -genesis-pin "$pin" -history "$history" \
  -voter-public "$work/voter.pub" -wan-client-public "$work/client.pub" > "$work/material.pending"
[[ "$(stat -c '%a:%u' -- "$work/client.seed")" == "600:$(id -u)" &&
   -s "$work/material.pending" && -s "$work/initial.zar3" ]] || exit 1
# Publish only the successful public candidate, never overwrite a file.
# No automatic approval; the owner handles any partial directory on error.
ln -- "$work/material.pending" "$work/material.json"
rm -- "$work/material.pending"
echo 'ZAR3_WAN_LOCAL_ENROLLMENT_PREPARED; INDEPENDENT REVIEW REQUIRED'
