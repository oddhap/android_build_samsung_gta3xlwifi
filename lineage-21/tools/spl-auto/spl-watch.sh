#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Daily entry point (systemd timer spl-watch.timer, user builder).
# For LineageOS 24.0 and 21.0: compare the upstream platform security patch level with the
# local source tree. When upstream is newer and no run for that level exists yet, start the
# unattended pipeline: sync -> full build -> every package check -> test OTA -> release signing.
# Publishing, committing, tagging and any device operation are never done here.
#   spl-watch.sh [--check-only] [los24|los21 ...]
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source "$here/spl-common.sh"
check_only=0; targets=()
for a in "$@"; do
  case $a in --check-only) check_only=1 ;; los24|los21) targets+=("$a") ;; *) echo "usage: $0 [--check-only] [los24|los21]" >&2; exit 2 ;; esac
done
(( ${#targets[@]} )) || targets=(los24 los21)
mkdir -p "$STATE"
exec 8>"$STATE/watch.lock"
flock -n 8 || { log 'another spl-watch run is active'; exit 0; }

run_one() {
  local os=$1 local_file upstream_url local_spl up_spl st
  if [[ $os == los24 ]]; then local_file=$SPL24_LOCAL; upstream_url=$SPL24_UPSTREAM
  else local_file=$SPL21_LOCAL; upstream_url=$SPL21_UPSTREAM; fi
  st=$STATE/$os.json
  local_spl=$(extract_spl "$local_file")
  up_spl=$(upstream_spl "$upstream_url") || up_spl=
  if [[ ! $up_spl =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ || ! $local_spl =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
    log "$os: could not read security patch level (local='$local_spl' upstream='$up_spl')"
    notify error "$os: SPL check failed" "local='$local_spl' upstream='$up_spl' ($upstream_url)"
    return 1
  fi
  json_set "$st" last_check_utc="$(date -u +%FT%TZ)" local_spl="$local_spl" upstream_spl="$up_spl"
  if [[ ! $up_spl > $local_spl ]]; then
    log "$os: no new security patch (local $local_spl, upstream $up_spl)"; return 0
  fi
  local attempted; attempted=$(json_get "$st" attempted_spl)
  if [[ $attempted == "$up_spl" ]]; then
    log "$os: $up_spl already attempted (status $(json_get "$st" status)); waiting for the owner"
    return 0
  fi
  log "$os: NEW security patch $up_spl (local $local_spl)"
  if (( check_only )); then return 0; fi
  if server_busy; then log "$os: server busy, retry on next timer run"; return 0; fi
  if (( $(free_gb) < MIN_FREE_GB )); then
    notify error "$os: not started, low disk" "$(free_gb) GB free on /srv/android (< $MIN_FREE_GB GB)"
    return 1
  fi
  json_set "$st" attempted_spl="$up_spl" status=running started_utc="$(date -u +%FT%TZ)" previous_spl="$local_spl"
  notify info "$os: security patch $up_spl found" "Starting unattended sync/build/sign (local $local_spl)."
  local rc=0
  bash "$here/$os-pipeline.sh" "$up_spl" >>"$STATE/$os-pipeline.log" 2>&1 || rc=$?
  if (( rc == 0 )); then
    json_set "$st" status=signed finished_utc="$(date -u +%FT%TZ)"
    if [[ -e $AUTO/publish.enabled ]]; then
      local prc=0
      bash "$here/spl-publish.sh" "$os" >>"$STATE/$os-publish.log" 2>&1 || prc=$?
      if (( prc == 0 )); then
        json_set "$st" status=published published_utc="$(date -u +%FT%TZ)"
        notify success "$os: security patch $up_spl published" "$(cat "$STATE/$os-result.txt" 2>/dev/null)
$(grep -E 'PUBLISHED|"url"' "$STATE/$os-publish.log" | tail -n 3)"
      else
        json_set "$st" status="publish-failed-rc$prc"
        notify error "$os: build for $up_spl signed, publishing failed (rc $prc)" "$(tail -n 25 "$STATE/$os-publish.log")"
        rc=$prc
      fi
    else
      notify success "$os: build for $up_spl release-signed" "$(cat "$STATE/$os-result.txt" 2>/dev/null)
Automatic publishing is off ($AUTO/publish.enabled missing): publish with spl-publish.sh $os."
    fi
  else
    json_set "$st" status="failed-rc$rc" finished_utc="$(date -u +%FT%TZ)"
    notify error "$os: pipeline for $up_spl stopped (rc $rc)" "$(tail -n 25 "$STATE/$os-pipeline.log")"
  fi
  return "$rc"
}

overall=0
# Retention first, so a new build starts with the space of older automatic builds freed.
if (( ! check_only )); then
  python3 "$here/spl-prune.py" --keep 2 >>"$STATE/prune.log" 2>&1 || { log "spl-prune failed"; notify error "spl-prune failed" "$(tail -n 20 "$STATE/prune.log")"; }
fi
for os in "${targets[@]}"; do run_one "$os" || overall=1; done
exit "$overall"
