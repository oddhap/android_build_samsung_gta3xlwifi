#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Shared settings for the unattended security-patch (SPL) pipelines on the build server.
# Sourced by spl-watch.sh and the los24-/los21- pipeline scripts. No side effects.
AUTO=${SPL_AUTO_DIR:-/srv/android/automation/spl}
STATE=$AUTO/state
# systemd gives a minimal PATH; debugfs (release checks) lives in /usr/sbin (failure 2026-12-08).
export PATH="$HOME/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" LC_ALL=C.UTF-8 LANG=C.UTF-8

# LineageOS 24.0 (Android 17) port
T24=/srv/android/src/lineage-24.0-arm64
P24=/srv/android/ports/lineage-24.0-arm64/lineage-24.0
A24=/srv/android/artifacts/lineage-24.0-arm64
L24=/srv/android/logs/lineage-24.0-arm64
SPL24_LOCAL=$T24/vendor/lineage/release/flag_values/cp2a/RELEASE_PLATFORM_SECURITY_PATCH.textproto
SPL24_UPSTREAM=https://raw.githubusercontent.com/LineageOS/android_vendor_lineage/lineage-24.0/release/flag_values/cp2a/RELEASE_PLATFORM_SECURITY_PATCH.textproto

# LineageOS 21.0 (Android 14) ARM64 port
T21=/srv/android/src/lineage-21.0-arm64
P21=/srv/android/ports/lineage-21-arm64
B21=/srv/android/artifacts/lineage-21-arm64
L21BASE=/srv/android/logs/lineage-21-arm64
SPL21_LOCAL=$T21/build/release/build_config/ap2a.scl
SPL21_UPSTREAM=https://raw.githubusercontent.com/LineageOS/android_build_release/lineage-21.0/build_config/ap2a.scl

MIN_FREE_GB=${SPL_MIN_FREE_GB:-100}

log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*"; }

# extract_spl FILE-or-'-' : print the first YYYY-MM-DD security patch value
extract_spl() {
  grep -oE '(RELEASE_PLATFORM_SECURITY_PATCH"?, *"|string_value: *")[0-9]{4}-[0-9]{2}-[0-9]{2}' "${1:--}" \
    | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1
}

upstream_spl() { curl -fsS --max-time 60 "$1" | extract_spl -; }

# Any build of either port, or an unrelated repo/soong/ninja job, blocks a new start.
server_busy() {
  pgrep -u "$(id -u)" -f 'soong_ui|soong_build|/ninja |repo sync|ota_from_target_files|sign_target_files_apks' >/dev/null
}

free_gb() { df -BG --output=avail /srv/android | tail -1 | tr -dc 0-9; }

# notify LEVEL TITLE BODY: always written to $STATE/notifications.log; additionally sent with
# $AUTO/notify.sh if the owner configured one (it receives LEVEL TITLE on argv and BODY on stdin).
notify() {
  local level=$1 title=$2 body=$3
  mkdir -p "$STATE"
  printf '%s [%s] %s\n%s\n\n' "$(date -u +%FT%TZ)" "$level" "$title" "$body" >>"$STATE/notifications.log"
  if [[ -x $AUTO/notify.sh ]]; then
    printf '%s\n' "$body" | timeout 60 "$AUTO/notify.sh" "$level" "$title" || log "notify.sh failed ($?)"
  fi
}

# json_get FILE KEY  (top-level key; prints empty string when absent)
json_get() { python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));v=d.get(sys.argv[2],"");print(v if not isinstance(v,(dict,list)) else json.dumps(v))' "$1" "$2"; }

# json_set FILE KEY=VALUE ...  (atomic update of top-level string keys)
json_set() {
  python3 - "$@" <<'PY'
import json,os,sys
f=sys.argv[1]
d=json.load(open(f)) if os.path.exists(f) else {}
for kv in sys.argv[2:]:
    k,v=kv.split('=',1); d[k]=v
tmp=f+'.tmp'
open(tmp,'w').write(json.dumps(d,indent=2,sort_keys=True)+'\n'); os.replace(tmp,f)
PY
}

exit_of() { cat "$1.exit" 2>/dev/null || echo missing; }
