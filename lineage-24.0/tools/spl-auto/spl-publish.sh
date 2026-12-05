#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Publish the last release-signed security update (owner approval 2026-12-05: automatic publishing
# after the unattended build). Called by spl-watch.sh only when $AUTO/publish.enabled exists;
# can also be run by hand. --dry-run verifies/stages everything without changing GitHub.
#   spl-publish.sh los24|los21 [--dry-run]
#   los24: GitHub release + Updater OTA index (publish-ota-release24.py, as builds 54-58)
#   los21: source commits + tag, GitHub release with all assets, Updater OTA index (los21-publish.py)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source "$here/spl-common.sh"
os=${1:?los24|los21}; dry=${2:-}
publish=--publish; [[ $dry == --dry-run ]] && publish=
case $os in
los24)
  base=$STATE/los24-base.json
  REL=$(json_get "$base" release) SPL=$(json_get "$base" spl) N=$(json_get "$base" n)
  [[ -n $REL && -f $A24/$REL/readiness-report.json && $(exit_of "$L24/$REL-orchestrator") == 0 ]]
  [[ $(json_get "$base" published_release) != "$REL" ]] || { log "los24: $REL already published"; exit 0; }
  changes=$(wc -l <"$A24/$(json_get "$base" ota_build | sed 's/ota-build/sync-checkout/')/upstream-changes.txt")
  notes="Automatic security update (build $N): LineageOS 24.0 sources synced with the official lineage-24.0 branches ($changes projects updated), platform security patch $SPL. No device, kernel, vendor or SELinux changes. Built, release-signed and checked unattended with the full package-check chain of the earlier builds; not tested on the tablet before publication."
  python3 "$here/publish-ota-release24.py" --package-dir "$A24/$REL" --certificate "$A24/$REL/releasekey.x509.pem" --notes "$notes" $publish
  [[ -z $publish ]] || json_set "$base" published_release="$REL" published_utc="$(date -u +%FT%TZ)"
  ;;
los21)
  base=$STATE/los21-base.json
  J=$(json_get "$base" last_signed_job) SPL=$(json_get "$base" spl)
  [[ -n $J && $(exit_of "/srv/android/logs/$J/sign") == 0 ]]
  [[ $(json_get "$base" published_job) != "$J" ]] || { log "los21: $J already published"; exit 0; }
  python3 "$here/los21-publish.py" "/srv/android/artifacts/$J" "$SPL" "$base" $publish
  [[ -z $publish ]] || json_set "$base" published_job="$J" published_utc="$(date -u +%FT%TZ)"
  ;;
*) exit 2 ;;
esac
