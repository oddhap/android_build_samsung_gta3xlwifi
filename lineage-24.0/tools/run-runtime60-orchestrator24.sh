#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build 60: snapshot59 with the sec_efs//efs change reverted (sources equal snapshot58). Owner asked
# 2026-11-29 ("lag bygg 60"). Stage, full build, package checks, test OTA. Policy, vendor and kernel
# unchanged. Release signing is separate. Every step stops the chain.
set -euo pipefail
P=/srv/android/ports/lineage-24.0-arm64/lineage-24.0
A=/srv/android/artifacts/lineage-24.0-arm64
L=/srv/android/logs/lineage-24.0-arm64
T=/srv/android/src/lineage-24.0-arm64
label=${1:?Fresh label required}
[[ ! -e $L/$label.exit ]] || exit 2
exec >"$L/$label.log" 2>&1
trap 'rc=$?; printf "%s\n" "$rc" > "$L/$label.exit"; exit "$rc"' EXIT
[[ $(cat "$L/runtime59-ota-checks-20261129-01.exit") == 0 ]]
test -f "$A/runtime58-ota-build-20261128-01/target-files.zip"
if [[ -d $P/snapshots/port-20261129-60 ]]; then s=port-20261129-60; else s=port-20261129-59; fi
python3 "$P/tools/audit-port.py" "$T" "$P/snapshots/$s" "$A/runtime60-orchestrator-source-before-$label.json"
[[ -d $P/snapshots/port-20261129-60 ]] || flock -n "$L/build.lock" bash -c 'set -e; source /srv/android/ports/lineage-24.0-arm64/env.sh; python3 "$1"' bash "$P/tools/stage-runtime60-source24.py"
[[ -e $L/runtime60-product-build-20261129-01.exit ]] || bash "$P/tools/build-runtime60-product24.sh" runtime60-product-build-20261129-01 "$A/runtime60-inputs-20261129-01/report.json"
[[ $(cat "$L/runtime60-product-build-20261129-01.exit") == 0 ]]
bash "$P/tools/run-runtime60-package24.sh"
[[ $(cat "$L/runtime60-package-workflow-20261129-01.exit") == 0 ]]
[[ $(cat "$L/runtime60-ota-checks-20261129-01.exit") == 0 ]]
