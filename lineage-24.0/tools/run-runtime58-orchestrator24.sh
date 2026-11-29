#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build 58: snapshot57 + the IPv6-TCP-once kernel (issue 5: received IPv6 TCP was decided and
# accounted twice, the second time on ifindex 0; net/netfilter/xt_qtaguid.c only) with the OTA
# kernel guard moved to it. Select kernel, stage, rebind the touch proof, full build, package
# checks, test OTA. Policy and vendor are unchanged. Every step stops the chain.
set -euo pipefail
P=/srv/android/ports/lineage-24.0-arm64/lineage-24.0
A=/srv/android/artifacts/lineage-24.0-arm64
L=/srv/android/logs/lineage-24.0-arm64
T=/srv/android/src/lineage-24.0-arm64
label=${1:?Fresh label required}
[[ ! -e $L/$label.exit ]] || exit 2
exec >"$L/$label.log" 2>&1
trap 'rc=$?; printf "%s\n" "$rc" > "$L/$label.exit"; exit "$rc"' EXIT
[[ $(cat "$L/runtime57-ota-checks-20261128-01.exit") == 0 ]]
[[ $(cat "$L/kernel-ipv6-tcp-once-build-20261128-01.exit") == 0 ]]
test -f "$A/runtime57-ota-build-20261128-01/target-files.zip"
# Resume: once snapshot58 is staged the tree must equal it instead of snapshot57.
if [[ -d $P/snapshots/port-20261128-58 ]]; then
  python3 "$P/tools/audit-port.py" "$T" "$P/snapshots/port-20261128-58" "$A/runtime58-orchestrator-resume-source-before-$label.json"
else
  python3 "$P/tools/audit-port.py" "$T" "$P/snapshots/port-20261128-57" "$A/runtime58-orchestrator-source-before.json"
fi
[[ -d $A/runtime58-inputs-20261128-01 ]] || python3 "$P/tools/select-runtime58-inputs24.py"
[[ -d $P/snapshots/port-20261128-58 ]] || flock -n "$L/build.lock" bash -c 'set -e; source /srv/android/ports/lineage-24.0-arm64/env.sh; python3 "$1"' bash "$P/tools/stage-runtime58-source24.py"
[[ -d $A/runtime58-touch-kernel-rebind-20261128-01 ]] || flock -n "$L/build.lock" python3 "$P/tools/rebind-runtime58-touch-kernel24.py" runtime58-touch-kernel-rebind-20261128-01
[[ -e $L/runtime58-product-build-20261128-01.exit ]] || bash "$P/tools/build-runtime58-product24.sh" runtime58-product-build-20261128-01 "$A/runtime58-inputs-20261128-02/report.json"
[[ $(cat "$L/runtime58-product-build-20261128-01.exit") == 0 ]]
bash "$P/tools/run-runtime58-package24.sh"
[[ $(cat "$L/runtime58-package-workflow-20261128-01.exit") == 0 ]]
[[ $(cat "$L/runtime58-ota-checks-20261128-01.exit") == 0 ]]
