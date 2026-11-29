#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build 59: snapshot58 + read-only sec_efs mount and the /efs/wv.keys link (Widevine L1 test; owner
# approved 2026-11-29 "Ja, lag bygg 59"). Policy queries, stage, rebind BoardConfig-bound proofs,
# full build, package checks, test OTA. Policy, vendor and kernel unchanged. No release signing.
set -euo pipefail
P=/srv/android/ports/lineage-24.0-arm64/lineage-24.0
A=/srv/android/artifacts/lineage-24.0-arm64
L=/srv/android/logs/lineage-24.0-arm64
T=/srv/android/src/lineage-24.0-arm64
label=${1:?Fresh label required}
[[ ! -e $L/$label.exit ]] || exit 2
exec >"$L/$label.log" 2>&1
trap 'rc=$?; printf "%s\n" "$rc" > "$L/$label.exit"; exit "$rc"' EXIT
[[ $(cat "$L/runtime58-ota-checks-20261128-01.exit") == 0 ]]
test -f "$A/runtime58-ota-build-20261128-01/target-files.zip"
if [[ -d $P/snapshots/port-20261129-59 ]]; then
  python3 "$P/tools/audit-port.py" "$T" "$P/snapshots/port-20261129-59" "$A/runtime59-orchestrator-resume-source-before-$label.json"
else
  python3 "$P/tools/audit-port.py" "$T" "$P/snapshots/port-20261128-58" "$A/runtime59-orchestrator-source-before-$label.json"
fi
if [[ ! -d $A/runtime59-policy-queries-20261129-01 ]]; then
  python3 - "$A/runtime59-query-plan-20261129-01.json" <<'PY'
import json,sys
r=lambda d:f'u:r:{d}:s0'
o=lambda t:f'u:object_r:{t}:s0'
q=[]
def a(e,s,t,c,*ps):
    for p in ps:q.append({'source':r(s),'target':o(t),'class':c,'permission':p,'expected':e})
a('allow','init','mnt_vendor_file','dir','create','setattr','mounton','write','add_name','search')
a('allow','init','mnt_vendor_file','lnk_file','create')
a('allow','init','labeledfs','filesystem','mount')
H='hal_drm_default'
a('allow',H,'rootfs','lnk_file','read');a('allow',H,'efs_file','lnk_file','read')
a('allow',H,'mnt_vendor_file','dir','search');a('allow',H,'mnt_vendor_file','lnk_file','read')
a('allow',H,'efs_file','dir','search');a('allow',H,'sec_efs_file','file','open','read','getattr')
for s in ('untrusted_app','priv_app','platform_app','isolated_app','shell'):a('deny',s,'mnt_vendor_file','dir','search')
for s in ('tee','hal_keymaster_default','hal_gatekeeper_default','hal_health_default','hal_secure_storage_daemon_default'):
    a('deny',s,'mnt_vendor_file','dir','write','add_name')
json.dump(q,open(sys.argv[1],'w'),indent=2)
PY
  flock -n "$L/build.lock" python3 "$P/tools/query-runtime56-policy-access24.py" --top "$T" --policy "$A/drm57-policy-strict-20261128-01/strict/strict.policy" --queries "$A/runtime59-query-plan-20261129-01.json" --output "$A/runtime59-policy-queries-20261129-01"
fi
[[ -d $P/snapshots/port-20261129-59 ]] || flock -n "$L/build.lock" bash -c 'set -e; source /srv/android/ports/lineage-24.0-arm64/env.sh; python3 "$1"' bash "$P/tools/stage-runtime59-source24.py"
[[ -d $A/runtime59-boardconfig-rebind-20261129-01 ]] || flock -n "$L/build.lock" python3 "$P/tools/rebind-runtime59-boardconfig24.py" runtime59-boardconfig-rebind-20261129-01
[[ -e $L/runtime59-product-build-20261129-01.exit ]] || bash "$P/tools/build-runtime59-product24.sh" runtime59-product-build-20261129-01 "$A/runtime59-inputs-20261129-01/report.json"
[[ $(cat "$L/runtime59-product-build-20261129-01.exit") == 0 ]]
bash "$P/tools/run-runtime59-package24.sh"
[[ $(cat "$L/runtime59-package-workflow-20261129-01.exit") == 0 ]]
[[ $(cat "$L/runtime59-ota-checks-20261129-01.exit") == 0 ]]
