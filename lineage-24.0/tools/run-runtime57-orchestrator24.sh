#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build 57: snapshot56 + Widevine: the DRM HAL server (hal_drm_server) gets the Android 11
# platform rule `allow hal_drm ion_device:chr_file rw_file_perms;` back (gta3xlwifi_ion.te).
# Owner approved 2026-11-28 ("kan du fikse widevine"). su stays the only permissive domain;
# every assertion is retained. Full strict policy chain and vendor policy-cache recomposition
# as in build 56. Release signing is NOT part of this chain. Every step stops the chain.
set -euo pipefail
R=/srv/android/ports/lineage-24.0-arm64
P=$R/lineage-24.0
T=/srv/android/src/lineage-24.0-arm64
A=/srv/android/artifacts/lineage-24.0-arm64
L=/srv/android/logs/lineage-24.0-arm64
label=${1:?Fresh label required}
S=$A/drm57-policy-strict-20261128-01
V=$A/drm57-policy-vendor-20261128-01
[[ ! -e $L/$label.exit ]] || exit 2
exec >"$L/$label.log" 2>&1
trap 'rc=$?; printf "%s\n" "$rc" > "$L/$label.exit"; exit "$rc"' EXIT
[[ $(cat "$L/runtime56-ota-checks-20261128-01.exit") == 0 ]]
[[ $(cat "$L/btaudio-shim-build-20261120-04.exit") == 0 ]]
python3 -c 'import json,sys;assert json.load(open(sys.argv[1]))["passed"]' "$A/btaudio-shim-build-20261120-04/abi-v30.json"
stage() {
    flock -n "$L/build.lock" bash -c '
        set -e
        source /srv/android/ports/lineage-24.0-arm64/env.sh
        python3 "$1" "$2"
    ' bash "$P/tools/stage-runtime57-source24.py" "$1"
}
[[ -f $A/runtime56-policy-baseline-20261128-01/freeze.json ]] || flock -n "$L/build.lock" python3 "$P/tools/freeze-runtime56-policy-baseline24.py" "$A/runtime56-policy-baseline-20261128-01"
# Resumable: completed steps (exact snapshot / exit 0) are not repeated.
[[ -d $P/snapshots/port-20261128-57-policy ]] || stage policy
[[ -e $L/drm57-policy-build-20261128-01.exit ]] || bash "$P/tools/build-runtime57-policy24.sh" drm57-policy-build-20261128-01
[[ $(cat "$L/drm57-policy-build-20261128-01.exit") == 0 ]]
[[ -e $L/drm57-policy-strict-20261128-01.exit ]] || bash "$P/tools/check-runtime57-policy24.sh" drm57-policy-strict-20261128-01
[[ $(cat "$L/drm57-policy-strict-20261128-01.exit") == 0 ]]
python3 - "$A" "$S" <<'PY'
from pathlib import Path
import json,sys
a,s=map(Path,sys.argv[1:])
keys=('source','target','class','permission')
# Every query of the build-56 plan must still give the same answer.
rows=json.loads((a/'su56-policy-strict-20261128-01/su56-query-plan.json').read_text())
r=lambda d:f'u:r:{d}:s0'
o=lambda t:f'u:object_r:{t}:s0'
new=[]
d='hal_drm_default'
new+=[(r(d),o('ion_device'),'chr_file',p,'allow') for p in ('open','read','write','ioctl','map','getattr')]
# Already allowed in build 56 (the Widevine TEE path); must stay.
new+=[(r(d),o('mobicore_user_device'),'chr_file',p,'allow') for p in ('open','read','ioctl')]
new+=[(r(d),o('mediadrm_vendor_data_file'),'dir','search','allow')]
# Not widened: generic devices, the legacy /data/mediadrm and other HALs/apps.
new+=[(r(d),o('device'),'chr_file','read','deny'),(r(d),o('media_data_file'),'dir','search','deny')]
new+=[(r('isolated_app'),o('ion_device'),'chr_file','write','deny')]
# Recorded only (vendor rules may grant these independently of this change).
for x in ('hal_camera_default','hal_audio_default'):
    new+=[(r(x),o('ion_device'),'chr_file','write','observe')]
for x in ('untrusted_app','priv_app','gmscore_app','updater_app'):
    new+=[(r(x),o('ion_device'),'chr_file','read','allow'),(r(x),o('ion_device'),'chr_file','write','deny')]
rows=[x for x in rows if (x['source'],x['target'],x['class'],x['permission']) not in {(a_,b_,c_,p_) for a_,b_,c_,p_,_ in new}]
rows+=[{'source':s_,'target':t_,'class':c,'permission':p,'expected':e} for s_,t_,c,p,e in new]
seen={};[seen.setdefault(tuple(x[k] for k in keys),x) for x in rows]
(s/'drm57-query-plan.json').write_text(json.dumps(list(seen.values()),indent=2)+'\n')
PY
flock -n "$L/build.lock" python3 "$P/tools/query-runtime56-policy-access24.py" --top "$T" --policy "$S/strict/strict.policy" --queries "$S/drm57-query-plan.json" --output "$A/drm57-built-access-20261128-01"
flock -n "$L/build.lock" python3 "$P/tools/check-runtime57-labels24.py" "$A/drm57-built-labels-20261128-01"
python3 "$P/tools/compose-runtime41-ion-vendor24.py" --top "$T" --strict-report "$S/strict/report.json" --vendor-metadata "$S/metadata/vendor" --output "$V" --supplicant-as-wifi
python3 "$P/tools/compose-btaudio-vendor24.py" --top "$T" --base-vendor "$V" --shim-build "$A/btaudio-shim-build-20261120-04" --staging "$R/btaudio-shim24-20261120-04" --output "$A/drm57-vendor-20261128-01"
stage ota
python3 "$P/tools/select-runtime57-inputs24.py"
bash "$P/tools/build-runtime57-product24.sh" runtime57-product-build-20261128-01 "$A/runtime57-inputs-20261128-01/report.json"
bash "$P/tools/run-runtime57-package24.sh"
[[ $(cat "$L/runtime57-package-workflow-20261128-01.exit") == 0 ]]
[[ $(cat "$L/runtime57-ota-checks-20261128-01.exit") == 0 ]]
