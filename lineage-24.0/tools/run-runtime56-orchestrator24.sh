#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build 56: snapshot55 + upstream `permissive su;` restored in system/sepolicy/private/su.te
# so Developer options > Rooted debugging (adb root -> adbd in u:r:su:s0) works. Owner
# approved 2026-11-28 ("Permissive su (A)"). su is the only permissive domain; every
# assertion is retained. Full strict policy chain and vendor policy-cache recomposition as
# in build 46. Release signing is NOT part of this chain. Every step stops the chain.
set -euo pipefail
R=/srv/android/ports/lineage-24.0-arm64
P=$R/lineage-24.0
T=/srv/android/src/lineage-24.0-arm64
A=/srv/android/artifacts/lineage-24.0-arm64
L=/srv/android/logs/lineage-24.0-arm64
label=${1:?Fresh label required}
S=$A/su56-policy-strict-20261128-01
V=$A/su56-policy-vendor-20261128-01
[[ ! -e $L/$label.exit ]] || exit 2
exec >"$L/$label.log" 2>&1
trap 'rc=$?; printf "%s\n" "$rc" > "$L/$label.exit"; exit "$rc"' EXIT
[[ $(cat "$L/runtime55-ota-checks-20261128-01.exit") == 0 ]]
[[ $(cat "$L/btaudio-shim-build-20261120-04.exit") == 0 ]]
python3 -c 'import json,sys;assert json.load(open(sys.argv[1]))["passed"]' "$A/btaudio-shim-build-20261120-04/abi-v30.json"
stage() {
    flock -n "$L/build.lock" bash -c '
        set -e
        source /srv/android/ports/lineage-24.0-arm64/env.sh
        python3 "$1" "$2"
    ' bash "$P/tools/stage-runtime56-source24.py" "$1"
}
[[ -f $A/runtime55-policy-baseline-20261128-01/freeze.json ]] || flock -n "$L/build.lock" python3 "$P/tools/freeze-runtime55-policy-baseline24.py" "$A/runtime55-policy-baseline-20261128-01"
# Resumable: completed steps (exact snapshot / exit 0) are not repeated.
[[ -d $P/snapshots/port-20261128-56-policy ]] || stage policy
[[ -e $L/su56-policy-build-20261128-01.exit ]] || bash "$P/tools/build-runtime56-policy24.sh" su56-policy-build-20261128-01
[[ $(cat "$L/su56-policy-build-20261128-01.exit") == 0 ]]
[[ -e $L/su56-policy-strict-20261128-01.exit ]] || bash "$P/tools/check-runtime56-policy24.sh" su56-policy-strict-20261128-01
[[ $(cat "$L/su56-policy-strict-20261128-01.exit") == 0 ]]
python3 - "$A" "$S" <<'PY'
from pathlib import Path
import json,sys
a,s=map(Path,sys.argv[1:])
keys=('source','target','class','permission')
# Every query of the build-46 plan must still give the same answer (no allow rule changed).
rows=json.loads((a/'updion-policy-strict-20261122-01/updion-query-plan.json').read_text())
r=lambda d:f'u:r:{d}:s0'
new=[]
# Root adbd: the existing upstream rules adbd -> su (setcurrent + dyntransition).
new+=[(r('adbd'),r('adbd'),'process','setcurrent','allow'),(r('adbd'),r('su'),'process','dyntransition','allow')]
# Unchanged upstream userdebug rule domain_auto_trans(shell, su_exec, su): only by executing an
# su_exec file; the build ships no su binary (check-runtime56-su-target24.py). Attempt a expected
# deny here and stopped; the rule is identical in the build-55 policy.
new+=[(r('shell'),r('su'),'process','transition','allow'),(r('shell'),r('su'),'process','dyntransition','deny')]
# Nothing else may enter su.
for d in ('untrusted_app','platform_app','priv_app','system_app','system_server','adbd_tradeinmode'):
    new+=[(r(d),r('su'),'process','transition','deny'),(r(d),r('su'),'process','dyntransition','deny')]
new+=[(r('adbd'),r('su'),'process','transition','deny')]
rows=[x for x in rows if (x['source'],x['target'],x['class'],x['permission']) not in {(a_,b_,c_,p_) for a_,b_,c_,p_,_ in new}]
rows+=[{'source':s_,'target':t_,'class':c,'permission':p,'expected':e} for s_,t_,c,p,e in new]
seen={};[seen.setdefault(tuple(x[k] for k in keys),x) for x in rows]
(s/'su56-query-plan.json').write_text(json.dumps(list(seen.values()),indent=2)+'\n')
PY
flock -n "$L/build.lock" python3 "$P/tools/query-runtime56-policy-access24.py" --top "$T" --policy "$S/strict/strict.policy" --queries "$S/su56-query-plan.json" --output "$A/su56-built-access-20261128-01"
flock -n "$L/build.lock" python3 "$P/tools/check-runtime56-labels24.py" "$A/su56-built-labels-20261128-01"
python3 "$P/tools/compose-runtime41-ion-vendor24.py" --top "$T" --strict-report "$S/strict/report.json" --vendor-metadata "$S/metadata/vendor" --output "$V" --supplicant-as-wifi
python3 "$P/tools/compose-btaudio-vendor24.py" --top "$T" --base-vendor "$V" --shim-build "$A/btaudio-shim-build-20261120-04" --staging "$R/btaudio-shim24-20261120-04" --output "$A/su56-vendor-20261128-01"
stage ota
python3 "$P/tools/select-runtime56-inputs24.py"
bash "$P/tools/build-runtime56-product24.sh" runtime56-product-build-20261128-01 "$A/runtime56-inputs-20261128-01/report.json"
bash "$P/tools/run-runtime56-package24.sh"
[[ $(cat "$L/runtime56-package-workflow-20261128-01.exit") == 0 ]]
[[ $(cat "$L/runtime56-ota-checks-20261128-01.exit") == 0 ]]
