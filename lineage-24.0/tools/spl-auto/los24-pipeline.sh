#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Unattended LineageOS 24.0 security-patch build (owner approval 2026-12-05, "Variant 3").
# Generalises the reviewed build 54 (sync) and build 60 (build/check/test-OTA) chains and the
# release signing chain run-release-ota24.sh:
#   fetch -> patch dry-run (all clean) -> checkout + snapshot -> inputs carry-over -> full build
#   -> every product check -> VINTF -> guarded test OTA -> OTA checks/summary -> release signing.
# Every step stops the chain. No source edits besides the sync itself, no policy change, no
# publishing, commit, tag or device operation. A failed checkout restores the parent snapshot.
#   los24-pipeline.sh EXPECTED_SPL        (state: $STATE/los24-base.json = last checked build)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source "$here/spl-common.sh"
SPL=${1:?expected upstream security patch level}
[[ $SPL =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || exit 2
T=$T24 P=$P24 A=$A24 L=$L24
base=$STATE/los24-base.json
PREV_N=$(json_get "$base" n); PREV_SNAP=$P/snapshots/$(json_get "$base" snapshot)
PREV_INPUTS=$A/$(json_get "$base" inputs)/report.json; PREV_OTA=$A/$(json_get "$base" ota_build)
[[ $PREV_N =~ ^[0-9]+$ && -d $PREV_SNAP && -f $PREV_INPUTS && -f $PREV_OTA/target-files.zip ]]
N=$((PREV_N + 1))
# Resume support: reuse the day of an earlier attempt for the same N (labels are immutable).
DAY=$(json_get "$base" pending_day); [[ $(json_get "$base" pending_n) == "$N" && -n $DAY ]] || DAY=$(date -u +%Y%m%d)
json_set "$base" pending_n="$N" pending_day="$DAY" pending_spl="$SPL"
NEW_SNAP=$P/snapshots/port-$DAY-$N
lbl() { printf 'runtime%s-%s-%s-01' "$N" "$1" "$DAY"; }
FETCH=$(lbl sync-fetch) DRY=$(lbl patch-dryrun) CHECKOUT=$(lbl sync-checkout) INPUTS=$(lbl inputs)
BUILD=$(lbl product-build) CHECKS=$(lbl product-checks) VINTF=$(lbl vintf)
OTA=$(lbl ota-build) OTACHK=$(lbl ota-checks)
ARCHIVE=$T/out/target/product/gta3xlwifi/obj/PACKAGING/target_files_intermediates/lineage_gta3xlwifi-target_files.zip
log "los24: build $N on parent $(basename "$PREV_SNAP") (build $PREV_N), expected SPL $SPL, labels *-$DAY-01"

# run_step LABEL FUNCTION [lock]: fresh label, own log/exit, optional build.lock.
run_step() {
  local label=$1 fn=$2 lock=${3:-lock} rc
  if [[ $(exit_of "$L/$label") == 0 ]]; then log "skip $label (EXIT 0)"; return 0; fi
  [[ ! -e $L/$label.exit ]] || { log "$label failed earlier (EXIT $(exit_of "$L/$label")); needs review"; return 1; }
  log "start $label"
  set +e
  (
    set -euo pipefail
    if [[ $lock == lock ]]; then exec 9>"$L/build.lock"; flock -n 9 || exit 75; fi
    exec >"$L/$label.log" 2>&1
    O=$A/$label
    "$fn" "$label"
  )
  rc=$?
  set -e
  printf '%s\n' "$rc" >"$L/$label.exit"
  log "end $label EXIT $rc"
  return "$rc"
}

s_fetch() {
  mkdir "$O"
  python3 "$P/tools/audit-port.py" "$T" "$PREV_SNAP" "$O/source-before-sync.json"
  mkdir "$O/manifest-state"
  git -C "$T/.repo/manifests" rev-parse HEAD >"$O/manifest-state/manifests-head.txt"
  cp -p "$T/.repo/local_manifests/"*.xml "$O/manifest-state/"
  (cd "$T" && repo manifest -r -o "$O/manifest-state/resolved-before.xml")
  sha256sum "$O/manifest-state/"* >"$O/manifest-state/SHA256SUMS"
  (cd "$T" && repo init -q -b lineage-24.0 --no-clone-bundle)
  git -C "$T/.repo/manifests" rev-parse HEAD >"$O/manifest-state/manifests-new-head.txt"
  # New monthly ASB forks (same path, AOSP name -> LineageOS name) stop a plain fetch (build 31:
  # 12 forks). Relink exactly those with --force-sync, only if none of them carries a port patch.
  (cd "$T" && repo manifest -o "$O/manifest-state/new-unresolved.xml")
  mapfile -t forks < <(python3 - "$O/manifest-state/resolved-before.xml" "$O/manifest-state/new-unresolved.xml" "$PREV_SNAP/source-lock.json" <<'PY'
import json,sys,xml.etree.ElementTree as ET
names=lambda f:{p.get('path',p.get('name')):p.get('name') for p in ET.parse(f).getroot().iter('project')}
old,new=names(sys.argv[1]),names(sys.argv[2])
patched={r['project'] for r in json.load(open(sys.argv[3]))}
moved=sorted(p for p in new if p in old and new[p]!=old[p])
bad=[p for p in moved if p in patched or not new[p].startswith('LineageOS/')]
if bad: raise SystemExit('renamed projects need review: %s' % bad)
print('\n'.join(moved))
PY
)
  printf '%s\n' "${forks[@]}" >"$O/manifest-state/relinked-forks.txt"
  if (( ${#forks[@]} )) && [[ -n ${forks[0]} ]]; then
    echo "relinking ${#forks[@]} new unpatched forks: ${forks[*]}"
    (cd "$T" && repo sync -n -j8 --force-sync --no-clone-bundle --no-tags --fail-fast "${forks[@]}")
  fi
  (cd "$T" && repo sync -n -j8 --no-clone-bundle --no-tags --fail-fast)
  (cd "$T" && repo manifest -r -o "$O/manifest-state/resolved-after-fetch.xml") || true
  # Upstream must really carry the expected level before any working tree is touched.
  got=$(git -C "$T/vendor/lineage" show refs/remotes/m/lineage-24.0:release/flag_values/cp2a/RELEASE_PLATFORM_SECURITY_PATCH.textproto | extract_spl -)
  [[ $got == "$SPL" ]] || { echo "fetched vendor/lineage SPL $got != $SPL"; exit 1; }
  printf '{"passed": true, "fetch_only": true, "working_trees_changed": false, "fetched_spl": "%s"}\n' "$got" >"$O/report.json"
}

s_dryrun() {
  python3 "$here/los24-dryrun.py" "$T" "$PREV_SNAP" "$O"
}

checkout_rollback() {
  local O=$1; shift
  echo "ROLLBACK: restoring parent snapshot $(basename "$PREV_SNAP")"
  set +e
  cd "$T"
  for p in "$@"; do git -C "$p" reset -q --hard; git -C "$p" clean -fdq; done
  cp "$A/$FETCH/manifest-state/resolved-before.xml" ".repo/manifests/spl-rollback-$N.xml"
  repo sync -l -j8 --no-tags -m "spl-rollback-$N.xml"
  local ok=1
  while read -r p f; do git -C "$p" apply --index "$PREV_SNAP/patches/$f" || ok=0; done < <(python3 -c 'import json,sys;[print(r["project"],r["patch"]) for r in json.load(open(sys.argv[1]))]' "$PREV_SNAP/source-lock.json")
  python3 "$P/tools/audit-port.py" "$T" "$PREV_SNAP" "$O/rollback-audit.json" || ok=0
  [[ -d $NEW_SNAP ]] && mv "$NEW_SNAP" "$O/failed-snapshot"
  echo "ROLLBACK complete=$ok"
  set -e
}

s_checkout() {
  [[ ! -e $NEW_SNAP ]]
  mkdir "$O"
  python3 -c 'import json,sys;assert json.load(open(sys.argv[1]))["passed"]' "$A/$FETCH/source-before-sync.json"
  python3 -c 'import json,sys;assert json.load(open(sys.argv[1]))["all_clean"]' "$A/$DRY/report.json"
  mapfile -t projects < <(python3 -c 'import json,sys;[print(r["project"]) for r in json.load(open(sys.argv[1]))]' "$PREV_SNAP/source-lock.json")
  mapfile -t patches < <(python3 -c 'import json,sys;[print(r["patch"]) for r in json.load(open(sys.argv[1]))]' "$PREV_SNAP/source-lock.json")
  cd "$T"
  # Prove each patched tree equals its exact patch before anything changes.
  for i in "${!projects[@]}"; do
    p=${projects[$i]}; f=$PREV_SNAP/patches/${patches[$i]}
    cmp -s "$f" <(git -C "$p" diff --binary --no-ext-diff --full-index HEAD)
    [[ -z $(git -C "$p" ls-files --others --exclude-standard) ]]
  done
  dev=$(python3 -c 'import json,sys;print([r["revision"] for r in json.load(open(sys.argv[1])) if r["project"]=="device/samsung/gta3xlwifi"][0])' "$PREV_SNAP/source-lock.json")
  grep -q "revision=\"$dev\"" .repo/local_manifests/gta3xlwifi.xml
  cp -p .repo/local_manifests/gta3xlwifi.xml "$O/gta3xlwifi.xml"
  trap 'checkout_rollback "$O" "${projects[@]}"' ERR
  for i in "${!projects[@]}"; do
    git -C "${projects[$i]}" apply --reverse "$PREV_SNAP/patches/${patches[$i]}"
    git -C "${projects[$i]}" reset -q
    [[ -z $(git -C "${projects[$i]}" status --porcelain --untracked-files=normal) ]]
  done
  echo "PASS reversed ${#projects[@]} exact parent patches"
  repo sync -l -j8 --no-tags
  for i in "${!projects[@]}"; do git -C "${projects[$i]}" apply --index "$PREV_SNAP/patches/${patches[$i]}"; done
  echo "PASS re-applied ${#projects[@]} unchanged patches on current lineage-24.0"
  [[ $(extract_spl "$SPL24_LOCAL") == "$SPL" ]]
  python3 "$P/tools/capture-port.py" --parent-snapshot "$PREV_SNAP" "$T" "$NEW_SNAP" "${projects[@]}"
  python3 "$P/tools/audit-port.py" "$T" "$NEW_SNAP" "$NEW_SNAP/port-audit.json"
  python3 "$P/tools/audit-port.py" "$T" "$NEW_SNAP" "$O/source-after-checkout.json"
  repo manifest -r -o "$O/resolved-after-checkout.xml"
  trap - ERR
  python3 - "$PREV_SNAP" "$NEW_SNAP" "$O" "$A/$FETCH/manifest-state/resolved-before.xml" <<'PY'
import json,sys,xml.etree.ElementTree as ET
from pathlib import Path
a,b,o,before=map(Path,sys.argv[1:])
old={r['project']:r for r in json.loads((a/'source-lock.json').read_text())}
new={r['project']:r for r in json.loads((b/'source-lock.json').read_text())}
assert old.keys()==new.keys()
same=[p for p in old if (a/'patches'/old[p]['patch']).read_bytes()==(b/'patches'/new[p]['patch']).read_bytes()]
revs=lambda f:{x.get('path',x.get('name')):x.get('revision') for x in ET.parse(f).getroot().iter('project')}
r0,r1=revs(before),revs(o/'resolved-after-checkout.xml')
changed=sorted(p for p in r1 if r0.get(p)!=r1[p])
(o/'upstream-changes.txt').write_text('\n'.join(changed)+'\n')
(o/'report.json').write_text(json.dumps({'passed':True,'snapshot':str(b),'patches':len(new),
 'byte_identical_patches':len(same),'rebased_patches':sorted(set(old)-set(same)),
 'projects_changed':len(changed),'projects_added':sorted(set(r1)-set(r0)),'projects_removed':sorted(set(r0)-set(r1))},indent=2)+'\n')
print('PASS snapshot captured;',len(same),'of',len(new),'patches byte-identical;',len(changed),'projects changed')
PY
}

s_inputs() {
  python3 "$here/los24-inputs.py" "$T" "$PREV_INPUTS" "$NEW_SNAP" "$O"
}

s_build() {
  set +u  # build/envsetup.sh and m are not nounset-safe (the reviewed build scripts ran without -u)
  mkdir "$O"
  selection=$A/$INPUTS/report.json
  source /srv/android/ports/lineage-24.0-arm64/env.sh
  [[ $PWD == "$T" ]]
  python3 "$P/tools/audit-port.py" "$PWD" "$NEW_SNAP" "$O/source-before.json"
  python3 - "$selection" "$PWD" "$O/inputs-before.json" <<'PY_CHECK'
import hashlib,json,sys
from pathlib import Path
f,T,O=map(Path,sys.argv[1:]);r=json.loads(f.read_text());assert r['passed'] and r['original_rollback_copies_verified']
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert {n:sha(T/'device/samsung/gta3xlwifi/prebuilt'/n) for n in r['after']}==r['after']
O.write_text(json.dumps({'selection_report_sha256':sha(f),'prebuilts':r['after']},indent=2)+'\n')
PY_CHECK
  source build/envsetup.sh
  lunch lineage_gta3xlwifi aosp_current userdebug
  m installclean
  printf '%s\n' target-files-package >"$O/targets.txt"
  date -u +%FT%TZ >"$O/started-at.txt"
  m -j12 target-files-package gta3xlwifi-power-retry-test gta3xlwifi-power-window-test gta3xlwifi-touch-wake-test out/host/linux-x86/bin/e2fsck
  python3 - "$PWD" "$O/host-tests.json" <<'PY_TESTS'
import json,subprocess,sys
from pathlib import Path
top,out=Path(sys.argv[1]),Path(sys.argv[2]);res={}
for name in ['gta3xlwifi-power-retry-test','gta3xlwifi-power-window-test','gta3xlwifi-touch-wake-test']:
    exe=next(p for p in (top/'out/host/linux-x86').glob(f'nativetest*/{name}/{name}') if p.is_file())
    r=subprocess.run([str(exe)],capture_output=True,text=True,timeout=120)
    res[name]={'path':str(exe),'returncode':r.returncode,'output_tail':(r.stdout+r.stderr)[-2000:]}
out.write_text(json.dumps({'passed':all(v['returncode']==0 for v in res.values()),'tests':res},indent=2)+'\n')
assert all(v['returncode']==0 for v in res.values()),res
PY_TESTS
  printf '{"BOOT_SECURITY_PATCH": "%s", "PLATFORM_SECURITY_PATCH": "%s", "PLATFORM_VERSION_LAST_STABLE": "%s"}\n' \
   "$(get_build_var BOOT_SECURITY_PATCH)" "$(get_build_var PLATFORM_SECURITY_PATCH)" "$(get_build_var PLATFORM_VERSION_LAST_STABLE)" >"$O/build-vars.json"
  python3 -c 'import json,sys;v=json.load(open(sys.argv[1]));assert v["PLATFORM_SECURITY_PATCH"]==sys.argv[2],v;assert v["BOOT_SECURITY_PATCH"]=="2026-11-01",v' "$O/build-vars.json" "$SPL"
  python3 - "$selection" "$PWD" "$O/inputs-after.json" <<'PY_CHECK'
import hashlib,json,sys
from pathlib import Path
f,T,O=map(Path,sys.argv[1:]);r=json.loads(f.read_text());sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert {n:sha(T/'device/samsung/gta3xlwifi/prebuilt'/n) for n in r['after']}==r['after']
O.write_text(json.dumps({'selection_report_sha256':sha(f),'prebuilts':r['after']},indent=2)+'\n')
PY_CHECK
  python3 "$P/tools/audit-port.py" "$T" "$NEW_SNAP" "$O/source-after.json"
  date -u +%FT%TZ >"$O/finished-at.txt"
}

s_checks() {
  mkdir "$O"
  cd "$T"
  local B=$A/$BUILD tools=$P/tools archive=$ARCHIVE
  test -f "$A/aconfig-cache-host-runtime31-20261120-01/report.json"
  test -f "$A/runtime31-host-proof-rebind-20261120-02/report.json"
  for f in runtime40-boardconfig-rebind-20261121-01 runtime43-touch-kernel-rebind-20261121-01 runtime53-touch-kernel-rebind-20261123-01 \
           runtime58-touch-kernel-rebind-20261128-01 runtime42-netd-guards-rebind-20261121-01 runtime44-devicemk-rebind-20261121-01 \
           runtime44-recovery-identity-host-20261121-01; do test -f "$A/$f/report.json"; done
  python3 "$here/check-target-files-spl24.py" --boot-security-patch 2026-11-01 --top "$T" --archive "$archive" --snapshot "$NEW_SNAP" --source-audit "$B/source-after.json" --build-exit "$L/$BUILD.exit" --input-selection "$A/$INPUTS/report.json" --strict-report "$A/drm57-policy-strict-20261128-01/strict/report.json" --vendor-report "$A/drm57-vendor-20261128-01/report.json" --reference "$PREV_OTA/target-files.zip" --report "$O/geometry-policy.json"
  python3 "$tools/check-runtime40-policy-contexts.py" --top "$T" --out-dir out --vendor "$A/drm57-policy-strict-20261128-01/metadata/vendor" --policy "$A/drm57-policy-strict-20261128-01/strict/strict.policy" --strict-report "$A/drm57-policy-strict-20261128-01/strict/report.json" --output "$O/contexts"
  python3 "$tools/test-installer-hooks24.py" --top "$T" --archive "$archive" --source "$T/device/samsung/gta3xlwifi/releasetools.py" --output "$O/hooks"
  python3 "$tools/check-runtime40-ext4-features24.py" --top "$T" --archive "$archive" --geometry-report "$O/geometry-policy.json" --kernel /srv/android/ports/lineage-24.0-arm64/kernel-ipv6-tcp-once-20261128-01/src --output "$O/ext4"
  local G=$O/geometry-policy.json
  python3 "$tools/check-runtime40-firststage-target24.py" --top "$T" --archive "$archive" --geometry "$G" --output "$O/firststage.json"
  python3 "$tools/check-acct-root-target24.py" --archive "$archive" --geometry "$G" --output "$O/cpuacct-root.json"
  python3 "$tools/check-runtime40-vold-metadata-target24.py" --top "$T" --archive "$archive" --geometry "$G" --host-proof "$A/metadata-null-host-20261116-01/report.json" --reference "$A/runtime06-ota-build-20261116-01/target-files.zip" --output "$O/vold-metadata.json"
  python3 "$tools/check-bpf-kernel-actual-target24.py" --top "$T" --archive "$archive" --geometry "$G" --host-proof "$A/runtime44-devicemk-rebind-20261121-01/bpf-kernel-actual-host-report.json" --output "$O/bpf-version.json"
  python3 "$tools/check-netd-oneshot-target24.py" --top "$T" --archive "$archive" --geometry "$G" --host-proof "$A/netd-oneshot-global-host-20261116-02/report.json" --reference "$A/runtime09-ota-build-20261116-01/target-files.zip" --output "$O/netd-oneshot.json"
  python3 "$tools/check-netd-first-guards-target24.py" --top "$T" --archive "$archive" --geometry "$G" --host-proof "$A/runtime42-netd-guards-rebind-20261121-01/netd-first-guards-host.json" --reference "$A/runtime10-ota-build-20261116-01/target-files.zip" --output "$O/netd-first-guards.json"
  python3 "$tools/check-legacy-gralloc-target24.py" --top "$T" --archive "$archive" --geometry "$G" --host-proof "$A/runtime40-boardconfig-rebind-20261121-01/mapper-regression-binding.json" --reference "$A/runtime11-ota-build-20261116-01/target-files.zip" --output "$O/legacy-gralloc.json"
  python3 "$tools/check-runtime57-ion-target24.py" --top "$T" --archive "$archive" --geometry "$G" --output "$O/ion.json"
  python3 "$tools/check-runtime40-early-adb-target24.py" --top "$T" --archive "$archive" --geometry "$G" --output "$O/early-adb.json"
  python3 "$tools/check-runtime57-aconfig24.py" --top "$T" --archive "$archive" --geometry "$G" --output "$O/aconfig-cache.json"
  python3 "$tools/check-runtime40-clat-bootstrap-target24.py" --top "$T" --archive "$archive" --geometry "$G" --output "$O/clat-bootstrap.json"
  python3 "$tools/check-local-note-listener-target24.py" --top "$T" --archive "$archive" --geometry "$G" --output "$O/local-note-listener.json"
  python3 "$tools/check-lmkd-inkernel-target24.py" "$T" "$archive" "$G" "$O/lmkd.json"
  python3 "$tools/check-runtime27-ui-target24.py" "$T" "$archive" "$G" "$A/runtime44-devicemk-rebind-20261121-01/ui-host-proof.json" "$O/ui.json"
  python3 "$tools/check-runtime28-touch-target24.py" "$T" "$archive" "$G" "$A/runtime58-touch-kernel-rebind-20261128-01/touch-host-proof.json" "$O/touch-wake.json"
  python3 "$tools/check-runtime36-netaccess-target24.py" "$T" "$archive" "$G" "$O/network-access-wait.json"
  python3 "$tools/check-runtime37-lognoise-target24.py" "$T" "$archive" "$G" "$O/log-noise.json"
  python3 "$tools/check-runtime58-bootspl-target24.py" "$T" "$archive" "$G" "$B/build-vars.json" "$O/boot-security-patch.json"
  python3 "$tools/check-runtime44-recovery-identity-target24.py" "$T" "$archive" "$G" "$O/recovery-identity.json"
  python3 "$tools/check-runtime40-product-layout-target24.py" --top "$T" --archive "$archive" --geometry "$G" --gapps "$A/gapps-mtg17-20261022/MindTheGapps-17.0.0-arm64-20261022_132445.zip" --gapps-sha256 a6844eeb2613541558237e467b20feb01f8b45b2ebab0109834140ea59b6ca4d --output "$O/product-layout.json"
  python3 "$tools/check-runtime58-updater-target24.py" "$T" "$archive" "$G" "$O/updater.json"
  python3 "$tools/check-runtime48-hwui-target24.py" "$T" "$archive" "$G" "$A/runtime48-source-selection-20261122-01/edits.json" "$A/runtime47-ota-build-20261122-01/target-files.zip" "$O/hwui.json"
  python3 "$tools/check-runtime49-changelog-target24.py" "$T" "$archive" "$G" "$A/runtime49-source-selection-20261122-01/edits.json" "$O/changelog-url.json"
  python3 "$tools/check-runtime50-uffd-target24.py" "$T" "$archive" "$G" "$A/runtime53-source-selection-20261123-01/makefile-edit.json" "$O/uffd-gc.json"
  python3 "$tools/check-runtime51-power-target24.py" "$T" "$archive" "$G" "$A/runtime51-source-selection-20261123-01/edits.json" "$B/host-tests.json" "$O/power.json"
  python3 "$tools/check-runtime52-stats-target24.py" "$T" "$archive" "$G" "$A/runtime52-source-selection-20261123-01/edits.json" "$A/runtime52-unknown-iface-host-20261123-04/report.json" "$O/stats-unknown-iface.json"
  python3 "$tools/check-runtime58-storage-target24.py" "$T" "$archive" "$G" "$A/runtime53-source-selection-20261123-01/edits.json" "$A/kernel-sdfat-exfat-build-20261123-01" "$O/sd-storage.json"
  python3 "$tools/check-runtime54-journal-target24.py" "$T" "$archive" "$G" "$A/runtime54-source-selection-20261127-01/edits.json" "$O/journal-fd-close.json"
  python3 "$tools/check-runtime55-e2fsck-target24.py" "$T" "$archive" "$G" "$A/runtime55-source-selection-20261128-01/edits.json" "$A/runtime54-ota-build-20261127-01/target-files.zip" "$tools/runtime55-e2fsck/mkimg.sh" /srv/android/work/los24-issue6-check-20261128/build-stock "$O/e2fsck-policy.json"
  python3 "$tools/check-runtime57-su-target24.py" "$T" "$archive" "$G" "$A/runtime56-policy-selection-20261128-01/edits.json" "$O/rooted-debugging-su.json"
  python3 "$tools/check-runtime57-drm-target24.py" "$T" "$archive" "$G" "$A/runtime57-policy-selection-20261128-01/edits.json" "$O/widevine-drm.json"
  python3 "$tools/check-runtime58-kernel-target24.py" "$T" "$archive" "$G" "$A/runtime58-source-selection-20261128-01/edits.json" "$O/ipv6-tcp-once-kernel.json"
  python3 "$tools/check-runtime60-revert-target24.py" "$T" "$archive" "$G" "$A/runtime60-source-selection-20261129-01/edits.json" "$O/secefs-reverted.json"
  python3 -c 'import json,sys;g=json.load(open(sys.argv[1]));assert g["artifact_checks_passed"] and g["security_patch"]==sys.argv[2],g.get("security_patch")' "$G" "$SPL"
}

s_vintf() {
  mkdir "$O"
  cd "$T"
  hash=$(python3 -c 'import json,sys;r=json.load(open(sys.argv[1]));assert r["artifact_checks_passed"];print(r["archive_sha256"])' "$A/$CHECKS/geometry-policy.json")
  python3 "$P/tools/check-runtime40-packaged-vendor-vintf.py" --top "$T" --archive "$ARCHIVE" --expected-archive-sha256 "$hash" --vendor "$A/drm57-vendor-20261128-01/after/tree" --kernel-config "$A/kernel-netpolicy-flush-build-20261120-01/kernel.config" --output "$O/vintf"
}

s_ota() {
  [[ $(exit_of "$L/ota-tools-build-20261116-01") == 0 && $(exit_of "$L/$CHECKS") == 0 && $(exit_of "$L/$VINTF") == 0 ]]
  mkdir "$O"
  python3 "$P/tools/audit-port.py" "$T" "$NEW_SNAP" "$O/source-before.json"
  (cd "$T" && sha256sum out/host/linux-x86/bin/ota_from_target_files) >"$O/tool.sha256"
  prev=$(sed 's/^ROM and packaging source: //' "$PREV_OTA/provenance.txt")
  printf 'ROM and packaging source: %s (build %s: the reviewed build %s patches, kernel/vendor selection and checks on lineage-24.0 synced %s by the unattended security-patch pipeline, platform security patch %s, boot image header level unchanged 2026-11-01; previous: %s\n' \
    "$(basename "$NEW_SNAP")" "$N" "$PREV_N" "$DAY" "$SPL" "$prev" >"$O/provenance.txt"
  cp --reflink=auto "$ARCHIVE" "$O/target-files.zip"
  python3 - "$O/target-files.zip" "$A/$CHECKS/geometry-policy.json" <<'PY'
import hashlib,json,sys
from pathlib import Path
f=Path(sys.argv[1]);r=json.load(open(sys.argv[2]));h=hashlib.sha256()
with f.open('rb') as src:
 for b in iter(lambda:src.read(1024*1024),b''):h.update(b)
assert r['artifact_checks_passed'] and h.hexdigest()==r['archive_sha256']
PY
  cd "$T"
  name=$(python3 - "$O/target-files.zip" <<'PY'
import datetime,sys,zipfile
z=zipfile.ZipFile(sys.argv[1])
p=dict(l.split('=',1) for f in ['SYSTEM/build.prop','SYSTEM/product/etc/build.prop'] for l in z.read(f).decode().splitlines() if '=' in l and not l.startswith('#'))
assert p['ro.lineage.build.version']=='24.0' and p['ro.lineage.releasetype']=='UNOFFICIAL'
d=datetime.datetime.fromtimestamp(int(p['ro.build.date.utc']),datetime.timezone.utc).strftime('%Y%m%d')
print('lineage-24.0-%s-UNOFFICIAL-gta3xlwifi-test.zip'%d)
PY
)
  [[ $name =~ ^lineage-24\.0-20[0-9]{6}-UNOFFICIAL-gta3xlwifi-test\.zip$ ]]
  out/host/linux-x86/bin/ota_from_target_files -v -k build/make/target/product/security/testkey -p out/host/linux-x86 "$O/target-files.zip" "$O/$name"
  (cd "$O" && sha256sum "$name") >"$O/SHA256SUMS"
  printf '%s\n' 'GUARDED TEST CANDIDATE (unattended security-patch pipeline). Requires successful package checks and existing recognized recovery with exactly matching Android17 OS/SPL. Not FBE/runtime proof.' >"$O/TEST_CANDIDATE_STATUS.txt"
  python3 "$P/tools/audit-port.py" "$T" "$NEW_SNAP" "$O/source-after.json"
}

s_otachk() {
  mkdir "$O"
  ota=$(ls "$A/$OTA"/lineage-24.0-20??????-UNOFFICIAL-gta3xlwifi-test.zip)
  [[ $(printf '%s\n' "$ota" | wc -l) == 1 && -f $ota ]]
  target=$A/$OTA/target-files.zip geometry=$A/$CHECKS/geometry-policy.json
  python3 "$P/tools/check-runtime45-test-ota-container24.py" --ota "$ota" --target-files "$target" --geometry "$geometry" --certificate "$T/build/make/target/product/security/testkey.x509.pem" --output "$O/container"
  python3 "$P/tools/check-runtime40-ota-block-streams24.py" --top "$T" --ota "$ota" --target-files "$target" --container "$O/container/report.json" --geometry "$geometry" --vendor-report "$A/drm57-vendor-20261128-01/report.json" --output "$O/blocks"
  python3 "$here/summarize-spl24.py" --container "$O/container/report.json" --blocks "$O/blocks/report.json" --n "$N" --day "$DAY" --snapshot "$(basename "$NEW_SNAP")" --spl "$SPL" --sync-date "$DAY" --output "$A/$OTA/readiness-report.json"
}

run_step "$FETCH" s_fetch
run_step "$DRY" s_dryrun
run_step "$CHECKOUT" s_checkout
run_step "$INPUTS" s_inputs
run_step "$BUILD" s_build
run_step "$CHECKS" s_checks
run_step "$VINTF" s_vintf
run_step "$OTA" s_ota
run_step "$OTACHK" s_otachk

# Release signing with the owner keys (standing authority in AGENTS.md for fully checked builds).
REL=$(json_get "$base" pending_release)
if [[ -z $REL ]]; then
  for i in $(seq -w 1 99); do REL=release-$DAY-$i; [[ -e $L/$REL.exit || -e $L/$REL-orchestrator.exit || -e $A/$REL ]] || break; done
  json_set "$base" pending_release="$REL"
fi
if [[ $(exit_of "$L/$REL-orchestrator") != 0 ]]; then
  [[ ! -e $L/$REL-orchestrator.exit ]] || { log "$REL failed earlier"; exit 1; }
  log "start release signing $REL from $OTA"
  bash "$P/tools/run-release-ota24.sh" "$REL" "$OTA"
fi
[[ $(exit_of "$L/$REL-orchestrator") == 0 ]]
python3 - "$A/$REL/readiness-report.json" "$A/$CHECKOUT/report.json" "$SPL" "$N" "$REL" "$STATE/los24-result.txt" "$A/$CHECKOUT/upstream-changes.txt" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]));c=json.load(open(sys.argv[2]));spl,n,rel,out,ch=sys.argv[3:]
assert r['release_signed'] and r['technical_package_checks_passed']
open(out,'w').write(f"LineageOS 24.0 build {n} (security patch {spl}), release-signed: {rel}\n"
 f"OTA {r['ota_filename']} sha256 {r['ota_sha256']} ({r['ota_bytes']} bytes, post-timestamp {r['ota_post_timestamp']})\n"
 f"signed target-files {r['target_files_sha256']}, certificate {r['release_certificate_sha256']}\n"
 f"snapshot {r['base_checked_build']}; {c['projects_changed']} upstream projects changed (list: {ch})\n"
 "Release-signed; published only if publish.enabled (see the publish log).\n")
print(open(out).read())
PY
json_set "$base" n="$N" snapshot="$(basename "$NEW_SNAP")" inputs="$INPUTS" ota_build="$OTA" release="$REL" spl="$SPL" pending_n= pending_day= pending_spl= pending_release=
log "los24: build $N for $SPL release-signed ($REL)"
