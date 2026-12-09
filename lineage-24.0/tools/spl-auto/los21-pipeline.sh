#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Unattended LineageOS 21.0 ARM64 security-patch build (owner approval 2026-12-05, "Variant 3").
# Generalises lineage21-refresh-20261112 (source refresh), los21-issue6-20261128/run-e2fsck21.sh
# (build + file-set checks) and sign-e2fsck21.sh / resume-sign21.sh (release signing + checks):
#   preflight (tree == pinned patches) -> snapshot -> refresh official Lineage refs -> patch export
#   (changed lines identical) -> full build -> release signing with the LOS21 keys -> all checks.
# A failed refresh/export restores the saved source state; a failed signing restores the previous
# release directory. No publishing here (los21-publish.py, only when enabled), no device operation.
#   los21-pipeline.sh EXPECTED_SPL       (state: $STATE/los21-base.json)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source "$here/spl-common.sh"
SPL=${1:?expected upstream security patch level}
[[ $SPL =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || exit 2
base=$STATE/los21-base.json
PREV_MANIFEST=$(json_get "$base" manifest_commit)
[[ $PREV_MANIFEST =~ ^[0-9a-f]{40}$ ]]
DAY=$(json_get "$base" pending_day); [[ $(json_get "$base" pending_spl) == "$SPL" && -n $DAY ]] || DAY=$(date -u +%Y%m%d)
json_set "$base" pending_day="$DAY" pending_spl="$SPL"
J=lineage21-spl-$DAY
JA=/srv/android/artifacts/$J JL=/srv/android/logs/$J
mkdir -p "$JA" "$JL"
TOP=$T21 port=$P21 notes=$P21/lineage-21 release=$B21/release
fix=/srv/android/ports/lineage21-fixes-20261127
gapps=/srv/android/artifacts/gapps-arm64/MindTheGapps-14.0.0-arm64-20250203_200051.zip
simg2img=$TOP/out/host/linux-x86/bin/simg2img
raw_vendor=/srv/android/artifacts/lineage21-bt-20261124/vendor-bt/vendor.raw.img
tf=$TOP/out/target/product/gta3xlwifi/obj/PACKAGING/target_files_intermediates/lineage_gta3xlwifi-target_files.zip
log "los21: job $J, expected SPL $SPL, previous manifest $PREV_MANIFEST"

run_step() {
  local label=$1 fn=$2 rc
  if [[ $(exit_of "$JL/$label") == 0 ]]; then log "skip $label (EXIT 0)"; return 0; fi
  [[ ! -e $JL/$label.exit ]] || { log "$label failed earlier (EXIT $(exit_of "$JL/$label")); needs review"; return 1; }
  log "start $label"
  set +e
  ( set -euo pipefail; exec 9>"$JL/job.lock"; flock -n 9 || exit 75; exec >"$JL/$label.log" 2>&1; date -u; "$fn" )
  rc=$?
  set -e
  printf '%s\n' "$rc" >"$JL/$label.exit"
  log "end $label EXIT $rc"
  return "$rc"
}

s_preflight() {
  [[ $(cat "$L21BASE/full-build.exit") == 0 ]]
  test -f "$B21/SOURCE_SYNC_COMPLETE"
  test -s "$release/signed-target-files.zip"
  [[ $(ls "$release"/lineage-21.0-*-UNOFFICIAL-gta3xlwifi-arm64-privatekeys.zip | wc -l) == 1 ]]
  test -f "$raw_vendor"
  python3 "$port/check-signing-inputs.py" /srv/android/signing/arm64-baseline-sha256.json
  [[ $(extract_spl "$SPL21_LOCAL") < $SPL ]]
  python3 "$here/los21-patches.py" verify-current "$JA/preflight"
}

refresh_restore() {
  echo "RESTORE: putting the saved source state back"
  python3 "$here/los21-refresh.py" restore "$JA/refresh" || echo 'RESTORE FAILED: manual review required'
}

s_refresh() {
  python3 "$here/los21-refresh.py" snapshot "$JA/refresh"
  trap refresh_restore ERR
  python3 "$here/los21-refresh.py" refresh "$JA/refresh" "$PREV_MANIFEST" "$SPL"
  [[ $(extract_spl "$SPL21_LOCAL") == "$SPL" ]]
  python3 "$here/los21-patches.py" export "$JA/patches"
  trap - ERR
}

s_build() {
  test ! -e "$JA/build-identity-before"
  mkdir -p "$JA/build-identity-before"
  for f in build-number-arm64 build-datetime-arm64; do
    if [[ -f $notes/$f ]]; then cp -p "$notes/$f" "$JA/build-identity-before/$f"; rm "$notes/$f"; fi
  done
  export LINEAGE_BUILD_JOBS=16
  if ! bash "$port/build-arm64-candidate.sh" >"$JL/stage-build.log" 2>&1; then
    tail -n 60 "$JL/stage-build.log"
    for f in build-number-arm64 build-datetime-arm64; do
      [[ -f $notes/$f || ! -f $JA/build-identity-before/$f ]] || cp -p "$JA/build-identity-before/$f" "$notes/$f"
    done
    exit 1
  fi
  [[ $(cat "$L21BASE/full-build.exit") == 0 ]]
  cat "$notes/build-number-arm64"
  cp "$tf" "$JA/unsigned-target-files.zip"
  sha256sum "$JA/unsigned-target-files.zip" >"$JA/SHA256SUMS"
  unzip -p "$JA/unsigned-target-files.zip" SYSTEM/bin/e2fsck >"$JA/e2fsck.bin"
  cmp "$JA/e2fsck.bin" "$TOP/out/target/product/gta3xlwifi/system/bin/e2fsck"
  test ! -e "$TOP/out/target/product/gta3xlwifi/system/bin/debugfs_static"
  test ! -e "$TOP/out/target/product/gta3xlwifi/system/bin/e2fsck_static"
  unzip -p "$JA/unsigned-target-files.zip" SYSTEM/build.prop | grep -qx "ro.build.version.security_patch=$SPL"
  echo "security patch $SPL packaged: PASS"
  # An upstream security sync must not change the packaged file set: anything else needs review.
  python3 - "$release/signed-target-files.zip" "$JA/unsigned-target-files.zip" <<'PY'
import sys, zipfile
pre = ('SYSTEM/', 'PRODUCT/', 'SYSTEM_EXT/', 'VENDOR/')
old = {n for n in zipfile.ZipFile(sys.argv[1]).namelist() if n.startswith(pre)}
new = {n for n in zipfile.ZipFile(sys.argv[2]).namelist() if n.startswith(pre)}
print('missing:', sorted(old - new)[:40]); print('added:', sorted(new - old)[:40])
if old - new or new - old:
    raise SystemExit('file set differs from the current release: review needed')
print('file set identical to the release: PASS')
PY
}

sign_restore() {
  echo "SIGN FAILED: restoring the previous release directory"
  if [[ -d $JA/release-before ]]; then
    [[ ! -e $release ]] || mv "$release" "$JA/release-failed"
    mv "$JA/release-before" "$release"
  fi
}

s_sign() {
  [[ $(exit_of "$JL/build") == 0 ]]
  test ! -e "$JA/release-before"
  [[ $(sha256sum "$tf" | cut -d' ' -f1) == $(cut -d' ' -f1 "$JA/SHA256SUMS" | head -1) ]]
  python3 "$port/check-signing-inputs.py" /srv/android/signing/arm64-baseline-sha256.json
  # Read-only vendor mount used by the vendor policy check (lost on reboot; remount as resume-sign21.sh).
  mount=$B21/vendor-hybrid-mount
  mountpoint -q "$mount" || sudo -n mount -o loop,ro,noload "$raw_vendor" "$mount"
  findmnt -no OPTIONS "$mount" | grep -q '^ro'
  [[ $(sha256sum "$mount/etc/init/init.exynos7904.usb.rc" | cut -d' ' -f1) == 500d6fccbb990aad93a7de7fb4cf7e96d00702702bd021d18c9152d74e59ef1d ]]
  mv "$release" "$JA/release-before"
  trap sign_restore ERR
  python3 "$notes/tools/verify-gapps-headroom.py" --release "$JA/pre-sign" --target-files "$tf" \
    --gapps "$gapps" --simg2img "$simg2img" --baseline-target-files "$JA/release-before/signed-target-files.zip" >"$JL/unsigned-gapps-headroom.log" 2>&1
  echo 'unsigned-gapps-headroom: PASS'
  python3 "$notes/tools/sign-release.py" "$tf" >"$JL/signing.log" 2>&1
  echo 'signing: PASS'
  vtmp=$(mktemp -d "$JA/vendor-check.XXXXXX")
  unzip -p "$release/signed-target-files.zip" IMAGES/vendor.img >"$vtmp/vendor.img"
  "$simg2img" "$vtmp/vendor.img" "$vtmp/vendor.raw.img"
  cmp "$vtmp/vendor.raw.img" "$raw_vendor"
  rm -rf "$vtmp"
  echo 'vendor raw image identical to signed package vendor: PASS'
  python3 "$notes/tools/check-stock-vendor-policy.py" --runtime-mode >"$JL/vendor-policy.log" 2>&1
  echo 'vendor-policy: PASS'
  python3 "$notes/tools/check-native-vintf.py" >"$JL/native-vintf.log" 2>&1
  echo 'native-vintf: PASS'
  bash "$notes/tools/validate-arm64-candidate.sh" >"$JL/offline-validation.log" 2>&1
  cat "$JL/offline-validation.log"
  python3 "$notes/tools/verify-gapps-headroom.py" --release "$release" --gapps "$gapps" --simg2img "$simg2img" \
    --baseline-target-files "$JA/release-before/signed-target-files.zip" >"$JL/gapps-headroom.log" 2>&1
  echo 'gapps-headroom: PASS'
  ota=$(ls "$release"/lineage-21.0-*-UNOFFICIAL-gta3xlwifi-arm64-privatekeys.zip)
  [[ $(printf '%s\n' "$ota" | wc -l) == 1 ]]
  python3 "$fix/check-fixes21.py" "$release/signed-target-files.zip" --ota "$ota" \
    --kernel-sha256 c7b4a44fcb4f31ea53d86fe000270d6a20d0f9d3e5a84ae9249c9d0acba19aca \
    --vendor-sha256 80aaf6c792e6ab97132f05301db3882316325f54a7776fff4d7178c647f63282 \
    --quiesce-sha256 ede42a44edbf798fa9945761887335436766bbd281ddf79635cd686bfe6ffd7b \
    --report "$JA/signed-fixes-check.json"
  echo 'signed-fixes: PASS'
  cmp <(unzip -p "$release/signed-target-files.zip" SYSTEM/bin/e2fsck) "$JA/e2fsck.bin"
  echo 'signed e2fsck = built patched e2fsck: PASS'
  unzip -p "$release/signed-target-files.zip" SYSTEM/build.prop | grep -qx "ro.build.version.security_patch=$SPL"
  unzip -p "$ota" recovery-header-sync >"$JA/ota-helper.bin"
  grep -aq 45344fd27769764622738f99d938ff3cce0d186764c7c23ddc872de292468bf0 "$JA/ota-helper.bin"
  cmp "$JA/ota-helper.bin" <(unzip -p "$release/signed-target-files.zip" SYSTEM/bin/gta3xlwifi_recovery_header_sync)
  echo 'signed OTA helper identity: PASS'
  old_ota=$(ls "$JA"/release-before/lineage-21.0-*-UNOFFICIAL-gta3xlwifi-arm64-privatekeys.zip)
  python3 - "$fix" "$ota" "$old_ota" "$SPL" <<'PY'
import sys, tempfile, importlib.util
from pathlib import Path
spec = importlib.util.spec_from_file_location('pub', Path(sys.argv[1]) / 'publish-ota-index21.py')
pub = importlib.util.module_from_spec(spec); spec.loader.exec_module(pub)
with tempfile.TemporaryDirectory() as t:
    meta = pub.verify_ota(Path(sys.argv[2]), Path(t))
with tempfile.TemporaryDirectory() as t:
    old = pub.verify_ota(Path(sys.argv[3]), Path(t))
assert int(meta['post-timestamp']) > int(old['post-timestamp']), (meta['post-timestamp'], old['post-timestamp'])
assert meta.get('post-security-patch-level', sys.argv[4]) == sys.argv[4], meta.get('post-security-patch-level')
print('updater-ota-verification: PASS', meta['post-build'], meta['post-timestamp'], '>', old['post-timestamp'])
PY
  python3 "$port/check-signing-inputs.py" /srv/android/signing/arm64-baseline-sha256.json
  (cd "$release" && sha256sum "$(basename "$ota")" signed-target-files.zip) >"$JA/SIGNED-SHA256SUMS"
  cp "$notes/build-number-arm64" "$JA/build-number.txt"
  trap - ERR
  cat "$JA/SIGNED-SHA256SUMS"
  echo "Signed and checked LineageOS 21 security update $SPL."
}

run_step preflight s_preflight
run_step refresh s_refresh
run_step build s_build
run_step sign s_sign
python3 - "$JA" "$SPL" "$STATE/los21-result.txt" "$release" <<'PY'
import json,sys
from pathlib import Path
ja,spl,out,rel=Path(sys.argv[1]),sys.argv[2],sys.argv[3],Path(sys.argv[4])
r=json.loads((ja/'refresh/upstream-refresh.json').read_text())
sums=(ja/'SIGNED-SHA256SUMS').read_text().split('\n')
changed=[p['path'] for p in r['projects'] if p['changed']]
open(out,'w').write(f"LineageOS 21 build {(ja/'build-number.txt').read_text().strip()} (security patch {spl}), release-signed\n"
 + ''.join(f'  {l}\n' for l in sums if l) + f"{len(changed)} Lineage projects updated: {', '.join(changed[:25])}\n"
 f"Artifacts: {ja}; release dir {rel}\nRelease-signed; published only if publish.enabled (see the publish log).\n")
print(open(out).read())
PY
mc=$(json_get "$JA/refresh/upstream-refresh.json" manifest_commit)
json_set "$base" manifest_commit="$mc" last_signed_job="$J" spl="$SPL" pending_day= pending_spl=
log "los21: security update $SPL release-signed ($J)"
