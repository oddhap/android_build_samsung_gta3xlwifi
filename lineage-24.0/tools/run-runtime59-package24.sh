#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Continue checks/OTA only after the complete product after-audit succeeds.
set -euo pipefail
P=/srv/android/ports/lineage-24.0-arm64/lineage-24.0
A=/srv/android/artifacts/lineage-24.0-arm64
L=/srv/android/logs/lineage-24.0-arm64
label=runtime59-package-workflow-20261129-01
[[ ! -e $L/$label.exit ]] || exit 2
exec >"$L/$label.log" 2>&1
trap 'rc=$?; printf "%s\n" "$rc" >"$L/$label.exit"; exit "$rc"' EXIT
while [[ ! -f $L/runtime59-product-build-20261129-01.exit ]]; do sleep 5; done
[[ $(cat "$L/runtime59-product-build-20261129-01.exit") == 0 ]]
test -f $A/aconfig-cache-host-runtime31-20261120-01/report.json
test -f $A/runtime31-host-proof-rebind-20261120-02/report.json
# Snapshot59 = snapshot58 + BoardConfig.mk /efs symlink and compat.rc ro sec_efs mount (check-runtime59-secefs-target24.py;
# BoardConfig-bound proofs rebound by rebind-runtime59-boardconfig24.py).
# Snapshot58 = snapshot57 + the IPv6-TCP-once kernel (net/netfilter/xt_qtaguid.c; issue 5) and the releasetools
# kernel guard digest (check-runtime58-kernel-target24.py; touch proof rebound by runtime58-touch-kernel-rebind).
# Snapshot57 = snapshot56 + hal_drm_server ION rw in gta3xlwifi_ion.te (Widevine, owner-approved 2026-11-28) and the
# recomposed drm57 vendor policy cache (check-runtime57-drm-target24.py, check-runtime57-*).
# Snapshot56 = snapshot55 + upstream `permissive su;` (system/sepolicy su.te, owner-approved 2026-11-28) and the
# recomposed su56 vendor policy cache (releasetools vendor hash; check-runtime56-su-target24.py, check-runtime56-*).
# Snapshot55 = snapshot54 + external/e2fsprogs issue #6 policy-flag fix (check-runtime55-e2fsck-target24.py).
# Snapshot54 = snapshot54-sync (snapshot53 patches on lineage-24.0 synced 2026-11-27) + Gta3xlwifiStatsJournal
# boot_id descriptor close (check-runtime54-journal-target24.py).
# Snapshot53 changes lineage_gta3xlwifi.mk (ro.crypto.volume.options, persist.sys.adoptable=force_on), releasetools.py
# (kernel guard digest) and prebuilt/Image (sdfat-exfat kernel), issue #4 (check-runtime53-storage-target24.py;
# releasetools chain walked by check-runtime53-bootspl/-updater; touch proof rebound by runtime53-touch-kernel-rebind;
# uffd check bound to runtime53 makefile-edit.json).
# Snapshot52 changes only Gta3xlwifiStatsConsumer/TrafficStats (Connectivity; skip unnamed ifindex rows as A17,
# issue #5) (test-runtime53-unknown-iface24.py, check-runtime53-stats-target24.py).
# Snapshot51 changes only device power/ (Power.cpp retry, RetryBackoff.h, test) (check-runtime51-power-target24.py).
# Snapshot50 adds only PRODUCT_ENABLE_UFFD_GC := false to lineage_gta3xlwifi.mk (check-runtime50-uffd-target24.py).
# Snapshot49 adds only the Updater menu_changelog_url overlay (check-runtime49-changelog-target24.py).
# Snapshot48 changes only frameworks/base libs/hwui/jni/Bitmap.cpp (check-runtime48-hwui-target24.py).
# Snapshot46 changes gta3xlwifi_ion.te (strict chain updion-*) and the releasetools vendor hash
# (chain walked by check-runtime46-bootspl/-updater). Snapshot45 changes only releasetools.py.
# Snapshot44 changes device.mk (rebound: runtime44-devicemk-rebind), releasetools.py
# (edit chain walked by check-runtime44-bootspl, hook order by check-runtime44-updater)
# and recovery_header_sync.cpp (fresh host test runtime44-recovery-identity-host).
# BoardConfig.mk changed (runtime59 rebind); touch and netd sources are unchanged: reuse snapshot58/42 rebinds;
# product checks re-verify every bound hash.
test -f $A/runtime59-boardconfig-rebind-20261129-01/report.json
test -f $A/runtime43-touch-kernel-rebind-20261121-01/report.json
test -f $A/runtime53-touch-kernel-rebind-20261123-01/report.json
test -f $A/runtime58-touch-kernel-rebind-20261128-01/report.json
test -f $A/runtime42-netd-guards-rebind-20261121-01/report.json
test -f $A/runtime44-devicemk-rebind-20261121-01/report.json
test "$(cat $L/runtime44-recovery-identity-host-20261121-01.exit 2>/dev/null || echo 0)" = 0
test -f $A/runtime44-recovery-identity-host-20261121-01/report.json
bash "$P/tools/check-runtime59-product24.sh" runtime59-product-checks-20261129-01
bash "$P/tools/check-runtime59-vintf24.sh" runtime59-vintf-20261129-01
bash "$P/tools/build-runtime59-test-ota24.sh" runtime59-ota-build-20261129-01
bash "$P/tools/check-runtime59-ota24.sh" runtime59-ota-checks-20261129-01
