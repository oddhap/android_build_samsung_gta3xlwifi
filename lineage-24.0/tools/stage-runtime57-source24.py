#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Apply the reviewed snapshot57 change on top of snapshot56.

policy: physical build-56 health check: Widevine DRM fails. The vendor HAL
        android.hardware.drm@1.3-service.widevine (domain hal_drm_default, attribute
        hal_drm_server) is denied `{ read write }` on /dev/ion (ion_device), so wv_drm logs
        "Fail to create ion client" and Widevine provisioning fails (ERROR_DRM_CANNOT_HANDLE).
        The Android 11 platform policy this Samsung vendor was built against had
        `allow hal_drm ion_device:chr_file rw_file_perms;` (prebuilts/api/30.0/public/
        hal_drm.te); Android 17 dropped ION. The compiled build-56 policy already allows
        hal_drm_default mobicore_user_device, tee_device, sysfs and mediadrm_vendor_data_file.
        Owner approved (2026-11-28, "kan du fikse widevine"): restore exactly that rule,
        scoped to the DRM HAL server attribute, in gta3xlwifi_ion.te. No other change.
ota:    bind the OTA vendor guard to the strictly composed snapshot57 vendor.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

root = Path('/srv/android')
src = root/'src/lineage-24.0-arm64'
art = root/'artifacts/lineage-24.0-arm64'
port = root/'ports/lineage-24.0-arm64/lineage-24.0'
base = port/'snapshots'
parent_vendor = art/'su56-vendor-20261128-01'
vendor = art/'drm57-vendor-20261128-01'
device = Path('device/samsung/gta3xlwifi')


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024*1024), b''):
            h.update(chunk)
    return h.hexdigest()


def read(path):
    return json.loads(path.read_text())


phase = sys.argv[1]
assert phase in {'policy', 'ota'}
work = art/f'runtime57-{phase}-selection-20261128-01'
work.mkdir()
before = base/('port-20261128-56' if phase == 'policy' else 'port-20261128-57-policy')
after = base/('port-20261128-57-policy' if phase == 'policy' else 'port-20261128-57')
audit = port/'tools/audit-port.py'
subprocess.run(['python3', audit, src, before, work/'source-before.json'], check=True)
assert not after.exists()
edits = {}
if phase == 'policy':
    ion = src/device/'sepolicy/private/gta3xlwifi_ion.te'
    original = ion.read_text()
    anchor = 'allow updater_app ion_device:chr_file r_file_perms;\n'
    assert original.count(anchor) == 1 and 'hal_drm' not in original
    add = anchor + ('\n# Physical build-56 check: the Widevine DRM HAL (hal_drm_default, attribute\n'
                    '# hal_drm_server) fails ion_open with { read write }, so Widevine cannot\n'
                    '# provision. Owner approved (2026-11-28) restoring the Android 11 platform\n'
                    '# rule this vendor was built against (prebuilts/api/30.0 hal_drm.te).\n'
                    'allow hal_drm_server ion_device:chr_file rw_file_perms;\n')
    edits[ion] = (original, original.replace(anchor, add))
else:
    old = read(parent_vendor/'report.json')
    new = read(vendor/'report.json')
    assert old['passed'] and new['passed']
    assert sha(vendor/'vendor.img') == new['vendor_sparse_sha256']
    assert sha(src/device/'prebuilt/vendor.img') == old['vendor_sparse_sha256']
    reference = read(parent_vendor/'after/report.json')['entries']
    selected = read(vendor/'after/report.json')['entries']
    assert set(reference) == set(selected)
    changed = {k for k in reference if reference[k] != selected[k]}
    # Only the device (system_ext) policy changes: the compiled cache and the system_ext hash.
    expected = {'/etc/selinux/precompiled_sepolicy',
                '/etc/selinux/precompiled_sepolicy.system_ext_sepolicy_and_mapping.sha256'}
    assert changed == expected, changed
    for entry in changed:
        assert {k: v for k, v in reference[entry].items() if k not in {'sha256', 'size'}} == {
            k: v for k, v in selected[entry].items() if k not in {'sha256', 'size'}}
    (work/'vendor-delta.json').write_text(json.dumps({'passed': True,
        'changed_contents': sorted(changed), 'added_paths': [], 'all_other_contents_and_metadata_unchanged': True,
        'previous_report_sha256': sha(parent_vendor/'report.json'),
        'candidate_report_sha256': sha(vendor/'report.json')}, indent=2)+'\n')
    f = src/device/'releasetools.py'
    original = f.read_text()
    assert original.count(old['vendor_sparse_sha256']) == 1
    updated = original.replace(old['vendor_sparse_sha256'], new['vendor_sparse_sha256'])
    compile(updated, str(f), 'exec')
    edits[f] = (original, updated)
originals = work/'originals'
originals.mkdir()
for f, (o, _) in edits.items():
    (originals/f.name).write_text(o)
(work/'edits.json').write_text(json.dumps({str(k): {'before_sha256': hashlib.sha256(v[0].encode()).hexdigest(),
    'after_sha256': hashlib.sha256(v[1].encode()).hexdigest()} for k, v in edits.items()}, indent=2)+'\n')
projects = [r['project'] for r in read(before/'source-lock.json')]
try:
    for f, (_, updated) in edits.items():
        f.write_text(updated)
    subprocess.run(['python3', port/'tools/capture-port.py', '--parent-snapshot', before, src, after, *projects], check=True)
    subprocess.run(['python3', audit, src, after, after/'port-audit.json'], check=True)
except BaseException:
    for f, (original, _) in edits.items():
        f.write_text(original)
    if after.exists():
        after.rename(work/'failed-snapshot')
    raise
print(f'PASS staged snapshot57 {phase}:', after)
