#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Apply the reviewed snapshot56 change on top of snapshot55.

policy: physical build-55 test: Developer options > Rooted debugging (adb root) makes
        adbd restart as root and enter u:r:su:s0 (adbd --root_seclabel). The port had
        made su enforcing (gta3xlwifi_strict_legacy_vendor), and AOSP's su domain is
        mostly dontaudit rules, so root adbd silently loses USB/adbd_auth access and
        drops off USB. Owner approved (2026-11-28, "Permissive su (A)"): restore the
        upstream AOSP/LineageOS userdebug rule `permissive su;` in
        system/sepolicy/private/su.te (exact upstream text, inside the existing
        userdebug_or_eng block). su remains the ONLY permissive domain; global
        enforcement, every other domain and every neverallow/assertion are unchanged.
        The build ships no su binary, so su is reachable only through adbd root, which
        requires Rooted debugging enabled and an authorized ADB key.
ota:    bind the OTA vendor guard to the strictly composed snapshot56 vendor.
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
parent_vendor = art/'updion-vendor-20261122-01'
vendor = art/'su56-vendor-20261128-01'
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
work = art/f'runtime56-{phase}-selection-20261128-01'
work.mkdir()
before = base/('port-20261128-55' if phase == 'policy' else 'port-20261128-56-policy')
after = base/('port-20261128-56-policy' if phase == 'policy' else 'port-20261128-56')
audit = port/'tools/audit-port.py'
subprocess.run(['python3', audit, src, before, work/'source-before.json'], check=True)
assert not after.exists()
edits = {}
if phase == 'policy':
    su = src/'system/sepolicy/private/su.te'
    original = su.read_text()
    old = ("  # su is also permissive to permit setenforce.\n"
           "  ifelse(gta3xlwifi_strict_legacy_vendor, `true', `', `\n"
           "permissive su;\n"
           "')\n")
    new = ("  # su is also permissive to permit setenforce.\n"
           "  permissive su;\n")
    assert original.count(old) == 1 and original.count('permissive su;') == 1
    updated = original.replace(old, new)
    # The result must be byte-identical to the upstream file at the locked revision.
    upstream = subprocess.check_output(['git', '-C', src/'system/sepolicy', 'show', 'HEAD:private/su.te'])
    assert updated.encode() == upstream, 'su.te is not exactly the upstream text'
    edits[su] = (original, updated)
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
    # Only the platform policy changes: the compiled cache and the plat hash.
    expected = {'/etc/selinux/precompiled_sepolicy',
                '/etc/selinux/precompiled_sepolicy.plat_sepolicy_and_mapping.sha256'}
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
print(f'PASS staged snapshot56 {phase}:', after)
