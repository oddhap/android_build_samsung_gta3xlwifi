#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Prove that the build 59 sec_efs exposure is gone from the actual target files.

Usage: check-runtime60-revert-target24.py TOP ARCHIVE GEOMETRY EDITS OUTPUT

The two device files equal the snapshot58 originals; the whole tree passed the snapshot58 audit at
staging; no /efs entry in the packaged root or generated recovery ramdisk; no packaged system or
root rc/fstab names sec_efs; compat.rc and init rc files equal build 58's."""
import hashlib, json, sys, zipfile
from pathlib import Path
top, archive, geometry, edits, output = map(Path, sys.argv[1:6])
assert not output.exists()
A = Path('/srv/android/artifacts/lineage-24.0-arm64')
def sha(f):
    h = hashlib.sha256()
    with f.open('rb') as s:
        for b in iter(lambda: s.read(1048576), b''): h.update(b)
    return h.hexdigest()
g = json.loads(geometry.read_text()); assert g['artifact_checks_passed'] and sha(archive) == g['archive_sha256']
e = json.loads(edits.read_text())
e59 = json.loads((A/'runtime59-source-selection-20261129-01/edits.json').read_text())
assert set(e) == set(e59) and len(e) == 2
for n, r in e.items():
    assert sha(Path(n)) == r['after_sha256'] == e59[n]['before_sha256'] and r['before_sha256'] == e59[n]['after_sha256'], n
assert json.loads((edits.parent/'source-equals-58.json').read_text())['passed']
rc = 'SYSTEM/product/etc/init/init.gta3xlwifi.compat.rc'
with zipfile.ZipFile(archive) as z, zipfile.ZipFile(A/'runtime58-ota-build-20261128-01/target-files.zip') as old:
    assert not [n for n in z.namelist() if n.startswith(('ROOT/efs', 'RECOVERY/RAMDISK/efs'))]
    assert z.read(rc) == old.read(rc)
    for n in z.namelist():
        if n.startswith(('ROOT/', 'SYSTEM/')) and (n.endswith('.rc') or '/fstab' in n):
            assert b'sec_efs' not in z.read(n), n
output.write_text(json.dumps(dict(passed=True, scope=__doc__, archive_sha256=g['archive_sha256'],
    sources_equal_snapshot58=True, efs_entry_packaged=False, flash_ready=False), indent=2)+'\n')
print('PASS sec_efs exposure reverted; no /efs entry packaged')
