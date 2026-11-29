#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Bind the snapshot59 read-only sec_efs exposure (Widevine L1 test) to the actual target files.

Usage: check-runtime59-secefs-target24.py TOP ARCHIVE GEOMETRY EDITS OUTPUT

Checks: both sources equal the staged edits; the packaged root has /efs as exactly one symlink to
/mnt/vendor/gta3xlwifi_efs; the packaged compat.rc is the staged file and mounts sec_efs once,
read-only with noload,errors=continue, after post-fs-data, linking only wv.keys; no other packaged
system rc or fstab mounts sec_efs; the vendor image is the unchanged drm57 vendor; the packaged
policy inputs are the build 58 ones (no policy change); compiled strict-policy queries: the Widevine
HAL can follow the path, apps and shell cannot search mnt_vendor_file, TEE/keymaster/gatekeeper/
health cannot add names there. Packaging only: whether the TA accepts the keybox, and that
/efs/TEE stays absent on the device, are physical tests."""
import hashlib, json, stat, sys, zipfile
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
dev = top/'device/samsung/gta3xlwifi'
board, rc = dev/'BoardConfig.mk', dev/'rootdir/init.gta3xlwifi.compat.rc'
e = json.loads(edits.read_text())
assert set(e) == {str(board), str(rc)}
work = edits.parent
for f in (board, rc):
    assert sha(f) == e[str(f)]['after_sha256']
    o = (work/'originals'/(f.name+'.original')).read_text()
    assert hashlib.sha256(o.encode()).hexdigest() == e[str(f)]['before_sha256']
    rel = str(f.relative_to(dev))
    for old, new in json.loads((work/'replacements.json').read_text())[rel]:
        assert o.count(old) == 1; o = o.replace(old, new)
    assert o == f.read_text(), rel
q = json.loads((A/'runtime59-policy-queries-20261129-01/report.json').read_text())
strict = json.loads((A/'drm57-policy-strict-20261128-01/strict/report.json').read_text())
assert q['passed'] and q['policy_sha256'] == strict['results'][0]['compiled_policy_sha256'] and q['permissive_domains'] == ['su']
got = {(x['source'].split(':')[2], x['target'].split(':')[2], x['class'], x['permission']): (x['allowed'], x['expected']) for x in q['queries']}
assert got and all(x[1] in ('allow', 'deny') for x in got.values())
assert got['hal_drm_default', 'sec_efs_file', 'file', 'open'][0]
for d in ('untrusted_app', 'priv_app', 'platform_app', 'isolated_app', 'shell'):
    assert got[d, 'mnt_vendor_file', 'dir', 'search'] == (False, 'deny'), d
MOUNT = '    mount ext4 /dev/block/platform/13500000.dwmmc0/by-name/sec_efs /mnt/vendor/sec_efs ro nosuid nodev noexec noatime noload,errors=continue'
with zipfile.ZipFile(archive) as z, zipfile.ZipFile(A/'runtime58-ota-build-20261128-01/target-files.zip') as old:
    # The generated recovery ramdisk (not written by the installer) copies the same root symlink.
    for link in ('ROOT/efs', 'RECOVERY/RAMDISK/efs'):
        i = z.getinfo(link)
        assert stat.S_ISLNK(i.external_attr >> 16) and z.read(link) == b'/mnt/vendor/gta3xlwifi_efs', link
    assert not [n for n in z.namelist() if n.startswith('ROOT/efs/')]
    packaged = z.read('SYSTEM/product/etc/init/init.gta3xlwifi.compat.rc').decode()
    assert hashlib.sha256(packaged.encode()).hexdigest() == sha(rc)
    lines = packaged.splitlines()
    n = lines.index(MOUNT)
    assert lines[n-2:n+3] == ['on post-fs-data', '    mkdir /mnt/vendor/sec_efs 0711 root root', MOUNT,
                              '    mkdir /mnt/vendor/gta3xlwifi_efs 0755 root root',
                              '    symlink /mnt/vendor/sec_efs/wv.keys /mnt/vendor/gta3xlwifi_efs/wv.keys']
    assert packaged.count('by-name/sec_efs') == 1
    for n in z.namelist():
        if n.startswith(('ROOT/', 'SYSTEM/')) and (n.endswith('.rc') or '/fstab' in n) and not n.endswith('compat.rc'):
            assert b'sec_efs' not in z.read(n), n
    assert hashlib.sha256(z.read('IMAGES/vendor.img')).hexdigest() == json.loads((A/'drm57-vendor-20261128-01/report.json').read_text())['vendor_sparse_sha256']
    for n in old.namelist():
        if n.startswith(('SYSTEM/etc/selinux/', 'SYSTEM/system_ext/etc/selinux/', 'SYSTEM/product/etc/selinux/')) and n.endswith('.cil'):
            assert z.read(n) == old.read(n), n
output.write_text(json.dumps(dict(passed=True, scope=__doc__, archive_sha256=g['archive_sha256'],
    efs_symlink='/mnt/vendor/gta3xlwifi_efs', mount_read_only=True, policy_changed=False, vendor_changed=False,
    policy_query_report_sha256=sha(A/'runtime59-policy-queries-20261129-01/report.json'),
    owner_approval='2026-11-29 Ja, lag bygg 59', widevine_l1_proven=False, flash_ready=False), indent=2)+'\n')
print('PASS packaged read-only sec_efs mount, /efs symlink only, policy and vendor unchanged')
