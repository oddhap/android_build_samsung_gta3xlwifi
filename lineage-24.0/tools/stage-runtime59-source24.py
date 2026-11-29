#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Apply the reviewed snapshot59 change on top of snapshot58 (Widevine L1 test).

liboemcrypto opens /efs/wv.keys, but the Android 17 root has no /efs, so the separate sec_efs
partition is never mounted. Owner approved (2026-11-29, "Ja, lag bygg 59") a read-only mount:
- BoardConfig.mk: root symlink /efs -> /mnt/vendor/gta3xlwifi_efs. The target does not exist at
  `on fs` (nor in charger mode), so the vendor rc's read-write mount of sec_efs on /efs still fails,
  and mobicore.rc's /efs/TEE (post-fs) is not created.
- init.gta3xlwifi.compat.rc, post-fs-data: mount sec_efs at /mnt/vendor/sec_efs read-only (noload,
  errors=continue; the superblock default is panic) and link only wv.keys into the /efs target.
No policy, vendor, kernel, prebuilt or property change.
"""
import hashlib, json, subprocess
from pathlib import Path
root = Path('/srv/android')
src = root/'src/lineage-24.0-arm64'
art = root/'artifacts/lineage-24.0-arm64'
port = root/'ports/lineage-24.0-arm64/lineage-24.0'
before, after = port/'snapshots/port-20261128-58', port/'snapshots/port-20261129-59'
work = art/'runtime59-source-selection-20261129-01'
work.mkdir()
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
audit = port/'tools/audit-port.py'
subprocess.run(['python3', audit, src, before, work/'source-before.json'], check=True)
assert json.loads((work/'source-before.json').read_text())['passed']
assert not after.exists()
prev = art/'runtime58-inputs-20261128-02/report.json'
sel = json.loads(prev.read_text())
assert sel['passed'] and sel['source_snapshot'] == str(before)
dev = src/'device/samsung/gta3xlwifi'
for name, digest in sel['after'].items():
    assert sha(dev/'prebuilt'/name) == digest, name
replacements = {
    'BoardConfig.mk': [(
        'BOARD_ROOT_EXTRA_FOLDERS += metadata\n',
        'BOARD_ROOT_EXTRA_FOLDERS += metadata\n'
        '\n'
        '# The Samsung OEMCrypto opens /efs/wv.keys. Its target is created after post-fs-data\n'
        '# by init.gta3xlwifi.compat.rc, so vendor init cannot mount sec_efs read-write here.\n'
        'BOARD_ROOT_EXTRA_SYMLINKS += /mnt/vendor/gta3xlwifi_efs:efs\n')],
    'rootdir/init.gta3xlwifi.compat.rc': [(
        'on post-fs-data\n    setprop persist.sys.usb.config adb\n',
        'on post-fs-data\n    setprop persist.sys.usb.config adb\n'
        '\n'
        '# Widevine: expose only the device\'s own wv.keys from sec_efs, read-only and without journal\n'
        '# replay. The superblock default for errors is panic. /mnt/vendor is closed to apps and shell.\n'
        '# Nothing else from sec_efs is visible at /efs.\n'
        'on post-fs-data\n'
        '    mkdir /mnt/vendor/sec_efs 0711 root root\n'
        '    mount ext4 /dev/block/platform/13500000.dwmmc0/by-name/sec_efs /mnt/vendor/sec_efs ro nosuid nodev noexec noatime noload,errors=continue\n'
        '    mkdir /mnt/vendor/gta3xlwifi_efs 0755 root root\n'
        '    symlink /mnt/vendor/sec_efs/wv.keys /mnt/vendor/gta3xlwifi_efs/wv.keys\n')],
}
originals = work/'originals'
originals.mkdir()
edits = {}
for rel, pairs in replacements.items():
    f = dev/rel
    o = u = f.read_text()
    for old, new in pairs:
        assert u.count(old) == 1, (rel, old)
        u = u.replace(old, new)
    edits[f] = (o, u)
    (originals/(f.name+'.original')).write_text(o)
(work/'replacements.json').write_text(json.dumps(replacements, indent=2)+'\n')
meta = {str(p): {'before_sha256': hashlib.sha256(a.encode()).hexdigest(),
                 'after_sha256': hashlib.sha256(b.encode()).hexdigest()} for p, (a, b) in edits.items()}
(work/'edits.json').write_text(json.dumps(meta, indent=2)+'\n')
projects = [r['project'] for r in json.loads((before/'source-lock.json').read_text())]
try:
    for f, (o, u) in edits.items():
        f.write_text(u)
    subprocess.run(['python3', port/'tools/capture-port.py', '--parent-snapshot', before, src, after, *projects], check=True)
    subprocess.run(['python3', audit, src, after, after/'port-audit.json'], check=True)
except BaseException:
    for f, (o, u) in edits.items():
        f.write_text(o)
    if after.exists():
        after.rename(work/'failed-snapshot')
    raise
r = dict(sel)
r.update(source_snapshot=str(after), runtime_prebuilts_changed=False, inherited_runtime_selection_sha256=sha(prev))
out = art/'runtime59-inputs-20261129-01'
out.mkdir()
(out/'report.json').write_text(json.dumps(r, indent=2)+'\n')
print('PASS staged snapshot59 read-only sec_efs mount:', after)
