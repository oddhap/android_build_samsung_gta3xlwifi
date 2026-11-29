#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Apply the reviewed snapshot58 change on top of snapshot57.

- releasetools.py: the OTA kernel guard digest moves to the IPv6-TCP-once kernel
  (sdfat-exfat kernel + one receive-policy pass per IPv6 TCP segment, issue 5; only
  net/netfilter/xt_qtaguid.c differs). No other source, policy, vendor or prop change.
"""
import hashlib, json, subprocess
from pathlib import Path
root = Path('/srv/android')
src = root/'src/lineage-24.0-arm64'
art = root/'artifacts/lineage-24.0-arm64'
port = root/'ports/lineage-24.0-arm64/lineage-24.0'
before, after = port/'snapshots/port-20261128-57', port/'snapshots/port-20261128-58'
work = art/'runtime58-source-selection-20261128-01'
work.mkdir()
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
audit = port/'tools/audit-port.py'
subprocess.run(['python3', audit, src, before, work/'source-before.json'], check=True)
assert json.loads((work/'source-before.json').read_text())['passed']
assert not after.exists()
k = json.loads((art/'kernel-ipv6-tcp-once-build-20261128-01/report.json').read_text())
sel = json.loads((art/'runtime58-inputs-20261128-01/report.json').read_text())
old, new = k['previous_Image_sha256'], k['Image_sha256']
assert k['passed'] and sel['after']['Image'] == new and old != new
assert sha(src/'device/samsung/gta3xlwifi/prebuilt/Image') == new
dev = src/'device/samsung/gta3xlwifi'
f = dev/'releasetools.py'
# releasetools.py must be exactly the snapshot57 result (vendor hash edit of runtime57).
e57 = json.loads((art/'runtime57-ota-selection-20261128-01/edits.json').read_text())
o = f.read_text()
assert hashlib.sha256(o.encode()).hexdigest() == e57[str(f)]['after_sha256']
assert o.count(old) == 1 and new not in o
u = o.replace(old, new)
compile(u, 'releasetools.py', 'exec')
edits = {f: (o, u)}
originals = work/'originals'
originals.mkdir()
(originals/'releasetools.py.original').write_text(o)
meta = {str(p): {'before_sha256': hashlib.sha256(a.encode()).hexdigest(),
                 'after_sha256': hashlib.sha256(b.encode()).hexdigest()} for p, (a, b) in edits.items()}
(work/'edits.json').write_text(json.dumps(meta, indent=2)+'\n')
(work/'kernel-digest.json').write_text(json.dumps({'kernel_before': old, 'kernel_after': new}, indent=2)+'\n')
projects = [r['project'] for r in json.loads((before/'source-lock.json').read_text())]
try:
    f.write_text(u)
    subprocess.run(['python3', port/'tools/capture-port.py', '--parent-snapshot', before, src, after, *projects], check=True)
    subprocess.run(['python3', audit, src, after, after/'port-audit.json'], check=True)
except BaseException:
    f.write_text(o)
    if after.exists():
        after.rename(work/'failed-snapshot')
    raise
r = dict(sel)
p = art/'runtime58-inputs-20261128-01/report.json'
r.update(source_snapshot=str(after), inherited_runtime_selection_sha256=sha(p))
out = art/'runtime58-inputs-20261128-02'
out.mkdir()
(out/'report.json').write_text(json.dumps(r, indent=2)+'\n')
print('PASS staged snapshot58 kernel guard:', after)
