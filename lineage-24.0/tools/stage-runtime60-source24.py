#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Revert the snapshot59 /efs + read-only sec_efs change (BoardConfig.mk, init.gta3xlwifi.compat.rc).

Physical test of build 59: Widevine reports L1, but Samsung's TEE stops decryption after 10 s
(`tlwvdrm:: Device is unreliable state`), so protected playback regressed from L3. Both files are
restored to the exact snapshot58 originals kept by runtime59-source-selection. No other change.
"""
import hashlib, json, subprocess
from pathlib import Path
root = Path('/srv/android')
src = root/'src/lineage-24.0-arm64'
art = root/'artifacts/lineage-24.0-arm64'
port = root/'ports/lineage-24.0-arm64/lineage-24.0'
before, after = port/'snapshots/port-20261129-59', port/'snapshots/port-20261129-60'
ref = port/'snapshots/port-20261128-58'
work = art/'runtime60-source-selection-20261129-01'
work.mkdir()
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
audit = port/'tools/audit-port.py'
subprocess.run(['python3', audit, src, before, work/'source-before.json'], check=True)
assert json.loads((work/'source-before.json').read_text())['passed']
assert not after.exists()
prev = art/'runtime59-inputs-20261129-01/report.json'
sel = json.loads(prev.read_text())
assert sel['passed'] and sel['source_snapshot'] == str(before)
dev = src/'device/samsung/gta3xlwifi'
for name, digest in sel['after'].items():
    assert sha(dev/'prebuilt'/name) == digest, name
base = art/'runtime59-source-selection-20261129-01'
old = json.loads((base/'edits.json').read_text())
edits = {}
for name, rec in old.items():
    f = Path(name)
    assert sha(f) == rec['after_sha256'], name
    o = (base/'originals'/(f.name+'.original')).read_text()
    assert hashlib.sha256(o.encode()).hexdigest() == rec['before_sha256'], name
    edits[f] = (f.read_text(), o)
meta = {str(p): {'before_sha256': hashlib.sha256(a.encode()).hexdigest(),
                 'after_sha256': hashlib.sha256(b.encode()).hexdigest()} for p, (a, b) in edits.items()}
(work/'edits.json').write_text(json.dumps(meta, indent=2)+'\n')
projects = [r['project'] for r in json.loads((before/'source-lock.json').read_text())]
try:
    for f, (a, b) in edits.items():
        f.write_text(b)
    subprocess.run(['python3', port/'tools/capture-port.py', '--parent-snapshot', before, src, after, *projects], check=True)
    subprocess.run(['python3', audit, src, after, after/'port-audit.json'], check=True)
    # The restored tree must be the snapshot58 tree, not merely similar.
    subprocess.run(['python3', audit, src, ref, work/'source-equals-58.json'], check=True)
    assert json.loads((work/'source-equals-58.json').read_text())['passed']
except BaseException:
    for f, (a, b) in edits.items():
        f.write_text(a)
    if after.exists():
        after.rename(work/'failed-snapshot')
    raise
r = dict(sel)
r.update(source_snapshot=str(after), runtime_prebuilts_changed=False, inherited_runtime_selection_sha256=sha(prev))
out = art/'runtime60-inputs-20261129-01'
out.mkdir()
(out/'report.json').write_text(json.dumps(r, indent=2)+'\n')
print('PASS staged snapshot60 (snapshot58 sources restored):', after)
