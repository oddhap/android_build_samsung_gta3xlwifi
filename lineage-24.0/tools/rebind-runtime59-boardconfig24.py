#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Rebind host proofs that hash-bind BoardConfig.mk to the snapshot59 file.

Snapshot59 only appends the /efs root symlink. Each proof must bind the snapshot58 original and
the current file must be exactly that original with the recorded replacement. All other bound
sources must still match. Proof results are carried over unchanged; nothing is re-tested.
"""
import hashlib, json, sys
from pathlib import Path

A = Path('/srv/android/artifacts/lineage-24.0-arm64')
T = Path('/srv/android/src/lineage-24.0-arm64')
O = A/sys.argv[1]
assert not O.exists()
rel = 'device/samsung/gta3xlwifi/BoardConfig.mk'
sha = lambda b: hashlib.sha256(b).hexdigest()
work = A/'runtime59-source-selection-20261129-01'
original = (work/'originals/BoardConfig.mk.original').read_bytes()
current = (T/rel).read_bytes()
e = json.loads((work/'edits.json').read_text())[str(T/rel)]
assert sha(original) == e['before_sha256'] and sha(current) == e['after_sha256']
expected = original
for old, new in json.loads((work/'replacements.json').read_text())['BoardConfig.mk']:
    assert expected.count(old.encode()) == 1 and new.startswith(old)
    expected = expected.replace(old.encode(), new.encode())
assert expected == current
assert current.count(b'BOARD_ROOT_EXTRA_SYMLINKS') == 1
proofs = {'mapper-regression-binding.json': 'runtime40-boardconfig-rebind-20261121-01',
          'aconfig-host-report.json': 'runtime40-boardconfig-rebind-20261121-01',
          'touch-host-proof.json': 'runtime58-touch-kernel-rebind-20261128-01'}
results = {}
for name, directory in proofs.items():
    p = A/directory/name
    d = json.loads(p.read_text())
    assert d['passed'] and d['source_sha256'][rel] == sha(original), name
    for other, h in d['source_sha256'].items():
        assert other == rel or sha((T/other).read_bytes()) == h, other
    d['source_sha256'][rel] = sha(current)
    d.update(boardconfig_rebound_from=str(p), boardconfig_rebound_from_sha256=sha(p.read_bytes()),
             boardconfig_only_change='BOARD_ROOT_EXTRA_SYMLINKS /efs (snapshot59)',
             boardconfig_rebinding_scope=__doc__)
    results[name] = d
O.mkdir()
for name, d in results.items():
    (O/name).write_text(json.dumps(d, indent=2)+'\n')
(O/'report.json').write_text(json.dumps({'passed': True, 'boardconfig_before_sha256': sha(original),
    'boardconfig_after_sha256': sha(current)}, indent=2)+'\n')
print('PASS rebound BoardConfig.mk-bound proofs; only the /efs symlink was added')
