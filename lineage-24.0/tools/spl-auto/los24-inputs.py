#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""spl-auto: carry the explicit kernel/vendor/dtbo runtime selection of the parent build over to
the new synced snapshot (as stage-runtime54-source24.py did). Prebuilts must be byte-identical.
Usage: los24-inputs.py TOP PARENT_INPUTS_REPORT NEW_SNAPSHOT NEW_OUTPUT_DIR"""
import hashlib, json, sys
from pathlib import Path
top, prev, snap, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4])
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
r = json.loads(prev.read_text())
assert r['passed'] and r['original_rollback_copies_verified']
for name, digest in r['after'].items():
    assert sha(top/'device/samsung/gta3xlwifi/prebuilt'/name) == digest, name
for f, digest in r['proofs_sha256'].items():
    assert sha(Path(f)) == digest, f
assert (snap/'port-audit.json').is_file()
r.update(source_snapshot=str(snap), inherited_runtime_selection_sha256=sha(prev), runtime_prebuilts_changed=False)
out.mkdir()
(out/'report.json').write_text(json.dumps(r, indent=2)+'\n')
print('PASS inputs carried over to', snap)
