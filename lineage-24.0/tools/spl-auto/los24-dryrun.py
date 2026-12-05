#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""spl-auto (generalised dryrun-runtime54-patches24.py): test every patch of the parent
snapshot against the fetched lineage-24.0 revision using a private temporary index.
No working tree or ref is changed.  Usage: los24-dryrun.py TOP PARENT_SNAPSHOT NEW_OUTPUT_DIR"""
import json, os, subprocess, sys, tempfile
from pathlib import Path
T, snap, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
assert not out.exists(); out.mkdir()
own = {'device/samsung/gta3xlwifi', 'kernel/samsung/gta3xlwifi', 'vendor/samsung/gta3xlwifi'}
rows = []
for row in json.loads((snap/'source-lock.json').read_text()):
    p = row['project']; path = T/p; patch = snap/'patches'/row['patch']
    g = lambda *a, **k: subprocess.run(['git', '-C', str(path), *a], capture_output=True, text=True, **k)
    old = row['revision']
    new = old if p in own else g('rev-parse', 'refs/remotes/m/lineage-24.0').stdout.strip()
    assert len(new) == 40, (p, new)
    ahead = int(g('rev-list', '--count', f'{old}..{new}').stdout.strip() or 0)
    behind = int(g('rev-list', '--count', f'{new}..{old}').stdout.strip() or 0)
    touched = g('diff', '--name-only', old, new).stdout.split()
    with tempfile.TemporaryDirectory(dir=out) as d:
        env = dict(os.environ, GIT_INDEX_FILE=str(Path(d)/'index'))
        subprocess.run(['git', '-C', str(path), 'read-tree', new], env=env, check=True)
        clean = subprocess.run(['git', '-C', str(path), 'apply', '--cached', '--check', str(patch)],
                               env=env, capture_output=True, text=True)
        conflicts = []
        if clean.returncode:
            three = subprocess.run(['git', '-C', str(path), 'apply', '--cached', '--3way', str(patch)],
                                   env=env, capture_output=True, text=True)
            conflicts = sorted({l.split()[-1] for l in (three.stdout+three.stderr).splitlines()
                                if 'conflict' in l.lower() or l.startswith('error')})
            status = 'applies-3way' if three.returncode == 0 else 'conflict'
        else:
            status = 'clean'
    rows.append({'project': p, 'old': old, 'new': new, 'upstream_commits': ahead,
                 'old_not_in_new': behind, 'upstream_files_changed': len(touched),
                 'status': status, 'conflicts': conflicts})
    print(f"{status:13} +{ahead:<4} -{behind:<3} {p} {' '.join(conflicts)[:200]}", flush=True)
# The checkout is shallow (depth 1), so ahead/behind counts are informational only ("+1 -1").
ok = all(r['status'] == 'clean' for r in rows)
(out/'report.json').write_text(json.dumps({'patches': rows, 'all_clean': ok,
    'parent_snapshot': str(snap)}, indent=2)+'\n')
sys.exit(0 if ok else 1)
