#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""spl-auto: export every LineageOS 21 port patch from the source tree (the method of
lineage21-refresh-20261112/export-platform-patches.py: tracked diff plus untracked files)
and compare it with the pinned patch in the port.

  los21-patches.py verify-current OUT   before refresh: tree must equal the pinned patches exactly
  los21-patches.py export OUT           after refresh: changed lines must equal the pinned patches
                                        (hunk offsets/context may move); writes OUT/platform-patches
Each new patch is also checked against a clean index of the new revision."""
import hashlib, json, subprocess, sys, tempfile
from pathlib import Path

TOP = Path('/srv/android/src/lineage-21.0-arm64')
PORT = Path('/srv/android/ports/lineage-21-arm64/lineage-21')


def projects():
    lock = json.loads((PORT/'notes/source-lock.json').read_text())
    rows = [(r['project'], r['patch']) for r in lock]
    if not any(p == 'external/e2fsprogs' for p, _ in rows):
        rows.append(('external/e2fsprogs', 'external_e2fsprogs.patch'))
    # Issue 7 (Wi-Fi Direct client MAC address), added 2026-12-22; counted once its patch is pinned.
    if (PORT/'patches/packages_modules_Wifi.patch').is_file() and not any(p == 'packages/modules/Wifi' for p, _ in rows):
        rows.append(('packages/modules/Wifi', 'packages_modules_Wifi.patch'))
    return rows


def export(name):
    repo = TOP/name
    revision = subprocess.check_output(['git', '-C', str(repo), 'rev-parse', 'HEAD'], text=True).strip()
    patch = subprocess.check_output(['git', '-C', str(repo), 'diff', '--binary', '--no-ext-diff', 'HEAD'])
    files = subprocess.check_output(['git', '-C', str(repo), 'ls-files', '--others', '--exclude-standard'], text=True).splitlines()
    for rel in files:
        if not (repo/rel).is_file():
            raise SystemExit(f'Review unexpected untracked item: {repo/rel}')
        extra = subprocess.run(['git', 'diff', '--no-index', '--binary', '--no-ext-diff', '--', '/dev/null', rel],
                               cwd=repo, capture_output=True)
        if extra.returncode != 1:
            raise SystemExit(f'Cannot export new file: {repo/rel}')
        patch += extra.stdout
    return revision, patch, files


def changed_lines(patch):
    out, current = [], None
    for line in patch.decode('utf-8', 'surrogateescape').splitlines():
        if line.startswith('diff --git '):
            current = line
            out.append(line)
        elif line.startswith(('+++', '---', 'index ', '@@')):
            continue
        elif line.startswith(('+', '-', 'new file mode', 'deleted file mode', 'GIT binary patch', 'literal ', 'delta ')):
            out.append(line)
    return out


def main():
    mode, out = sys.argv[1], Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    rows, ok = [], True
    dest = out/'platform-patches'
    if mode == 'export':
        dest.mkdir()
    for name, pname in projects():
        old = (PORT/'patches'/pname).read_bytes()
        revision, new, files = export(name)
        if mode == 'verify-current':
            same = new == old
            status = 'exact' if same else 'DIFFERS'
        else:
            same = changed_lines(new) == changed_lines(old)
            status = ('exact' if new == old else 'moved-context') if same else 'CHANGED-LINES'
            (dest/pname).write_bytes(new)
            with tempfile.TemporaryDirectory(prefix='los21-patch-check-') as d:
                subprocess.run(['git', 'clone', '--quiet', '--shared', '--no-checkout', str(TOP/name), d], check=True)
                subprocess.run(['git', '-C', d, 'read-tree', revision], check=True)
                subprocess.run(['git', '-C', d, 'apply', '--cached', '--check', str(dest/pname)], check=True)
        ok &= same
        rows.append({'project': name, 'revision': revision, 'patch': pname, 'sha256': hashlib.sha256(new).hexdigest(),
                     'old_sha256': hashlib.sha256(old).hexdigest(), 'new_files': files, 'status': status,
                     'clean_index_patch_check_passed': mode == 'export'})
        print(f'{status:14} {name}', flush=True)
    (out/f'patches-{mode}.json').write_text(json.dumps({'passed': ok, 'patches': rows}, indent=2)+'\n')
    if mode == 'export':
        (dest/'source-lock.json').write_text(json.dumps(
            [{k: r[k] for k in ('project', 'revision', 'patch', 'sha256', 'new_files', 'clean_index_patch_check_passed')}
             for r in rows], indent=2)+'\n')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
