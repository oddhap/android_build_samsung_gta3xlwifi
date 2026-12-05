#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""spl-auto (generalised lineage21-refresh-20261112/refresh-sources.py).

  los21-refresh.py snapshot OUT                 save every project HEAD + local delta (no change)
  los21-refresh.py refresh OUT PREV_MANIFEST_COMMIT EXPECTED_SPL
  los21-refresh.py restore OUT                  put the saved state back exactly

refresh: fetch the official LineageOS 21 manifest; stop for review on any removed/renamed/new
Lineage project or on ANY change of a non-Lineage (AOSP) ref since PREV_MANIFEST_COMMIT (those
are pinned and need a reviewed integration); fetch only the official Lineage refs and move each
changed project with `git checkout -m` (three-way, keeps the port delta); unmerged paths stop.
Writes upstream-refresh.json and the new pinned manifest. Callers restore on any failure."""
import concurrent.futures as cf
import hashlib, json, subprocess, sys, tarfile, time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

TOP = Path('/srv/android/src/lineage-21.0-arm64')
PORT = Path('/srv/android/ports/lineage-21-arm64')
PINNED = PORT/'lineage-21/notes/pinned-build-manifest.xml'
REPO_MANIFEST = TOP/'.repo/manifests/default.xml'


def git(path, *args, **kw):
    return subprocess.check_output(['git', '-C', str(path), *args], **kw)


def now():
    return datetime.now(timezone.utc).isoformat()


def pinned_projects():
    root = ET.parse(PINNED).getroot()
    return root, {p.get('path', p.get('name')): p for p in root.findall('project')}


def snapshot(out):
    save = out/'source-before'
    save.mkdir(parents=True, exist_ok=False)
    _, projects = pinned_projects()

    def one(item):
        path, p = item
        repo = TOP/path
        head = git(repo, 'rev-parse', 'HEAD').decode().strip()
        if head != p.get('revision'):
            raise RuntimeError(f'Baseline manifest mismatch {path}: {head}')
        diff = git(repo, 'diff', '--binary', 'HEAD')
        new = git(repo, 'ls-files', '--others', '--exclude-standard').decode().splitlines()
        if diff or new:
            dest = save/'projects'/path
            dest.mkdir(parents=True)
            (dest/'tracked.patch').write_bytes(diff)
            (dest/'untracked.json').write_text(json.dumps(new))
            with tarfile.open(dest/'untracked.tar', 'w') as archive:
                for name in new:
                    archive.add(repo/name, arcname=name, recursive=False)
        return {'path': path, 'head': head, 'tracked_patch_sha256': hashlib.sha256(diff).hexdigest(),
                'untracked_files': new}
    with cf.ThreadPoolExecutor(max_workers=8) as pool:
        rows = list(pool.map(one, projects.items()))
    (save/'projects.json').write_text(json.dumps(rows, indent=2)+'\n')
    (save/'pinned-build-manifest.xml').write_bytes(PINNED.read_bytes())
    (save/'repo-default.xml').write_bytes(REPO_MANIFEST.read_bytes())
    print(f'Preserved {len(rows)} project HEADs and all local changes', flush=True)


def restore(out):
    save = out/'source-before'
    rows = json.loads((save/'projects.json').read_text())
    bad = []
    for r in rows:
        repo = TOP/r['path']
        if git(repo, 'rev-parse', 'HEAD').decode().strip() == r['head'] and \
                hashlib.sha256(git(repo, 'diff', '--binary', 'HEAD')).hexdigest() == r['tracked_patch_sha256'] and \
                git(repo, 'ls-files', '--others', '--exclude-standard').decode().splitlines() == r['untracked_files']:
            continue
        subprocess.run(['git', '-C', str(repo), 'reset', '-q', '--hard'], check=True)
        subprocess.run(['git', '-C', str(repo), 'clean', '-fdq'], check=True)
        subprocess.run(['git', '-C', str(repo), 'checkout', '-q', '--detach', r['head']], check=True)
        d = save/'projects'/r['path']
        if (d/'tracked.patch').exists() and (d/'tracked.patch').stat().st_size:
            subprocess.run(['git', '-C', str(repo), 'apply', '--binary', str(d/'tracked.patch')], check=True)
        if (d/'untracked.tar').exists():
            with tarfile.open(d/'untracked.tar') as archive:
                archive.extractall(repo)
        ok = (git(repo, 'rev-parse', 'HEAD').decode().strip() == r['head'] and
              hashlib.sha256(git(repo, 'diff', '--binary', 'HEAD')).hexdigest() == r['tracked_patch_sha256'])
        print(('restored ' if ok else 'RESTORE MISMATCH ') + r['path'], flush=True)
        if not ok:
            bad.append(r['path'])
    PINNED.write_bytes((save/'pinned-build-manifest.xml').read_bytes())
    REPO_MANIFEST.write_bytes((save/'repo-default.xml').read_bytes())
    (out/'restore.json').write_text(json.dumps({'restored_at_utc': now(), 'passed': not bad, 'mismatch': bad}, indent=2)+'\n')
    if bad:
        raise SystemExit('restore incomplete: %s' % bad)
    print('Restored the saved LineageOS 21 source state exactly.')


def read_manifest(repo, commit):
    remotes, default, nodes = {}, {}, []

    def read(name):
        root = ET.fromstring(git(repo, 'show', f'{commit}:{name}'))
        for node in root:
            if node.tag == 'include':
                read(node.get('name'))
            elif node.tag == 'remote':
                remotes[node.get('name')] = dict(node.attrib)
            elif node.tag == 'default':
                default.update(node.attrib)
            elif node.tag == 'project':
                nodes.append(node)
            elif node.tag in ('remove-project', 'extend-project'):
                raise RuntimeError('Review manifest operation '+node.tag)
    read('default.xml')
    refs = {}
    for p in nodes:
        remote = p.get('remote', default.get('remote'))
        refs[p.get('path', p.get('name'))] = (p.get('name'), remote,
            p.get('revision', remotes.get(remote, {}).get('revision', default.get('revision'))))
    return refs


def refresh(out, prev_commit, spl):
    old, projects = pinned_projects()
    manifestrepo = TOP/'android'
    subprocess.run(['git', '-C', str(manifestrepo), 'fetch', '--no-tags', 'github',
                    'lineage-21.0:refs/remotes/github/lineage-21.0'], check=True)
    latest = git(manifestrepo, 'rev-parse', 'github/lineage-21.0').decode().strip()
    fresh = read_manifest(manifestrepo, latest)
    before = read_manifest(manifestrepo, prev_commit)
    aosp_changed = sorted(path for path, (name, remote, ref) in fresh.items()
                          if not name.startswith('LineageOS/') and before.get(path) != (name, remote, ref))
    aosp_removed = sorted(path for path, (name, _, _) in before.items()
                          if not name.startswith('LineageOS/') and path not in fresh)
    if aosp_changed or aosp_removed:
        raise RuntimeError('Upstream changed pinned non-Lineage projects (review needed): %s %s'
                           % (aosp_changed[:30], aosp_removed[:30]))
    records = []
    for path, p in projects.items():
        if path not in fresh:
            raise RuntimeError('Review removed upstream project: '+path)
        name, remote, ref = fresh[path]
        if not name.startswith('LineageOS/'):
            continue
        old_name = p.get('name')
        # LineageOS takes over AOSP projects for monthly ASB patches ("Track our own forks for
        # 2026-11 ASB patching"): accept exactly platform/X -> LineageOS/android_X (X with / -> _).
        fork = old_name.startswith('platform/') and \
            name == 'LineageOS/android_' + old_name[len('platform/'):].replace('/', '_')
        if name != old_name and not fork:
            raise RuntimeError('Review changed upstream repository identity: '+path)
        if not ref:
            raise RuntimeError('Missing ref in official Lineage21 manifest: '+path)
        records.append({'path': path, 'name': name, 'old_name': p.get('name'), 'ref': ref, 'old_commit': p.get('revision')})
    extra = [path for path, (name, _, _) in fresh.items() if name.startswith('LineageOS/') and path not in projects]
    if extra:
        raise RuntimeError('New Lineage projects need manifest integration: '+str(extra))

    def fetch(r):
        repo = TOP/r['path']; url = 'https://github.com/'+r['name']
        for attempt in range(3):
            p = subprocess.run(['git', '-C', str(repo), 'fetch', '--no-tags', url, r['ref']], capture_output=True, text=True)
            if p.returncode == 0:
                break
            if attempt == 2:
                raise RuntimeError(r['path']+': '+p.stderr)
            time.sleep(5)
        r['latest_commit'] = git(repo, 'rev-parse', 'FETCH_HEAD').decode().strip(); r['fetched_at_utc'] = now()
        r['changed'] = r['old_commit'] != r['latest_commit']
        return r
    with cf.ThreadPoolExecutor(max_workers=8) as pool:
        records = list(pool.map(fetch, records))
    rel = next(r for r in records if r['path'] == 'build/release')
    got = git(TOP/'build/release', 'show', rel['latest_commit']+':build_config/ap2a.scl').decode()
    if f'"RELEASE_PLATFORM_SECURITY_PATCH", "{spl}"' not in got:
        raise RuntimeError('fetched build/release does not carry '+spl)
    report = {'fetched_at_utc': now(), 'manifest_commit': latest, 'previous_manifest_commit': prev_commit,
              'lineage_projects_fetched': len(records), 'changed_projects': sum(r['changed'] for r in records),
              'projects': records, 'activated': False, 'expected_spl': spl}
    (out/'upstream-refresh.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({k: v for k, v in report.items() if k != 'projects'}), flush=True)
    for r in records:
        if not r['changed']:
            continue
        repo = TOP/r['path']
        subprocess.run(['git', '-C', str(repo), 'checkout', '--detach', '-m', r['latest_commit']], check=True)
        if git(repo, 'diff', '--name-only', '--diff-filter=U').strip():
            raise RuntimeError('Resolve port conflict: '+r['path'])
        projects[r['path']].set('revision', r['latest_commit'])
        projects[r['path']].set('name', r['name'])
        projects[r['path']].set('remote', 'github')
        projects[r['path']].set('upstream', r['ref'])
        print('moved', r['path'], r['old_commit'][:12], '->', r['latest_commit'][:12], flush=True)
    ET.indent(old, space='  ')
    REPO_MANIFEST.write_bytes(ET.tostring(old, encoding='utf-8', xml_declaration=True)+b'\n')
    PINNED.write_bytes(REPO_MANIFEST.read_bytes())
    (out/'pinned-build-manifest.xml').write_bytes(REPO_MANIFEST.read_bytes())
    report['activated'] = True; report['activated_at_utc'] = now()
    (out/'upstream-refresh.json').write_text(json.dumps(report, indent=2)+'\n')
    print('Latest official Lineage 21 sources activated; pinned AOSP refs retained.', flush=True)


if __name__ == '__main__':
    cmd, out = sys.argv[1], Path(sys.argv[2])
    if cmd == 'snapshot':
        snapshot(out)
    elif cmd == 'refresh':
        refresh(out, sys.argv[3], sys.argv[4])
    elif cmd == 'restore':
        restore(out)
    else:
        raise SystemExit(__doc__)
