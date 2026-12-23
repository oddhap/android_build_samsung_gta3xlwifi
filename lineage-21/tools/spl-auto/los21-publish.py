#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""spl-auto: publish a release-signed LineageOS 21 security update (owner approval 2026-12-05:
automatic publishing after the unattended build). Generalises
los21-issue6-20261128/prepare-publication-e2fsck21.py + publish-release-e2fsck21.py and runs
publish-ota-index21.py.

  los21-publish.py JOB_ARTIFACTS SPL STATE_JSON [--fix FIX_JSON] [--publish]

--fix publishes an owner-approved source fix instead of a plain security sync. FIX_JSON gives patches_dir,
approved_patches (projects that get a new source-lock row), title_suffix, notes, readme, scope and commit.

1. stage fresh clones of the integration (lineage-21.0-arm64) and download (main) repositories:
   new pinned manifest, re-exported patches/source-lock, release reports, the spl-auto tools,
   README/INSTALL/validation-summary with the new ROM, build and security patch;
2. stage the public assets: new ROM, new INSTALL.md and SHA256SUMS, every other asset of the
   previous release byte-identical (SHA-checked);
3. with --publish: push both branches + tag atomically (fast-forward only), create a draft
   release, upload and verify every asset, publish it as latest, verify the public URLs and that
   earlier releases are unchanged, then add the ROM to the Updater OTA index.
Without --publish only steps 1-2 run (nothing leaves the server). Never uploads keys, logs or
target-files. No device operation."""
import hashlib, json, re, shutil, subprocess, sys, urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

JA, SPL, STATE = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
PUBLISH = '--publish' in sys.argv[4:]
FIXINFO = json.loads(Path(sys.argv[sys.argv.index('--fix') + 1]).read_text()) if '--fix' in sys.argv[4:] else {}
PDIR = FIXINFO.get('patches_dir', 'patches')
HERE = Path(__file__).resolve().parent
R = Path('/srv/android/artifacts/lineage-21-arm64/release')
FIX = Path('/srv/android/ports/lineage21-fixes-20261127')
REPO = 'oddhap/lineageos21_gta3xlwifi'
DEVICE_REPO = 'oddhap/android_device_samsung_gta3xlwifi'
ME = ['-c', 'user.name=oddhap', '-c', 'user.email=1021373+oddhap@users.noreply.github.com']
W = JA/'publication'
I, N = W/'integration', W/'downloads'
P = JA/'public-assets'
state = json.loads(STATE.read_text())
PREV_TAG, PREV_ASSETS = state['release_tag'], Path(state['release_assets_dir'])
DAY = JA.name.rsplit('-', 1)[-1]


def git(p, *a):
    return subprocess.check_output(['git', '-C', str(p), *a], text=True).strip()


def api(path, method='GET', data=None, *extra):
    cmd = ['gh', 'api', path, '--method', method]
    if data is not None:
        f = JA/'publish-request.json'
        f.write_text(json.dumps(data))
        cmd += ['--input', str(f)]
    return json.loads(subprocess.check_output(cmd + list(extra), text=True) or 'null')


def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 23), b''):
            h.update(b)
    return h.hexdigest()


def replace_once(text, old, new, what):
    assert text.count(old) >= 1, 'missing in %s: %r' % (what, old)
    return text.replace(old, new)


# ---- inputs -------------------------------------------------------------------------------
assert (JA.parent.parent/'logs'/JA.name/'sign.exit').read_text().strip() == '0'
assert json.loads((R/'offline-validation.json').read_text())['passed']
assert json.loads((JA/'signed-fixes-check.json').read_text())['passed']
otas = sorted(R.glob('lineage-21.0-*-UNOFFICIAL-gta3xlwifi-arm64-privatekeys.zip'))
assert len(otas) == 1
OTA = otas[0]
PUBLIC_ROM = OTA.name.replace('-privatekeys.zip', '.zip')
ROM_SHA = sha(OTA)
assert ROM_SHA + '  ' + OTA.name in (JA/'SIGNED-SHA256SUMS').read_text()
BUILD = (JA/'build-number.txt').read_text().strip()
refresh = json.loads((JA/'refresh/upstream-refresh.json').read_text())
changed = [p['path'] for p in refresh['projects'] if p['changed']]
patches = json.loads((JA/PDIR/'patches-export.json').read_text())
assert patches['passed']
prev_assets = json.loads((PREV_ASSETS/'asset-manifest.json').read_text())
tags = {t['ref'].rsplit('/', 1)[-1] for t in api('repos/%s/git/matching-refs/tags/lineage-21.0-arm64-%s' % (REPO, DAY))}
TAG = 'lineage-21.0-arm64-' + DAY
i = 2
while TAG in tags:
    TAG = 'lineage-21.0-arm64-%s-%d' % (DAY, i); i += 1
REP = 'reports/release-' + TAG.replace('lineage-21.0-arm64-', '')
print('tag', TAG, 'rom', PUBLIC_ROM, ROM_SHA, 'build', BUILD, flush=True)

# ---- stage ----------------------------------------------------------------------------------
if W.exists():
    shutil.rmtree(W)
if P.exists():
    shutil.rmtree(P)
W.mkdir()
heads = {}
for repo, branch, path in (('android_build_samsung_gta3xlwifi', 'lineage-21.0-arm64', I), ('lineageos21_gta3xlwifi', 'main', N)):
    subprocess.run(['git', 'clone', '-q', '--branch', branch, 'https://github.com/oddhap/%s.git' % repo, str(path)], check=True)
    heads[repo] = git(path, 'rev-parse', 'HEAD')
prev_summary = json.loads((N/'validation-summary.json').read_text())
PREV_ROM, PREV_BUILD = prev_summary['file'], prev_summary['build_incremental']
m = re.search(r'Framework security patch: \*\*(\d{4}-\d{2}-\d{2})\*\*', (N/'README.md').read_text())
PREV_SPL = m.group(1) if m else 'previous'
assert PREV_ROM != PUBLIC_ROM or PREV_BUILD != BUILD, 'nothing new to publish'

# Integration repository: exact sources of this build.
shutil.copy2(JA/'refresh/pinned-build-manifest.xml', I/'lineage-21/notes/pinned-build-manifest.xml')
lockp = I/'lineage-21/notes/source-lock.json'
lock = json.loads(lockp.read_text())
new = {r['project']: r for r in patches['patches']}
# A patch without a public source-lock row is not approved for the Updater yet. --fix lists the patches the
# owner approved; anything else stops here instead of being published without its source.
for name in FIXINFO.get('approved_patches', []):
    assert name in new and name not in {r['project'] for r in lock}, name
    lock.append({'project': name, 'patch': new[name]['patch']})
unlisted = sorted(set(new) - {r['project'] for r in lock})
if unlisted:
    sys.exit('not published: patches without a source-lock row need the owner: %s' % ', '.join(unlisted))
for r in lock:
    n = new[r['project']]
    old = I/'lineage-21/patches'/r['patch']
    if not old.exists() or old.read_bytes() != (JA/PDIR/'platform-patches'/n['patch']).read_bytes():
        shutil.copy2(JA/PDIR/'platform-patches'/n['patch'], I/'lineage-21/patches'/r['patch'])
    r.update(revision=n['revision'], sha256=n['sha256'], new_files=n['new_files'], clean_index_patch_check_passed=True)
lockp.write_text(json.dumps(lock, indent=2) + '\n')
t = I/'lineage-21/tools/spl-auto'
t.mkdir(exist_ok=True)
for f in sorted(HERE.iterdir()):
    if f.is_file() and f.suffix in ('.py', '.sh', '.md', '.service', '.timer') and (f.name.startswith(('los21-', 'spl-')) or f.name == 'README.md'):
        shutil.copy2(f, t/f.name)
rep = I/REP
rep.mkdir(parents=True)
for f in sorted(R.glob('*.json')):
    shutil.copy2(f, rep/f.name)
for f in ('signed-fixes-check.json',):
    shutil.copy2(JA/f, rep/f)
shutil.copy2(JA/'refresh/upstream-refresh.json', rep/'upstream-refresh.json')
shutil.copy2(JA/PDIR/'patches-export.json', rep/'patches-export.json')
notes = ('LineageOS 21 / Android 14, **ARM64**, for **SM-T510 / gta3xlwifi**.\n\n'
         '- **Android security patch %s** (was %s): sources synced with the official LineageOS 21 branches '
         '(%d projects updated). No device, kernel, vendor or TWRP changes; every port patch re-applies with '
         'identical changes.\n'
         '- Built, release-signed and checked unattended with the same offline checks as the earlier releases '
         '(package layout, vendor policy/VINTF, GApps capacity, fixes, OTA signature). Not tested on the tablet '
         'before publication.\n\n'
         'On a 27 November 2026 or newer build, this update is offered in the Updater. Older builds: install it once '
         'manually (see **INSTALL.md**). Verify **SHA256SUMS**. TWRP and rollback files are unchanged from the '
         'previous release.\n' % (SPL, PREV_SPL, len(changed)))
notes = FIXINFO.get('notes', notes)
(rep/'release-notes.md').write_text(notes)
summary = dict(prev_summary)
summary.pop('physically_tested_on_lineage21', None)
summary.update({'checked_at_utc': datetime.now(timezone.utc).isoformat(), 'file': PUBLIC_ROM, 'bytes': OTA.stat().st_size,
                'build_incremental': BUILD, 'rom_zip_sha256': ROM_SHA, 'framework_security_patch': SPL,
                'scope': 'security patch %s: official LineageOS 21 sync (%d projects); unattended build, not hardware-tested' % (SPL, len(changed)),
                'offline_checks': json.loads((R/'offline-validation.json').read_text())['checks'],
                'upstream_manifest_commit': refresh['manifest_commit'], 'upstream_projects_updated': changed,
                'physically_tested_on_lineage21': False})
if FIXINFO:
    summary['scope'] = FIXINFO['scope']
(rep/'validation-summary.json').write_text(json.dumps(summary, indent=2) + '\n')
lockpath = I/'lineage-21/notes/source-inputs.lock.json'
sil = json.loads(lockpath.read_text())
sil['validation'].update(report='../../%s/validation-summary.json' % REP, build_incremental=BUILD, rom_zip_sha256=ROM_SHA)
lockpath.write_text(json.dumps(sil, indent=2) + '\n')

# Public assets.
P.mkdir()
keep = [a for a in prev_assets if a['name'] not in (PREV_ROM, 'INSTALL.md', 'SHA256SUMS')]
assert len(keep) == len(prev_assets) - 3, [a['name'] for a in prev_assets]
for a in keep:
    src = PREV_ASSETS/'public-assets'/a['name']
    assert sha(src) == a['sha256'], a['name']
    shutil.copy2(src, P/a['name'])
shutil.copy2(OTA, P/PUBLIC_ROM)
inst = (PREV_ASSETS/'public-assets/INSTALL.md').read_text()
inst = replace_once(inst, PREV_ROM, PUBLIC_ROM, 'INSTALL.md')
inst = replace_once(inst, PREV_BUILD, BUILD, 'INSTALL.md')
inst, k = re.subn(r'(framework security patch\s+)\d{4}-\d{2}-\d{2}', r'\g<1>' + SPL, inst)
assert k >= 1, 'INSTALL.md security patch line'
(P/'INSTALL.md').write_text(inst)
(P/'SHA256SUMS').write_text(''.join(sha(p) + '  ' + p.name + '\n' for p in sorted(P.iterdir())))
manifest = [{'name': p.name, 'bytes': p.stat().st_size, 'sha256': sha(p)} for p in sorted(P.iterdir())]
assert len(manifest) == len(prev_assets)
(JA/'asset-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
(JA/'release-notes.md').write_text(notes)
shutil.copy2(P/'INSTALL.md', I/'INSTALL_ARM64.md')

# Download repository.
readme = (N/'README.md').read_text()
readme = replace_once(readme, '/releases/tag/' + PREV_TAG + ')', '/releases/tag/' + TAG + ')', 'README.md')
readme = re.sub(r'/reports/release-[0-9-]+\)', '/' + REP + ')', readme)
readme = re.sub(r'Framework security patch: \*\*\d{4}-\d{2}-\d{2}\*\*', 'Framework security patch: **%s**' % SPL, readme)
lines = readme.split('\n')
at = next(i for i, l in enumerate(lines) if '/releases/tag/' + TAG in l) + 1
lines[at:at] = ['', 'The %s release updates the Android security patch to %s (official LineageOS 21 sync, '
                'unattended build); nothing else changes.' % (datetime.strptime(DAY, '%Y%m%d').strftime('%-d %B %Y'), SPL)]
if FIXINFO:
    lines[at + 1] = FIXINFO['readme']
(N/'README.md').write_text('\n'.join(lines))
shutil.copy2(P/'INSTALL.md', N/'INSTALL.md')
shutil.copy2(rep/'validation-summary.json', N/'validation-summary.json')
for p in (I, N):
    git(p, 'add', '-A')
    git(p, 'diff', '--cached', '--check', '--', '.', ':!*.patch', ':!*.log', ':!*.txt')
    staged = git(p, 'diff', '--cached', '--name-only').splitlines()
    for s in staged:
        assert not s.endswith(('.pk8', '.pem', '.key', '.jks', '.keystore', '.zip', '.img', '.tar')), s
        assert 'HANDOFF' not in s and '/._' not in '/' + s, s
    if p == N:
        assert set(staged) <= {'README.md', 'INSTALL.md', 'validation-summary.json'}, staged
    else:
        assert all(s in ('INSTALL_ARM64.md', 'lineage-21/notes/pinned-build-manifest.xml', 'lineage-21/notes/source-lock.json',
                         'lineage-21/notes/source-inputs.lock.json')
                   or s.startswith(('lineage-21/patches/', 'lineage-21/tools/spl-auto/', REP + '/')) for s in staged), staged
    print(p.name, len(staged), 'files staged', flush=True)
git(I, *ME, 'commit', '-q', '-m', FIXINFO['commit'] if FIXINFO else 'LineageOS 21: Android security patch %s (unattended sync)\n\n'
    'Official LineageOS 21 sync (%d projects, manifest %s); every port patch re-applies with\n'
    'identical changes. Pinned manifest, patches, release reports and the spl-auto tools of\n'
    'release %s.' % (SPL, len(changed), refresh['manifest_commit'][:12], TAG))
git(N, *ME, 'commit', '-q', '-m', 'LineageOS 21 ARM64 %s: %s' % (TAG.replace('lineage-21.0-arm64-', ''), FIXINFO.get('title_suffix', 'Android security patch ' + SPL)))
stage = {'tag': TAG, 'device_commit': api('repos/%s/branches/lineage-21.0-arm64' % DEVICE_REPO)['commit']['sha'],
         'integration_commit': git(I, 'rev-parse', 'HEAD'), 'downloads_commit': git(N, 'rev-parse', 'HEAD'),
         'heads_before': heads, 'public_rom': PUBLIC_ROM, 'rom_sha256': ROM_SHA, 'assets': manifest, 'spl': SPL}
(JA/'publication-stage.json').write_text(json.dumps(stage, indent=2) + '\n')
print(json.dumps({k: v for k, v in stage.items() if k != 'assets'}, indent=2), flush=True)
if not PUBLISH:
    print('dry run: staged only; add --publish')
    sys.exit(0)

# ---- publish ------------------------------------------------------------------------------
assert api('user')['login'] == 'oddhap'
before = {}
for p, repo, branch in ((I, 'android_build_samsung_gta3xlwifi', 'lineage-21.0-arm64'), (N, 'lineageos21_gta3xlwifi', 'main')):
    remote = api('repos/oddhap/%s/branches/%s' % (repo, branch))['commit']['sha']
    assert remote == heads[repo] == git(p, 'rev-parse', 'HEAD~1'), repo
    refs = api('repos/oddhap/%s/git/matching-refs/tags/%s' % (repo, TAG))      # prefix match: -test1 is another tag
    assert 'refs/tags/' + TAG not in [x['ref'] for x in refs], repo
    before[repo] = remote
releases_before = api('repos/%s/releases' % REPO)
for p, branch in ((I, 'lineage-21.0-arm64'), (N, 'main')):
    git(p, 'tag', TAG)
    git(p, 'push', '--atomic', 'origin', 'HEAD:refs/heads/' + branch, 'refs/tags/' + TAG)
    print('Pushed', p.name, git(p, 'rev-parse', 'HEAD'), flush=True)
body = notes + ('\n[Build sources](https://github.com/oddhap/android_build_samsung_gta3xlwifi/tree/%s) · '
                '[Device sources](https://github.com/oddhap/android_device_samsung_gta3xlwifi/tree/%s)\n'
                % (stage['integration_commit'], stage['device_commit']))
r = api('repos/%s/releases' % REPO, 'POST', {'tag_name': TAG, 'target_commitish': stage['downloads_commit'],
        'name': 'LineageOS 21 — SM-T510 ARM64 — %s (%s)' % (datetime.strptime(DAY, '%Y%m%d').strftime('%Y-%m-%d'), FIXINFO.get('title_suffix', 'security patch ' + SPL)),
        'body': body, 'draft': True, 'prerelease': False})
rid = r['id']
for item in manifest:
    print('Uploading', item['name'], flush=True)
    url = 'https://uploads.github.com/repos/%s/releases/%d/assets?name=%s' % (REPO, rid, quote(item['name'], safe=''))
    a = api(url, 'POST', None, '--header', 'Content-Type: application/octet-stream', '--input', str(P/item['name']))
    assert a['name'] == item['name'] and a['size'] == item['bytes'] and a['state'] == 'uploaded', a
assets = api('repos/%s/releases/%d/assets' % (REPO, rid))
assert len(assets) == len(manifest)
for item in manifest:
    a = next(x for x in assets if x['name'] == item['name'])
    assert a['size'] == item['bytes'] and a['digest'] == 'sha256:' + item['sha256'], item['name']
published = api('repos/%s/releases/%d' % (REPO, rid), 'PATCH', {'draft': False, 'make_latest': 'true'})
assert not published['draft'] and not published['prerelease']
(JA/'published-release.json').write_text(json.dumps(published, indent=2) + '\n')
r = api('repos/%s/releases/tags/%s' % (REPO, TAG))
assert api('repos/%s/releases/latest' % REPO)['id'] == r['id']
for item in manifest:
    a = next(x for x in r['assets'] if x['name'] == item['name'])
    code = subprocess.check_output(['curl', '--fail', '--silent', '--show-error', '--location', '--head', '--output',
                                    '/dev/null', '--write-out', '%{http_code}', a['browser_download_url']], text=True)
    assert code == '200', (item['name'], code)
    if item['name'] == 'SHA256SUMS':
        assert hashlib.sha256(urllib.request.urlopen(a['browser_download_url']).read()).hexdigest() == item['sha256']
old = {x['id']: (x['tag_name'], x['name'], x['body'], len(x['assets'])) for x in releases_before}
now = {x['id']: (x['tag_name'], x['name'], x['body'], len(x['assets'])) for x in api('repos/%s/releases' % REPO)}
assert all(now[i] == v for i, v in old.items()), 'earlier releases changed'
print('PUBLISHED', r['html_url'], flush=True)
subprocess.run(['python3', str(FIX/'publish-ota-index21.py'), '--tag', TAG, '--ota', str(OTA), '--asset-name', PUBLIC_ROM,
                '--publish'], check=True)
receipt = {'passed': True, 'url': r['html_url'], 'tag': TAG, 'spl': SPL, 'public_assets': manifest,
           'source_commit': stage['integration_commit'], 'device_source_commit': stage['device_commit'],
           'release_repository_commit': stage['downloads_commit'], 'ota_index_updated': True}
(JA/'publication-verification.json').write_text(json.dumps(receipt, indent=2) + '\n')
state.update(release_tag=TAG, release_assets_dir=str(JA))
STATE.write_text(json.dumps(state, indent=2, sort_keys=True) + '\n')
print(json.dumps({k: v for k, v in receipt.items() if k != 'public_assets'}, indent=2))
