#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Publish the sources of the newest published LineageOS 24.0 release to GitHub.

Owner decision 2026-12-13: source changes are uploaded automatically. Run every 15 minutes by
the builder crontab; does nothing unless a release that is not synced yet is listed in the public
Updater index, so unpublished and withdrawn builds are never uploaded.

  source-sync24.py          dry run: verify and stage everything, change nothing on GitHub
  source-sync24.py --push   push (fast-forward only), then read the branch heads back

Uploaded, all taken from the recorded evidence of the release and checked against its hashes:
  kernel  android_kernel_samsung_gta3xlwifi  lineage-24.0        source of the shipped Image
  device  android_device_samsung_gta3xlwifi  lineage-24.0-arm64  locked device revision + patch
  build   android_build_samsung_gta3xlwifi   lineage-24.0-arm64  lineage-24.0/source/ only

Never uploaded: vendor blobs, images, signing keys, logs, build tools, private notes. The Android
source tree and the kernel trees are only read. A failed check stops before the first push.
"""
import fcntl, hashlib, json, os, re, subprocess, sys, tempfile, time
from pathlib import Path

PUSH = '--push' in sys.argv[1:]
if set(sys.argv[1:]) - {'--push'}:
    sys.exit(__doc__)
HERE = Path(__file__).resolve().parent
STATE = HERE/'state'
SYNC = STATE/'source-sync24.json'
WORK = Path('/srv/android/automation/source-sync')
PORTS = Path('/srv/android/ports/lineage-24.0-arm64')
ART = Path('/srv/android/artifacts/lineage-24.0-arm64')
OWNER = 'oddhap'
BUILD, DEVICE, KERNEL = ('android_%s_samsung_gta3xlwifi' % x for x in ('build', 'device', 'kernel'))
BRANCH = {BUILD: 'lineage-24.0-arm64', DEVICE: 'lineage-24.0-arm64', KERNEL: 'lineage-24.0'}
DEVICE_PATH = 'device/samsung/gta3xlwifi'
DEST = 'lineage-24.0/source'
# Rewritten by every kernel build (DEFEX rule packer); GitHub keeps the upstream versions.
KERNEL_GENERATED = {'security/samsung/defex_lsm/defex_packed_rules.bin',
                    'security/samsung/defex_lsm/defex_packed_rules.inc'}
KERNEL_NOT_PUBLISHED = {'README.md'}  # removed from the public repository by the owner
MAX_BLOB = 5 << 20
BAD_NAME = re.compile(r'(?i)(handoff|\.pk8$|\.pem$|\.p12$|\.jks$|\.keystore$|\.env$|id_(rsa|ed25519)|private-literals|ntfy\.topic|hosts\.yml)')
BAD_TEXT = re.compile(rb'BEGIN [A-Z ]*PRIVATE KEY|gh[pousr]_[A-Za-z0-9]{30}|github_pat_[A-Za-z0-9_]{20}'
                      rb'|/Users/[A-Za-z]+/|192\.168\.0\.\d|[A-Za-z0-9._%+-]+@(?:gmail|hotmail|outlook|live|icloud)\.com|[A-Za-z0-9-]+-MacBook-[A-Za-z0-9-]+')
ENV = dict(os.environ, GIT_OPTIONAL_LOCKS='0', GIT_TERMINAL_PROMPT='0', LC_ALL='C.UTF-8',
           HOME=os.environ.get('HOME', '/home/builder'), PATH='/usr/local/bin:/usr/bin:/bin')
ENV.update({'GIT_%s_%s' % (r, k): v for r in ('AUTHOR', 'COMMITTER') for k, v in
            (('NAME', OWNER), ('EMAIL', '1021373+oddhap@users.noreply.github.com'))})


def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def run(*cmd, data=None, env=None):
    r = subprocess.run([str(c) for c in cmd], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       env=dict(ENV, **(env or {})))
    need(r.returncode == 0, '%s: exit %d: %s' % (' '.join(map(str, cmd[:7])), r.returncode,
                                                  r.stderr.decode(errors='replace').strip()[-600:]))
    return r.stdout


def load(p):
    return json.loads(Path(p).read_text())


def save(d):
    tmp = SYNC.with_suffix('.tmp')
    tmp.write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
    os.replace(tmp, SYNC)


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def tree(git_dir, rev):
    out = {}
    for e in run('git', '-C', git_dir, 'ls-tree', '-r', '-z', rev).split(b'\0')[:-1]:
        meta, path = e.split(b'\t', 1)
        mode, _, blob = meta.decode().split()
        out[path.decode()] = (mode, blob)
    return out


class Repo:
    def __init__(self, name, tmp):
        self.name, self.branch = name, BRANCH[name]
        self.dir = WORK/(name+'.git')
        self.env = {'GIT_INDEX_FILE': str(Path(tmp)/(name+'.index'))}
        if not self.dir.exists():
            run('git', 'init', '-q', '--bare', self.dir)
            self.git('remote', 'add', 'origin', 'https://github.com/%s/%s.git' % (OWNER, name))
        self.fetch('refs/heads/'+self.branch)
        self.head = self.new = self.git('rev-parse', 'FETCH_HEAD').decode().strip()

    def git(self, *a, data=None):
        return run('git', '-C', self.dir, *a, data=data, env=self.env)

    def fetch(self, ref):
        self.git('fetch', '-q', '--depth', '1', '--no-tags', 'origin', ref)

    def index(self, entries):
        """entries: {path: (mode, blob) or None to delete}"""
        lines = [('0 %s\t%s' % ('0'*40, p) if v is None else '%s %s\t%s' % (*v, p)) for p, v in entries.items()]
        self.git('update-index', '-z', '--index-info', data=b''.join(x.encode()+b'\0' for x in lines))

    def blob(self, data):
        return self.git('hash-object', '-w', '--stdin', data=data).decode().strip()

    def commit(self, message):
        t = self.git('write-tree').decode().strip()
        if t == self.git('rev-parse', self.head+'^{tree}').decode().strip():
            return []
        self.new = self.git('commit-tree', t, '-p', self.head, data=message.encode()).decode().strip()
        changed = [p.decode() for p in self.git('diff-tree', '-r', '-z', '--no-renames', '--name-only', self.head, self.new).split(b'\0')[:-1]]
        self.scan(changed)
        return changed

    def scan(self, changed):
        after = tree(self.dir, self.new)
        for p in changed:
            need(not BAD_NAME.search(p), '%s: refusing file name %s' % (self.name, p))
            if p in after:
                size = int(self.git('cat-file', '-s', after[p][1]))
                need(size <= MAX_BLOB, '%s: %s is too large (%d)' % (self.name, p, size))
        added = [x for x in self.git('diff-tree', '-r', '-p', '-a', '--no-renames', self.head, self.new).split(b'\n') if x[:1] == b'+']
        # Server-only list (0600, never committed) of the owner's own values: e-mail addresses,
        # name, device serial. Required, so a missing list stops the upload.
        words = (HERE/'private-literals.txt').read_bytes().split(b'\n')
        if (HERE/'ntfy.topic').exists():
            words += (HERE/'ntfy.topic').read_bytes().split(b'\n')
        words = [w.strip() for w in words if w.strip()]
        need(len(words) >= 4, 'private-literals.txt is incomplete')
        private = [BAD_TEXT, re.compile(b'|'.join(map(re.escape, words)), re.I)]
        meta = self.git('show', '-s', '--format=%an %ae %cn %ce %B', self.new).split(b'\n')
        for x in added + meta:  # never print the matching text
            need(not any(r.search(x) for r in private), '%s: possible private data in the staged change' % self.name)

    def guard(self, allowed):
        """Never overwrite work that somebody else pushed to a branch this tool regenerates."""
        need(self.head in allowed, '%s %s has an unknown head %s; review it and set "%s" in %s'
             % (self.name, self.branch, self.head, self.name, SYNC.name))


def stage_device(repo, snap, lock, known, label):
    rec = [r for r in lock if r['project'] == DEVICE_PATH]
    need(len(rec) == 1, 'device project missing from source-lock.json')
    base, patch = rec[0]['revision'], snap/'patches'/rec[0]['patch']
    repo.guard({base, known.get(DEVICE)})
    repo.fetch(base)
    repo.git('read-tree', base)
    repo.git('apply', '--cached', '--whitespace=nowarn', patch)
    return repo.commit('gta3xlwifi: sync device sources with %s\n\nLocked device revision %s plus the device patch of source snapshot %s.\n'
                       % (label, base[:12], snap.name))


def find_kernel(image):
    for d in sorted(ART.glob('kernel-*build-*'), reverse=True):
        if (d/'report.json').exists() and load(d/'report.json').get('Image_sha256') == image:
            need(load(d/'report.json')['passed'] is True, 'kernel build report did not pass: %s' % d.name)
            config = (d/'config-firmware.sha256').read_text().split('\n')[0].split(None, 1)[1]
            src = Path(config).parent.parent/'src'
            need(PORTS in src.parents and src.is_dir(), 'kernel source directory missing: %s' % src)
            return d, src
    raise RuntimeError('no kernel build matches Image %s' % image)


def stage_kernel(repo, build, src, known, label):
    repo.guard({known.get(KERNEL)})
    audit = load(build/'source-after.json')
    rev = run('git', '-C', src, 'rev-parse', 'HEAD').decode().strip()
    need(rev == audit['revision'], 'kernel source revision differs from the build audit')
    want = tree(src, rev)
    names = run('git', '-C', src, 'diff', '--name-only', '--no-renames', '-z', 'HEAD')
    names += run('git', '-C', src, 'ls-files', '--others', '--exclude-standard', '-z')
    for p in sorted({x.decode() for x in names.split(b'\0')[:-1]} - KERNEL_GENERATED):
        f = src/p
        if not f.exists():
            need(p not in audit['tracked_sha256'], 'kernel file disappeared after the build: %s' % p)
            want.pop(p, None)
            continue
        need(f.is_file() and not f.is_symlink(), 'unexpected kernel file type: %s' % p)
        data = f.read_bytes()
        need(audit['tracked_sha256'].get(p) == sha256(data), 'kernel file differs from the build audit: %s' % p)
        want[p] = ('100755' if os.access(f, os.X_OK) else '100644', repo.blob(data))
    have = tree(repo.dir, repo.head)
    for p in KERNEL_NOT_PUBLISHED | KERNEL_GENERATED:
        want.pop(p, None)
        if p in have:
            want[p] = have[p]
    delta = {p: want.get(p) for p in set(have) | set(want) if have.get(p) != want.get(p)}
    for p, v in delta.items():  # unchanged upstream files missing on GitHub come from the source commit
        if v and subprocess.run(['git', '-C', str(repo.dir), 'cat-file', '-e', v[1]], stderr=subprocess.DEVNULL).returncode:
            need(repo.blob(run('git', '-C', src, 'cat-file', 'blob', v[1])) == v[1], 'blob copy failed: %s' % p)
    repo.git('read-tree', repo.head)
    if delta:
        repo.index(delta)
    return repo.commit('gta3xlwifi: sync kernel sources with %s\n\nSource of the shipped Image (build %s).\n' % (label, build.name))


README = """# Sources of the current LineageOS 24.0 release (SM-T510)

Written automatically by `lineage-24.0/tools/spl-auto/source-sync24.py` after each published
release. Do not edit by hand; the Git history of this directory holds the earlier releases.

- `RELEASE.json`: release file, hashes and the matching kernel and device commits
- `port-manifest.xml`: `repo` manifest with every project pinned to the revision that was built
- `patches/`: the port's changes, one patch per project; `source-lock.json` maps each patch to
  its project, base revision and SHA-256
- `kernel.config`: exact configuration of the shipped kernel

The manifest pins the device repository to its base revision, and the device patch is included
here. The `lineage-24.0-arm64` device branch contains the same result with that patch applied.
Build the kernel from the commit in `RELEASE.json`, not from the base revision in the manifest.
Proprietary vendor files and the signing keys are not included.
"""


def stage_build(repo, snap, lock, info, config, label):
    files = {'README.md': README.encode(), 'kernel.config': config,
             'RELEASE.json': (json.dumps(info, indent=2)+'\n').encode(),
             'port-manifest.xml': (snap/'port-manifest.xml').read_bytes(),
             'source-lock.json': (snap/'source-lock.json').read_bytes()}
    for r in lock:
        files['patches/'+r['patch']] = (snap/'patches'/r['patch']).read_bytes()
    entries = {p: None for p in tree(repo.dir, repo.head) if p.startswith(DEST+'/')}
    entries.update({DEST+'/'+p: ('100644', repo.blob(d)) for p, d in files.items()})
    repo.git('read-tree', repo.head)
    repo.index(entries)
    changed = repo.commit('LineageOS 24.0: publish sources of %s\n' % label)
    need(all(p.startswith(DEST+'/') for p in changed), 'build repository change outside '+DEST)
    return changed


def public_hashes():
    # The API is used because raw.githubusercontent.com can serve an old index for minutes.
    index = json.loads(run('gh', 'api', '-H', 'Accept: application/vnd.github.raw',
                           'repos/%s/%s/contents/gta3xlwifi.json?ref=ota' % (OWNER, BUILD)))
    return {f['sha256']: f['url'] for day in index for f in day['files']}


def sync(base, state):
    rel = ART/base['release']
    ready = load(rel/'readiness-report.json')
    need(ready['release_signed'] is True and ready['technical_package_checks_passed'] is True, 'release is not a checked signed build')
    url = public_hashes().get(ready['ota_sha256'])
    if not url:
        if not PUSH:
            print('%s is not in the public Updater index; nothing to do' % base['release'])
        return False
    need(ready['base_checked_build'] == base['snapshot'], 'release was built from another snapshot')
    snap = PORTS/'lineage-24.0/snapshots'/base['snapshot']
    lock = load(snap/'source-lock.json')
    for r in lock:
        need(re.fullmatch(r'[A-Za-z0-9._-]+\.patch', r['patch']), 'unexpected patch name')
        need(sha256((snap/'patches'/r['patch']).read_bytes()) == r['sha256'], 'patch hash differs: '+r['patch'])
    inputs = load(ART/base['inputs']/'report.json')
    need(inputs['passed'] is True and inputs['source_snapshot'] == str(snap), 'inputs report belongs to another snapshot')
    image = inputs['after']['Image']
    kbuild, ksrc = find_kernel(image)
    config = (kbuild/'kernel.config').read_bytes()
    label = 'build %s (%s)' % (base['n'], ready['ota_filename'].split('-UNOFFICIAL')[0])
    print('%s %s: %s' % (time.strftime('%FT%TZ', time.gmtime()), 'sync' if PUSH else 'dry run', label), flush=True)
    WORK.mkdir(exist_ok=True)
    known = state.get('heads', {})
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        kernel, device, build = (Repo(n, tmp) for n in (KERNEL, DEVICE, BUILD))
        changed = {KERNEL: stage_kernel(kernel, kbuild, ksrc, known, label),
                   DEVICE: stage_device(device, snap, lock, known, label)}
        info = {'build': base['n'], 'ota_filename': ready['ota_filename'], 'ota_sha256': ready['ota_sha256'],
                'ota_url': url, 'security_patch': base['spl'], 'source_snapshot': snap.name,
                'kernel': {'repository': KERNEL, 'branch': BRANCH[KERNEL], 'commit': kernel.new, 'image_sha256': image},
                'device': {'repository': DEVICE, 'branch': BRANCH[DEVICE], 'commit': device.new}}
        changed[BUILD] = stage_build(build, snap, lock, info, config, label)
        for r in (kernel, device, build):
            print('  %s %s: %d files, %s -> %s' % (r.name, r.branch, len(changed[r.name]), r.head[:12], r.new[:12]), flush=True)
        if not PUSH:
            print('dry run; nothing pushed')
            return False
        for r in (kernel, device, build):
            if r.new != r.head:
                r.git('push', '-q', 'origin', '%s:refs/heads/%s' % (r.new, r.branch))
            got = r.git('ls-remote', 'origin', 'refs/heads/'+r.branch).decode().split()[0]
            need(got == r.new, '%s: GitHub head is %s, expected %s' % (r.name, got, r.new))
            state.setdefault('heads', {})[r.name] = r.new
            save(state)
    state.update(release=base['release'], build=base['n'], synced_utc=time.strftime('%FT%TZ', time.gmtime()), error='')
    save(state)
    print('SYNCED '+label, flush=True)
    return True


def notify(level, title, body):
    if (HERE/'notify.sh').exists():
        subprocess.run(['bash', str(HERE/'notify.sh'), level, title], input=body.encode(), env=ENV, timeout=60)


def main():
    lock = open(STATE/'source-sync24.lock', 'w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return 0
    base = load(STATE/'los24-base.json')
    state = load(SYNC) if SYNC.exists() else {}
    if base.get('published_release') != base['release'] or state.get('release') == base['release']:
        if not PUSH:
            print('nothing to sync: %s' % base['release'])
        return 0
    try:
        sync(base, state)
        return 0
    except Exception as e:
        error = '%s: %s' % (base['release'], e)
        print('FAILED '+error, flush=True)
        if PUSH and state.get('error') != error:  # one message per problem; the next run retries
            state['error'] = error
            save(state)
            try:
                notify('error', 'los24: source upload to GitHub failed', error)
            except Exception as n:
                print('notify failed: %s' % n, flush=True)
        return 1


sys.exit(main())
