#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""spl-auto retention (owner approval 2026-12-05): keep disk use of the unattended builds bounded.

The newest KEEP (default 2) automatic builds of each port stay complete. In older AUTOMATIC
builds only large regenerable binaries are deleted (target-files, test/release OTA zips, images,
extracted trees, copies of published assets); reports, logs, hashes, patches and manifests stay.
Never touched: builds made before the automation (LOS24 build < 61, any directory not named like
an automatic job), keys, prebuilts, rollback inputs, source trees, and the release directory of a
pre-automation release that an automatic job moved aside (LOS21 release-before).

  spl-prune.py [--dry-run] [--keep N]      log: $STATE/prune.jsonl"""
import argparse, json, os, re, sys, time
from pathlib import Path

ART = Path(os.environ.get('SPL_ARTIFACTS', '/srv/android/artifacts'))
A24 = ART/'lineage-24.0-arm64'
STATE = Path(os.environ.get('SPL_AUTO_DIR', '/srv/android/automation/spl'))/'state'
FIRST_AUTO_N = 61                     # build 60 is the last manual LOS24 build (seed of los24-base.json)
MIN_BYTES = 1 << 20                   # only files >= 1 MiB are candidates
KEEP_EXT = ('.json', '.txt', '.md', '.log', '.xml', '.patch', '.sha256', '.exit', '.html', '.pem', '.py', '.sh')
KEEP_NAMES = {'SHA256SUMS', 'SIGNED-SHA256SUMS', 'provenance.txt'}


def candidates(root, skip=()):
    for dirpath, dirnames, filenames in os.walk(root):
        d = Path(dirpath)
        dirnames[:] = [x for x in dirnames if (d/x) not in skip and not (d/x).is_symlink()]
        for f in filenames:
            p = d/f
            if p.is_symlink() or f in KEEP_NAMES or f.endswith(KEEP_EXT):
                continue
            try:
                st = p.stat()
            except FileNotFoundError:
                continue
            if st.st_size >= MIN_BYTES:
                yield p, st.st_size


def los24_jobs():
    jobs = {}
    rx = re.compile(r'^runtime(\d+)-[a-z-]+-(\d{8})-01$')
    for d in A24.iterdir():
        m = rx.match(d.name)
        if d.is_dir() and m and int(m.group(1)) >= FIRST_AUTO_N:
            jobs.setdefault(int(m.group(1)), []).append(d)
    for d in A24.glob('release-????????-??'):
        r = d/'readiness-report.json'
        if r.is_file():
            snap = json.loads(r.read_text()).get('base_checked_build', '')
            m = re.match(r'^port-\d{8}-(\d+)$', snap)
            if m and int(m.group(1)) >= FIRST_AUTO_N:
                jobs.setdefault(int(m.group(1)), []).append(d)
    return [(str(n), jobs[n]) for n in sorted(jobs)]


def los21_jobs():
    dirs = sorted(d for d in ART.glob('lineage21-spl-????????') if d.is_dir())
    auto_roms = {p.name.replace('.zip', '-privatekeys.zip') for d in dirs for p in (d/'public-assets').glob('lineage-21.0-*.zip')}
    out = []
    for d in dirs:
        skip = set()
        rb = d/'release-before'
        if rb.is_dir() and not any(p.name in auto_roms for p in rb.glob('lineage-21.0-*-privatekeys.zip')):
            skip.add(rb)            # pre-automation release moved aside: preserve completely
        out.append((d.name, [d], skip))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--keep', type=int, default=2)
    a = ap.parse_args()
    assert a.keep >= 2, 'keep at least the current and the previous automatic build'
    plan = []
    j24 = los24_jobs()
    for name, dirs in j24[:-a.keep] if len(j24) > a.keep else []:
        for d in dirs:
            plan += [('los24', name, p, s) for p, s in candidates(d)]
    j21 = los21_jobs()
    for name, dirs, skip in j21[:-a.keep] if len(j21) > a.keep else []:
        for d in dirs:
            plan += [('los21', name, p, s) for p, s in candidates(d, skip)]
    total = sum(s for *_, s in plan)
    print('automatic builds: los24 %s, los21 %s; keep newest %d' % ([n for n, _ in j24], [n for n, *_ in j21], a.keep))
    print('%s %d files, %.1f GiB' % ('would delete' if a.dry_run else 'deleting', len(plan), total / 2**30))
    STATE.mkdir(parents=True, exist_ok=True)
    with open(STATE/'prune.jsonl', 'a') as log:
        for os_, job, p, s in plan:
            if not a.dry_run:
                p.unlink()
            log.write(json.dumps({'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'dry_run': a.dry_run,
                                  'port': os_, 'job': job, 'path': str(p), 'bytes': s}) + '\n')
    if not a.dry_run:
        for _, dirs in j24[:-a.keep] if len(j24) > a.keep else []:
            for d in dirs:
                for dirpath, _, _ in sorted(os.walk(d), key=lambda x: -len(x[0])):
                    if dirpath != str(d) and not os.listdir(dirpath):
                        os.rmdir(dirpath)
        for _, dirs, skip in j21[:-a.keep] if len(j21) > a.keep else []:
            for d in dirs:
                for dirpath, _, _ in sorted(os.walk(d), key=lambda x: -len(x[0])):
                    if dirpath != str(d) and not os.listdir(dirpath) and not any(Path(dirpath).is_relative_to(s) for s in skip):
                        os.rmdir(dirpath)


if __name__ == '__main__':
    main()
