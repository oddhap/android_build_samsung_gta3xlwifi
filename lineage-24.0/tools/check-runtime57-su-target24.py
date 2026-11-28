#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Runtime57 variant (only change): proofs of the snapshot57 policy/vendor (drm57); su.te is still the
exact upstream file and su the only permissive domain.

Bind the snapshot56 Rooted-debugging policy change to the actual target files.

Usage: check-runtime56-su-target24.py TOP ARCHIVE GEOMETRY EDITS OUTPUT

Owner approved 2026-11-28 ("Permissive su (A)"): system/sepolicy/private/su.te is
restored to the exact upstream text (`permissive su;` inside userdebug_or_eng), so
adbd restarted as root (adbd --root_seclabel=u:r:su:s0, Developer options > Rooted
debugging) keeps USB/adbd_auth access. Checks:
- su.te equals the staged after-hash and the upstream file at the locked revision;
- the packaged plat_sepolicy.cil has exactly one typepermissive statement, (typepermissive su);
- the strict su56 policy, its assertion report (all records retained, only su permissive)
  and the compiled-policy queries (adbd -> su dyntransition; shell -> su only through the
  unchanged upstream su_exec auto-transition; no app/system_server transition into su)
  passed, and the packaged vendor policy cache is that policy;
- no su binary is packaged (su is reachable only through adbd root), ro.adb.secure=1,
  the adbd APEX init script still passes --root_seclabel=u:r:su:s0 and adb_root is packaged;
- the build is still userdebug. Packaging only: the physical adb root test is separate."""
import hashlib, json, re, subprocess, sys, zipfile
from pathlib import Path
top, archive, geometry, edits, output = map(Path, sys.argv[1:6])
assert not output.exists()
A = Path('/srv/android/artifacts/lineage-24.0-arm64')
def sha(f):
    h = hashlib.sha256()
    with f.open('rb') as s:
        for b in iter(lambda: s.read(1048576), b''): h.update(b)
    return h.hexdigest()
g = json.loads(geometry.read_text()); assert g['artifact_checks_passed'] and sha(archive) == g['archive_sha256']
e = json.loads(edits.read_text())
su = top/'system/sepolicy/private/su.te'
assert set(e) == {str(su)} and sha(su) == e[str(su)]['after_sha256']
upstream = subprocess.check_output(['git', '-C', str(top/'system/sepolicy'), 'show', 'HEAD:private/su.te'])
assert su.read_bytes() == upstream and b'\n  permissive su;\n' in upstream
S = A/'drm57-policy-strict-20261128-01'
strict = json.loads((S/'strict/report.json').read_text())
assert strict['passed_strict'] and not strict['explicit_input_overrides']
policy_sha = strict['results'][0]['compiled_policy_sha256']; assert sha(S/'strict/strict.policy') == policy_sha
asr = json.loads((S/'assertions.json').read_text())
assert asr['passed'] and not asr['removed'] and not asr['added'] and asr['permissive_domains'] == ['su']
acc = json.loads((A/'drm57-built-access-20261128-01/report.json').read_text())
assert acc['passed'] and acc['permissive_domains'] == ['su'] and acc['policy_sha256'] == policy_sha
want = {('u:r:adbd:s0', 'u:r:su:s0', 'dyntransition'): True, ('u:r:adbd:s0', 'u:r:su:s0', 'transition'): False,
        # upstream domain_auto_trans(shell, su_exec, su): needs an su_exec file, none is packaged
        ('u:r:shell:s0', 'u:r:su:s0', 'transition'): True, ('u:r:shell:s0', 'u:r:su:s0', 'dyntransition'): False,
        ('u:r:untrusted_app:s0', 'u:r:su:s0', 'transition'): False, ('u:r:system_server:s0', 'u:r:su:s0', 'transition'): False}
got = {(q['source'], q['target'], q['permission']): q['allowed'] for q in acc['queries'] if q['class'] == 'process'}
for k, v in want.items():
    assert got[k] == v, (k, got.get(k))
vendor = json.loads((A/'drm57-vendor-20261128-01/report.json').read_text())
assert vendor['passed'] and vendor['strict_policy_sha256'] == policy_sha
with zipfile.ZipFile(archive) as z:
    names = set(z.namelist())
    cil = z.read('SYSTEM/etc/selinux/plat_sepolicy.cil').decode()
    perm = re.findall(r'\(typepermissive [^)]*\)', cil)
    assert perm == ['(typepermissive su)'], perm
    assert hashlib.sha256(cil.encode()).hexdigest() in {x['sha256'] for x in strict['inputs']}
    for n in ['SYSTEM/bin/su', 'SYSTEM/xbin/su', 'SYSTEM/system_ext/bin/su', 'SYSTEM/product/bin/su', 'VENDOR/bin/su']:
        assert n not in names, n
    assert 'SYSTEM/system_ext/bin/adb_root' in names
    props = z.read('SYSTEM/build.prop').decode().splitlines() + z.read('SYSTEM/system_ext/etc/build.prop').decode().splitlines()
    assert 'ro.adb.secure=1' in props and 'ro.build.type=userdebug' in props
rc = (top/'packages/modules/adb/apex/adbd.rc').read_text()
assert '--root_seclabel=u:r:su:s0' in rc.splitlines()[0]
output.write_text(json.dumps(dict(passed=True, scope=__doc__, archive_sha256=g['archive_sha256'],
    su_te_sha256=sha(su), su_te_equals_upstream=True, packaged_typepermissive=perm,
    strict_policy_sha256=policy_sha, assertion_records=asr['candidate_assertions_and_constraints'],
    su_binary_packaged=False, owner_approval='2026-11-28 Permissive su (A)',
    physical_adb_root_tested=False, flash_ready=False), indent=2)+'\n')
print('PASS packaged policy: only su permissive (upstream), no su binary, adbd root path bound')
