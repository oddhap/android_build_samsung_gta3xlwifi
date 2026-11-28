#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Bind the snapshot57 Widevine DRM policy change to the actual target files.

Usage: check-runtime57-drm-target24.py TOP ARCHIVE GEOMETRY EDITS OUTPUT

Physical build-56 check: the Widevine HAL (android.hardware.drm@1.3-service.widevine,
hal_drm_default) was denied { read write } on /dev/ion, so wv_drm could not create an ION
client and Widevine provisioning failed. Owner approved (2026-11-28) restoring the
Android 11 platform rule `allow hal_drm ion_device:chr_file rw_file_perms;`, scoped to
hal_drm_server in gta3xlwifi_ion.te. Checks:
- gta3xlwifi_ion.te equals the staged after-hash and differs from the original only by
  the reviewed hal_drm_server block;
- the packaged system_ext CIL carries the hal_drm_server ion_device rule and no other new
  ion_device write grant;
- the strict drm57 policy (all assertions retained, only su permissive), its compiled-policy
  queries (hal_drm_default ion open/read/write/ioctl/map; generic device and the legacy
  /data/mediadrm still denied; apps still read-only) and the packaged vendor cache bind;
- the Widevine HAL and its libraries are in the packaged vendor image unchanged.
Packaging only: Widevine provisioning on the device is the physical test."""
import hashlib, json, re, sys, zipfile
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
ion = top/'device/samsung/gta3xlwifi/sepolicy/private/gta3xlwifi_ion.te'
assert set(e) == {str(ion)} and sha(ion) == e[str(ion)]['after_sha256']
original = (A/'runtime57-policy-selection-20261128-01/originals/gta3xlwifi_ion.te').read_text()
assert hashlib.sha256(original.encode()).hexdigest() == e[str(ion)]['before_sha256']
current = ion.read_text()
rule = 'allow hal_drm_server ion_device:chr_file rw_file_perms;\n'
assert current.count(rule) == 1 and current.replace(current[current.index('\n# Physical build-56 check'):current.index(rule)+len(rule)], '') == original
S = A/'drm57-policy-strict-20261128-01'
strict = json.loads((S/'strict/report.json').read_text())
assert strict['passed_strict'] and not strict['explicit_input_overrides']
policy_sha = strict['results'][0]['compiled_policy_sha256']; assert sha(S/'strict/strict.policy') == policy_sha
asr = json.loads((S/'assertions.json').read_text())
assert asr['passed'] and not asr['removed'] and not asr['added'] and asr['permissive_domains'] == ['su']
acc = json.loads((A/'drm57-built-access-20261128-01/report.json').read_text())
assert acc['passed'] and acc['policy_sha256'] == policy_sha and acc['permissive_domains'] == ['su']
got = {(q['source'], q['target'], q['class'], q['permission']): q['allowed'] for q in acc['queries']}
d, ion_t = 'u:r:hal_drm_default:s0', 'u:object_r:ion_device:s0'
for p in ('open', 'read', 'write', 'ioctl', 'map', 'getattr'):
    assert got[(d, ion_t, 'chr_file', p)], p
assert not got[(d, 'u:object_r:device:s0', 'chr_file', 'read')]
assert not got[(d, 'u:object_r:media_data_file:s0', 'dir', 'search')]
for x in ('untrusted_app', 'priv_app', 'gmscore_app', 'updater_app'):
    assert got[(f'u:r:{x}:s0', ion_t, 'chr_file', 'read')] and not got[(f'u:r:{x}:s0', ion_t, 'chr_file', 'write')], x
assert not got[('u:r:isolated_app:s0', ion_t, 'chr_file', 'write')]
vendor = json.loads((A/'drm57-vendor-20261128-01/report.json').read_text())
assert vendor['passed'] and vendor['strict_policy_sha256'] == policy_sha
with zipfile.ZipFile(archive) as z:
    cil = z.read('SYSTEM/system_ext/etc/selinux/system_ext_sepolicy.cil').decode()
    rows = [l for l in cil.splitlines() if re.match(r'\(allow \S+ ion_device \(chr_file \(.*\bwrite\b', l)]
    assert len(rows) == 1 and rows[0].startswith('(allow hal_drm_server ion_device (chr_file ('), rows
    assert hashlib.sha256(cil.encode()).hexdigest() in {x['sha256'] for x in strict['inputs']}
tree = json.loads((A/'drm57-vendor-20261128-01/after/report.json').read_text())['entries']
base = json.loads((A/'su56-vendor-20261128-01/after/report.json').read_text())['entries']
wv = [k for k in tree if 'widevine' in k or k.endswith(('/libwvhidl.so', '/liboemcrypto.so'))]
assert any(k.endswith('android.hardware.drm@1.3-service.widevine') for k in wv), wv
for k in wv:
    assert tree[k] == base[k], k
output.write_text(json.dumps(dict(passed=True, scope=__doc__, archive_sha256=g['archive_sha256'],
    ion_te_sha256=sha(ion), packaged_rule=rows[0], hal_drm_ion_rw=True, strict_policy_sha256=policy_sha,
    assertion_records=asr['candidate_assertions_and_constraints'], widevine_vendor_files_unchanged=sorted(wv),
    owner_approval='2026-11-28 kan du fikse widevine', physical_widevine_tested=False, flash_ready=False), indent=2)+'\n')
print('PASS packaged Widevine policy: hal_drm_server ION rw only, assertions retained, vendor HAL unchanged')
