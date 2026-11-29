#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Bind the snapshot58 IPv6-TCP-once kernel to the actual target files.

Usage: check-runtime58-kernel-target24.py TOP ARCHIVE GEOMETRY EDITS OUTPUT

Issue 5 follow-up: tcp_v6_rcv() and tcp_v6_do_rcv() both ran the socket filter, so each
received IPv6 TCP segment was decided and accounted twice (second time on ifindex 0).
The candidate kernel ignores the device-less repeat in gta3xlwifi_receive_policy()
(net/netfilter/xt_qtaguid.c only). Checks: the kernel build report (all host cases,
identical .config, overlay lock = xt_qtaguid.c, full audits) and its staging patch; the
packaged boot.img kernel payload is exactly that Image and differs from build 57's only
there; releasetools.py equals the staged edit and its kernel guard carries the new digest
and not the old one; the device prebuilt Image is the candidate. Packaging only: the
on-device statistics behaviour is the physical test."""
import hashlib, json, struct, sys, zipfile
from pathlib import Path
top, archive, geometry, edits, output = map(Path, sys.argv[1:6])
assert not output.exists()
A = Path('/srv/android/artifacts/lineage-24.0-arm64')
R = Path('/srv/android/ports/lineage-24.0-arm64')
def sha(f):
    h = hashlib.sha256()
    with f.open('rb') as s:
        for b in iter(lambda: s.read(1048576), b''): h.update(b)
    return h.hexdigest()
g = json.loads(geometry.read_text()); assert g['artifact_checks_passed'] and sha(archive) == g['archive_sha256']
K = A/'kernel-ipv6-tcp-once-build-20261128-01'
k = json.loads((K/'report.json').read_text())
assert k['passed'] and k['host_ipv6_tcp_once_cases'] == 18 and k['kernel_config_identical_to_active']
assert k['complete_source_protected_baseline_Android_audits'] and k['actual_Image_all_modules_and_Gator_built']
assert k['only_changed_kernel_files'] == ['net/netfilter/xt_qtaguid.c'] and sha(K/'Image') == k['Image_sha256']
host = json.loads((K/'host/report.json').read_text()); assert host['passed'] and host['passed_cases'] == 18
lock = json.loads((K/'overlay-lock.json').read_text())
stage = json.loads((R/'kernel-ipv6-tcp-once24-20261128-01/baseline.json').read_text())
assert lock['baseline'] == stage and sorted(stage['original_sha256']) == ['net/netfilter/xt_qtaguid.c']
assert sha(R/'kernel-ipv6-tcp-once24-20261128-01/ipv6-tcp-once.patch') == stage['patch_sha256']
src = R/'kernel-ipv6-tcp-once-20261128-01/src/net/netfilter/xt_qtaguid.c'
assert sha(src) == stage['candidate_sha256']['net/netfilter/xt_qtaguid.c']
prev = json.loads((A/'kernel-sdfat-exfat-build-20261123-01/report.json').read_text())
assert k['previous_Image_sha256'] == prev['Image_sha256'] != k['Image_sha256']
dev = top/'device/samsung/gta3xlwifi'
assert sha(dev/'prebuilt/Image') == k['Image_sha256']
e = json.loads(edits.read_text()); f = dev/'releasetools.py'
assert set(e) == {str(f)} and sha(f) == e[str(f)]['after_sha256']
rt = f.read_text(); assert rt.count(k['Image_sha256']) == 1 and k['previous_Image_sha256'] not in rt
with zipfile.ZipFile(archive) as z, zipfile.ZipFile(A/'runtime57-ota-build-20261128-01/target-files.zip') as old:
    assert z.read('META/releasetools.py') == f.read_bytes()
    boot, prevboot = z.read('IMAGES/boot.img'), old.read('IMAGES/boot.img')
    kb, pkb = struct.unpack_from('<I', boot, 8)[0], struct.unpack_from('<I', prevboot, 8)[0]
    assert hashlib.sha256(boot[2048:2048+kb]).hexdigest() == k['Image_sha256']
    assert hashlib.sha256(prevboot[2048:2048+pkb]).hexdigest() == k['previous_Image_sha256']
    # Header beyond kernel size/id and the ramdisk/dtb payload after the kernel are unchanged.
    assert boot[:8] == prevboot[:8] and boot[12:576] == prevboot[12:576] and boot[608:2048] == prevboot[608:2048]
    page = struct.unpack_from('<I', boot, 36)[0]
    assert page == struct.unpack_from('<I', prevboot, 36)[0] == 2048
    tail = lambda b, n: b[page + ((n + page - 1)//page)*page:]
    assert tail(boot, kb) == tail(prevboot, pkb), 'boot payload after the kernel changed'
    assert z.read('IMAGES/vendor.img') == old.read('IMAGES/vendor.img')
output.write_text(json.dumps(dict(passed=True, scope=__doc__, archive_sha256=g['archive_sha256'],
    kernel_sha256=k['Image_sha256'], previous_kernel_sha256=k['previous_Image_sha256'],
    kernel_build_report_sha256=sha(K/'report.json'), patch_sha256=stage['patch_sha256'],
    boot_kernel_is_candidate=True, boot_rest_unchanged=True, vendor_unchanged=True,
    releasetools_guard_moved=True, physical_stats_tested=False, flash_ready=False), indent=2)+'\n')
print('PASS packaged IPv6-TCP-once kernel: boot payload, guard digest, build report and overlay bound')
