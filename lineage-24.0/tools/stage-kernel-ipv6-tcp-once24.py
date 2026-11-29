#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stage the "one receive pass per IPv6 TCP segment" fix for the isolated kernel candidate.

Issue 5 (follow-up): every received IPv6 TCP segment was accounted twice, once on its
real interface and once on ifindex 0. In this 4.4 tree tcp_v6_rcv() runs tcp_filter()
(sk_filter_trim_cap -> gta3xlwifi_receive_policy) while skb->dev is the receiving
device, then sets skb->dev = NULL and hands the segment to tcp_v6_do_rcv(), which runs
tcp_filter() again (directly, from the prequeue or from the socket backlog). IPv4
tcp_v4_do_rcv() and UDP do not re-filter. Android 17's cgroup ingress program and
modern kernels evaluate an IPv6 TCP segment once, in tcp_v6_rcv().

Fix (net/netfilter/xt_qtaguid.c only): gta3xlwifi_receive_policy() ignores the
device-less repeat of an IPv6 TCP segment, so the first pass alone decides and accounts
it. A first pass always has skb->dev set (tcp_v6_rcv() clears it only after its own
tcp_filter()); the NEW_SYN_RECV child backlog path never clears it and is still
evaluated once. tcp_ipv6.c, egress, UDP, IPv4 and every policy rule are unchanged. No
Kconfig/.config change. Writes reference, candidate, patch and baseline.json into a new
staging directory; never touches the baseline tree.
"""
import difflib
import hashlib
import json
import sys
from pathlib import Path

NAME = 'net/netfilter/xt_qtaguid.c'

OLD = '''    /* Same full-inet-socket applicability as the modern cgroup wrapper. */
    if (!sk || !skb || !sk_fullsock(sk) ||
        (sk->sk_family != AF_INET && sk->sk_family != AF_INET6))
        return 0;
    /* synchronize_net() is synchronize_rcu() in this exact4.4 tree. Keep the
'''
NEW = '''    /* Same full-inet-socket applicability as the modern cgroup wrapper. */
    if (!sk || !skb || !sk_fullsock(sk) ||
        (sk->sk_family != AF_INET && sk->sk_family != AF_INET6))
        return 0;
    /* tcp_v6_rcv() runs this filter while skb->dev is the receiving device, then
     * clears skb->dev and tcp_v6_do_rcv() runs it again for the same segment. A17's
     * cgroup ingress program evaluates an IPv6 TCP segment once; the first pass has
     * already decided and accounted it on its real interface. Ignore the
     * device-less repeat so it is neither re-decided nor accounted on ifindex 0.
     */
    if (!skb->dev && sk->sk_protocol == IPPROTO_TCP &&
        skb->protocol == htons(ETH_P_IPV6))
        return 0;
    /* synchronize_net() is synchronize_rcu() in this exact4.4 tree. Keep the
'''


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    if len(sys.argv) != 3:
        print('usage: stage-kernel-ipv6-tcp-once24.py BASELINE_SRC NEW_STAGING_DIR', file=sys.stderr)
        return 2
    baseline, staging = map(Path, sys.argv[1:])
    if staging.exists():
        raise SystemExit(f'staging exists: {staging}')
    original = (baseline / NAME).read_text()
    head = original[original.index('int gta3xlwifi_receive_policy(struct sock *sk, struct sk_buff *skb)'):]
    assert head.count(OLD) >= 1 and original.count(OLD) == 1, 'anchor not unique'
    assert head.index(OLD) < head.index('rcu_read_lock();'), 'anchor is not the receive-policy entry'
    candidate = original.replace(OLD, NEW)
    assert candidate.count('skb->protocol == htons(ETH_P_IPV6)') == original.count('skb->protocol == htons(ETH_P_IPV6)') + 1
    target = staging / NAME
    target.parent.mkdir(parents=True)
    (staging / (NAME + '.reference')).write_text(original)
    target.write_text(candidate)
    patch = ''.join(difflib.unified_diff(original.splitlines(True), candidate.splitlines(True),
                                         'a/' + NAME, 'b/' + NAME))
    (staging / 'ipv6-tcp-once.patch').write_text(patch)
    (staging / 'baseline.json').write_text(json.dumps({
        'baseline_kernel': str(baseline),
        'original_sha256': {NAME: sha(original.encode())},
        'candidate_sha256': {NAME: sha(candidate.encode())},
        'patch_sha256': sha(patch.encode()),
        'kconfig_changed': False,
    }, indent=2) + '\n')
    print(patch)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
