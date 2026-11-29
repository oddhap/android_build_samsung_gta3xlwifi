#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Host checks for the IPv6 TCP one-receive-pass kernel candidate source tree.

Verifies the candidate change itself and the call-path facts the fix relies on, in the
actual candidate tree: tcp_v6_rcv() filters with the device set and clears skb->dev
afterwards; tcp_v6_do_rcv() filters again; IPv4 does not; the NEW_SYN_RECV path runs
before the device is cleared; sk_filter_trim_cap() is the only receive-policy caller."""
import argparse
import json
import re
from pathlib import Path


def body(text, signature):
    """Function text up to its closing brace in column 0 (kernel style). Brace counting is
    not used: #ifdef CONFIG_MPTCP blocks in tcp_ipv6.c are not brace-balanced."""
    i = text.index(signature)
    assert text.count(signature) == 1 or text[i - 1] in '\n ', signature
    j = text.index('\n}\n', i)
    return text[i:j + 3]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--source', required=True, type=Path)
    ap.add_argument('--reference', required=True, type=Path, help='baseline xt_qtaguid.c')
    ap.add_argument('--output', required=True, type=Path)
    a = ap.parse_args()
    s = a.source
    cand = (s / 'net/netfilter/xt_qtaguid.c').read_text()
    ref = a.reference.read_text()
    v6 = (s / 'net/ipv6/tcp_ipv6.c').read_text()
    v4 = (s / 'net/ipv4/tcp_ipv4.c').read_text()
    filt = (s / 'net/core/filter.c').read_text()
    cases = []

    def check(name, ok):
        cases.append({'case': name, 'passed': bool(ok)})

    guard = ('if (!skb->dev && sk->sk_protocol == IPPROTO_TCP &&\n'
             '        skb->protocol == htons(ETH_P_IPV6))\n        return 0;')
    rp = body(cand, 'int gta3xlwifi_receive_policy(struct sock *sk, struct sk_buff *skb)')
    rp_ref = body(ref, 'int gta3xlwifi_receive_policy(struct sock *sk, struct sk_buff *skb)')
    check('guard_once_in_tree', cand.count(guard) == 1)
    check('guard_in_receive_policy', guard in rp)
    check('guard_before_rcu_and_decision',
          rp.index(guard) < rp.index('rcu_read_lock();') < rp.index('gta3xlwifi_socket_table_policy_meta'))
    check('guard_before_accounting', rp.index(guard) < rp.index('gta3xlwifi_account_packet('))
    check('guard_after_fullsock_check', rp.index('sk_fullsock(sk)') < rp.index(guard))
    stripped = re.sub(r'\n    /\* tcp_v6_rcv\(\) runs this filter.*?\*/\n    ' + re.escape(guard), '', rp, flags=re.S)
    check('receive_policy_otherwise_identical', stripped == rp_ref)
    eg = 'int gta3xlwifi_egress_policy(struct sock *sk, struct sk_buff *skb)'
    check('egress_policy_unchanged', body(cand, eg) == body(ref, eg))
    check('only_receive_policy_changed', cand.replace(rp, '') == ref.replace(rp_ref, ''))
    rcv6 = body(v6, 'static int tcp_v6_rcv(struct sk_buff *skb)')
    do6 = body(v6, 'int tcp_v6_do_rcv(struct sock *sk, struct sk_buff *skb)')
    i_filter = rcv6.index('if (tcp_filter(sk, skb))')
    i_null = rcv6.index('skb->dev = NULL;')
    check('v6_rcv_filters_before_clearing_dev', i_filter < i_null)
    check('v6_rcv_hands_to_do_rcv_after_clearing',
          all(m.start() > i_null for m in re.finditer(r'tcp_v6_do_rcv\(sk, skb\)', rcv6)))
    check('v6_new_syn_recv_before_clearing', rcv6.index('TCP_NEW_SYN_RECV') < i_filter < i_null)
    check('v6_do_rcv_filters_again', 'if (tcp_filter(sk, skb))' in do6)
    check('v6_do_rcv_ipv4_mapped_leaves_first',
          do6.index('return tcp_v4_do_rcv(sk, skb);') < do6.index('if (tcp_filter(sk, skb))'))
    rcv4 = body(v4, 'int tcp_v4_rcv(struct sk_buff *skb)')
    do4 = body(v4, 'int tcp_v4_do_rcv(struct sock *sk, struct sk_buff *skb)')
    check('v4_rcv_filters_before_clearing_dev', rcv4.index('if (tcp_filter(sk, skb))') < rcv4.index('skb->dev = NULL;'))
    check('v4_do_rcv_does_not_refilter', 'tcp_filter' not in do4 and 'sk_filter' not in do4)
    callers = [p for p in (s / 'net').rglob('*.c') if 'gta3xlwifi_receive_policy(' in p.read_text(errors='ignore')
               and p.name != 'xt_qtaguid.c']
    check('single_receive_policy_caller', [str(p.relative_to(s)) for p in callers] == ['net/core/filter.c'])
    trim = body(filt, 'int sk_filter_trim_cap(struct sock *sk, struct sk_buff *skb, unsigned int cap)')
    check('caller_is_sk_filter_trim_cap', 'gta3xlwifi_receive_policy(sk, skb)' in trim)
    # IPPROTO_TCP and ETH_P_IPV6 come through net/tcp.h and net/sock.h (netdevice.h ->
    # uapi if_ether.h); the actual kernel compile in the build script is the real check.
    check('headers_available', '#include <net/tcp.h>' in cand and '#include <net/sock.h>' in cand)
    report = {'passed': all(c['passed'] for c in cases), 'passed_cases': sum(c['passed'] for c in cases),
              'cases': cases, 'source': str(s), 'hardware_tested': False}
    a.output.mkdir(parents=True)
    (a.output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    for c in cases:
        print(('PASS ' if c['passed'] else 'FAIL ') + c['case'])
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
