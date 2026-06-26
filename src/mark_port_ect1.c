// SPDX-License-Identifier: GPL-2.0
//
// mark_port_ect1.c — tc-bpf egress program that sets the IPv4 ECN field to
// ECT(1) on TCP packets destined for a target port, steering one specific flow
// into the DualPI2 L-queue while leaving other traffic in the classic C-queue.
// Used to measure the flow-completion-time benefit of L4S steering for a short
// flow. Only IPv4 packets without options (IHL=5) are handled; the IPv4 header
// checksum is updated incrementally.

#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ECN_MASK    0x03
#define ECN_ECT1    0x01
#define TARGET_PORT 5202
#define IPV4_NOOPT  0x45   /* version 4, IHL 5 (20-byte header) */

#define VIHL_OFF  (ETH_HLEN)
#define PROTO_OFF (ETH_HLEN + __builtin_offsetof(struct iphdr, protocol))
#define TOS_OFF   (ETH_HLEN + __builtin_offsetof(struct iphdr, tos))
#define CSUM_OFF  (ETH_HLEN + __builtin_offsetof(struct iphdr, check))
#define DPORT_OFF (ETH_HLEN + 20 + __builtin_offsetof(struct tcphdr, dest))

SEC("tc")
int mark_port_ect1(struct __sk_buff *skb)
{
    if (skb->protocol != bpf_htons(ETH_P_IP))
        return TC_ACT_OK;

    __u8 vihl;
    if (bpf_skb_load_bytes(skb, VIHL_OFF, &vihl, sizeof(vihl)) < 0)
        return TC_ACT_OK;
    if (vihl != IPV4_NOOPT)
        return TC_ACT_OK;

    __u8 proto;
    if (bpf_skb_load_bytes(skb, PROTO_OFF, &proto, sizeof(proto)) < 0)
        return TC_ACT_OK;
    if (proto != IPPROTO_TCP)
        return TC_ACT_OK;

    __be16 dport;
    if (bpf_skb_load_bytes(skb, DPORT_OFF, &dport, sizeof(dport)) < 0)
        return TC_ACT_OK;
    if (dport != bpf_htons(TARGET_PORT))
        return TC_ACT_OK;

    __u8 old4[4];
    if (bpf_skb_load_bytes(skb, ETH_HLEN, old4, sizeof(old4)) < 0)
        return TC_ACT_OK;
    __u8 new_tos = (old4[1] & ~ECN_MASK) | ECN_ECT1;
    if (new_tos == old4[1])
        return TC_ACT_OK;

    __u8 new4[4];
    __builtin_memcpy(new4, old4, sizeof(new4));
    new4[1] = new_tos;

    __s64 diff = bpf_csum_diff((__be32 *)old4, sizeof(old4),
                               (__be32 *)new4, sizeof(new4), 0);
    bpf_l3_csum_replace(skb, CSUM_OFF, 0, diff, 0);
    bpf_skb_store_bytes(skb, TOS_OFF, &new_tos, sizeof(new_tos), 0);

    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
