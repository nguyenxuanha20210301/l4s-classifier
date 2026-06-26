// SPDX-License-Identifier: GPL-2.0
//
// classify_mark.c — in-kernel traffic classifier and L4S marker. For each IPv4
// TCP flow it accumulates first-N-packet features in a per-flow hash map; once N
// packets are seen it walks an integer decision tree (loaded into an array map by
// userspace) over those features and records a per-flow decision. Flows
// classified as latency-sensitive are marked ECT(1) so a downstream DualPI2 AQM
// serves them from the low-latency L-queue. Only IPv4 packets without options
// (IHL=5) carrying TCP are processed; the IPv4 checksum is updated on marking.

#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define IPV4_NOOPT 0x45
#define N_PKTS     8
#define N_FEAT     4
#define MAX_WALK   8
#define ECN_MASK   0x03
#define ECN_ECT1   0x01

#define VIHL_OFF  (ETH_HLEN)
#define PROTO_OFF (ETH_HLEN + __builtin_offsetof(struct iphdr, protocol))
#define TOS_OFF   (ETH_HLEN + __builtin_offsetof(struct iphdr, tos))
#define CSUM_OFF  (ETH_HLEN + __builtin_offsetof(struct iphdr, check))
#define SADDR_OFF (ETH_HLEN + __builtin_offsetof(struct iphdr, saddr))
#define DADDR_OFF (ETH_HLEN + __builtin_offsetof(struct iphdr, daddr))
#define SPORT_OFF (ETH_HLEN + 20 + __builtin_offsetof(struct tcphdr, source))
#define DPORT_OFF (ETH_HLEN + 20 + __builtin_offsetof(struct tcphdr, dest))

struct flow_key {
    __be32 saddr, daddr;
    __be16 sport, dport;
};

struct flow_stat {
    __u32 count;
    __u32 total_bytes;
    __u32 min_size;
    __u32 max_size;
    __u64 last_ns;
    __u64 sum_iat_ns;
    __s32 decision;     /* -1 undecided, else class */
};

struct tree_node {
    __s64 threshold;
    __s32 feature;      /* -1 = leaf */
    __s32 value;        /* leaf class */
    __u32 left;
    __u32 right;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct flow_key);
    __type(value, struct flow_stat);
} flows SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, struct tree_node);
} tree SEC(".maps");

static __always_inline void mark_ect1(struct __sk_buff *skb)
{
    __u8 old4[4];
    if (bpf_skb_load_bytes(skb, ETH_HLEN, old4, sizeof(old4)) < 0)
        return;
    __u8 new_tos = (old4[1] & ~ECN_MASK) | ECN_ECT1;
    if (new_tos == old4[1])
        return;
    __u8 new4[4];
    __builtin_memcpy(new4, old4, sizeof(new4));
    new4[1] = new_tos;
    __s64 diff = bpf_csum_diff((__be32 *)old4, sizeof(old4),
                               (__be32 *)new4, sizeof(new4), 0);
    bpf_l3_csum_replace(skb, CSUM_OFF, 0, diff, 0);
    bpf_skb_store_bytes(skb, TOS_OFF, &new_tos, sizeof(new_tos), 0);
}

static __always_inline __s32 classify(__s64 *feat)
{
    __u32 idx = 0;
    __s32 decision = 0;
#pragma unroll
    for (int d = 0; d < MAX_WALK; d++) {
        struct tree_node *node = bpf_map_lookup_elem(&tree, &idx);
        if (!node)
            break;
        if (node->feature < 0) {
            decision = node->value;
            break;
        }
        __u32 fi = node->feature;
        if (fi >= N_FEAT)
            break;
        idx = (feat[fi & (N_FEAT - 1)] <= node->threshold) ? node->left : node->right;
    }
    return decision;
}

SEC("tc")
int classify_mark(struct __sk_buff *skb)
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

    struct flow_key k = {};
    bpf_skb_load_bytes(skb, SADDR_OFF, &k.saddr, sizeof(k.saddr));
    bpf_skb_load_bytes(skb, DADDR_OFF, &k.daddr, sizeof(k.daddr));
    bpf_skb_load_bytes(skb, SPORT_OFF, &k.sport, sizeof(k.sport));
    bpf_skb_load_bytes(skb, DPORT_OFF, &k.dport, sizeof(k.dport));

    __u32 len = skb->len;
    __u64 now = bpf_ktime_get_ns();

    struct flow_stat *st = bpf_map_lookup_elem(&flows, &k);
    if (!st) {
        struct flow_stat init = {};
        init.count = 1;
        init.total_bytes = len;
        init.min_size = len;
        init.max_size = len;
        init.last_ns = now;
        init.decision = -1;
        bpf_map_update_elem(&flows, &k, &init, BPF_ANY);
        return TC_ACT_OK;
    }

    if (st->decision >= 0) {
        if (st->decision == 1)
            mark_ect1(skb);
        return TC_ACT_OK;
    }

    st->sum_iat_ns += now - st->last_ns;
    st->last_ns = now;
    st->count += 1;
    st->total_bytes += len;
    if (len < st->min_size)
        st->min_size = len;
    if (len > st->max_size)
        st->max_size = len;

    if (st->count >= N_PKTS) {
        __s64 feat[N_FEAT];
        feat[0] = st->total_bytes;
        feat[1] = st->min_size;
        feat[2] = st->max_size;
        feat[3] = st->sum_iat_ns;
        __s32 decision = classify(feat);
        st->decision = decision;
        if (decision == 1)
            mark_ect1(skb);
    }
    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
