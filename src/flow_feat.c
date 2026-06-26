// SPDX-License-Identifier: GPL-2.0
//
// flow_feat.c — tc-bpf egress program that maintains per-flow state in a BPF
// hash map keyed by the IPv4/TCP 5-tuple and accumulates first-N-packet features
// (packet count, byte total, min/max packet size, summed inter-arrival time) for
// each flow. This is the feature-extraction stage of the in-kernel traffic
// classifier; it observes only (no marking) and exposes the state via the map.
// Only IPv4 packets without options (IHL=5) carrying TCP are tracked.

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

#define VIHL_OFF  (ETH_HLEN)
#define PROTO_OFF (ETH_HLEN + __builtin_offsetof(struct iphdr, protocol))
#define SADDR_OFF (ETH_HLEN + __builtin_offsetof(struct iphdr, saddr))
#define DADDR_OFF (ETH_HLEN + __builtin_offsetof(struct iphdr, daddr))
#define SPORT_OFF (ETH_HLEN + 20 + __builtin_offsetof(struct tcphdr, source))
#define DPORT_OFF (ETH_HLEN + 20 + __builtin_offsetof(struct tcphdr, dest))

struct flow_key {
    __be32 saddr;
    __be32 daddr;
    __be16 sport;
    __be16 dport;
};

struct flow_stat {
    __u32 count;
    __u32 total_bytes;
    __u32 min_size;
    __u32 max_size;
    __u64 last_ns;
    __u64 sum_iat_ns;
    __s32 decision;        // -1 = undecided (reserved for the inference stage)
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct flow_key);
    __type(value, struct flow_stat);
} flows SEC(".maps");

SEC("tc")
int flow_feat(struct __sk_buff *skb)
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

    if (st->count < N_PKTS) {
        st->sum_iat_ns += now - st->last_ns;
        st->last_ns = now;
        st->count += 1;
        st->total_bytes += len;
        if (len < st->min_size)
            st->min_size = len;
        if (len > st->max_size)
            st->max_size = len;
    }
    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
