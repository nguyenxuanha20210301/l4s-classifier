// SPDX-License-Identifier: GPL-2.0
//
// xdp_pass.c — minimal XDP program used to verify that the veth data path
// accepts a native-mode (driver) XDP attachment. It passes every packet
// unchanged and serves only as an attachment-capability probe.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int xdp_pass_prog(struct xdp_md *ctx)
{
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
