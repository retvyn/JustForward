/* Unified JustForward Native Forwarding Engine CO-RE BPF translation unit.
 * Combines TC ingress FullNAT, unified TC egress EDT pacing, sockmap sk_skb
 * zero-copy TCP redirect, and high-PPS XDP UDP FullNAT into one shared-map ELF object. */
#include "justforward_tc.c"
#include "justforward_sockmap.c"
#include "justforward_xdp.c"

char _license[] SEC("license") = "GPL";
