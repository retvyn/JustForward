#include "justforward_common.h"

/* RFC 1624 incremental 1's-complement checksum helpers for direct XDP packet rewrites.
 * XDP frames have no sk_buff CHECKSUM_PARTIAL state, so in-register folding is exact and zero-helper. */
static __always_inline __u32 jf_xdp_csum_diff32(__u32 sum, __be32 old_v, __be32 new_v)
{
	__u32 inv = ~(__u32)old_v;
	sum += (inv & 0xFFFFU) + (inv >> 16);
	sum += ((__u32)new_v & 0xFFFFU) + ((__u32)new_v >> 16);
	return sum;
}

static __always_inline __u32 jf_xdp_csum_diff16(__u32 sum, __be16 old_v, __be16 new_v)
{
	sum += (~(__u32)old_v) & 0xFFFFU;
	sum += (__u32)new_v;
	return sum;
}

static __always_inline __u16 jf_xdp_csum_fold(__u32 sum)
{
	sum = (sum & 0xFFFFU) + (sum >> 16);
	sum = (sum & 0xFFFFU) + (sum >> 16);
	return (__u16)(~sum);
}

/* High-PPS XDP UDP FullNAT Fast Path (IPv4 & IPv6):
 * Handles already-established, unlimited UDP NAT flows with valid cached FIB/MAC
 * BEFORE sk_buff allocation. New flows, expired FIB caches, rate-limited UDP (for TC EDT),
 * fragmented packets, IPv4 options, and all TCP traffic pass cleanly via XDP_PASS to jf_tc_ingress. */
SEC("xdp")
int jf_xdp_udp_ingress(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;

	__u16 h_proto = bpf_ntohs(eth->h_proto);
	if (h_proto != ETH_P_IP && h_proto != ETH_P_IPV6)
		return XDP_PASS;

	__u8 family = 0;
	__be16 sport = 0, dport = 0;
	struct jf_ip_addr src_ip;
	struct jf_ip_addr dst_ip;

	if (h_proto == ETH_P_IP) {
		struct iphdr *iph = (void *)(eth + 1);
		if ((void *)(iph + 1) > data_end)
			return XDP_PASS;
		if (iph->version != 4 || iph->ihl != 5 || iph->protocol != IPPROTO_UDP || iph->ttl <= 1)
			return XDP_PASS;
		if ((bpf_ntohs(iph->frag_off) & 0x3FFF) != 0)
			return XDP_PASS;
		if (!jf_try_load_l4_direct((void *)(iph + 1), data_end, IPPROTO_UDP, &sport, &dport, NULL, NULL, NULL))
			return XDP_PASS;
		family = AF_INET;
		src_ip.v[0] = iph->saddr;
		src_ip.v[1] = 0; src_ip.v[2] = 0; src_ip.v[3] = 0;
		dst_ip.v[0] = iph->daddr;
		dst_ip.v[1] = 0; dst_ip.v[2] = 0; dst_ip.v[3] = 0;
	} else {
		struct ipv6hdr *ip6 = (void *)(eth + 1);
		if ((void *)(ip6 + 1) > data_end)
			return XDP_PASS;
		if (ip6->version != 6 || ip6->nexthdr != IPPROTO_UDP || ip6->hop_limit <= 1)
			return XDP_PASS;
		if (!jf_try_load_l4_direct((void *)(ip6 + 1), data_end, IPPROTO_UDP, &sport, &dport, NULL, NULL, NULL))
			return XDP_PASS;
		family = AF_INET6;
		#pragma unroll
		for (int i = 0; i < 4; i++) {
			src_ip.v[i] = ip6->saddr[i];
			dst_ip.v[i] = ip6->daddr[i];
		}
	}

	__u16 dport_host = bpf_ntohs(dport);
	__u64 now_ns = bpf_ktime_get_ns();

	struct jf_ip_addr new_src;
	struct jf_ip_addr new_dst;
	__be16 new_sport = 0;
	__be16 new_dport = 0;
	__u32 rule_id = 0;
	__u32 dir = JF_DIR_CLIENT_TO_BACKEND;
	__u32 out_ifindex = 0;
	__u32 mac0 = 0, mac1 = 0, mac2 = 0;
	int matched = 0;

	union {
		struct jf_nat_rev_key rev;
		struct jf_nat_fwd_key fwd;
	} nat_key;
	__builtin_memset(&nat_key, 0, sizeof(nat_key));

	/* 1. Reverse UDP NAT fast path: backend -> client */
	if (dport_host >= 1024) {
		nat_key.rev.proto = IPPROTO_UDP;
		nat_key.rev.family = family;
		nat_key.rev.backend_port = sport;
		nat_key.rev.snat_port = dport;
		nat_key.rev.backend_ip = src_ip;
		nat_key.rev.snat_ip = dst_ip;

		struct jf_nat_rev_val *rev = bpf_map_lookup_elem(&jf_nat_rev_map, &nat_key.rev);
		if (rev) {
			__u8 cur_rl = 0;
			if (rev->rate_limited || !rev->fib_valid || rev->fib_out_ifindex == 0)
				return XDP_PASS;
			if (!jf_rule_gen_check(rev->rule_id, rev->generation, &cur_rl) || cur_rl)
				return XDP_PASS;
			if (jf_ns_elapsed(now_ns, rev->last_seen_ns) > JF_UDP_IDLE_NS ||
			    jf_ns_elapsed(now_ns, rev->fib_ts_ns) >= JF_FIB_CACHE_TTL_NS)
				return XDP_PASS;

			out_ifindex = rev->fib_out_ifindex;
			if (out_ifindex != ctx->ingress_ifindex &&
			    !bpf_map_lookup_elem(&jf_tx_devmap, &out_ifindex))
				return XDP_PASS;

			new_src = rev->orig_dst_ip;
			new_dst = rev->client_ip;
			new_sport = rev->orig_dst_port;
			new_dport = rev->client_port;
			rule_id = rev->rule_id;
			dir = JF_DIR_BACKEND_TO_CLIENT;
			mac0 = rev->fib_macs[0];
			mac1 = rev->fib_macs[1];
			mac2 = rev->fib_macs[2];

			/* Re-check fib_valid after reading cached MACs to guard against concurrent 5s TC refresh. */
			jf_compiler_barrier();
			if (!rev->fib_valid)
				return XDP_PASS;

			/* Do NOT refresh rev->last_seen_ns on reverse-only UDP packets so zombie flows expire. */
			matched = 1;
		}
	}

	/* 2. Forward UDP NAT fast path: client -> backend */
	if (!matched) {
		if (!jf_is_active_listen_port(dport_host))
			return XDP_PASS;

		__builtin_memset(&nat_key, 0, sizeof(nat_key));
		nat_key.fwd.proto = IPPROTO_UDP;
		nat_key.fwd.family = family;
		nat_key.fwd.src_port = sport;
		nat_key.fwd.dst_port = dport;
		nat_key.fwd.src_ip = src_ip;
		nat_key.fwd.dst_ip = dst_ip;

		struct jf_nat_fwd_val *fwd = bpf_map_lookup_elem(&jf_nat_fwd_map, &nat_key.fwd);
		if (!fwd)
			return XDP_PASS;
		__u8 cur_rl = 0;
		if (fwd->rate_limited || !fwd->fib_valid || fwd->fib_out_ifindex == 0)
			return XDP_PASS;
		if (!jf_rule_gen_check(fwd->rule_id, fwd->generation, &cur_rl) || cur_rl)
			return XDP_PASS;
		if (!jf_backend_slot_healthy(fwd->backend_slot, &fwd->backend_ip, fwd->backend_port))
			return XDP_PASS;
		if (jf_ns_elapsed(now_ns, fwd->last_seen_ns) > JF_UDP_IDLE_NS ||
		    jf_ns_elapsed(now_ns, fwd->fib_ts_ns) >= JF_FIB_CACHE_TTL_NS)
			return XDP_PASS;

		out_ifindex = fwd->fib_out_ifindex;
		if (out_ifindex != ctx->ingress_ifindex &&
		    !bpf_map_lookup_elem(&jf_tx_devmap, &out_ifindex))
			return XDP_PASS;

		new_src = fwd->snat_ip;
		new_dst = fwd->backend_ip;
		new_sport = fwd->snat_port;
		new_dport = fwd->backend_port;
		rule_id = fwd->rule_id;
		dir = JF_DIR_CLIENT_TO_BACKEND;
		mac0 = fwd->fib_macs[0];
		mac1 = fwd->fib_macs[1];
		mac2 = fwd->fib_macs[2];

		jf_compiler_barrier();
		if (!fwd->fib_valid)
			return XDP_PASS;

		if (jf_ns_elapsed(now_ns, fwd->last_seen_ns) >= JF_LAST_SEEN_SYNC_NS)
			fwd->last_seen_ns = now_ns;
	}

	/* 3. Direct in-place L2 + L3 + L4 packet rewrite (zero helper calls). */
	if (family == AF_INET) {
		struct iphdr *iph = (void *)(eth + 1);
		if ((void *)(iph + 1) > data_end)
			return XDP_PASS;
		struct udphdr *uh = (void *)(iph + 1);
		if ((void *)(uh + 1) > data_end)
			return XDP_PASS;

		__u32 ip_diff = 0;
		ip_diff = jf_xdp_csum_diff32(ip_diff, src_ip.v[0], new_src.v[0]);
		ip_diff = jf_xdp_csum_diff32(ip_diff, dst_ip.v[0], new_dst.v[0]);

		/* Strictly decrement IPv4 TTL on forwarded packets (ttl > 1 verified above). */
		__u8 old_ttl = iph->ttl;
		__u8 new_ttl = old_ttl - 1U;
		__be16 old_tp = (__be16)((__u16)old_ttl | ((__u16)IPPROTO_UDP << 8));
		__be16 new_tp = (__be16)((__u16)new_ttl | ((__u16)IPPROTO_UDP << 8));

		__u32 l3_sum = ((~(__u32)iph->check) & 0xFFFFU) + ip_diff;
		l3_sum = jf_xdp_csum_diff16(l3_sum, old_tp, new_tp);
		iph->ttl = new_ttl;
		iph->check = jf_xdp_csum_fold(l3_sum);
		iph->saddr = new_src.v[0];
		iph->daddr = new_dst.v[0];

		if (uh->check != 0) {
			__u32 l4_sum = ((~(__u32)uh->check) & 0xFFFFU) + ip_diff;
			l4_sum = jf_xdp_csum_diff16(l4_sum, sport, new_sport);
			l4_sum = jf_xdp_csum_diff16(l4_sum, dport, new_dport);
			__u16 new_l4 = jf_xdp_csum_fold(l4_sum);
			uh->check = new_l4 ? new_l4 : 0xFFFFU;
		}
		uh->source = new_sport;
		uh->dest = new_dport;
	} else {
		struct ipv6hdr *ip6 = (void *)(eth + 1);
		if ((void *)(ip6 + 1) > data_end)
			return XDP_PASS;
		struct udphdr *uh = (void *)(ip6 + 1);
		if ((void *)(uh + 1) > data_end)
			return XDP_PASS;

		__u32 l4_sum = (~(__u32)uh->check) & 0xFFFFU;
		ip6->hop_limit -= 1U;
		#pragma unroll
		for (int i = 0; i < 4; i++) {
			l4_sum = jf_xdp_csum_diff32(l4_sum, src_ip.v[i], new_src.v[i]);
			l4_sum = jf_xdp_csum_diff32(l4_sum, dst_ip.v[i], new_dst.v[i]);
			ip6->saddr[i] = new_src.v[i];
			ip6->daddr[i] = new_dst.v[i];
		}
		if (uh->check != 0) {
			l4_sum = jf_xdp_csum_diff16(l4_sum, sport, new_sport);
			l4_sum = jf_xdp_csum_diff16(l4_sum, dport, new_dport);
			__u16 new_l4 = jf_xdp_csum_fold(l4_sum);
			uh->check = new_l4 ? new_l4 : 0xFFFFU;
		}
		uh->source = new_sport;
		uh->dest = new_dport;
	}

	__u32 *eth_words = (__u32 *)eth;
	eth_words[0] = mac0;
	eth_words[1] = mac1;
	eth_words[2] = mac2;

	__u64 pkt_len = (__u64)((unsigned long)data_end - (unsigned long)data);
	jf_account_stats(rule_id, pkt_len, dir);

	if (out_ifindex == ctx->ingress_ifindex)
		return XDP_TX;
	return bpf_redirect_map(&jf_tx_devmap, out_ifindex, XDP_DROP);
}
