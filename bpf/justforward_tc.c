#include "justforward_common.h"

#define JF_FIB_RES_FAIL     0
#define JF_FIB_RES_DIRECT   1
#define JF_FIB_RES_NO_NEIGH 2

/* Helper: rewrite IPv4 L3 + L4 endpoints with coalesced stores and checksum diffs.
 * Safe for CHECKSUM_PARTIAL / CHECKSUM_COMPLETE / GSO packets. */
static __always_inline int jf_rewrite_v4(
	struct __sk_buff *skb,
	__u8 proto,
	__u32 l3_off,
	__u32 l4_off,
	__u8 old_ttl,
	__be32 old_src,
	__be32 new_src,
	__be32 old_dst,
	__be32 new_dst,
	__be16 old_sport,
	__be16 new_sport,
	__be16 old_dport,
	__be16 new_dport,
	int udp_has_csum)
{
	__u32 l3_csum_off = l3_off + 10; /* offsetof(struct iphdr, check) */
	__u32 l4_csum_off = proto == IPPROTO_TCP ? (l4_off + 16) : (l4_off + 6);
	__u64 mmzero = (proto == IPPROTO_UDP) ? BPF_F_MARK_MANGLED_0 : 0;

	/* Strictly decrement IPv4 TTL on forwarded packets to guarantee loop freedom. */
	if (old_ttl > 1U) {
		__u8 new_ttl = old_ttl - 1U;
		__u16 old_tp = (__u16)old_ttl | ((__u16)proto << 8);
		__u16 new_tp = (__u16)new_ttl | ((__u16)proto << 8);
		if (bpf_l3_csum_replace(skb, l3_csum_off, old_tp, new_tp, 2) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, l3_off + 8, &new_ttl, sizeof(new_ttl), 0) < 0)
			return -1;
	}

	if (old_src != new_src || old_dst != new_dst) {
		__be32 old_ips[2] = { old_src, old_dst };
		__be32 new_ips[2] = { new_src, new_dst };
		__s64 diff = bpf_csum_diff(old_ips, sizeof(old_ips), new_ips, sizeof(new_ips), 0);
		if (diff < 0)
			return -1;
		if (bpf_l3_csum_replace(skb, l3_csum_off, 0, (__u32)diff, 0) < 0)
			return -1;
		if (proto == IPPROTO_TCP || udp_has_csum) {
			if (bpf_l4_csum_replace(skb, l4_csum_off, 0, (__u32)diff, BPF_F_PSEUDO_HDR | mmzero) < 0)
				return -1;
		}
		if (bpf_skb_store_bytes(skb, l3_off + 12, new_ips, sizeof(new_ips), 0) < 0)
			return -1;
	}

	__u32 old_ports = (__u32)old_sport | ((__u32)old_dport << 16);
	__u32 new_ports = (__u32)new_sport | ((__u32)new_dport << 16);
	if (old_ports != new_ports) {
		if (proto == IPPROTO_TCP || udp_has_csum) {
			if (bpf_l4_csum_replace(skb, l4_csum_off, old_ports, new_ports, 4 | mmzero) < 0)
				return -1;
		}
		if (bpf_skb_store_bytes(skb, l4_off + 0, &new_ports, sizeof(new_ports), 0) < 0)
			return -1;
	}

	return 0;
}

/* Helper: rewrite IPv6 L3 + L4 endpoints with coalesced 32B IP diff/store and 4B port store.
 * Safe for CHECKSUM_PARTIAL / CHECKSUM_COMPLETE / GSO packets. */
static __always_inline int jf_rewrite_v6(
	struct __sk_buff *skb,
	struct jf_tc_scratch *sc,
	__u8 proto,
	__u32 l3_off,
	__u32 l4_off,
	__u8 old_hop_limit,
	const struct jf_ip_addr *old_src,
	const struct jf_ip_addr *new_src,
	const struct jf_ip_addr *old_dst,
	const struct jf_ip_addr *new_dst,
	__be16 old_sport,
	__be16 new_sport,
	__be16 old_dport,
	__be16 new_dport)
{
	__u32 l4_csum_off = proto == IPPROTO_TCP ? (l4_off + 16) : (l4_off + 6);
	__u64 mmzero = (proto == IPPROTO_UDP) ? BPF_F_MARK_MANGLED_0 : 0;

	/* Strictly decrement IPv6 Hop Limit on forwarded packets to guarantee loop freedom. */
	if (old_hop_limit > 1U) {
		__u8 new_hl = old_hop_limit - 1U;
		if (bpf_skb_store_bytes(skb, l3_off + 7, &new_hl, sizeof(new_hl), 0) < 0)
			return -1;
	}

	sc->v6_old_ips[0] = *old_src;
	sc->v6_old_ips[1] = *old_dst;
	sc->v6_new_ips[0] = *new_src;
	sc->v6_new_ips[1] = *new_dst;

	__s64 diff = bpf_csum_diff((__be32 *)sc->v6_old_ips, 32, (__be32 *)sc->v6_new_ips, 32, 0);
	if (diff < 0)
		return -1;
	if (bpf_l4_csum_replace(skb, l4_csum_off, 0, (__u32)diff, BPF_F_PSEUDO_HDR | mmzero) < 0)
		return -1;
	if (bpf_skb_store_bytes(skb, l3_off + 8, sc->v6_new_ips, 32, 0) < 0)
		return -1;

	__u32 old_ports = (__u32)old_sport | ((__u32)old_dport << 16);
	__u32 new_ports = (__u32)new_sport | ((__u32)new_dport << 16);
	if (old_ports != new_ports) {
		if (bpf_l4_csum_replace(skb, l4_csum_off, old_ports, new_ports, 4 | mmzero) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, l4_off + 0, &new_ports, sizeof(new_ports), 0) < 0)
			return -1;
	}

	return 0;
}

static __always_inline void jf_fib_init(
	struct bpf_fib_lookup *fib,
	__u8 family,
	__u8 proto,
	const struct jf_ip_addr *src_ip,
	const struct jf_ip_addr *dst_ip,
	__be16 sport,
	__be16 dport,
	__u32 ifindex)
{
	__builtin_memset(fib, 0, sizeof(*fib));
	fib->family = family;
	fib->l4_protocol = proto;
	fib->sport = sport;
	fib->dport = dport;
	fib->tot_len = 0; /* Critical: disable non-GSO MTU check on GRO super-packets */
	fib->ifindex = ifindex;
	if (family == AF_INET) {
		if (src_ip)
			fib->ipv4_src = src_ip->v[0];
		fib->ipv4_dst = dst_ip->v[0];
	} else {
		#pragma unroll
		for (int i = 0; i < 4; i++) {
			if (src_ip)
				fib->ipv6_src[i] = src_ip->v[i];
			fib->ipv6_dst[i] = dst_ip->v[i];
		}
	}
}

/* Resolve FIB and L2 neighbor BEFORE modifying any packet bytes.
 * Sets tot_len = 0 so GRO-coalesced GSO packets never spuriously hit FRAG_NEEDED;
 * the kernel's GSO-aware is_skb_forwardable() enforces true MTU on redirect.
 * Automatically falls back to output-table lookup (BPF_FIB_LOOKUP_OUTPUT, oif=0) when
 * ingress forwarding or forced oif misses (e.g. dual-NIC policy routing or newly created NICs). */
static __always_inline int jf_fib_resolve(
	struct __sk_buff *skb,
	struct jf_tc_scratch *sc,
	__u8 family,
	__u8 proto,
	const struct jf_ip_addr *src_ip,
	const struct jf_ip_addr *dst_ip,
	__be16 sport,
	__be16 dport,
	__u32 forced_ifindex,
	__u32 *out_ifindex)
{
	__u32 fib_flags = forced_ifindex ? BPF_FIB_LOOKUP_OUTPUT : 0;
	__u32 init_ifindex = forced_ifindex ? forced_ifindex : skb->ingress_ifindex;
	jf_fib_init(&sc->fib, family, proto, src_ip, dst_ip, sport, dport, init_ifindex);

	long rc = bpf_fib_lookup(skb, &sc->fib, sizeof(sc->fib), fib_flags);
	if (rc != BPF_FIB_LKUP_RET_SUCCESS && rc != BPF_FIB_LKUP_RET_NO_NEIGH) {
		/* Output-table fallback matches userspace connect()/ip route get without requiring IN_DEV_FORWARD
		 * or failing when an explicit host NIC cannot reach a secondary IX/VPC subnet. */
		jf_fib_init(&sc->fib, family, proto, src_ip, dst_ip, sport, dport, 0);
		rc = bpf_fib_lookup(skb, &sc->fib, sizeof(sc->fib), BPF_FIB_LOOKUP_OUTPUT);
	}
	if (rc == BPF_FIB_LKUP_RET_SUCCESS) {
		*out_ifindex = sc->fib.ifindex;
		jf_pack_fib_macs(sc->macs, sc->fib.dmac, sc->fib.smac);
		return JF_FIB_RES_DIRECT;
	}
	if (rc == BPF_FIB_LKUP_RET_NO_NEIGH) {
		*out_ifindex = sc->fib.ifindex;
		return JF_FIB_RES_NO_NEIGH;
	}
	return JF_FIB_RES_FAIL;
}

static __always_inline int jf_resolve_cached_fib(
	struct __sk_buff *skb,
	struct jf_tc_scratch *sc,
	__u8 family,
	__u8 proto,
	const struct jf_ip_addr *src_ip,
	const struct jf_ip_addr *dst_ip,
	__be16 sport,
	__be16 dport,
	__u32 forced_ifindex,
	__u64 now_ns,
	__u8 *fib_valid,
	__u32 *fib_out_ifindex,
	__u32 fib_macs[3],
	__u64 *fib_ts_ns,
	__u32 *out_ifindex)
{
	if (*fib_valid && *fib_out_ifindex != 0 && jf_ns_elapsed(now_ns, *fib_ts_ns) < JF_FIB_CACHE_TTL_NS) {
		*out_ifindex = *fib_out_ifindex;
		jf_copy_mac12_words(sc->macs, fib_macs);
		return JF_FIB_RES_DIRECT;
	}
	int res = jf_fib_resolve(skb, sc, family, proto, src_ip, dst_ip, sport, dport, forced_ifindex, out_ifindex);
	if (res == JF_FIB_RES_DIRECT) {
		*fib_valid = 0;
		jf_compiler_barrier();
		*fib_out_ifindex = *out_ifindex;
		jf_copy_mac12_words(fib_macs, sc->macs);
		*fib_ts_ns = now_ns;
		jf_compiler_barrier();
		*fib_valid = 1;
	} else if (res == JF_FIB_RES_NO_NEIGH && *fib_valid) {
		*fib_valid = 0;
	}
	return res;
}

static __always_inline __u32 jf_next_rr_index(__u32 rule_id)
{
	__u32 *cur = bpf_map_lookup_elem(&jf_lb_rr_map, &rule_id);
	if (cur) {
		/* Plain non-BPF_FETCH increment keeps full Debian 11 (Linux 5.10) verifier compatibility. */
		__u32 v = *(volatile __u32 *)cur;
		*(volatile __u32 *)cur = v + 1U;
		return v;
	}
	__u32 init = 1U;
	bpf_map_update_elem(&jf_lb_rr_map, &rule_id, &init, BPF_NOEXIST);
	return 0U;
}

/* Global BPF subprogram (BTF_FUNC_GLOBAL, scalar-only args, Linux >= 5.6 / 5.10 safe):
 * Verified independently by the kernel BPF verifier so weighted backend selection NEVER
 * multiplies state complexity with caller IPv4/IPv6/TCP/UDP/FIB/NAT paths. */
__attribute__((noinline))
int jf_pick_backend_fn(
	__u32 rule_id,
	__u32 start_and_count,
	__u32 strat_and_family,
	__u32 total_w,
	__u32 flow_hash)
{
	__u32 sc_key = 0;
	struct jf_tc_scratch *sc = bpf_map_lookup_elem(&jf_scratch_map, &sc_key);
	if (!sc)
		return -1;

	__u32 backend_start = start_and_count & 0xFFFFU;
	__u32 count = (start_and_count >> 16) & 0xFFFFU;
	__u8 strat = (__u8)(strat_and_family & 0xFFU);
	__u8 family = (__u8)((strat_and_family >> 8) & 0xFFU);

	if (count == 0)
		return -1;
	if (count > JF_MAX_BACKENDS_PER_RULE)
		count = JF_MAX_BACKENDS_PER_RULE;

	/* Pass 1: cumulative-weight selection across healthy matching-family backends.
	 * jf_backends_map[slot].weight stores per-family cumulative healthy weight (0 = unhealthy). */
	if (total_w > 0U) {
		__u32 pick = 0;
		if (count > 1 && strat != JF_LB_FALLBACK) {
			if (strat == JF_LB_ROUND_ROBIN || strat == JF_LB_LATENCY) {
				__u32 rr = jf_next_rr_index(rule_id);
				if (strat == JF_LB_LATENCY || total_w > count)
					pick = (__u32)(((__u64)(rr * 2654435761U) * (__u64)total_w) >> 32);
				else
					pick = rr % total_w;
			} else if (strat == JF_LB_RANDOM) {
				pick = bpf_get_prandom_u32() % total_w;
			} else if (strat == JF_LB_IP_HASH) {
				__u32 iph = sc->src_ip.v[0] ^ sc->src_ip.v[1] ^ sc->src_ip.v[2] ^ sc->src_ip.v[3];
				iph ^= iph >> 16;
				iph *= 0x85ebca6bU;
				iph ^= iph >> 13;
				pick = iph % total_w;
			} else {
				pick = flow_hash % total_w;
			}
		}

		for (__u32 i = 0; i < JF_MAX_BACKENDS_PER_RULE; i++) {
			if (i >= count)
				break;
			__u32 idx = backend_start + i;
			struct jf_backend_val *b = bpf_map_lookup_elem(&jf_backends_map, &idx);
			if (b && b->healthy && b->port != 0 && b->family == family && pick < b->weight) {
				sc->backend = *b;
				sc->chosen_slot = idx + 1U;
				return 0;
			}
		}
	}

	/* Pass 2: fallback when all backends are marked unhealthy (total_w == 0) or during a brief
	 * concurrent weight transition; pick any valid matching-family backend. */
	__u32 fb_start = (strat == JF_LB_FALLBACK || count <= 1) ? 0U : (flow_hash % count);
	for (__u32 i = 0; i < JF_MAX_BACKENDS_PER_RULE; i++) {
		if (i >= count)
			break;
		__u32 idx = backend_start + ((fb_start + i) % count);
		struct jf_backend_val *b = bpf_map_lookup_elem(&jf_backends_map, &idx);
		if (b && b->port != 0 && b->family == family) {
			sc->backend = *b;
			sc->chosen_slot = idx + 1U;
			return 0;
		}
	}
	return -1;
}

/* Global BPF subprogram (scalar-only args, verified independently):
 * Allocates a NAT source port with 5-tuple reuse and stale-generation reclamation.
 * Caller initializes sc->backend_ip, sc->snat_ip; result is written to sc->snat_port. */
__attribute__((noinline))
int jf_alloc_snat_port_fn(
	__u32 proto_and_family,
	__u32 ports_packed,
	__u32 hash,
	__u64 now_ns)
{
	__u32 sc_key = 0;
	struct jf_tc_scratch *sc = bpf_map_lookup_elem(&jf_scratch_map, &sc_key);
	if (!sc)
		return -1;

	__u8 proto = (__u8)(proto_and_family & 0xFFU);
	__u8 family = (__u8)((proto_and_family >> 8) & 0xFFU);
	__be16 backend_port = (__be16)(ports_packed & 0xFFFFU);
	__be16 client_port = (__be16)((ports_packed >> 16) & 0xFFFFU);

	__builtin_memset(&sc->rev_key, 0, sizeof(sc->rev_key));
	sc->rev_key.proto = proto;
	sc->rev_key.family = family;
	sc->rev_key.backend_port = backend_port;
	sc->rev_key.backend_ip = sc->backend_ip;
	sc->rev_key.snat_ip = sc->snat_ip;

	__u16 client_host = bpf_ntohs(client_port);
	if (client_host >= 1024 && !jf_is_local_port_reserved(client_host)) {
		sc->rev_key.snat_port = client_port;
		struct jf_nat_rev_val *ex = bpf_map_lookup_elem(&jf_nat_rev_map, &sc->rev_key);
		if (!ex || jf_ns_elapsed(now_ns, ex->last_seen_ns) > jf_nat_idle_timeout_ns(proto, ex->tcp_state) ||
		    !jf_rule_gen_check(ex->rule_id, ex->generation, NULL)) {
			sc->snat_port = client_port;
			return 0;
		}
	}

	__u32 cfg_key = 0;
	struct jf_nat_config *cfg = bpf_map_lookup_elem(&jf_nat_config_map, &cfg_key);
	__u32 pool_start = 56000;
	__u32 pool_len = 4096;
	if (cfg && cfg->pool_start >= 1024U && cfg->pool_len > 0U && cfg->pool_len <= 65536U &&
	    cfg->pool_start + cfg->pool_len <= 65536U) {
		pool_start = cfg->pool_start;
		pool_len = cfg->pool_len;
	}

	__u32 base = hash % pool_len;
	for (__u32 i = 0; i < JF_NAT_PROBE_STEPS; i++) {
		__u16 cand_host = (__u16)(pool_start + ((base + i) % pool_len));
		if (jf_is_local_port_reserved(cand_host))
			continue;
		__be16 cand_be = bpf_htons(cand_host);
		sc->rev_key.snat_port = cand_be;
		struct jf_nat_rev_val *ex = bpf_map_lookup_elem(&jf_nat_rev_map, &sc->rev_key);
		if (!ex || jf_ns_elapsed(now_ns, ex->last_seen_ns) > jf_nat_idle_timeout_ns(proto, ex->tcp_state) ||
		    !jf_rule_gen_check(ex->rule_id, ex->generation, NULL)) {
			sc->snat_port = cand_be;
			return 0;
		}
	}
	sc->snat_port = 0;
	return -1;
}

static __always_inline __u8 jf_next_tcp_state(__u8 cur, int is_syn, int is_fin_or_rst)
{
	if (is_fin_or_rst)
		return JF_TCP_STATE_CLOSING;
	if (is_syn)
		return JF_TCP_STATE_SYN;
	if (cur == JF_TCP_STATE_NONE || cur == JF_TCP_STATE_SYN)
		return JF_TCP_STATE_ESTABLISHED;
	return cur;
}

/* TC Ingress: handles UDP FullNAT (always, plus XDP miss/FIB-refresh/rate-limited fallback)
 * and TCP FullNAT (when rule uses tc_l4 mode). */
SEC("tc/jf_tc_ingress")
int jf_tc_ingress(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TC_ACT_OK;

	__u16 h_proto = bpf_ntohs(eth->h_proto);
	if (h_proto != ETH_P_IP && h_proto != ETH_P_IPV6)
		return TC_ACT_OK;

	__u32 sc_key = 0;
	struct jf_tc_scratch *sc = bpf_map_lookup_elem(&jf_scratch_map, &sc_key);
	if (!sc)
		return TC_ACT_OK;

	__u8 family = 0;
	__u8 proto = 0;
	__u8 ttl_or_hl = 0;
	__u32 l3_off = sizeof(struct ethhdr);
	__u32 l4_off = 0;
	__be16 sport = 0, dport = 0;
	int udp_has_csum = 0;
	int tcp_syn = 0, tcp_fin_rst = 0;

	int l4_loaded = 0;

	if (h_proto == ETH_P_IP) {
		struct iphdr *iph = (void *)(eth + 1);
		if ((void *)(iph + 1) > data_end)
			return TC_ACT_OK;
		if (iph->version != 4 || iph->ihl < 5 || iph->ttl <= 1)
			return TC_ACT_OK;
		if ((bpf_ntohs(iph->frag_off) & 0x3FFF) != 0)
			return TC_ACT_OK;
		family = AF_INET;
		proto = iph->protocol;
		ttl_or_hl = iph->ttl;
		l4_off = l3_off + ((__u32)iph->ihl * 4U);
		sc->src_ip.v[0] = iph->saddr;
		sc->dst_ip.v[0] = iph->daddr;
		sc->src_ip.v[1] = 0; sc->src_ip.v[2] = 0; sc->src_ip.v[3] = 0;
		sc->dst_ip.v[1] = 0; sc->dst_ip.v[2] = 0; sc->dst_ip.v[3] = 0;

		if (iph->ihl == 5)
			l4_loaded = jf_try_load_l4_direct(
				(void *)(iph + 1), data_end, proto, &sport, &dport, &udp_has_csum, &tcp_syn, &tcp_fin_rst);
	} else {
		struct ipv6hdr *ip6 = (void *)(eth + 1);
		if ((void *)(ip6 + 1) > data_end)
			return TC_ACT_OK;
		if (ip6->version != 6 || ip6->hop_limit <= 1)
			return TC_ACT_OK;
		family = AF_INET6;
		proto = ip6->nexthdr;
		ttl_or_hl = ip6->hop_limit;
		l4_off = l3_off + sizeof(struct ipv6hdr);
		#pragma unroll
		for (int i = 0; i < 4; i++) {
			sc->src_ip.v[i] = ip6->saddr[i];
			sc->dst_ip.v[i] = ip6->daddr[i];
		}

		l4_loaded = jf_try_load_l4_direct(
			(void *)(ip6 + 1), data_end, proto, &sport, &dport, &udp_has_csum, &tcp_syn, &tcp_fin_rst);
	}

	if (proto != IPPROTO_UDP && proto != IPPROTO_TCP)
		return TC_ACT_OK;

	if (!l4_loaded) {
		if (proto == IPPROTO_UDP) {
			struct udphdr uh;
			if (bpf_skb_load_bytes(skb, l4_off, &uh, sizeof(uh)) < 0)
				return TC_ACT_OK;
			sport = uh.source;
			dport = uh.dest;
			udp_has_csum = uh.check != 0;
		} else {
			struct tcphdr th;
			if (bpf_skb_load_bytes(skb, l4_off, &th, sizeof(th)) < 0)
				return TC_ACT_OK;
			sport = th.source;
			dport = th.dest;
			tcp_syn = (th.syn && !th.ack) ? 1 : 0;
			tcp_fin_rst = th.fin | th.rst;
		}
	}

	__u16 dport_host = bpf_ntohs(dport);
	__u64 now_ns = bpf_ktime_get_ns();

	__be16 new_sport = 0;
	__be16 new_dport = 0;
	__u32 rule_id = 0;
	__u32 dir = JF_DIR_CLIENT_TO_BACKEND;
	__u32 out_ifindex = 0;
	__u8 rate_limited = 0;
	int fib_res = JF_FIB_RES_FAIL;

	/* 1. Reverse NAT path: backend -> client (allocated snat_port is always >= 1024). */
	if (dport_host >= 1024) {
		__builtin_memset(&sc->rev_key, 0, sizeof(sc->rev_key));
		sc->rev_key.proto = proto;
		sc->rev_key.family = family;
		sc->rev_key.backend_port = sport;
		sc->rev_key.snat_port = dport;
		sc->rev_key.backend_ip = sc->src_ip;
		sc->rev_key.snat_ip = sc->dst_ip;

		struct jf_nat_rev_val *rev = bpf_map_lookup_elem(&jf_nat_rev_map, &sc->rev_key);
		if (rev && jf_rule_gen_check(rev->rule_id, rev->generation, &rate_limited) &&
		    jf_ns_elapsed(now_ns, rev->last_seen_ns) <= jf_nat_idle_timeout_ns(proto, rev->tcp_state)) {
			sc->new_src_ip = rev->orig_dst_ip;
			sc->new_dst_ip = rev->client_ip;
			new_sport = rev->orig_dst_port;
			new_dport = rev->client_port;
			rule_id = rev->rule_id;
			if (rev->rate_limited != rate_limited)
				rev->rate_limited = rate_limited;
			__u32 in_ifindex = rev->ingress_ifindex;

			/* Resolve FIB/MAC (cached or fresh) BEFORE rewriting any packet bytes. */
			fib_res = jf_resolve_cached_fib(skb, sc, family, proto,
				&sc->new_src_ip, &sc->new_dst_ip, new_sport, new_dport, in_ifindex, now_ns,
				&rev->fib_valid, &rev->fib_out_ifindex, rev->fib_macs, &rev->fib_ts_ns, &out_ifindex);
			if (fib_res == JF_FIB_RES_FAIL)
				return TC_ACT_OK;

			/* Do NOT refresh rev->last_seen_ns on reverse-only UDP packets so unidirectional
			 * zombie UDP flows expire cleanly (active client UDP streams refresh rev every 30s). */
			if (proto == IPPROTO_TCP) {
				if (jf_ns_elapsed(now_ns, rev->last_seen_ns) >= JF_LAST_SEEN_SYNC_NS)
					rev->last_seen_ns = now_ns;
				__u8 next_st = jf_next_tcp_state(rev->tcp_state, tcp_syn, tcp_fin_rst);
				if (next_st != rev->tcp_state)
					rev->tcp_state = next_st;
			}

			dir = JF_DIR_BACKEND_TO_CLIENT;
			goto do_rewrite_redirect;
		}
	}

	/* 2. Forward path: O(1) active listen-port bitmap pre-filter avoids hash lookups for host traffic. */
	if (!jf_is_active_listen_port(dport_host))
		return TC_ACT_OK;

	__builtin_memset(&sc->rule_key, 0, sizeof(sc->rule_key));
	sc->rule_key.proto = proto;
	sc->rule_key.family = family;
	sc->rule_key.listen_port = dport;
	sc->rule_key.bind_ip = sc->dst_ip;

	struct jf_rule_val *rule = bpf_map_lookup_elem(&jf_rules_map, &sc->rule_key);
	if (!rule) {
		__builtin_memset(&sc->rule_key.bind_ip, 0, sizeof(sc->rule_key.bind_ip));
		rule = bpf_map_lookup_elem(&jf_rules_map, &sc->rule_key);
	}
	if (!rule || !(rule->flags & JF_RULE_FLAG_ACTIVE))
		return TC_ACT_OK;

	if (proto == IPPROTO_TCP && !(rule->flags & JF_RULE_FLAG_TCP_TC_L4))
		return TC_ACT_OK;

	__builtin_memset(&sc->fwd_key, 0, sizeof(sc->fwd_key));
	sc->fwd_key.proto = proto;
	sc->fwd_key.family = family;
	sc->fwd_key.src_port = sport;
	sc->fwd_key.dst_port = dport;
	sc->fwd_key.src_ip = sc->src_ip;
	sc->fwd_key.dst_ip = sc->dst_ip;

	struct jf_nat_fwd_val *fwd = bpf_map_lookup_elem(&jf_nat_fwd_map, &sc->fwd_key);
	rule_id = rule->rule_id;
	__u32 rule_gen = rule->generation;
	rate_limited = (rule->flags & JF_RULE_FLAG_RATE_LIMITED) ? 1 : 0;

	if (fwd && fwd->rule_id == rule_id && fwd->generation == rule_gen &&
	    jf_ns_elapsed(now_ns, fwd->last_seen_ns) <= jf_nat_idle_timeout_ns(proto, fwd->tcp_state)) {
		int evict_failover = (rule->backend_count > 1 && rule->total_weight > 0U &&
			!jf_backend_slot_healthy(fwd->backend_slot, &fwd->backend_ip, fwd->backend_port));
		int evict_tcp_reopen = (proto == IPPROTO_TCP && tcp_syn && fwd->tcp_state == JF_TCP_STATE_CLOSING);
		if (evict_failover || evict_tcp_reopen) {
			/* Evict stale reverse NAT entry immediately so SNAT port is freed and dead/old
			 * backend packets cannot leak back into the client stream after failover/reopen. */
			__builtin_memset(&sc->rev_key, 0, sizeof(sc->rev_key));
			sc->rev_key.proto = proto;
			sc->rev_key.family = family;
			sc->rev_key.backend_port = fwd->backend_port;
			sc->rev_key.snat_port = fwd->snat_port;
			sc->rev_key.backend_ip = fwd->backend_ip;
			sc->rev_key.snat_ip = fwd->snat_ip;
			bpf_map_delete_elem(&jf_nat_rev_map, &sc->rev_key);
			if (evict_failover && proto == IPPROTO_TCP && !tcp_syn) {
				bpf_map_delete_elem(&jf_nat_fwd_map, &sc->fwd_key);
				return TC_ACT_OK;
			}
			fwd = NULL;
		}
	} else {
		fwd = NULL;
	}

	if (fwd) {
		sc->new_dst_ip = fwd->backend_ip;
		new_dport = fwd->backend_port;
		sc->new_src_ip = fwd->snat_ip;
		new_sport = fwd->snat_port;
		__u32 forced_egress = fwd->egress_ifindex;

		/* Resolve FIB/MAC (cached or fresh) BEFORE rewriting any packet bytes. */
		fib_res = jf_resolve_cached_fib(skb, sc, family, proto,
			&sc->new_src_ip, &sc->new_dst_ip, new_sport, new_dport, forced_egress, now_ns,
			&fwd->fib_valid, &fwd->fib_out_ifindex, fwd->fib_macs, &fwd->fib_ts_ns, &out_ifindex);
		if (fib_res == JF_FIB_RES_FAIL)
			return TC_ACT_OK;

		/* Lazy writes: skip cache-line invalidation within 1s / unchanged TCP state. */
		if (jf_ns_elapsed(now_ns, fwd->last_seen_ns) >= JF_LAST_SEEN_SYNC_NS)
			fwd->last_seen_ns = now_ns;
		if (proto == IPPROTO_TCP) {
			__u8 next_st = jf_next_tcp_state(fwd->tcp_state, tcp_syn, tcp_fin_rst);
			if (next_st != fwd->tcp_state)
				fwd->tcp_state = next_st;
		}

		/* Sync live rate-limit toggle and keep reverse UDP NAT alive every 30s on unidirectional streams. */
		int rl_changed = (fwd->rate_limited != rate_limited);
		int touch_udp_rev = (proto == IPPROTO_UDP && jf_ns_elapsed(now_ns, fwd->rev_touch_ns) >= JF_UDP_REV_TOUCH_NS);
		if (rl_changed || touch_udp_rev) {
			if (rl_changed)
				fwd->rate_limited = rate_limited;
			if (touch_udp_rev)
				fwd->rev_touch_ns = now_ns;
			__builtin_memset(&sc->rev_key, 0, sizeof(sc->rev_key));
			sc->rev_key.proto = proto;
			sc->rev_key.family = family;
			sc->rev_key.backend_port = new_dport;
			sc->rev_key.snat_port = new_sport;
			sc->rev_key.backend_ip = sc->new_dst_ip;
			sc->rev_key.snat_ip = sc->new_src_ip;
			struct jf_nat_rev_val *r = bpf_map_lookup_elem(&jf_nat_rev_map, &sc->rev_key);
			if (r) {
				if (rl_changed)
					r->rate_limited = rate_limited;
				if (touch_udp_rev)
					r->last_seen_ns = now_ns;
			}
		}

		dir = JF_DIR_CLIENT_TO_BACKEND;
		goto do_rewrite_redirect;
	}

	/* SYN-only TCP admission guard: reject stray ACK/FIN/RST/SYN+ACK from polluting NAT tables. */
	if (proto == IPPROTO_TCP && !tcp_syn)
		return TC_ACT_OK;

	/* New flow creation: resolve backend + SINGLE FIB lookup BEFORE allocating NAT or mutating packet. */
	__u32 h = sc->src_ip.v[0] ^ sc->src_ip.v[3] ^ ((__u32)sport << 16) ^ (__u32)dport ^ rule_id;
	h ^= h >> 16;
	h *= 0x85ebca6bU;
	h ^= h >> 13;

	__u32 start_and_count = (rule->backend_start & 0xFFFFU) | ((rule->backend_count & 0xFFFFU) << 16);
	__u32 strat_and_family = (__u32)rule->lb_strategy | ((__u32)family << 8);
	if (jf_pick_backend_fn(rule_id, start_and_count, strat_and_family, rule->total_weight, h) < 0)
		return TC_ACT_OK;
	if (sc->backend.family != family)
		return TC_ACT_OK;

	sc->backend_ip = sc->backend.ip;
	__be16 backend_port = sc->backend.port;
	__u32 forced_egress = (rule->flags & JF_RULE_FLAG_HAS_EGRESS) ? rule->egress_ifindex : 0;
	int has_snat = 0;
	if ((rule->flags & JF_RULE_FLAG_HAS_SNAT_IP) && !jf_ip_is_zero(&rule->snat_ip)) {
		sc->snat_ip = rule->snat_ip;
		has_snat = 1;
	} else if (!jf_ip_is_zero(&sc->backend.snat_ip)) {
		sc->snat_ip = sc->backend.snat_ip;
		has_snat = 1;
	}

	/* Single FIB lookup for new flow: pass kernel-resolved prefsrc (snat_ip) when known so
	 * dual-NIC policy routing (ip rule from <nic_ip>) and multi-IP NICs resolve identically to userspace. */
	fib_res = jf_fib_resolve(skb, sc, family, proto,
		has_snat ? &sc->snat_ip : NULL, &sc->backend_ip, sport, backend_port, forced_egress, &out_ifindex);
	if (fib_res == JF_FIB_RES_FAIL)
		return TC_ACT_OK;

	if (!has_snat) {
		struct jf_iface_key ikey = {
			.ifindex = out_ifindex ? out_ifindex : skb->ingress_ifindex,
			.family = family,
		};
		struct jf_ip_addr *if_ip = bpf_map_lookup_elem(&jf_iface_ip_map, &ikey);
		if (if_ip && !jf_ip_is_zero(if_ip))
			sc->snat_ip = *if_ip;
		else
			sc->snat_ip = sc->dst_ip;
	}

	__u32 proto_and_family = (__u32)proto | ((__u32)family << 8);
	__u32 ports_packed = (__u32)backend_port | ((__u32)sport << 16);
	if (jf_alloc_snat_port_fn(proto_and_family, ports_packed, h, now_ns) < 0)
		return TC_ACT_SHOT;
	__be16 snat_port = sc->snat_port;

	__u8 st = proto == IPPROTO_TCP ? jf_next_tcp_state(JF_TCP_STATE_NONE, tcp_syn, tcp_fin_rst) : JF_TCP_STATE_NONE;

	/* Populate reverse NAT entry FIRST so concurrent multi-core return packets never miss. */
	__builtin_memset(&sc->rev_key, 0, sizeof(sc->rev_key));
	sc->rev_key.proto = proto;
	sc->rev_key.family = family;
	sc->rev_key.backend_port = backend_port;
	sc->rev_key.snat_port = snat_port;
	sc->rev_key.backend_ip = sc->backend_ip;
	sc->rev_key.snat_ip = sc->snat_ip;

	__builtin_memset(&sc->rev_val, 0, sizeof(sc->rev_val));
	sc->rev_val.rule_id = rule_id;
	sc->rev_val.generation = rule_gen;
	sc->rev_val.ingress_ifindex = skb->ingress_ifindex;
	sc->rev_val.client_port = sport;
	sc->rev_val.orig_dst_port = dport;
	sc->rev_val.tcp_state = st;
	sc->rev_val.rate_limited = rate_limited;
	sc->rev_val.fib_valid = 0;
	sc->rev_val.last_seen_ns = now_ns;
	sc->rev_val.client_ip = sc->src_ip;
	sc->rev_val.orig_dst_ip = sc->dst_ip;
	bpf_map_update_elem(&jf_nat_rev_map, &sc->rev_key, &sc->rev_val, BPF_ANY);

	__builtin_memset(&sc->fwd_val, 0, sizeof(sc->fwd_val));
	sc->fwd_val.rule_id = rule_id;
	sc->fwd_val.generation = rule_gen;
	sc->fwd_val.egress_ifindex = forced_egress;
	sc->fwd_val.backend_port = backend_port;
	sc->fwd_val.snat_port = snat_port;
	sc->fwd_val.tcp_state = st;
	sc->fwd_val.rate_limited = rate_limited;
	sc->fwd_val.last_seen_ns = now_ns;
	sc->fwd_val.rev_touch_ns = now_ns;
	sc->fwd_val.backend_ip = sc->backend_ip;
	sc->fwd_val.snat_ip = sc->snat_ip;
	sc->fwd_val.backend_slot = sc->chosen_slot;
	if (fib_res == JF_FIB_RES_DIRECT) {
		sc->fwd_val.fib_out_ifindex = out_ifindex;
		jf_copy_mac12_words(sc->fwd_val.fib_macs, sc->macs);
		sc->fwd_val.fib_ts_ns = now_ns;
		sc->fwd_val.fib_valid = 1;
	}
	bpf_map_update_elem(&jf_nat_fwd_map, &sc->fwd_key, &sc->fwd_val, BPF_ANY);

	sc->new_src_ip = sc->snat_ip;
	sc->new_dst_ip = sc->backend_ip;
	new_sport = snat_port;
	new_dport = backend_port;
	dir = JF_DIR_CLIENT_TO_BACKEND;

do_rewrite_redirect:;
	int rw_err = (family == AF_INET)
		? jf_rewrite_v4(skb, proto, l3_off, l4_off, ttl_or_hl,
			sc->src_ip.v[0], sc->new_src_ip.v[0], sc->dst_ip.v[0], sc->new_dst_ip.v[0],
			sport, new_sport, dport, new_dport, udp_has_csum)
		: jf_rewrite_v6(skb, sc, proto, l3_off, l4_off, ttl_or_hl,
			&sc->src_ip, &sc->new_src_ip, &sc->dst_ip, &sc->new_dst_ip,
			sport, new_sport, dport, new_dport);
	if (rw_err < 0)
		return TC_ACT_SHOT;

	jf_account_stats(rule_id, (__u64)skb->len, dir);
	/* Only mark packets belonging to rate-limited rules so unlimited rules bypass jf_tc_egress in 2 insns. */
	if (rate_limited) {
		__u32 dir_bit = (dir == JF_DIR_BACKEND_TO_CLIENT) ? JF_MARK_DIR_IN : 0;
		skb->mark = JF_MARK_PREFIX | dir_bit | (rule_id & JF_MARK_RULE_MASK);
	}

	if (fib_res == JF_FIB_RES_DIRECT) {
		if (bpf_skb_store_bytes(skb, 0, sc->macs, 12, 0) < 0)
			return TC_ACT_SHOT;
		return bpf_redirect(out_ifindex, 0);
	}
	/* Pass NULL params so bpf_redirect_neigh resolves nexthop/ARP from the already-rewritten
	 * L3 header on ALL Linux >= 5.10 kernels (Linux 5.10 rejects non-NULL params with -EINVAL). */
	return bpf_redirect_neigh(out_ifindex, NULL, 0, 0);
}

/* Unified TC Egress EDT Rate Limiter (independent bidirectional buckets; 2-insn bypass when unlimited). */
SEC("tc/jf_tc_egress")
int jf_tc_egress(struct __sk_buff *skb)
{
	__u32 mark = skb->mark;
	if ((mark & JF_MARK_MASK) != JF_MARK_PREFIX)
		return TC_ACT_OK;

	__u32 rule_id = mark & JF_MARK_RULE_MASK;
	int is_in = (mark & JF_MARK_DIR_IN) != 0;
	struct jf_rate_state *rate = bpf_map_lookup_elem(&jf_rate_map, &rule_id);
	if (!rate)
		return TC_ACT_OK;

	__u64 now = bpf_ktime_get_ns();
	__u64 pkt_len = (__u64)skb->len;
	__u64 departure = 0;
	int drop = 0;

	bpf_spin_lock(&rate->lock);
	__u64 bps = is_in ? rate->bps_in : rate->bps_out;
	if (bps > 0) {
		__u64 horizon = rate->horizon_ns ? rate->horizon_ns : JF_EDT_DEFAULT_HORIZON_NS;
		__u64 delay_ns = (pkt_len * JF_NSEC_PER_SEC) / bps;
		__u64 base = is_in ? rate->last_tstamp_in : rate->last_tstamp_out;
		if (base < now)
			base = now;
		departure = base + delay_ns;
		if (departure - now > horizon) {
			drop = 1;
		} else if (is_in) {
			rate->last_tstamp_in = departure;
		} else {
			rate->last_tstamp_out = departure;
		}
	}
	bpf_spin_unlock(&rate->lock);

	if (drop)
		return TC_ACT_SHOT;
	if (departure > now && departure > skb->tstamp)
		skb->tstamp = departure;
	return TC_ACT_OK;
}
