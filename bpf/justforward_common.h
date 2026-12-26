#ifndef JUSTFORWARD_COMMON_H
#define JUSTFORWARD_COMMON_H

#if !defined(__BYTE_ORDER__) || !defined(__ORDER_LITTLE_ENDIAN__) || (__BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__)
#error "JustForward BPF objects require a little-endian BPF target (bpfel)"
#endif

#include "justforward_bpf_defs.h"

/* Unified mark prefix shared by TC-BPF (skb->mark) and Rust dataplane sockmap (SO_MARK).
 * High 8 bits identify JustForward engine packets; bit 23 marks inbound/return direction;
 * low 23 bits encode rule_id (up to 8,388,607 rules). */
#define JF_MARK_MASK        0xFF000000U
#define JF_MARK_PREFIX      0x4A000000U
#define JF_MARK_DIR_IN      0x00800000U
#define JF_MARK_RULE_MASK   0x007FFFFFU

/* Load-balance strategies */
#define JF_LB_FALLBACK      0U
#define JF_LB_ROUND_ROBIN   1U
#define JF_LB_RANDOM        2U
#define JF_LB_IP_HASH       3U
#define JF_LB_LATENCY       4U

#define JF_BACKEND_MAX_WEIGHT 1000U

/* Rule flags */
#define JF_RULE_FLAG_ACTIVE       (1U << 0)
#define JF_RULE_FLAG_TCP_TC_L4    (1U << 1)
#define JF_RULE_FLAG_HAS_SNAT_IP  (1U << 2)
#define JF_RULE_FLAG_HAS_EGRESS   (1U << 3)
#define JF_RULE_FLAG_RATE_LIMITED (1U << 4)
#define JF_RULE_FLAG_TCP_SOCKMAP  (1U << 5)

/* jf_rule_gen_map value encoding: low 31 bits = generation, bit 31 = rate_limited */
#define JF_RULE_GEN_RL_BIT        0x80000000U
#define JF_RULE_GEN_MASK          0x7FFFFFFFU

/* Direction tags for stats accounting */
#define JF_DIR_CLIENT_TO_BACKEND 0U
#define JF_DIR_BACKEND_TO_CLIENT 1U

/* NAT & backend bounds */
#define JF_MAX_RULES              16384
#define JF_MAX_BACKENDS           65536
#define JF_MAX_BACKENDS_PER_RULE  24
#define JF_MAX_IFACES             512
#define JF_MAX_NAT_ENTRIES        262144
#define JF_MAX_SOCK_ENTRIES       131072
#define JF_LOCAL_PORT_WORDS       1024 /* 1024 * 64 = 65536 ports */
#define JF_NAT_PROBE_STEPS        32

/* Idle expiration thresholds (nanoseconds) for NAT port reuse */
#define JF_UDP_IDLE_NS            (120ULL * 1000000000ULL)
#define JF_TCP_SYN_IDLE_NS        (20ULL * 1000000000ULL)
#define JF_TCP_ESTAB_IDLE_NS      (600ULL * 1000000000ULL)
#define JF_TCP_CLOSING_IDLE_NS    (15ULL * 1000000000ULL)

/* Fast-path cache & lazy-write intervals (nanoseconds) */
#define JF_FIB_CACHE_TTL_NS       (5ULL * 1000000000ULL)
#define JF_LAST_SEEN_SYNC_NS      (1ULL * 1000000000ULL)
#define JF_UDP_REV_TOUCH_NS       (30ULL * 1000000000ULL)

/* TCP tracking states in NAT entry */
#define JF_TCP_STATE_NONE         0
#define JF_TCP_STATE_SYN          1
#define JF_TCP_STATE_ESTABLISHED  2
#define JF_TCP_STATE_CLOSING      3

/* EDT pacing horizon: 200ms buffer absorbs multi-flow GSO bursts before early drop */
#define JF_EDT_DEFAULT_HORIZON_NS (200ULL * 1000000ULL)
#define JF_NSEC_PER_SEC           1000000000ULL

/* IPv4 is stored in v[0] (network byte order) with v[1..3] == 0; IPv6 occupies v[0..3]. */
struct jf_ip_addr {
	__u32 v[4];
};

struct jf_rule_key {
	__u8 proto;
	__u8 family;
	__u16 listen_port; /* network byte order */
	struct jf_ip_addr bind_ip;
};

struct jf_rule_val {
	__u32 rule_id;
	__u32 backend_start;
	__u32 backend_count;
	__u32 flags;
	__u32 egress_ifindex;
	__u32 generation;
	__u8 lb_strategy;
	__u8 pad[3];
	__u32 total_weight; /* sum of weights of healthy matching-family backends (0 = none/legacy) */
	struct jf_ip_addr snat_ip;
};

struct jf_backend_val {
	__u8 family;
	__u8 healthy;
	__u16 port; /* network byte order */
	__u32 weight; /* per-family cumulative healthy weight for O(1)-state BPF selection (0 = unhealthy) */
	struct jf_ip_addr ip;
	struct jf_ip_addr snat_ip; /* kernel-resolved prefsrc (all-zero = fallback to jf_iface_ip_map) */
};

struct jf_iface_key {
	__u32 ifindex;
	__u32 family;
};

struct jf_nat_fwd_key {
	__u8 proto;
	__u8 family;
	__u16 src_port; /* network byte order */
	__u16 dst_port; /* network byte order */
	__u16 pad;
	struct jf_ip_addr src_ip;
	struct jf_ip_addr dst_ip;
};

struct jf_nat_fwd_val {
	__u32 rule_id;
	__u32 generation;
	__u32 egress_ifindex;     /* forced egress NIC if HAS_EGRESS, else 0 */
	__u32 fib_out_ifindex;    /* cached FIB redirect ifindex */
	__u16 backend_port;       /* network byte order */
	__u16 snat_port;          /* network byte order */
	__u8 tcp_state;
	__u8 rate_limited;
	__u8 fib_valid;
	__u8 pad;
	__u64 last_seen_ns;
	__u64 fib_ts_ns;
	__u64 rev_touch_ns;
	struct jf_ip_addr backend_ip;
	struct jf_ip_addr snat_ip;
	__u32 fib_macs[3];        /* 12 bytes: [0..5]=dmac, [6..11]=smac */
	__u32 backend_slot;       /* 1-indexed jf_backends_map slot (0 = legacy/unspecified) */
};

/* Full 5-tuple reverse key: guarantees same snat_port can be reused across distinct (backend_ip, backend_port). */
struct jf_nat_rev_key {
	__u8 proto;
	__u8 family;
	__u16 backend_port; /* network byte order */
	__u16 snat_port;    /* network byte order */
	__u16 pad;
	struct jf_ip_addr backend_ip;
	struct jf_ip_addr snat_ip;
};

struct jf_nat_rev_val {
	__u32 rule_id;
	__u32 ingress_ifindex;    /* forced symmetric return NIC */
	__u32 fib_out_ifindex;    /* cached FIB redirect ifindex */
	__u16 client_port;        /* network byte order */
	__u16 orig_dst_port;      /* network byte order */
	__u8 tcp_state;
	__u8 rate_limited;
	__u8 fib_valid;
	__u8 pad;
	__u32 generation;
	__u64 last_seen_ns;
	__u64 fib_ts_ns;
	struct jf_ip_addr client_ip;
	struct jf_ip_addr orig_dst_ip;
	__u32 fib_macs[3];        /* 12 bytes: [0..5]=dmac, [6..11]=smac */
	__u32 pad2;
};

struct jf_nat_config {
	__u32 pool_start; /* host byte order, default 56000 */
	__u32 pool_len;   /* host byte order, default 4096 */
};

struct jf_rate_state {
	struct bpf_spin_lock lock;
	__u32 pad;
	__u64 bps_out;           /* client->backend bytes/sec (0 = unlimited) */
	__u64 bps_in;            /* backend->client bytes/sec (0 = unlimited) */
	__u64 horizon_ns;        /* max queue horizon in ns */
	__u64 last_tstamp_out;   /* last scheduled departure timestamp (outbound) */
	__u64 last_tstamp_in;    /* last scheduled departure timestamp (inbound) */
};

struct jf_rule_stats {
	__u64 rx_bytes;
	__u64 tx_bytes;
	__u64 rx_packets;
	__u64 tx_packets;
};

struct jf_sock_meta {
	__u64 peer_key;
	__u32 rule_id;
	__u32 direction;
};

/* Compile-time ABI size assertions for all 13 structs shared with Go agent / Rust dataplane. */
_Static_assert(sizeof(struct jf_ip_addr) == 16, "jf_ip_addr ABI size");
_Static_assert(sizeof(struct jf_rule_key) == 20, "jf_rule_key ABI size");
_Static_assert(sizeof(struct jf_rule_val) == 48, "jf_rule_val ABI size");
_Static_assert(sizeof(struct jf_backend_val) == 40, "jf_backend_val ABI size");
_Static_assert(sizeof(struct jf_iface_key) == 8, "jf_iface_key ABI size");
_Static_assert(sizeof(struct jf_nat_fwd_key) == 40, "jf_nat_fwd_key ABI size");
_Static_assert(sizeof(struct jf_nat_fwd_val) == 96, "jf_nat_fwd_val ABI size");
_Static_assert(sizeof(struct jf_nat_rev_key) == 40, "jf_nat_rev_key ABI size");
_Static_assert(sizeof(struct jf_nat_rev_val) == 88, "jf_nat_rev_val ABI size");
_Static_assert(sizeof(struct jf_nat_config) == 8, "jf_nat_config ABI size");
_Static_assert(sizeof(struct jf_rate_state) == 48, "jf_rate_state ABI size");
_Static_assert(sizeof(struct jf_rule_stats) == 32, "jf_rule_stats ABI size");
_Static_assert(sizeof(struct jf_sock_meta) == 16, "jf_sock_meta ABI size");

/* Per-CPU scratch workspace to stay well under the 512-byte BPF kernel stack limit. */
struct jf_tc_scratch {
	struct jf_ip_addr src_ip;
	struct jf_ip_addr dst_ip;
	struct jf_ip_addr new_src_ip;
	struct jf_ip_addr new_dst_ip;
	struct jf_ip_addr backend_ip;
	struct jf_ip_addr snat_ip;
	struct jf_ip_addr v6_old_ips[2];
	struct jf_ip_addr v6_new_ips[2];
	__u32 macs[3];
	__u32 chosen_slot;
	__be16 snat_port;
	__u16 pad_sc;
	struct jf_rule_key rule_key;
	struct jf_nat_fwd_key fwd_key;
	struct jf_nat_fwd_val fwd_val;
	struct jf_nat_rev_key rev_key;
	struct jf_nat_rev_val rev_val;
	struct bpf_fib_lookup fib;
	struct jf_backend_val backend;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct jf_tc_scratch);
} jf_scratch_map SEC(".maps");

/* Pinned BPF Maps shared across TC ingress, TC egress EDT, and sockmap sk_skb programs */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, JF_MAX_RULES);
	__type(key, struct jf_rule_key);
	__type(value, struct jf_rule_val);
} jf_rules_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, JF_MAX_BACKENDS);
	__type(key, __u32);
	__type(value, struct jf_backend_val);
} jf_backends_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, JF_MAX_IFACES);
	__type(key, struct jf_iface_key);
	__type(value, struct jf_ip_addr);
} jf_iface_ip_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, JF_MAX_NAT_ENTRIES);
	__uint(map_flags, BPF_F_NO_COMMON_LRU);
	__type(key, struct jf_nat_fwd_key);
	__type(value, struct jf_nat_fwd_val);
} jf_nat_fwd_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, JF_MAX_NAT_ENTRIES);
	__uint(map_flags, BPF_F_NO_COMMON_LRU);
	__type(key, struct jf_nat_rev_key);
	__type(value, struct jf_nat_rev_val);
} jf_nat_rev_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, JF_LOCAL_PORT_WORDS);
	__type(key, __u32);
	__type(value, __u64);
} jf_local_ports_map SEC(".maps");

/* Active forwarding listen-port pre-filter bitmap (1024 * 64 = 65536 ports, 8 KiB). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, JF_LOCAL_PORT_WORDS);
	__type(key, __u32);
	__type(value, __u64);
} jf_active_ports_map SEC(".maps");

/* XDP egress redirect device hash map (key = ifindex, val = ifindex). */
struct {
	__uint(type, BPF_MAP_TYPE_DEVMAP_HASH);
	__uint(max_entries, JF_MAX_IFACES);
	__type(key, __u32);
	__type(value, __u32);
} jf_tx_devmap SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct jf_nat_config);
} jf_nat_config_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, JF_MAX_RULES);
	__type(key, __u32);
	__type(value, struct jf_rate_state);
} jf_rate_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, JF_MAX_RULES);
	__type(key, __u32);
	__type(value, struct jf_rule_stats);
} jf_stats_map SEC(".maps");

/* Atomic global round-robin cursors per rule_id (touched only on new 5-tuple flow creation, zero per-packet cost). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, JF_MAX_RULES);
	__type(key, __u32);
	__type(value, __u32);
} jf_lb_rr_map SEC(".maps");

/* Authoritative per-rule active generation (+ bit 31 rate-limit flag) for XDP/TC NAT validation. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, JF_MAX_RULES);
	__type(key, __u32);
	__type(value, __u32);
} jf_rule_gen_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SOCKHASH);
	__uint(max_entries, JF_MAX_SOCK_ENTRIES);
	__type(key, __u64);
	__type(value, __u32);
} jf_sockhash_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, JF_MAX_SOCK_ENTRIES);
	__type(key, __u64);
	__type(value, struct jf_sock_meta);
} jf_sock_meta_map SEC(".maps");

static __always_inline void jf_account_stats(__u32 rule_id, __u64 bytes, __u32 dir)
{
	struct jf_rule_stats *st = bpf_map_lookup_elem(&jf_stats_map, &rule_id);
	if (st) {
		if (dir == JF_DIR_CLIENT_TO_BACKEND) {
			st->rx_bytes += bytes;
			st->rx_packets += 1;
		} else {
			st->tx_bytes += bytes;
			st->tx_packets += 1;
		}
		return;
	}
	struct jf_rule_stats init = {};
	if (dir == JF_DIR_CLIENT_TO_BACKEND) {
		init.rx_bytes = bytes;
		init.rx_packets = 1;
	} else {
		init.tx_bytes = bytes;
		init.tx_packets = 1;
	}
	bpf_map_update_elem(&jf_stats_map, &rule_id, &init, BPF_NOEXIST);
}

static __always_inline int jf_ip_is_zero(const struct jf_ip_addr *a)
{
	return (a->v[0] | a->v[1] | a->v[2] | a->v[3]) == 0;
}

static __always_inline int jf_ip_equal(const struct jf_ip_addr *a, const struct jf_ip_addr *b)
{
	return ((a->v[0] ^ b->v[0]) | (a->v[1] ^ b->v[1]) | (a->v[2] ^ b->v[2]) | (a->v[3] ^ b->v[3])) == 0;
}

/* Verify that a flow's pinned backend slot is still healthy and matches its (ip, port).
 * Slot value 0 represents legacy/unspecified entries from pre-upgrade maps and passes. */
static __always_inline int jf_backend_slot_healthy(
	__u32 backend_slot_plus1,
	const struct jf_ip_addr *backend_ip,
	__be16 backend_port)
{
	if (backend_slot_plus1 == 0U)
		return 1;
	__u32 idx = backend_slot_plus1 - 1U;
	struct jf_backend_val *b = bpf_map_lookup_elem(&jf_backends_map, &idx);
	if (!b || !b->healthy || b->port != backend_port || !jf_ip_equal(&b->ip, backend_ip))
		return 0;
	return 1;
}

static __always_inline int jf_is_local_port_reserved(__u16 port_host)
{
	__u32 word_idx = (__u32)(port_host >> 6);
	__u64 *word = bpf_map_lookup_elem(&jf_local_ports_map, &word_idx);
	if (!word)
		return 0;
	return ((*word) & (1ULL << (port_host & 63U))) != 0;
}

static __always_inline int jf_is_active_listen_port(__u16 port_host)
{
	__u32 word_idx = (__u32)(port_host >> 6);
	__u64 *word = bpf_map_lookup_elem(&jf_active_ports_map, &word_idx);
	if (!word)
		return 0;
	return ((*word) & (1ULL << (port_host & 63U))) != 0;
}

static __always_inline void jf_compiler_barrier(void)
{
	asm volatile("" ::: "memory");
}

static __always_inline void jf_copy_mac12_words(__u32 dst[3], const __u32 src[3])
{
	dst[0] = src[0];
	dst[1] = src[1];
	dst[2] = src[2];
}

/* Pack bpf_fib_lookup's 6-byte dmac + 6-byte smac into 3 aligned u32 words (wire order: dmac then smac). */
static __always_inline void jf_pack_fib_macs(__u32 dst[3], const __u8 dmac[6], const __u8 smac[6])
{
	__u16 *d16 = (__u16 *)dst;
	const __u16 *dm = (const __u16 *)dmac;
	const __u16 *sm = (const __u16 *)smac;
	d16[0] = dm[0];
	d16[1] = dm[1];
	d16[2] = dm[2];
	d16[3] = sm[0];
	d16[4] = sm[1];
	d16[5] = sm[2];
}

static __always_inline __u64 jf_nat_idle_timeout_ns(__u8 proto, __u8 tcp_state)
{
	if (proto == IPPROTO_UDP)
		return JF_UDP_IDLE_NS;
	if (tcp_state == JF_TCP_STATE_CLOSING)
		return JF_TCP_CLOSING_IDLE_NS;
	if (tcp_state == JF_TCP_STATE_SYN)
		return JF_TCP_SYN_IDLE_NS;
	return JF_TCP_ESTAB_IDLE_NS;
}

/* Underflow-safe monotonic elapsed helper: prevents multi-core timestamp races
 * where another CPU updated prev_ns slightly after this CPU sampled now_ns. */
static __always_inline __u64 jf_ns_elapsed(__u64 now_ns, __u64 prev_ns)
{
	return now_ns > prev_ns ? (now_ns - prev_ns) : 0ULL;
}

static __always_inline int jf_rule_gen_check(__u32 rule_id, __u32 expected_gen, __u8 *rate_limited_out)
{
	__u32 *cur = bpf_map_lookup_elem(&jf_rule_gen_map, &rule_id);
	if (!cur)
		return 0;
	__u32 cur_gen = (*cur) & JF_RULE_GEN_MASK;
	if (cur_gen == 0 || cur_gen != (expected_gen & JF_RULE_GEN_MASK))
		return 0;
	if (rate_limited_out)
		*rate_limited_out = ((*cur) & JF_RULE_GEN_RL_BIT) ? 1 : 0;
	return 1;
}

static __always_inline int jf_try_load_l4_direct(
	void *l4_ptr,
	void *data_end,
	__u8 proto,
	__be16 *sport,
	__be16 *dport,
	int *udp_has_csum,
	int *tcp_syn,
	int *tcp_fin_rst)
{
	if (proto == IPPROTO_UDP) {
		struct udphdr *uh = l4_ptr;
		if ((void *)(uh + 1) > data_end)
			return 0;
		*sport = uh->source;
		*dport = uh->dest;
		if (udp_has_csum)
			*udp_has_csum = uh->check != 0;
		return 1;
	}
	if (proto == IPPROTO_TCP) {
		struct tcphdr *th = l4_ptr;
		if ((void *)(th + 1) > data_end)
			return 0;
		*sport = th->source;
		*dport = th->dest;
		if (tcp_syn)
			*tcp_syn = (th->syn && !th->ack) ? 1 : 0;
		if (tcp_fin_rst)
			*tcp_fin_rst = th->fin | th->rst;
		return 1;
	}
	return 0;
}

#endif /* JUSTFORWARD_COMMON_H */
