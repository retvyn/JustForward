#include "justforward_common.h"

/* sk_skb stream_parser: hand the full arrived TCP segment straight to stream_verdict. */
SEC("sk_skb/stream_parser")
int jf_sockmap_parser(struct __sk_buff *skb)
{
	return skb->len;
}

/* sk_skb stream_verdict: zero-copy kernel TCP redirect between paired sockets registered
 * by Rust dataplane after first-packet DPI / PROXY Protocol approval.
 * Uses kernel socket cookies (SO_COOKIE) so IPv4, IPv6, and IPv4<->IPv6 pairs all work seamlessly. */
SEC("sk_skb/stream_verdict")
int jf_sockmap_verdict(struct __sk_buff *skb)
{
	__u64 cookie = bpf_get_socket_cookie(skb);
	struct jf_sock_meta *meta = bpf_map_lookup_elem(&jf_sock_meta_map, &cookie);
	if (!meta)
		return SK_PASS;

	__u64 peer_key = meta->peer_key;
	__u32 rule_id = meta->rule_id;
	__u32 dir = meta->direction;

	long ret = bpf_sk_redirect_hash(skb, &jf_sockhash_map, &peer_key, 0);
	if (ret != SK_PASS)
		return SK_PASS;

	jf_account_stats(rule_id, (__u64)skb->len, dir);
	return SK_PASS;
}
