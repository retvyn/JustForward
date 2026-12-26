; Invariant 13: PROXY Protocol v1 Strict Framing, Family Match & CEX-6 Silent PROXY UNKNOWN Spoofing Prevention
; Source: dataplane/src/proxy_proto.rs:12,73-142,248-274, agent/protocol_guard.go:1716-1740,1870-1925
(set-logic QF_LIA)
(declare-const PROXY_V1_MAX_LEN Int)
(assert (= PROXY_V1_MAX_LEN 107))
(declare-const proto_tag Int)
(declare-const has_crlf Bool)
(declare-const total_len Int)
(declare-const printable_ascii Bool)
(declare-const single_space_delims Bool)
(declare-const token_count Int)
(declare-const space_count Int)
(declare-const src_ip_family Int)
(declare-const dst_ip_family Int)
(declare-const src_port Int)
(declare-const dst_port Int)
(declare-const src_port_canon Bool) ; no leading zero / non-digits
(declare-const dst_port_canon Bool)
(declare-const v4_src_len Int) (declare-const v4_dst_len Int) (declare-const v4_sp_len Int) (declare-const v4_dp_len Int)
(declare-const v6_src_len Int) (declare-const v6_dst_len Int) (declare-const v6_sp_len Int) (declare-const v6_dp_len Int)
(assert (and (>= v4_src_len 7) (<= v4_src_len 15) (>= v4_dst_len 7) (<= v4_dst_len 15)))
(assert (and (>= v4_sp_len 1) (<= v4_sp_len 5) (>= v4_dp_len 1) (<= v4_dp_len 5)))
(assert (and (>= v6_src_len 2) (<= v6_src_len 39) (>= v6_dst_len 2) (<= v6_dst_len 39)))
(assert (and (>= v6_sp_len 1) (<= v6_sp_len 5) (>= v6_dp_len 1) (<= v6_dp_len 5)))
(assert (and (>= proto_tag 0) (<= proto_tag 3)))
(assert (or (= src_ip_family 0) (= src_ip_family 4) (= src_ip_family 6)))
(assert (or (= dst_ip_family 0) (= dst_ip_family 4) (= dst_ip_family 6)))
(assert (>= total_len 0))
(assert (>= token_count 0))
(assert (>= space_count 0))
(declare-const legacy_accepts_tcp Bool)
(assert (= legacy_accepts_tcp
  (and has_crlf
       (= token_count 6)
       (or (= proto_tag 1) (= proto_tag 2))
       (>= src_port 0) (<= src_port 65535)
       (>= dst_port 0) (<= dst_port 65535))))
(declare-const reemit_is_unknown Bool)
(assert (= reemit_is_unknown
  (or (= src_ip_family 0) (= dst_ip_family 0) (<= src_port 0) (<= dst_port 0))))
(declare-const strict_family_match Bool)
(assert (= strict_family_match
  (or (and (= proto_tag 1) (= src_ip_family 4) (= dst_ip_family 4))
      (and (= proto_tag 2) (= src_ip_family 6) (= dst_ip_family 6)))))
(declare-const strict_accepts_tcp Bool)
(assert (= strict_accepts_tcp
  (and has_crlf
       (<= total_len PROXY_V1_MAX_LEN)
       printable_ascii
       single_space_delims
       (= token_count 6)
       (= space_count 5)
       strict_family_match
       src_port_canon dst_port_canon
       (>= src_port 1) (<= src_port 65535)
       (>= dst_port 1) (<= dst_port 65535))))
(check-sat) ; non-vacuity
; Theorem 1: CEX-6 witness — legacy parser accepts invalid-IP TCP4 frame and causes silent downgrade to PROXY UNKNOWN
(push)
(assert (not (=> (and has_crlf (= token_count 6) (= proto_tag 1) (= src_ip_family 0) (= dst_ip_family 4) (= src_port 1234) (= dst_port 80))
                 (and legacy_accepts_tcp reemit_is_unknown (not strict_accepts_tcp)))))
(check-sat) (pop)
; Theorem 2: Strict parser rejects ALL invalid IPs, cross-family IP mismatches (TCP4+v6 / TCP6+v4), port 0 / >65535, >107 bytes, or multi-space/control chars
(push)
(assert (not (=> strict_accepts_tcp
  (and (<= total_len PROXY_V1_MAX_LEN)
       printable_ascii
       single_space_delims
       (= space_count 5)
       (distinct src_ip_family 0)
       (distinct dst_ip_family 0)
       (= src_ip_family dst_ip_family)
       (>= src_port 1) (<= src_port 65535)
       (>= dst_port 1) (<= dst_port 65535)))))
(check-sat) (pop)
; Theorem 3: Non-downgrade theorem — NO strictly accepted TCP4/TCP6 frame can EVER silently downgrade to PROXY UNKNOWN on re-encode
(push)
(assert (not (=> strict_accepts_tcp (not reemit_is_unknown))))
(check-sat) (pop)
; Theorem 4: Every valid canonical TCP4 (<=56B) and TCP6 (<=104B) v1 header fits strictly within PROXY_V1_MAX_LEN (107 bytes)
(push)
(assert (not (and (<= (+ 11 v4_src_len 1 v4_dst_len 1 v4_sp_len 1 v4_dp_len 2) PROXY_V1_MAX_LEN)
                  (<= (+ 11 v6_src_len 1 v6_dst_len 1 v6_sp_len 1 v6_dp_len 2) PROXY_V1_MAX_LEN))))
(check-sat) (pop)
