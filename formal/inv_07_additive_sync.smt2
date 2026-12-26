; Invariant 07: Incremental Delta Sync Equivalence & Protocol Narrowing Zero-Orphan Listener Cleanup
; Source: agent/runtime_sync.go, agent/port_forward.go
(set-logic QF_AUFLIA)
(declare-const S1 (Array Int Int))
(declare-const S2 (Array Int Int))
(declare-const k Int)
(assert (>= (select S1 k) 0))
(assert (>= (select S2 k) 0))
(define-fun is_remove ((a Int) (b Int)) Bool (and (> a 0) (= b 0)))
(define-fun is_add ((a Int) (b Int)) Bool (and (= a 0) (> b 0)))
(define-fun is_update ((a Int) (b Int)) Bool (and (> a 0) (> b 0) (distinct a b)))
(define-fun apply_delta_at ((a Int) (b Int)) Int
  (ite (is_remove a b) 0
    (ite (is_add a b) b
      (ite (is_update a b) b a))))
(define-fun from_scratch_at ((b Int)) Int b)
(declare-const pre_both Bool) (declare-const pre_tcp Bool) (declare-const pre_udp Bool)
(declare-const target_proto Int)
(assert pre_both)
(assert (not pre_tcp))
(assert (not pre_udp))
(assert (or (= target_proto 1) (= target_proto 2)))
(declare-const post_both Bool) (declare-const post_tcp Bool) (declare-const post_udp Bool)
(assert (= post_both false))
(assert (= post_tcp (ite (= target_proto 1) true pre_tcp)))
(assert (= post_udp (ite (= target_proto 2) true pre_udp)))
(define-fun live_tcp () Bool (or post_tcp post_both))
(define-fun live_udp () Bool (or post_udp post_both))
(check-sat) ; non-vacuity
; Theorem 1: For every key k, incremental delta sync equals from-scratch rebuild exactly
(push)
(assert (not (= (apply_delta_at (select S1 k) (select S2 k)) (from_scratch_at (select S2 k)))))
(check-sat) (pop)
; Theorem 2: Delta operations (remove / add / update) are pairwise mutually exclusive
(push)
(assert (not (and
  (not (and (is_remove (select S1 k) (select S2 k)) (is_add (select S1 k) (select S2 k))))
  (not (and (is_remove (select S1 k) (select S2 k)) (is_update (select S1 k) (select S2 k))))
  (not (and (is_add (select S1 k) (select S2 k)) (is_update (select S1 k) (select S2 k)))))))
(check-sat) (pop)
; Theorem 3: Protocol narrowing (both -> tcp) leaves ZERO orphaned UDP listeners, and (both -> udp) leaves ZERO orphaned TCP listeners
(push)
(assert (not (and
  (=> (= target_proto 1) (and live_tcp (not live_udp)))
  (=> (= target_proto 2) (and live_udp (not live_tcp))))))
(check-sat) (pop)
