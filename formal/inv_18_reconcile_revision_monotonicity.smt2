; Invariant 18: Agent SSE vs Poll Desired-State Revision Monotonicity (C-01) & SO_REUSEPORT Rule Disjointness (C-09)
; Source: agent/actions.go:126-148,232-246,350-366, agent/panel_client.go:1058-1075, agent/heartbeat.go:740-745, dataplane/src/sys.rs:335-385, dataplane/src/guard.rs:20-25
(set-logic QF_LIA)
(declare-const rev_r0 Int)    ; initial desiredLastReceivedRevision
(declare-const rev_a0 Int)    ; initial desiredLastAppliedRevision
(declare-const rev_sse Int)   ; revision delivered by SSE push
(declare-const rev_poll Int)  ; revision delivered by concurrent in-flight Poll response
(assert (>= rev_r0 1))
(assert (and (>= rev_a0 0) (<= rev_a0 rev_r0)))
(assert (>= rev_sse 0))
(assert (>= rev_poll 0))
(define-fun is_stale_rev ((in_rev Int) (cur_rev Int)) Bool
  (and (> cur_rev 0) (or (= in_rev 0) (< in_rev cur_rev))))
(declare-const sse_stale Bool)
(declare-const rev_r1 Int)
(assert (= sse_stale (is_stale_rev rev_sse rev_r0)))
(assert (= rev_r1 (ite sse_stale rev_r0 rev_sse)))
(declare-const poll_stale Bool)
(declare-const rev_r2 Int)
(declare-const wake_heartbeat Bool)
(assert (= poll_stale (is_stale_rev rev_poll rev_r1)))
(assert (= rev_r2 (ite poll_stale rev_r1 rev_poll)))
(assert (= wake_heartbeat poll_stale))
(declare-const rev_unprotected Int)
(assert (= rev_unprotected rev_poll))
(declare-const completed_rev Int)
(declare-const rev_a1 Int)
(assert (and (>= completed_rev 0) (<= completed_rev rev_r2)))
(assert (= rev_a1 (ite (>= completed_rev rev_a0) completed_rev rev_a0)))
(declare-const id_a Int) (declare-const port_a Int) (declare-const proto_a Int) (declare-const workers_a Int)
(declare-const id_b Int) (declare-const port_b Int) (declare-const proto_b Int) (declare-const workers_b Int)
(assert (and (> id_a 0) (> id_b 0)))
(assert (and (>= port_a 1) (<= port_a 65535) (>= port_b 1) (<= port_b 65535)))
(assert (and (>= proto_a 1) (<= proto_a 3) (>= proto_b 1) (<= proto_b 3)))
(assert (and (>= workers_a 1) (>= workers_b 1)))
(define-fun protos_overlap ((pa Int) (pb Int)) Bool
  (or (= pa 3) (= pb 3) (= pa pb)))
(declare-const reuseport_coexist_allowed Bool)
(assert (= reuseport_coexist_allowed
  (or (= id_a id_b)
      (distinct port_a port_b)
      (not (protos_overlap proto_a proto_b)))))
(check-sat) ; non-vacuity
; Theorem 1: C-01 counterexample & monotonic protection — SSE rev N+1 is overwritten by stale poll rev N without guard whereas guarded sync rejects stale poll, triggers heartbeat wake, and preserves rev_r2 >= rev_r1 >= rev_r0
(push)
(assert (not (and (>= rev_r1 rev_r0)
                  (>= rev_r2 rev_r1)
                  (=> (and (= rev_sse (+ rev_r0 1)) (= rev_poll rev_r0))
                      (and (< rev_unprotected rev_sse)
                           poll_stale
                           wake_heartbeat
                           (= rev_r2 rev_sse))))))
(check-sat) (pop)
; Theorem 2: Stale poll with rev=0 or rev < rev_r1 NEVER overwrites received state, and applied revision is monotonically bounded by rev_r2
(push)
(assert (not (and (=> (or (= rev_poll 0) (< rev_poll rev_r1))
                      (and poll_stale (= rev_r2 rev_r1)))
                  (>= rev_a1 rev_a0)
                  (<= rev_a1 rev_r2))))
(check-sat) (pop)
; Theorem 3: C-09 SO_REUSEPORT rule isolation — two distinct rules on the same listen_port with overlapping protocols NEVER coexist
(push)
(assert (not (=> (and (distinct id_a id_b) (= port_a port_b) (protos_overlap proto_a proto_b))
                 (not reuseport_coexist_allowed))))
(check-sat) (pop)
; Theorem 4: Multi-reactor workers of the SAME rule (id_a == id_b) AND sibling TCP-only/UDP-only rules on same port ARE permitted
(push)
(assert (not (and (=> (= id_a id_b) reuseport_coexist_allowed)
                  (=> (and (= port_a port_b) (or (and (= proto_a 1) (= proto_b 2)) (and (= proto_a 2) (= proto_b 1))))
                      reuseport_coexist_allowed))))
(check-sat) (pop)
