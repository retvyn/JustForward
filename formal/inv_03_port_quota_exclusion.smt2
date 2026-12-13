; Invariant 03: Host Port + Protocol Mutual Exclusion & Rule Quota Reservation Upper-Bound
; Source: server/portReservations.ts, server/ruleQuotaReservations.ts, shared/forwardTypes.ts
(set-logic QF_LIA)

; --- Part A: Host Port & L4 Protocol Mutual Exclusion ---
; Protocol encoding: 1 = tcp ({tcp}), 2 = udp ({udp}), 3 = both ({tcp, udp})
(declare-const host_a Int) (declare-const port_a Int) (declare-const proto_a Int)
(declare-const host_b Int) (declare-const port_b Int) (declare-const proto_b Int)
(declare-const granted_a Bool)
(declare-const granted_b Bool)

(assert (and (> host_a 0) (>= port_a 1) (<= port_a 65535) (>= proto_a 1) (<= proto_a 3)))
(assert (and (> host_b 0) (>= port_b 1) (<= port_b 65535) (>= proto_b 1) (<= proto_b 3)))

(define-fun uses_tcp ((p Int)) Bool (or (= p 1) (= p 3)))
(define-fun uses_udp ((p Int)) Bool (or (= p 2) (= p 3)))
(define-fun proto_overlaps ((p1 Int) (p2 Int)) Bool
  (or (and (uses_tcp p1) (uses_tcp p2)) (and (uses_udp p1) (uses_udp p2))))

; Same (host, port) may only be co-granted when L4 protocol sets are strictly disjoint (e.g. tcp vs udp)
(assert granted_a)
(assert (= granted_b (or (distinct host_a host_b) (distinct port_a port_b) (not (proto_overlaps proto_a proto_b)))))

; --- Part B: Concurrent Rule & Port Quota Reservation Upper-Bound (withKeyedTaskLock) ---
(declare-const max_rules Int) (declare-const max_ports Int)
(declare-const db_rules Int) (declare-const db_ports Int)
(declare-const pend_rules Int) (declare-const pend_ports Int)
(declare-const admit Bool)
(declare-const next_pend_rules Int) (declare-const next_pend_ports Int)
(declare-const after_release_rules Int) (declare-const after_release_ports Int)

; Pre-state invariant
(assert (and (> max_rules 0) (> max_ports 0)))
(assert (and (>= db_rules 0) (>= db_ports 0) (>= pend_rules 0) (>= pend_ports 0)))
(assert (<= (+ db_rules pend_rules) max_rules))
(assert (<= (+ db_ports pend_ports) max_ports))

; Admission predicate (server/ruleQuotaReservations.ts:32-42)
(assert (= admit (and (< (+ db_rules pend_rules) max_rules) (< (+ db_ports pend_ports) max_ports))))
(assert (= next_pend_rules (ite admit (+ pend_rules 1) pend_rules)))
(assert (= next_pend_ports (ite admit (+ pend_ports 1) pend_ports)))
; Release after DB commit or rollback (server/ruleQuotaReservations.ts:51-54)
(assert (= after_release_rules (ite admit (- next_pend_rules 1) next_pend_rules)))
(assert (= after_release_ports (ite admit (- next_pend_ports 1) next_pend_ports)))

; === MANDATORY NON-VACUITY CHECK (must be sat) ===
(check-sat)

; Theorem 1: No two simultaneously granted reservations can collide on (host, port) with overlapping TCP/UDP protocol sets
(push)
(assert (not (=> (and granted_a granted_b (= host_a host_b) (= port_a port_b))
                 (not (proto_overlaps proto_a proto_b)))))
(check-sat)
(pop)

; Theorem 2: Any admitted quota reservation strictly preserves db + pending <= max upper bounds
(push)
(assert (not (and (<= (+ db_rules next_pend_rules) max_rules)
                  (<= (+ db_ports next_pend_ports) max_ports))))
(check-sat)
(pop)

; Theorem 3: Quota release never underflows and restores pending count accurately
(push)
(assert (not (and (>= after_release_rules 0)
                  (>= after_release_ports 0)
                  (= after_release_rules pend_rules)
                  (= after_release_ports pend_ports))))
(check-sat)
(pop)
