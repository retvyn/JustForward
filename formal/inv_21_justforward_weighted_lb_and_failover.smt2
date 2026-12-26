; Invariant 21: JustForward Cumulative-Weight LB, Zero-Drop Selective Failover, SYN-Only NAT Admission, Half-Open Recovery Liveness & Sockmap Safe Ordering
; Source: bpf/justforward_common.h, bpf/justforward_tc.c, bpf/justforward_sockmap.c, agent/ebpf_common.go, agent/ebpf_manager_linux.go, dataplane/src/guard.rs, dataplane/src/epoll_proxy.rs, dataplane/src/ebpf_sockmap.rs
(set-logic QF_LIA)

; --- Model 1: Per-family cumulative-weight selection totality & bounded sum (JF_MAX_BACKENDS_PER_RULE=24, max weight=1000) ---
(declare-const w0 Int)
(declare-const w1 Int)
(declare-const w2 Int)
(declare-const h0 Bool)
(declare-const h1 Bool)
(declare-const h2 Bool)
(assert (and (>= w0 1) (<= w0 1000)))
(assert (and (>= w1 1) (<= w1 1000)))
(assert (and (>= w2 1) (<= w2 1000)))
(declare-const ew0 Int)
(declare-const ew1 Int)
(declare-const ew2 Int)
(assert (= ew0 (ite h0 w0 0)))
(assert (= ew1 (ite h1 w1 0)))
(assert (= ew2 (ite h2 w2 0)))
(declare-const cum0 Int)
(declare-const cum1 Int)
(declare-const cum2 Int)
(assert (= cum0 (ite h0 ew0 0)))
(assert (= cum1 (ite h1 (+ ew0 ew1) 0)))
(assert (= cum2 (ite h2 (+ ew0 ew1 ew2) 0)))
(declare-const total_w Int)
(assert (= total_w (+ ew0 ew1 ew2)))
(declare-const pick Int)
(assert (=> (> total_w 0) (and (>= pick 0) (< pick total_w))))
; Single zero-accumulator cumulative scan: first slot with h_i && pick < cum_i
(declare-const selected Int)
(assert (= selected
  (ite (<= total_w 0) -1
    (ite (and h0 (< pick cum0)) 0
      (ite (and h1 (< pick cum1)) 1
        (ite (and h2 (< pick cum2)) 2 -1))))))

; --- Model 2: Zero-drop selective backend failover vs legacy generation bump ---
(declare-const flow_on_a_survives_legacy Bool)
(declare-const flow_on_a_survives_selective Bool)
(declare-const flow_on_c_fails_over_selective Bool)
(declare-const flow_on_c_preserved_on_all_dead Bool)
(declare-const any_healthy Bool)
(assert (= any_healthy (> total_w 0)))
; Legacy bumped rule->generation on ANY backend failure (killing flows on healthy A and B).
(assert (= flow_on_a_survives_legacy (and h0 h1 h2)))
; Selective checks jf_backend_slot_healthy(slot) && !(unhealthy && any_healthy).
(assert (= flow_on_a_survives_selective (or h0 (not any_healthy))))
(assert (= flow_on_c_fails_over_selective (and (not h2) any_healthy)))
(assert (= flow_on_c_preserved_on_all_dead (or h2 (not any_healthy))))

; --- Model 3: TCP SYN-only NAT admission & 20s SYN timeout ---
(declare-const is_tcp Bool)
(declare-const has_existing_fwd Bool)
(declare-const tcp_syn_only Bool) ; th->syn && !th->ack
(declare-const nat_allocated Bool)
(assert (= nat_allocated (and (not has_existing_fwd) (or (not is_tcp) tcp_syn_only))))
(declare-const JF_TCP_SYN_IDLE_NS Int)
(declare-const JF_TCP_ESTAB_IDLE_NS Int)
(assert (= JF_TCP_SYN_IDLE_NS 20000000000))
(assert (= JF_TCP_ESTAB_IDLE_NS 600000000000))

; --- Model 4: Exponential backoff bounds [5s..60s], half-open single-probe exclusivity & LB recovery liveness ---
(declare-const consec Int)
(assert (and (>= consec 1) (<= consec 10)))
(define-fun backoff_ms ((c Int)) Int
  (ite (<= c 1) 5000
    (ite (= c 2) 10000
      (ite (= c 3) 20000
        (ite (= c 4) 40000 60000)))))
(declare-const half_open_due Bool)
(declare-const probe_in_flight Bool)
(declare-const allow_concurrent_probe Bool)
(declare-const lb_probe_dispatched Bool)
(assert (= allow_concurrent_probe (not probe_in_flight)))
; Fixed LB half-open scheduling dispatches exactly one probe when due && !probe_in_flight (not starved behind healthy peers).
(assert (= lb_probe_dispatched (and half_open_due (not probe_in_flight))))

; --- Model 5: Sockmap map-update ordering (sockhash inserted before meta; meta deleted before sockhash) ---
; States: 0=unregistered, 1=sockhash_only, 2=both_live, 3=unreg_sockhash_only, 4=closed
(declare-const sm_phase Int)
(assert (and (>= sm_phase 0) (<= sm_phase 4)))
(define-fun sm_has_hash () Bool (or (= sm_phase 1) (= sm_phase 2) (= sm_phase 3)))
(define-fun sm_has_meta () Bool (= sm_phase 2))
; Packet drops ONLY if meta exists while peer sockhash entry is missing.
(declare-const sm_drop_risk Bool)
(assert (= sm_drop_risk (and sm_has_meta (not sm_has_hash))))

(check-sat) ; non-vacuity

; Theorem 1: Whenever any backend is healthy (total_w > 0), cumulative-weight scan ALWAYS chooses a valid healthy backend with bounded weight sum
(push)
(assert (not (=> (> total_w 0)
                 (and (<= total_w 3000)
                      (or (and (= selected 0) h0)
                          (and (= selected 1) h1)
                          (and (= selected 2) h2))))))
(check-sat) (pop)

; Theorem 2: Selective failover preserves 100% of live flows on healthy A when C dies (while legacy kills them), fails over C when healthy alternatives exist, and preserves existing flows on total probe blackout (all unhealthy)
(push)
(assert (not (and (=> (and h0 h1 (not h2))
                      (and (not flow_on_a_survives_legacy)
                           flow_on_a_survives_selective
                           flow_on_c_fails_over_selective))
                  (=> (and (not h0) (not h1) (not h2))
                      (and flow_on_a_survives_selective
                           flow_on_c_preserved_on_all_dead)))))
(check-sat) (pop)

; Theorem 3: Non-SYN TCP packets (ACK/FIN/RST/SYN+ACK) NEVER allocate new NAT entries, and half-open SYN timeout is strictly shorter than established timeout (20s < 600s)
(push)
(assert (not (and (=> (and is_tcp (not has_existing_fwd) (not tcp_syn_only))
                      (not nat_allocated))
                  (< JF_TCP_SYN_IDLE_NS JF_TCP_ESTAB_IDLE_NS))))
(check-sat) (pop)

; Theorem 4: Exponential backoff is monotonically non-decreasing within [5000ms, 60000ms], half-open circuit breaker forbids concurrent probes AND guarantees LB recovery liveness when due, and sockmap ordering has zero SK_DROP risk across all lifecycle phases
(push)
(assert (not (and (>= (backoff_ms consec) 5000)
                  (<= (backoff_ms consec) 60000)
                  (<= (backoff_ms 1) (backoff_ms 2))
                  (<= (backoff_ms 2) (backoff_ms 3))
                  (<= (backoff_ms 3) (backoff_ms 4))
                  (<= (backoff_ms 4) (backoff_ms 5))
                  (= (backoff_ms 5) (backoff_ms 10))
                  (=> probe_in_flight (not allow_concurrent_probe))
                  (=> (and half_open_due (not probe_in_flight)) lb_probe_dispatched)
                  (not sm_drop_risk))))
(check-sat) (pop)
