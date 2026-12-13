; Invariant 02: Traffic Accounting Idempotency, Chain Single-Charge Conservation & Multiplier Overflow Freedom
; Source: shared/trafficMultiplier.ts:21-33, server/trafficIngestPipeline.ts:69-91,126-139
(set-logic QF_NIA)

; Constants
(declare-const MAX_SAFE Int)
(declare-const TWO_POW_54 Int)
(assert (= MAX_SAFE 9007199254740991))
(assert (= TWO_POW_54 18014398509481984))

; --- Part A: Report Idempotency on (hostId, producerId, reportId) ---
(declare-const h1 Int) (declare-const p1 Int) (declare-const r1 Int)
(declare-const h2 Int) (declare-const p2 Int) (declare-const r2 Int)
(declare-const report_bytes Int)
(declare-const billed_before Int)
(declare-const billed_after_1 Int)
(declare-const billed_after_2 Int)
(declare-const same_triple Bool)

(assert (>= report_bytes 0))
(assert (>= billed_before 0))
(assert (= same_triple (and (= h1 h2) (= p1 p2) (= r1 r2))))
; First submission not yet claimed -> adds report_bytes
(assert (= billed_after_1 (+ billed_before report_bytes)))
; Second submission claimed iff different triple
(assert (= billed_after_2 (ite same_triple billed_after_1 (+ billed_after_1 report_bytes))))

; --- Part B: Chain Forward-Group Single-Charge Conservation (3 members with distinct IDs) ---
(declare-const id1 Int) (declare-const id2 Int) (declare-const id3 Int)
(declare-const pr1 Int) (declare-const pr2 Int) (declare-const pr3 Int)
(declare-const en1 Bool) (declare-const en2 Bool) (declare-const en3 Bool)
(assert (distinct id1 id2 id3))
(assert (and (> id1 0) (> id2 0) (> id3 0)))

(define-fun lt_member ((pa Int) (ia Int) (pb Int) (ib Int)) Bool
  (or (< pa pb) (and (= pa pb) (< ia ib))))

(define-fun is_first_1 () Bool
  (and en1 (or (not en2) (lt_member pr1 id1 pr2 id2)) (or (not en3) (lt_member pr1 id1 pr3 id3))))
(define-fun is_first_2 () Bool
  (and en2 (or (not en1) (lt_member pr2 id2 pr1 id1)) (or (not en3) (lt_member pr2 id2 pr3 id3))))
(define-fun is_first_3 () Bool
  (and en3 (or (not en1) (lt_member pr3 id3 pr1 id1)) (or (not en2) (lt_member pr3 id3 pr2 id2))))

(declare-const chain_billed_count Int)
(assert (= chain_billed_count
  (+ (ite is_first_1 1 0) (ite is_first_2 1 0) (ite is_first_3 1 0))))

; --- Part C: applyTrafficMultiplier IEEE-754 Overflow Counterexample & Fixed Safe Decomposition ---
(declare-const b1 Int) (declare-const b2 Int)
(declare-const m1 Int) (declare-const m2 Int)
(assert (and (>= b1 0) (<= b1 MAX_SAFE)))
(assert (and (>= b2 0) (<= b2 MAX_SAFE)))
(assert (and (>= m1 1) (<= m1 5000)))
(assert (and (>= m2 1) (<= m2 5000)))

(define-fun exact_mul ((b Int) (m Int)) Int (div (+ (* b m) 50) 100))
(define-fun safe_q ((b Int)) Int (div b 100))
(define-fun safe_r ((b Int)) Int (mod b 100))
(define-fun fixed_mul ((b Int) (m Int)) Int
  (+ (* (safe_q b) m) (div (+ (* (safe_r b) m) 50) 100)))

; Concrete legacy counterexample discovered at 3.60 TB @ 49.99x
(declare-const b_cex Int) (declare-const m_cex Int)
(assert (= b_cex 3603600422150))
(assert (= m_cex 4999))

; --- Part D: Tunnel Multi-Entry / Multi-Exit vs Failover/Port Host Accounting Partition ---
; server/trafficIngestPipeline.ts:69-84
; Tunnel family: 0=gost/realm/justforward (bills entry hosts only), 1=other (bills exit hosts only)
; Host role on tunnel: 0=entry, 1=relay, 2=exit
(declare-const tun_family Int)
(declare-const host_role Int)
(declare-const group_mode Int) ; 0=failover, 1=port, 2=chain
(declare-const tunnel_bills_host Bool)
(declare-const nonchain_member_billed Bool)
(assert (or (= tun_family 0) (= tun_family 1)))
(assert (and (>= host_role 0) (<= host_role 2)))
(assert (and (>= group_mode 0) (<= group_mode 2)))
(assert (= tunnel_bills_host (ite (= tun_family 0) (= host_role 0) (= host_role 2))))
(assert (= nonchain_member_billed (distinct group_mode 2)))

; === MANDATORY NON-VACUITY CHECK (must be sat) ===
(check-sat)

; Theorem 1: Duplicate (hostId, producerId, reportId) is strictly idempotent (zero double-billing)
(push)
(assert (not (=> same_triple (= billed_after_2 billed_after_1))))
(check-sat)
(pop)

; Theorem 2: Chain forward group bills EXACTLY 1 hop when any member is enabled, and 0 when none are enabled
(push)
(assert (not (and (=> (or en1 en2 en3) (= chain_billed_count 1))
                  (=> (and (not en1) (not en2) (not en3)) (= chain_billed_count 0)))))
(check-sat)
(pop)

; Theorem 3: Legacy formula (bytes * m) / 100 overflows IEEE-754 safe integer space on real 3.60 TB counterexample
(push)
(assert (not (and (<= b_cex MAX_SAFE)
                  (<= (exact_mul b_cex m_cex) MAX_SAFE)
                  (> (* b_cex m_cex) TWO_POW_54))))
(check-sat)
(pop)

; Theorem 4: Fixed decomposition equals exact BigInt round-half-up, keeps ALL intermediates <= MAX_SAFE when result <= MAX_SAFE, and preserves 1.0x identity
(push)
(assert (not (and
  (= (fixed_mul b1 m1) (exact_mul b1 m1))
  (= (fixed_mul b1 100) b1)
  (=> (<= (exact_mul b1 m1) MAX_SAFE)
      (and (<= (* (safe_q b1) 100) MAX_SAFE)
           (<= (* (safe_q b1) m1) MAX_SAFE)
           (<= (+ (* (safe_r b1) m1) 50) 495050)
           (<= (fixed_mul b1 m1) MAX_SAFE))))))
(check-sat)
(pop)

; Theorem 5: Fixed applyTrafficMultiplier is monotonically non-decreasing in BOTH bytes and multiplier
(push)
(assert (not (and
  (=> (<= b1 b2) (<= (fixed_mul b1 m1) (fixed_mul b2 m1)))
  (=> (<= m1 m2) (<= (fixed_mul b1 m1) (fixed_mul b1 m2))))))
(check-sat)
(pop)

; Theorem 6: Tunnel accounting bills entry OR exit (never relay, never both entry & exit), while failover/port groups never apply chain single-hop suppression
(push)
(assert (not (and
  (=> (= host_role 1) (not tunnel_bills_host))
  (=> (= tun_family 0) (= tunnel_bills_host (= host_role 0)))
  (=> (= tun_family 1) (= tunnel_bills_host (= host_role 2)))
  (=> (or (= group_mode 0) (= group_mode 1)) nonchain_member_billed))))
(check-sat)
(pop)
