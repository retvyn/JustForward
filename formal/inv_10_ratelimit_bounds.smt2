; Invariant 10: Token-Bucket Saturating Refill, Non-Underflow & Admission Upper-Bound
; Source: dataplane/src/ratelimit.rs:6-127 (rate_burst, refill_locked, wait, set_rate)
(set-logic QF_NRA)

; Constants (dataplane/src/ratelimit.rs:6-8)
(declare-const BURST_MIN Real)
(declare-const BURST_MAX Real)
(declare-const WAIT_CHUNK Real)
(assert (= BURST_MIN 65536.0))
(assert (= BURST_MAX 1048576.0))
(assert (= WAIT_CHUNK 16384.0))

; Rate and clamped burst
(declare-const rate Real)
(declare-const burst Real)
(assert (> rate 0.0))
(assert (= burst
  (ite (< (/ rate 10.0) BURST_MIN) BURST_MIN
    (ite (> (/ rate 10.0) BURST_MAX) BURST_MAX (/ rate 10.0)))))

; Two-step execution over dt1, dt2 >= 0 with saturating refill & chunk admission
(declare-const tok0 Real)
(declare-const dt1 Real) (declare-const dt2 Real)
(declare-const ref1 Real) (declare-const admit1 Real) (declare-const tok1 Real)
(declare-const ref2 Real) (declare-const admit2 Real) (declare-const tok2 Real)

; Dynamic set_rate transition
(declare-const new_rate Real)
(declare-const new_burst Real)
(declare-const tok_after_set_rate Real)

; Base Axioms
(assert (and (>= tok0 0.0) (<= tok0 burst)))
(assert (and (>= dt1 0.0) (>= dt2 0.0)))

; Step 1: saturating refill + non-underflowing admission (ratelimit.rs:89,113-114)
(assert (= ref1 (ite (> (+ tok0 (* rate dt1)) burst) burst (+ tok0 (* rate dt1)))))
(assert (and (>= admit1 0.0) (<= admit1 ref1)))
(assert (= tok1 (- ref1 admit1)))

; Step 2: saturating refill + non-underflowing admission
(assert (= ref2 (ite (> (+ tok1 (* rate dt2)) burst) burst (+ tok1 (* rate dt2)))))
(assert (and (>= admit2 0.0) (<= admit2 ref2)))
(assert (= tok2 (- ref2 admit2)))

; Dynamic set_rate (ratelimit.rs:61-74)
(assert (> new_rate 0.0))
(assert (= new_burst
  (ite (< (/ new_rate 10.0) BURST_MIN) BURST_MIN
    (ite (> (/ new_rate 10.0) BURST_MAX) BURST_MAX (/ new_rate 10.0)))))
(assert (= tok_after_set_rate (ite (> tok2 new_burst) new_burst tok2)))

; === MANDATORY NON-VACUITY CHECK (must be sat) ===
(check-sat)

; Theorem 1: Saturating refill and admission preserve 0 <= tokens <= burst (non-underflow & burst cap)
(push)
(assert (not (and (>= ref1 0.0) (<= ref1 burst)
                  (>= tok1 0.0) (<= tok1 burst)
                  (>= ref2 0.0) (<= ref2 burst)
                  (>= tok2 0.0) (<= tok2 burst))))
(check-sat)
(pop)

; Theorem 2: Cumulative admission upper bound: admitted(dt1 + dt2) <= burst + rate * (dt1 + dt2)
(push)
(assert (not (<= (+ admit1 admit2) (+ burst (* rate (+ dt1 dt2))))))
(check-sat)
(pop)

; Theorem 3: WAIT_CHUNK (16 KiB) <= burst for ALL positive rates (wait() never deadlocks waiting for > burst)
(push)
(assert (not (<= WAIT_CHUNK burst)))
(check-sat)
(pop)

; Theorem 4: Dynamic set_rate preserves 0 <= tok_after_set_rate <= new_burst
(push)
(assert (not (and (>= tok_after_set_rate 0.0) (<= tok_after_set_rate new_burst))))
(check-sat)
(pop)
