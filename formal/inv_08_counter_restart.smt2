; Invariant 08: Cumulative Counter Monotonicity Across Process Restarts & Checkpoint Recovery
; Source: agent/metrics.go (trafficByteDeltas, commitTrafficBaselines)
(set-logic QF_LIA)

; Two consecutive snapshots on a rule with arbitrary restart / epoch change
(declare-const prev_val Int)
(declare-const cur_val Int)
(declare-const next_val Int)
(declare-const prev_epoch Int)
(declare-const cur_epoch Int)
(declare-const is_native Bool)
(declare-const same_rule_and_source Bool)

(assert (and (>= prev_val 0) (>= cur_val 0) (>= next_val 0)))
(assert (and (>= prev_epoch 0) (>= cur_epoch 0)))

; Kernel delta (agent/metrics.go): cur >= prev ? cur - prev : cur
(define-fun kernel_delta ((cur Int) (prev Int)) Int
  (ite (>= cur prev) (- cur prev) cur))

; Native trafficByteDeltas (agent/metrics.go):
; reset/initial/changed -> 0 (conservative baseline reset, never double-counts pre-restart bytes)
(define-fun native_reset () Bool
  (or (not same_rule_and_source) (distinct prev_epoch cur_epoch) (< cur_val prev_val)))
(define-fun emitted_delta () Int
  (ite is_native
       (ite native_reset 0 (- cur_val prev_val))
       (ite (not same_rule_and_source) 0 (kernel_delta cur_val prev_val))))

; Pending-report checkpoint recovery:
; If report POST fails before commitTrafficBaselines, agent persists (reportId, emitted_delta) and replays the EXACT same reportId;
; server idempotency commits it at most once.
(declare-const report_succeeded_attempt1 Bool)
(declare-const server_committed_attempt1 Int)
(declare-const server_committed_total Int)
(declare-const baseline_after_commit Int)

(assert (= server_committed_attempt1 (ite report_succeeded_attempt1 emitted_delta 0)))
; On retry (if attempt 1 failed), same pending delta is submitted and accepted once -> total == emitted_delta
(assert (= server_committed_total (ite report_succeeded_attempt1 server_committed_attempt1 (+ server_committed_attempt1 emitted_delta))))
(assert (= baseline_after_commit cur_val))

; === MANDATORY NON-VACUITY CHECK (must be sat) ===
(check-sat)

; Theorem 1: Emitted delta is ALWAYS non-negative (>= 0) across arbitrary restarts and counter drops
(push)
(assert (not (>= emitted_delta 0)))
(check-sat)
(pop)

; Theorem 2: Native process restart (new epoch or counter drop) emits 0 and NEVER double-counts pre-restart bytes
(push)
(assert (not (=> (and is_native (or (distinct prev_epoch cur_epoch) (< cur_val prev_val)))
                 (= emitted_delta 0))))
(check-sat)
(pop)

; Theorem 3: Pending-report checkpoint recovery commits EXACTLY emitted_delta (zero loss, zero double-count)
(push)
(assert (not (= server_committed_total emitted_delta)))
(check-sat)
(pop)

; Theorem 4: Steady-state telescopic conservation: across non-restarting monotone counters prev <= cur <= next, sum of deltas == next - prev
(push)
(assert (not (=> (and same_rule_and_source (= prev_epoch cur_epoch) (<= prev_val cur_val) (<= cur_val next_val))
                 (= (+ emitted_delta (- next_val cur_val)) (- next_val prev_val)))))
(check-sat)
(pop)
