; Invariant 09: Agent Panel URL Anti-Drift Rollout & Bounded-Probe Rollback State Machine
; Source: agent/heartbeat.go, server/agentPanelUrlRollout.ts
(set-logic QF_LIA)

; URLs represented as positive canonical IDs
(declare-const verified_url Int)
(declare-const candidate_url Int)
(declare-const active_url_before Int)
(declare-const active_url_after Int)
(declare-const verified_url_after Int)

; Verification preconditions (agent/heartbeat.go)
(declare-const url_valid Bool)
(declare-const lock_ok Bool)
(declare-const candidate_reachable Bool)
(declare-const config_write_ok Bool)

; Bounded probe & deadline state (server/agentPanelUrlRollout.ts)
(declare-const probes_used Int)
(declare-const max_probes Int)
(declare-const elapsed_ms Int)
(declare-const timeout_ms Int)
(declare-const backoff_armed Bool)

; Host rollout status: 0=testing, 1=applied, 2=failed, 3=timeout
(declare-const status_after Int)

; Base Axioms
(assert (and (> verified_url 0) (> candidate_url 0) (distinct verified_url candidate_url)))
(assert (= active_url_before verified_url))
(assert (and (>= max_probes 1) (<= max_probes 3)))
(assert (and (>= timeout_ms 100) (= timeout_ms 15000)))
(assert (>= elapsed_ms 0))

; Agent applies candidate ONLY if valid && lock_ok && reachable && config_write_ok && probes_used <= max_probes && elapsed_ms < timeout_ms
(define-fun switch_allowed () Bool
  (and url_valid lock_ok candidate_reachable config_write_ok (<= probes_used max_probes) (< elapsed_ms timeout_ms)))
(assert (and (>= probes_used 1) (<= probes_used max_probes)))

(assert (= status_after
  (ite switch_allowed 1
    (ite (>= elapsed_ms timeout_ms) 3 2))))

; Anti-drift state transition: active & verified URL switch ONLY on applied (status_after == 1)
(assert (= active_url_after (ite (= status_after 1) candidate_url verified_url)))
(assert (= verified_url_after (ite (= status_after 1) candidate_url verified_url)))
(assert (= backoff_armed (= status_after 2)))

; === MANDATORY NON-VACUITY CHECK (must be sat) ===
(check-sat)

; Theorem 1: Unreachable candidate URL ALWAYS preserves/rolls back to last verified URL (zero panel-URL drift)
(push)
(assert (not (=> (not candidate_reachable)
                 (and (= active_url_after verified_url)
                      (= verified_url_after verified_url)
                      (distinct status_after 1)))))
(check-sat)
(pop)

; Theorem 2: Any failed validation, lock contention, config write failure, or timeout preserves verified_url
(push)
(assert (not (=> (or (not url_valid) (not lock_ok) (not config_write_ok) (>= elapsed_ms timeout_ms))
                 (= active_url_after verified_url))))
(check-sat)
(pop)

; Theorem 3: Rollout always leaves "testing" (0) within bounded probes (<= max_probes) and arms backoff on failure
(push)
(assert (not (and (distinct status_after 0)
                  (<= probes_used max_probes)
                  (=> (= status_after 2) backoff_armed))))
(check-sat)
(pop)

; Theorem 4: Applied state implies active_url == candidate_url == verified_url (consistent convergence)
(push)
(assert (not (=> (= status_after 1)
                 (and (= active_url_after candidate_url) (= verified_url_after candidate_url) candidate_reachable))))
(check-sat)
(pop)
