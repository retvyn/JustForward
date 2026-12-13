; Invariant 04: Out-of-Order (configRevision, statusSeq, bootId) Agent Status Ordering & Liveness Recovery
; Source: server/agentStatusOrdering.ts:35-57, server/agentHeartbeatRoute.ts:159-175, server/agentHeartbeatGate.ts:193-215
(set-logic QF_LIA)

; Current accepted state tuple on server
(declare-const cur_boot Int)
(declare-const cur_rev Int)
(declare-const cur_seq Int)
(declare-const cur_issued Int)

; Incoming out-of-order status message
(declare-const msg_boot Int)
(declare-const msg_rev Int)
(declare-const msg_seq Int)
(declare-const msg_issued Int)

; Transition outputs
(declare-const same_boot Bool)
(declare-const is_stale Bool)
(declare-const accepted Bool)
(declare-const next_boot Int)
(declare-const next_rev Int)
(declare-const next_seq Int)
(declare-const next_issued Int)
(declare-const stable_cache_hit Bool)

; Panel configRevision progression (server/agentHeartbeatRoute.ts:159-175)
(declare-const rev_current Int)
(declare-const rev_floor Int)
(declare-const rev_reported Int)
(declare-const hash_changed Bool)
(declare-const rev_max_floor Int)
(declare-const rev_next Int)

; Base Axioms
(assert (and (>= cur_boot 1) (>= cur_rev 1) (>= cur_seq 0) (>= cur_issued 1)))
(assert (and (>= msg_boot 1) (>= msg_rev 1) (>= msg_seq 0) (>= msg_issued 1)))
(assert (= same_boot (= msg_boot cur_boot)))

; Within the same boot epoch, lexicographic (rev, seq, issuedAt) strictly orders updates;
; across a new boot epoch (agent restart), old seq/issuedAt never deadlock liveness.
(assert (= is_stale
  (and same_boot
       (or (< msg_rev cur_rev)
           (and (= msg_rev cur_rev) (< msg_seq cur_seq))
           (and (= msg_rev cur_rev) (= msg_seq cur_seq) (< msg_issued cur_issued))))))
(assert (= accepted (not is_stale)))
(assert (= next_boot (ite accepted msg_boot cur_boot)))
(assert (= next_rev (ite accepted (ite same_boot msg_rev (ite (> msg_rev cur_rev) msg_rev cur_rev)) cur_rev)))
(assert (= next_seq (ite accepted msg_seq cur_seq)))
(assert (= next_issued (ite accepted msg_issued cur_issued)))

; AgentStableHeartbeatPlanCache.match (server/agentHeartbeatGate.ts:206): bootId mismatch forces cache miss -> full reconcile
(assert (=> (not same_boot) (not stable_cache_hit)))

; nextHostConfigRevision axioms
(assert (and (>= rev_current 0) (>= rev_floor 0) (>= rev_reported 0)))
(assert (= rev_max_floor
  (ite (>= rev_current rev_floor)
       (ite (>= rev_current rev_reported) rev_current rev_reported)
       (ite (>= rev_floor rev_reported) rev_floor rev_reported))))
(assert (= rev_next
  (ite hash_changed
       (+ (ite (>= rev_max_floor 1) rev_max_floor 1) 1)
       (ite (and (> rev_current 0) (>= rev_current rev_max_floor)) rev_current (+ (ite (>= rev_max_floor 1) rev_max_floor 1) 1)))))

; === MANDATORY NON-VACUITY CHECK (must be sat) ===
(check-sat)

; Theorem 1: Within the same bootId, stale revisions/sequences/timestamps are rejected and NEVER overwrite newer state
(push)
(assert (not (=> is_stale (and (not accepted) (= next_rev cur_rev) (= next_seq cur_seq) (= next_issued cur_issued)))))
(check-sat)
(pop)

; Theorem 2: Same-boot state transitions are monotonically non-decreasing in (rev, seq, issuedAt)
(push)
(assert (not (=> same_boot
  (or (> next_rev cur_rev)
      (and (= next_rev cur_rev) (> next_seq cur_seq))
      (and (= next_rev cur_rev) (= next_seq cur_seq) (>= next_issued cur_issued))))))
(check-sat)
(pop)

; Theorem 3: A new bootId (agent restart) ALWAYS recovers liveness (cache misses + fresh statusSeq=0 accepted, no stuck waiting)
(push)
(assert (not (=> (and (not same_boot) (= msg_seq 0))
                 (and (not stable_cache_hit) accepted (= next_boot msg_boot) (>= next_rev cur_rev)))))
(check-sat)
(pop)

; Theorem 4: Panel nextHostConfigRevision NEVER regresses below current/floor/reported revisions, and strictly advances on config change
(push)
(assert (not (and (>= rev_next rev_current)
                  (>= rev_next rev_floor)
                  (>= rev_next rev_reported)
                  (=> hash_changed (> rev_next rev_max_floor)))))
(check-sat)
(pop)
