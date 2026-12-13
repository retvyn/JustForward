; Invariant 06: Auth Proof V1/V2 Replay Window, Path/Body Binding, Clock-Skew & <=2-Retry Convergence
; Source: server/agentCrypto.ts, server/agentAuthChallenge.ts, agent/panel_client.go
(set-logic QF_UFLIA)

; --- Part A: V1 Replay Window & Cache TTL (server/agentCrypto.ts:14-17,194,205) ---
(declare-const REPLAY_WINDOW Int)
(declare-const REPLAY_TTL Int)
(assert (= REPLAY_WINDOW 300000))
(assert (= REPLAY_TTL 610000)) ; 2 * 300000 + 10000

(declare-const ts_v1 Int)
(declare-const t1_v1 Int)
(declare-const t2_v1 Int)
(define-fun v1_valid ((now Int) (ts Int)) Bool
  (and (<= (- now ts) REPLAY_WINDOW) (<= (- ts now) REPLAY_WINDOW)))
(assert (v1_valid t1_v1 ts_v1))
(assert (>= t2_v1 t1_v1))
; Replay accepted at t2 iff valid(t2) AND cache entry (t1 + REPLAY_TTL) already expired (<= t2)
(define-fun v1_replay_accepted () Bool
  (and (v1_valid t2_v1 ts_v1) (<= (+ t1_v1 REPLAY_TTL) t2_v1)))

; --- Part B: V2 Challenge Replay Bug Witness & Fixed Expiry (server/agentAuthChallenge.ts:59-76) ---
(declare-const CHAL_VALID Int)
(declare-const CHAL_FUTURE Int)
(assert (= CHAL_VALID 600000))
(assert (= CHAL_FUTURE 1000))

(declare-const issued_v2 Int)
(declare-const t1_v2 Int)
(declare-const t2_v2 Int)
(define-fun v2_valid ((now Int) (issued Int)) Bool
  (and (>= (- now issued) (- 0 CHAL_FUTURE)) (<= (- now issued) CHAL_VALID)))
(assert (>= issued_v2 0))
(assert (v2_valid t1_v2 issued_v2))
(assert (>= t2_v2 t1_v2))

; Legacy expiry (t1 + CHAL_VALID) has real replay counterexample at issued=10000, t1=9500, t2=609500!
(define-fun v2_legacy_expiry ((t1 Int)) Int (+ t1 CHAL_VALID))
; Fixed expiry: max(t1, issued) + CHAL_VALID + 1
(define-fun v2_fixed_expiry ((t1 Int) (issued Int)) Int
  (+ (ite (>= t1 issued) t1 issued) CHAL_VALID 1))

; --- Part C: Path & Body Cryptographic Binding (agent/panel_client.go, server/agentCrypto.ts) ---
; Collision-resistant HMAC/SHA-256 modeled as injective encoding into proof tag
(declare-fun sign_proof (Int Int Int Int Int) Int) ; (version, method, path, body_hash, factor_nonce)
(declare-const ver Int)
(declare-const meth1 Int) (declare-const meth2 Int)
(declare-const path1 Int) (declare-const path2 Int)
(declare-const body1 Int) (declare-const body2 Int)
(declare-const fn1 Int) (declare-const fn2 Int)
; Injectivity axiom for collision-resistant HMAC-SHA256
(assert (=> (= (sign_proof ver meth1 path1 body1 fn1) (sign_proof ver meth2 path2 body2 fn2))
            (and (= meth1 meth2) (= path1 path2) (= body1 body2) (= fn1 fn2))))

; --- Part D: Agent Retry Loop <= 2 Convergence (agent/panel_client.go) ---
; Two one-shot boolean latches: negotiationRetryUsed, rejectionRetryUsed across 4-step transition
(declare-const neg0 Bool) (declare-const rej0 Bool)
(declare-const neg1 Bool) (declare-const rej1 Bool)
(declare-const neg2 Bool) (declare-const rej2 Bool)
(declare-const neg3 Bool) (declare-const rej3 Bool)
(declare-const cont0 Bool) (declare-const cont1 Bool) (declare-const cont2 Bool)
(declare-const retries Int)

(assert (and (not neg0) (not rej0)))
; A retry (cont_i) occurs ONLY if it flips either neg or rej from false to true
(define-fun step_ok ((n_a Bool) (r_a Bool) (n_b Bool) (r_b Bool) (cont Bool)) Bool
  (ite cont
       (or (and (not n_a) n_b (= r_b r_a))
           (and (not r_a) r_b (= n_b n_a)))
       (and (= n_b n_a) (= r_b r_a))))
(assert (step_ok neg0 rej0 neg1 rej1 cont0))
(assert (step_ok neg1 rej1 neg2 rej2 cont1))
(assert (step_ok neg2 rej2 neg3 rej3 cont2))
(assert (=> (not cont0) (not cont1)))
(assert (=> (not cont1) (not cont2)))
(assert (= retries (+ (ite cont0 1 0) (ite cont1 1 0) (ite cont2 1 0))))

; === MANDATORY NON-VACUITY CHECK (must be sat) ===
(check-sat)

; Theorem 1: V1 proof accepted within clock-skew window can NEVER be replayed while still valid
(push)
(assert (not (not v1_replay_accepted)))
(check-sat)
(pop)

; Theorem 2: Legacy V2 expiry in server/agentAuthChallenge.ts:75 HAS a real replay witness (issued=10000, t1=9500, t2=609500)
(push)
(assert (not (and (v2_valid 9500 10000)
                  (v2_valid 609500 10000)
                  (<= (v2_legacy_expiry 9500) 609500))))
(check-sat)
(pop)

; Theorem 3: Fixed V2 expiry max(t1, issued) + 600000 + 1 makes challenge replay IMPOSSIBLE for all t1, t2
(push)
(assert (not (not (and (v2_valid t2_v2 issued_v2) (<= (v2_fixed_expiry t1_v2 issued_v2) t2_v2)))))
(check-sat)
(pop)

; Theorem 4: Any tampering of HTTP method, request path, or body invalidates the auth proof
(push)
(assert (not (=> (or (distinct meth1 meth2) (distinct path1 path2) (distinct body1 body2))
                 (distinct (sign_proof ver meth1 path1 body1 fn1) (sign_proof ver meth2 path2 body2 fn2)))))
(check-sat)
(pop)

; Theorem 5: Agent auth retry loop ALWAYS converges with <= 2 retries (at most 3 total requests)
(push)
(assert (not (<= retries 2)))
(check-sat)
(pop)
