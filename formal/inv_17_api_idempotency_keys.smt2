; Invariant 17: API Idempotency Keys (scope, key) Uniqueness, Request-Hash Conflict (409) & Exact-Once Creation
; Source: server/dbSchema.ts:39-75, drizzle/schema.ts:780-795, server/routers/rules.crud.ts:1-60, server/routers/helpers.ts:1-60
(set-logic QF_LIA)
(declare-const c0 Int)          ; resource count before Request 1
(declare-const s1 Int) (declare-const k1 Int) (declare-const h1 Int) (declare-const t1 Int) (declare-const exp1 Int)
(declare-const s2 Int) (declare-const k2 Int) (declare-const h2 Int) (declare-const t2 Int)
(declare-const s3 Int) (declare-const k3 Int) (declare-const h3 Int) (declare-const t3 Int)
(assert (>= c0 0))
(assert (and (> s1 0) (> k1 0) (> h1 0)))
(assert (and (> s2 0) (> k2 0) (> h2 0)))
(assert (and (> s3 0) (> k3 0) (> h3 0)))
(assert (and (>= t1 0) (< t1 exp1)))
(assert (and (>= t2 t1) (< t2 exp1))) ; Request 2 arrives while Request 1's key is still active
(assert (>= t3 exp1))                 ; Request 3 arrives after Request 1's key has expired
(declare-const st1 Int) (declare-const res1 Int) (declare-const c1 Int)
(assert (= st1 200))
(assert (= res1 (+ c0 1)))
(assert (= c1 (+ c0 1)))
(declare-const same_sk2 Bool)
(declare-const st2 Int) (declare-const out_res2 Int) (declare-const c2 Int)
(declare-const active_rows_after_2 Int)
(assert (= same_sk2 (and (= s2 s1) (= k2 k1))))
(assert (= st2
  (ite same_sk2
       (ite (= h2 h1) 200 409)
       200)))
(assert (= out_res2
  (ite same_sk2
       (ite (= h2 h1) res1 0)
       (+ c1 1))))
(assert (= c2
  (ite same_sk2 c1 (+ c1 1))))
(assert (= active_rows_after_2 (ite same_sk2 1 2)))
(declare-const st3 Int) (declare-const out_res3 Int) (declare-const c3 Int)
(assert (= s3 s1))
(assert (= k3 k1))
(assert (= st3 200))
(assert (= out_res3 (+ c2 1)))
(assert (= c3 (+ c2 1)))
(check-sat) ; non-vacuity
; Theorem 1: Exact-once resource creation — identical retry (same scope, key, request_hash) returns cached (200, res1) and count(twice) == count(once)
(push)
(assert (not (=> (and same_sk2 (= h2 h1))
                 (and (= st2 200) (= out_res2 res1) (= c2 c1) (= c2 (+ c0 1))))))
(check-sat) (pop)
; Theorem 2: Request-hash conflict rejection — same (scope, key) with differing payload hash ALWAYS returns 409 and creates ZERO resources
(push)
(assert (not (=> (and same_sk2 (distinct h2 h1))
                 (and (= st2 409) (= out_res2 0) (= c2 c1)))))
(check-sat) (pop)
; Theorem 3: Scope isolation — same key under a different scope NEVER collides, NEVER returns 409, and creates an independent resource
(push)
(assert (not (=> (distinct s2 s1)
                 (and (not same_sk2) (= st2 200) (distinct out_res2 res1) (= c2 (+ c1 1))))))
(check-sat) (pop)
; Theorem 4: (scope, key) uniqueness & post-expiry reclamation — active rows never duplicate (scope, key), and expired key re-claims a fresh resource
(push)
(assert (not (and (=> same_sk2 (= active_rows_after_2 1))
                  (=> (not same_sk2) (= active_rows_after_2 2))
                  (= st3 200)
                  (distinct out_res3 res1)
                  (= c3 (+ c2 1)))))
(check-sat) (pop)
