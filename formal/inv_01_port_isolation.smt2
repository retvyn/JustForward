; Invariant 01: Dual-Port Listener Partition & Health Endpoint Well-Typedness
; Source: server/index.ts:88-101, server/backendListener.ts:16-17,77-100, server/databaseHealthRoutes.ts:13-25
(set-logic QF_LIA)

; Ports
(declare-const web_port Int)
(declare-const backend_port Int)
(declare-const active_dedicated_backend_port Int)

; Route classes: 0=AgentApi (/api/agent/*, /api/sync, /api/stream), 1=TrpcApi (/api/trpc/*), 2=WebUI, 3=DbHealth (/api/database-health)
(declare-const route Int)
; Database health states: 0=checking, 1=healthy, 2=unavailable, 3=not_configured
(declare-const db_state Int)
(declare-const container_probe Bool)
(declare-const db_configured Bool)

; Responses (HTTP status codes & active handler dispatch flags)
(declare-const web_status Int)
(declare-const backend_status Int)
(declare-const web_serves_agent Bool)
(declare-const web_serves_trpc_or_ui Bool)
(declare-const backend_serves_agent Bool)
(declare-const backend_serves_trpc_or_ui Bool)
(declare-const health_status Int)

; Base Axioms: dual-port production configuration (54321 web, 54322 dedicated agent backend)
(assert (= web_port 54321))
(assert (= backend_port 54322))
(assert (= active_dedicated_backend_port backend_port))
(assert (and (>= route 0) (<= route 3)))
(assert (and (>= db_state 0) (<= db_state 3)))

; Health endpoint status rule (server/databaseHealthRoutes.ts:19-24)
(assert (= health_status
  (ite (and container_probe db_configured (= db_state 2)) 503 200)))

; Web listener (port 54321) dispatch semantics (server/index.ts:86-101)
(assert (= web_serves_agent (and (= route 0) (= active_dedicated_backend_port 0))))
(assert (= web_serves_trpc_or_ui (or (= route 1) (= route 2))))
(assert (= web_status
  (ite (= route 3) health_status
    (ite (and (= route 0) (> active_dedicated_backend_port 0)) 404
      200))))

; Dedicated Agent listener (port 54322) dispatch semantics (server/backendListener.ts:89-99)
(assert (= backend_serves_agent (= route 0)))
(assert (= backend_serves_trpc_or_ui false))
(assert (= backend_status
  (ite (= route 3) health_status
    (ite (= route 0) 200
      404))))

; === MANDATORY NON-VACUITY CHECK (must be sat) ===
(check-sat)

; Theorem 1: Port 54321 blocks all /api/agent/*, /api/sync, /api/stream routes with 404
(push)
(assert (not (=> (= route 0) (and (= web_status 404) (not web_serves_agent)))))
(check-sat)
(pop)

; Theorem 2: Port 54322 blocks all /api/trpc/* and UI routes with 404
(push)
(assert (not (=> (or (= route 1) (= route 2)) (and (= backend_status 404) (not backend_serves_trpc_or_ui)))))
(check-sat)
(pop)

; Theorem 3: Non-health active dispatch surfaces are strictly disjoint across ports 54321 and 54322
(push)
(assert (not (and (not (and web_serves_agent backend_serves_agent))
                  (not (and web_serves_trpc_or_ui backend_serves_trpc_or_ui))
                  (distinct web_port backend_port))))
(check-sat)
(pop)

; Theorem 4: /api/database-health is well-typed (only 200 or 503; 503 iff container probe & configured & unavailable)
(push)
(assert (not (=> (= route 3)
  (and (= web_status backend_status)
       (or (= health_status 200) (= health_status 503))
       (= (= health_status 503) (and container_probe db_configured (= db_state 2)))))))
(check-sat)
(pop)
