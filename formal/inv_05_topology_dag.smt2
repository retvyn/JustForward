; Invariant 05: Chained Tunnel / Forward-Group Topology DAG Acyclicity & Bounded-Hop Termination
; Source: shared/forwardGroup.ts:142 (MAX_FORWARD_GROUP_MEMBERS=20), server/linkAccessView.ts:70-105
(set-logic QF_UFLIA)

(declare-const MAX_MEMBERS Int)
(assert (= MAX_MEMBERS 20))

; Strict topological rank for valid chain DAG nodes (0 <= rank(u) < MAX_MEMBERS)
(declare-fun rank (Int) Int)
(declare-fun edge (Int Int) Bool)

; Four arbitrary nodes on any walk n0 -> n1 -> n2 -> n3 -> n4
(declare-const n0 Int) (declare-const n1 Int) (declare-const n2 Int) (declare-const n3 Int) (declare-const n4 Int)
(assert (and (>= (rank n0) 0) (< (rank n0) MAX_MEMBERS)))
(assert (and (>= (rank n1) 0) (< (rank n1) MAX_MEMBERS)))
(assert (and (>= (rank n2) 0) (< (rank n2) MAX_MEMBERS)))
(assert (and (>= (rank n3) 0) (< (rank n3) MAX_MEMBERS)))
(assert (and (>= (rank n4) 0) (< (rank n4) MAX_MEMBERS)))

; DAG construction axiom: every hop edge strictly increases topological rank
(assert (=> (edge n0 n0) (< (rank n0) (rank n0))))
(assert (=> (edge n0 n1) (< (rank n0) (rank n1))))
(assert (=> (edge n1 n0) (< (rank n1) (rank n0))))
(assert (=> (edge n1 n2) (< (rank n1) (rank n2))))
(assert (=> (edge n2 n0) (< (rank n2) (rank n0))))
(assert (=> (edge n2 n3) (< (rank n2) (rank n3))))
(assert (=> (edge n3 n0) (< (rank n3) (rank n0))))
(assert (=> (edge n3 n4) (< (rank n3) (rank n4))))
(assert (=> (edge n4 n0) (< (rank n4) (rank n0))))

; Bounded-hop path length on a chain of K nodes (1 <= K <= MAX_MEMBERS)
(declare-const hop_count Int)
(declare-const start_rank Int)
(declare-const end_rank Int)
(assert (and (>= start_rank 0) (< start_rank MAX_MEMBERS)))
(assert (and (>= end_rank 0) (< end_rank MAX_MEMBERS)))
(assert (>= hop_count 0))
; Each hop increases rank by at least 1
(assert (>= end_rank (+ start_rank hop_count)))

; Visited-set traversal termination bound on arbitrary persisted graph of |V| nodes (server/linkAccessView.ts:70-105)
(declare-const total_vertices Int)
(declare-const visited_before Int)
(declare-const visited_after Int)
(declare-const node_already_visited Bool)
(assert (and (>= total_vertices 0) (>= visited_before 0) (<= visited_before total_vertices)))
(assert (= visited_after (ite node_already_visited visited_before (+ visited_before 1))))
(assert (=> (not node_already_visited) (< visited_before total_vertices)))

; === MANDATORY NON-VACUITY CHECK (must be sat) ===
(check-sat)

; Theorem 1: No 1-, 2-, 3-, 4-, or 5-hop cycle can exist in a valid chain DAG
(push)
(assert (not (and
  (not (edge n0 n0))
  (not (and (edge n0 n1) (edge n1 n0)))
  (not (and (edge n0 n1) (edge n1 n2) (edge n2 n0)))
  (not (and (edge n0 n1) (edge n1 n2) (edge n2 n3) (edge n3 n0)))
  (not (and (edge n0 n1) (edge n1 n2) (edge n2 n3) (edge n3 n4) (edge n4 n0))))))
(check-sat)
(pop)

; Theorem 2: Every DAG hop chain strictly terminates in at most MAX_MEMBERS - 1 = 19 hops
(push)
(assert (not (<= hop_count (- MAX_MEMBERS 1))))
(check-sat)
(pop)

; Theorem 3: Visited-set graph traversal strictly decreases remaining unvisited vertices on every expansion and never exceeds |V|
(push)
(assert (not (and (<= visited_after total_vertices)
                  (=> (not node_already_visited) (< (- total_vertices visited_after) (- total_vertices visited_before))))))
(check-sat)
(pop)
