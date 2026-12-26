; Invariant 14: 23-Bit eBPF RuleID Namespace, Exit-Bit Bijection (CEX-7) & skb->mark Disjointness
; Source: bpf/justforward_common.h:10-12, agent/ebpf_common.go:16-20, server/agentHeartbeatRoute.ts:63,1149, server/agentStatusRoutes.ts:221-235, bpf/justforward_tc.c:663-666
(set-logic QF_LIA)
(declare-const JF_MARK_PREFIX Int)     ; 0x4A000000 = 1241513984
(declare-const JF_MARK_DIR_IN Int)     ; 0x00800000 = 8388608
(declare-const JF_MARK_RULE_MASK Int)  ; 0x007FFFFF = 8388607 (23-bit rule slot)
(declare-const JF_EXIT_RULE_ID_BIT Int); 0x00400000 = 4194304 (bit 22)
(declare-const JF_BASE_RULE_MASK Int)  ; 0x003FFFFF = 4194303 (22-bit base rule ID)
(assert (= JF_MARK_PREFIX 1241513984))
(assert (= JF_MARK_DIR_IN 8388608))
(assert (= JF_MARK_RULE_MASK 8388607))
(assert (= JF_EXIT_RULE_ID_BIT 4194304))
(assert (= JF_BASE_RULE_MASK 4194303))
(declare-const id1 Int)
(declare-const id2 Int)
(assert (and (> id1 0) (< id1 JF_EXIT_RULE_ID_BIT)))
(assert (and (> id2 0) (< id2 JF_EXIT_RULE_ID_BIT)))
(define-fun mask_exit ((id Int)) Int (+ id JF_EXIT_RULE_ID_BIT))
(define-fun unmask_rule ((raw Int)) Int
  (ite (>= raw JF_EXIT_RULE_ID_BIT) (- raw JF_EXIT_RULE_ID_BIT) raw))
(define-fun is_exit_id ((raw Int)) Bool
  (and (>= raw JF_EXIT_RULE_ID_BIT) (<= raw JF_MARK_RULE_MASK)))
(declare-const id_overflow Int)
(assert (= id_overflow (+ JF_EXIT_RULE_ID_BIT 1))) ; 0x00400001 = 4194305
(define-fun truncated_exit_id ((id Int)) Int
  (+ JF_EXIT_RULE_ID_BIT (mod id 4194304)))
(declare-const dir_in_1 Bool) (declare-const is_exit_1 Bool)
(declare-const dir_in_2 Bool) (declare-const is_exit_2 Bool)
(declare-const tagged_1 Int)  (declare-const tagged_2 Int)
(declare-const mark_1 Int)    (declare-const mark_2 Int)
(assert (= tagged_1 (ite is_exit_1 (mask_exit id1) id1)))
(assert (= tagged_2 (ite is_exit_2 (mask_exit id2) id2)))
(assert (= mark_1 (+ JF_MARK_PREFIX (ite dir_in_1 JF_MARK_DIR_IN 0) tagged_1)))
(assert (= mark_2 (+ JF_MARK_PREFIX (ite dir_in_2 JF_MARK_DIR_IN 0) tagged_2)))
(check-sat) ; non-vacuity
; Theorem 1: Exit-bit tagging is a bijection on (0, 0x00400000), strictly disjoint from entry IDs, and stays inside 23-bit JF_MARK_RULE_MASK
(push)
(assert (not (and (= (unmask_rule (mask_exit id1)) id1)
                  (= (unmask_rule id1) id1)
                  (is_exit_id (mask_exit id1))
                  (not (is_exit_id id1))
                  (distinct (mask_exit id1) id2)
                  (<= (mask_exit id1) JF_MARK_RULE_MASK)
                  (=> (distinct id1 id2) (distinct (mask_exit id1) (mask_exit id2))))))
(check-sat) (pop)
; Theorem 2: CEX-7 exit protocol-block lookup — raw masked exitRuleId NEVER matches DB entry rule id1, whereas unmasked ID ALWAYS recovers id1
(push)
(assert (not (and (distinct (mask_exit id1) id1)
                  (= (unmask_rule (mask_exit id1)) id1))))
(check-sat) (pop)
; Theorem 3: 23-bit overflow witness — id >= 0x00400000 aliases with low ID under (0x00400000 | (id & 0x003FFFFF)), proving 0 < id < 0x00400000 is mandatory
(push)
(assert (not (and (distinct id_overflow 1)
                  (= (truncated_exit_id id_overflow) (mask_exit 1)))))
(check-sat) (pop)
; Theorem 4: skb->mark bitfield non-overlap — (dir_in, is_exit, base_rule_id) is uniquely recoverable from skb->mark
(push)
(assert (not (=> (= mark_1 mark_2)
                 (and (= dir_in_1 dir_in_2) (= is_exit_1 is_exit_2) (= id1 id2)))))
(check-sat) (pop)
