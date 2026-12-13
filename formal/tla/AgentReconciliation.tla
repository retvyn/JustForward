------------------------- MODULE AgentReconciliation -------------------------
(*
 * TLA+ specification for JustForward Agent desired-state reconciliation,
 * dual-backend port ownership handoff (GOST / Realm / Go-Guard / Rust-Dataplane),
 * and unexpected Rust dataplane crash fallback.
 *
 * Models: agent/actions.go, agent/protocol_guard.go, agent/runtime_sync.go
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
  Ports,        \* e.g., {8080, 8081}
  MaxGen        \* e.g., 3

Backends == {"none", "gost", "realm", "go_guard", "rust_dataplane"}
Protos   == {"none", "tcp", "udp", "both"}

VARIABLES
  desiredBackend,   \* [Ports -> Backends]
  desiredProto,     \* [Ports -> Protos]
  desiredGen,       \* [Ports -> 0..MaxGen]
  appliedGen,       \* [Ports -> 0..MaxGen]
  activeTcpOwner,   \* [Ports -> Backends]
  activeUdpOwner,   \* [Ports -> Backends]
  dataplaneAlive,   \* BOOLEAN
  dataplaneEnabled, \* BOOLEAN
  handoffLock       \* [Ports -> BOOLEAN]

vars == <<desiredBackend, desiredProto, desiredGen, appliedGen,
          activeTcpOwner, activeUdpOwner, dataplaneAlive, dataplaneEnabled, handoffLock>>

UsesTcp(p) == p \in {"tcp", "both"}
UsesUdp(p) == p \in {"udp", "both"}

Init ==
  /\ desiredBackend   = [p \in Ports |-> "none"]
  /\ desiredProto     = [p \in Ports |-> "none"]
  /\ desiredGen       = [p \in Ports |-> 0]
  /\ appliedGen       = [p \in Ports |-> 0]
  /\ activeTcpOwner   = [p \in Ports |-> "none"]
  /\ activeUdpOwner   = [p \in Ports |-> "none"]
  /\ dataplaneAlive   = TRUE
  /\ dataplaneEnabled = TRUE
  /\ handoffLock      = [p \in Ports |-> FALSE]

\* Panel pushes a newer desired state generation for port p
PanelPush(p, b, pr) ==
  /\ desiredGen[p] < MaxGen
  /\ (b = "none") <=> (pr = "none")
  /\ (b = "rust_dataplane") => dataplaneEnabled
  /\ desiredBackend' = [desiredBackend EXCEPT ![p] = b]
  /\ desiredProto'   = [desiredProto   EXCEPT ![p] = pr]
  /\ desiredGen'     = [desiredGen     EXCEPT ![p] = @ + 1]
  /\ UNCHANGED <<appliedGen, activeTcpOwner, activeUdpOwner, dataplaneAlive, dataplaneEnabled, handoffLock>>

\* Agent acquires serial port lock and stops previous conflicting owner before binding new owner
BeginHandoff(p) ==
  /\ ~handoffLock[p]
  /\ appliedGen[p] < desiredGen[p]
  /\ handoffLock' = [handoffLock EXCEPT ![p] = TRUE]
  \* Surgical stop: release conflicting TCP/UDP lanes before new backend binds
  /\ activeTcpOwner' = [activeTcpOwner EXCEPT ![p] =
       IF desiredBackend[p] = "none" \/ ~UsesTcp(desiredProto[p]) \/ @ # desiredBackend[p]
       THEN "none" ELSE @]
  /\ activeUdpOwner' = [activeUdpOwner EXCEPT ![p] =
       IF desiredBackend[p] = "none" \/ ~UsesUdp(desiredProto[p]) \/ @ # desiredBackend[p]
       THEN "none" ELSE @]
  /\ UNCHANGED <<desiredBackend, desiredProto, desiredGen, appliedGen, dataplaneAlive, dataplaneEnabled>>

\* Agent completes binding desired backend (or falls back to go_guard if rust_dataplane died)
FinishHandoff(p) ==
  /\ handoffLock[p]
  /\ LET effBackend ==
           IF desiredBackend[p] = "rust_dataplane" /\ (~dataplaneEnabled \/ ~dataplaneAlive)
           THEN "go_guard" ELSE desiredBackend[p]
     IN
     /\ activeTcpOwner' = [activeTcpOwner EXCEPT ![p] =
          IF UsesTcp(desiredProto[p]) THEN effBackend ELSE "none"]
     /\ activeUdpOwner' = [activeUdpOwner EXCEPT ![p] =
          IF UsesUdp(desiredProto[p]) THEN effBackend ELSE "none"]
     /\ appliedGen'     = [appliedGen EXCEPT ![p] = desiredGen[p]]
     /\ handoffLock'    = [handoffLock EXCEPT ![p] = FALSE]
  /\ UNCHANGED <<desiredBackend, desiredProto, desiredGen, dataplaneAlive, dataplaneEnabled>>

\* Unexpected Rust dataplane crash: disables dataplane and schedules fallback reconciliation to go_guard
DataplaneCrash ==
  /\ dataplaneAlive
  /\ dataplaneAlive'   = FALSE
  /\ dataplaneEnabled' = FALSE
  /\ activeTcpOwner'   = [p \in Ports |-> IF activeTcpOwner[p] = "rust_dataplane" THEN "none" ELSE activeTcpOwner[p]]
  /\ activeUdpOwner'   = [p \in Ports |-> IF activeUdpOwner[p] = "rust_dataplane" THEN "none" ELSE activeUdpOwner[p]]
  /\ appliedGen'       = [p \in Ports |-> IF desiredBackend[p] = "rust_dataplane" /\ desiredGen[p] > 0
                                          THEN desiredGen[p] - 1 ELSE appliedGen[p]]
  /\ UNCHANGED <<desiredBackend, desiredProto, desiredGen, handoffLock>>

Next ==
  \/ \E p \in Ports, b \in Backends, pr \in Protos : PanelPush(p, b, pr)
  \/ \E p \in Ports : BeginHandoff(p)
  \/ \E p \in Ports : FinishHandoff(p)
  \/ DataplaneCrash

Spec == Init /\ [][Next]_vars /\ WF_vars(\E p \in Ports : BeginHandoff(p) \/ FinishHandoff(p))

\* --- Safety Invariants ---

TypeOK ==
  /\ desiredBackend   \in [Ports -> Backends]
  /\ desiredProto     \in [Ports -> Protos]
  /\ activeTcpOwner   \in [Ports -> Backends]
  /\ activeUdpOwner   \in [Ports -> Backends]
  /\ handoffLock      \in [Ports -> BOOLEAN]

\* 1. A dead dataplane never holds any active TCP or UDP listener ownership
DeadDataplaneOwnsNothing ==
  ~dataplaneAlive => \A p \in Ports :
    activeTcpOwner[p] # "rust_dataplane" /\ activeUdpOwner[p] # "rust_dataplane"

\* 2. Once reconciled (no handoff in flight and appliedGen == desiredGen), no orphan TCP/UDP lane exists
NoOrphanLanesWhenConverged ==
  \A p \in Ports :
    (~handoffLock[p] /\ appliedGen[p] = desiredGen[p]) =>
      /\ (~UsesTcp(desiredProto[p]) => activeTcpOwner[p] = "none")
      /\ (~UsesUdp(desiredProto[p]) => activeUdpOwner[p] = "none")
      /\ (UsesTcp(desiredProto[p]) => activeTcpOwner[p] # "none")
      /\ (UsesUdp(desiredProto[p]) => activeUdpOwner[p] # "none")

\* 3. Monotonic generation invariant: appliedGen never exceeds desiredGen
AppliedBoundedByDesired ==
  \A p \in Ports : appliedGen[p] <= desiredGen[p]

=============================================================================
