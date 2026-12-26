------------------------- MODULE AgentReconciliation -------------------------
(*
 * TLA+ specification for JustForward Agent desired-state reconciliation,
 * subset-modeled dual-backend port ownership handoff (GOST / Realm / Go-Guard /
 * Rust-Dataplane), mid-handoff PanelPush guarding, unexpected Rust dataplane
 * crash fallback, and deadlock-free terminal stuttering.
 *
 * Models: agent/actions.go, agent/protocol_guard.go, agent/runtime_sync.go
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
  Ports,        \* e.g., {8080, 8081}
  MaxGen        \* e.g., 2

ActiveBackends == {"gost", "realm", "go_guard", "rust_dataplane"}
Backends       == {"none"} \cup ActiveBackends
Protos         == {"none", "tcp", "udp", "both"}

VARIABLES
  desiredBackend,   \* [Ports -> Backends]
  desiredProto,     \* [Ports -> Protos]
  desiredGen,       \* [Ports -> 0..MaxGen]
  appliedGen,       \* [Ports -> 0..MaxGen]
  activeTcpOwners,  \* [Ports -> SUBSET ActiveBackends]
  activeUdpOwners,  \* [Ports -> SUBSET ActiveBackends]
  dataplaneAlive,   \* BOOLEAN
  dataplaneEnabled, \* BOOLEAN
  handoffLock       \* [Ports -> BOOLEAN]

vars == <<desiredBackend, desiredProto, desiredGen, appliedGen,
          activeTcpOwners, activeUdpOwners, dataplaneAlive, dataplaneEnabled, handoffLock>>

UsesTcp(p) == p \in {"tcp", "both"}
UsesUdp(p) == p \in {"udp", "both"}

EffectiveBackend(b, enabled, alive) ==
  IF b = "rust_dataplane" /\ (~enabled \/ ~alive)
  THEN "go_guard"
  ELSE b

Init ==
  /\ desiredBackend   = [p \in Ports |-> "none"]
  /\ desiredProto     = [p \in Ports |-> "none"]
  /\ desiredGen       = [p \in Ports |-> 0]
  /\ appliedGen       = [p \in Ports |-> 0]
  /\ activeTcpOwners  = [p \in Ports |-> {}]
  /\ activeUdpOwners  = [p \in Ports |-> {}]
  /\ dataplaneAlive   = TRUE
  /\ dataplaneEnabled = TRUE
  /\ handoffLock      = [p \in Ports |-> FALSE]

\* Panel pushes a newer desired state generation for port p.
\* Guarded by ~handoffLock[p] so desiredBackend/desiredProto cannot mutate
\* between BeginHandoff and FinishHandoff (prevents dual-owner bind races).
PanelPush(p, b, pr) ==
  /\ ~handoffLock[p]
  /\ desiredGen[p] < MaxGen
  /\ (b = "none") <=> (pr = "none")
  /\ (b # desiredBackend[p] \/ pr # desiredProto[p])
  /\ (b = "rust_dataplane") => dataplaneEnabled
  /\ desiredBackend' = [desiredBackend EXCEPT ![p] = b]
  /\ desiredProto'   = [desiredProto   EXCEPT ![p] = pr]
  /\ desiredGen'     = [desiredGen     EXCEPT ![p] = @ + 1]
  /\ UNCHANGED <<appliedGen, activeTcpOwners, activeUdpOwners, dataplaneAlive, dataplaneEnabled, handoffLock>>

\* Agent acquires serial port lock and stops conflicting owners before binding new owner.
BeginHandoff(p) ==
  /\ ~handoffLock[p]
  /\ appliedGen[p] < desiredGen[p]
  /\ LET effB == EffectiveBackend(desiredBackend[p], dataplaneEnabled, dataplaneAlive)
     IN
     /\ handoffLock' = [handoffLock EXCEPT ![p] = TRUE]
     /\ activeTcpOwners' = [activeTcpOwners EXCEPT ![p] =
          IF effB = "none" \/ ~UsesTcp(desiredProto[p])
          THEN {}
          ELSE @ \cap {effB}]
     /\ activeUdpOwners' = [activeUdpOwners EXCEPT ![p] =
          IF effB = "none" \/ ~UsesUdp(desiredProto[p])
          THEN {}
          ELSE @ \cap {effB}]
  /\ UNCHANGED <<desiredBackend, desiredProto, desiredGen, appliedGen, dataplaneAlive, dataplaneEnabled>>

\* Agent binds desired backend into kernel port table via set union (exposes any unstopped conflicting owner!).
FinishHandoff(p) ==
  /\ handoffLock[p]
  /\ LET effB == EffectiveBackend(desiredBackend[p], dataplaneEnabled, dataplaneAlive)
     IN
     /\ activeTcpOwners' = [activeTcpOwners EXCEPT ![p] =
          IF effB # "none" /\ UsesTcp(desiredProto[p]) THEN @ \cup {effB} ELSE @]
     /\ activeUdpOwners' = [activeUdpOwners EXCEPT ![p] =
          IF effB # "none" /\ UsesUdp(desiredProto[p]) THEN @ \cup {effB} ELSE @]
     /\ appliedGen'     = [appliedGen EXCEPT ![p] = desiredGen[p]]
     /\ handoffLock'    = [handoffLock EXCEPT ![p] = FALSE]
  /\ UNCHANGED <<desiredBackend, desiredProto, desiredGen, dataplaneAlive, dataplaneEnabled>>

\* Unexpected Rust dataplane crash: removes rust_dataplane ownership and schedules go_guard fallback
DataplaneCrash ==
  /\ dataplaneAlive
  /\ dataplaneAlive'   = FALSE
  /\ dataplaneEnabled' = FALSE
  /\ activeTcpOwners'  = [p \in Ports |-> activeTcpOwners[p] \ {"rust_dataplane"}]
  /\ activeUdpOwners'  = [p \in Ports |-> activeUdpOwners[p] \ {"rust_dataplane"}]
  /\ appliedGen'       = [p \in Ports |->
       IF desiredBackend[p] = "rust_dataplane" /\ desiredGen[p] > 0 /\ ~handoffLock[p] /\ appliedGen[p] = desiredGen[p]
       THEN desiredGen[p] - 1
       ELSE appliedGen[p]]
  /\ UNCHANGED <<desiredBackend, desiredProto, desiredGen, handoffLock>>

\* Explicit terminal stuttering step so TLC & BFS have ZERO deadlocks once all generations converge & crash settled
Done ==
  /\ ~dataplaneAlive
  /\ \A p \in Ports : ~handoffLock[p] /\ desiredGen[p] = MaxGen /\ appliedGen[p] = MaxGen
  /\ UNCHANGED vars

Next ==
  \/ \E p \in Ports, b \in Backends, pr \in Protos : PanelPush(p, b, pr)
  \/ \E p \in Ports : BeginHandoff(p)
  \/ \E p \in Ports : FinishHandoff(p)
  \/ DataplaneCrash
  \/ Done

Spec == Init /\ [][Next]_vars /\ WF_vars(\E p \in Ports : BeginHandoff(p) \/ FinishHandoff(p))

\* --- Safety Invariants ---

TypeOK ==
  /\ desiredBackend   \in [Ports -> Backends]
  /\ desiredProto     \in [Ports -> Protos]
  /\ desiredGen       \in [Ports -> 0..MaxGen]
  /\ appliedGen       \in [Ports -> 0..MaxGen]
  /\ activeTcpOwners  \in [Ports -> SUBSET ActiveBackends]
  /\ activeUdpOwners  \in [Ports -> SUBSET ActiveBackends]
  /\ dataplaneAlive   \in BOOLEAN
  /\ dataplaneEnabled \in BOOLEAN
  /\ handoffLock      \in [Ports -> BOOLEAN]

\* 1. Strict mutual exclusion: at most ONE active backend may own any TCP or UDP lane on any port
SingleOwnerPerLane ==
  \A p \in Ports :
    Cardinality(activeTcpOwners[p]) <= 1 /\ Cardinality(activeUdpOwners[p]) <= 1

\* 2. A dead dataplane never holds any active TCP or UDP listener ownership
DeadDataplaneOwnsNothing ==
  ~dataplaneAlive => \A p \in Ports :
    "rust_dataplane" \notin activeTcpOwners[p] /\ "rust_dataplane" \notin activeUdpOwners[p]

\* 3. Once reconciled (no handoff in flight and appliedGen == desiredGen), no orphan TCP/UDP lane exists
NoOrphanLanesWhenConverged ==
  \A p \in Ports :
    (~handoffLock[p] /\ appliedGen[p] = desiredGen[p]) =>
      /\ (~UsesTcp(desiredProto[p]) => activeTcpOwners[p] = {})
      /\ (~UsesUdp(desiredProto[p]) => activeUdpOwners[p] = {})
      /\ (UsesTcp(desiredProto[p])  => activeTcpOwners[p] = {EffectiveBackend(desiredBackend[p], dataplaneEnabled, dataplaneAlive)})
      /\ (UsesUdp(desiredProto[p])  => activeUdpOwners[p] = {EffectiveBackend(desiredBackend[p], dataplaneEnabled, dataplaneAlive)})

\* 4. Monotonic generation invariant: appliedGen never exceeds desiredGen
AppliedBoundedByDesired ==
  \A p \in Ports : appliedGen[p] <= desiredGen[p]

=============================================================================
