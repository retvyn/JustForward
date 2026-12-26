------------------------- MODULE FailoverHysteresis -------------------------
(*
 * TLA+ specification for JustForward failover proxy concurrent health probes,
 * cooldown hysteresis (FailoverSeconds / RecoverSeconds), AutoFailback=false
 * hot-reload sticky activeIndex preservation (CEX-7), and valid index bounds.
 *
 * Models: agent/protocol_guard.go
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
  NumTargets,        \* e.g., 3
  FailThreshold,     \* e.g., 2 (models FailoverSeconds cooldown)
  RecoverThreshold,  \* e.g., 2 (models RecoverSeconds cooldown)
  MaxReloads         \* e.g., 1

TargetIds == 0..(NumTargets - 1)

VARIABLES
  autoFailback,  \* BOOLEAN
  healthy,       \* [TargetIds -> BOOLEAN]
  failTicks,     \* [TargetIds -> 0..(FailThreshold - 1)]
  recTicks,      \* [TargetIds -> 0..(RecoverThreshold - 1)]
  activeIdx,     \* TargetIds
  reloadsDone,   \* 0..MaxReloads
  stickyPin      \* {-1} \cup TargetIds (ghost witness for AutoFailback=false stickiness)

vars == <<autoFailback, healthy, failTicks, recTicks, activeIdx, reloadsDone, stickyPin>>

FirstHealthy(h, fallback) ==
  IF \E i \in TargetIds : h[i]
  THEN CHOOSE i \in TargetIds : h[i] /\ \A j \in TargetIds : h[j] => i <= j
  ELSE fallback

UpdateFallback(cur, h, af) ==
  IF h[cur] /\ ~af THEN cur
  ELSE FirstHealthy(h, cur)

\* Update stickyPin witness: if ~af and the previously pinned target is still healthy,
\* stickyPin MUST stay pinned (so any CEX-7 hot-reload reset immediately violates StickyActivePreserved).
NextStickyPin(oldPin, newActive, h, af) ==
  IF af THEN -1
  ELSE IF oldPin \in TargetIds /\ h[oldPin] THEN oldPin
  ELSE IF h[newActive] THEN newActive
  ELSE -1

Init ==
  /\ autoFailback \in BOOLEAN
  /\ healthy      = [t \in TargetIds |-> TRUE]
  /\ failTicks    = [t \in TargetIds |-> 0]
  /\ recTicks     = [t \in TargetIds |-> 0]
  /\ activeIdx    = 0
  /\ reloadsDone  = 0
  /\ stickyPin    = IF autoFailback THEN -1 ELSE 0

\* Health probe failure for target t with hysteresis counter
ProbeFail(t) ==
  /\ recTicks' = [recTicks EXCEPT ![t] = 0]
  /\ IF healthy[t]
     THEN IF failTicks[t] + 1 < FailThreshold
          THEN /\ failTicks' = [failTicks EXCEPT ![t] = @ + 1]
               /\ UNCHANGED <<healthy, activeIdx, stickyPin>>
          ELSE LET newH == [healthy EXCEPT ![t] = FALSE]
                   newA == UpdateFallback(activeIdx, newH, autoFailback)
               IN
               /\ failTicks' = [failTicks EXCEPT ![t] = 0]
               /\ healthy'   = newH
               /\ activeIdx' = newA
               /\ stickyPin' = NextStickyPin(stickyPin, newA, newH, autoFailback)
     ELSE UNCHANGED <<failTicks, healthy, activeIdx, stickyPin>>
  /\ UNCHANGED <<autoFailback, reloadsDone>>

\* Health probe success for target t with recovery cooldown counter
ProbePass(t) ==
  /\ failTicks' = [failTicks EXCEPT ![t] = 0]
  /\ IF ~healthy[t]
     THEN IF recTicks[t] + 1 < RecoverThreshold
          THEN /\ recTicks' = [recTicks EXCEPT ![t] = @ + 1]
               /\ UNCHANGED <<healthy, activeIdx, stickyPin>>
          ELSE LET newH == [healthy EXCEPT ![t] = TRUE]
                   newA == UpdateFallback(activeIdx, newH, autoFailback)
               IN
               /\ recTicks'  = [recTicks EXCEPT ![t] = 0]
               /\ healthy'   = newH
               /\ activeIdx' = newA
               /\ stickyPin' = NextStickyPin(stickyPin, newA, newH, autoFailback)
     ELSE UNCHANGED <<recTicks, healthy, activeIdx, stickyPin>>
  /\ UNCHANGED <<autoFailback, reloadsDone>>

\* Fixed CEX-7 hot-reload: preserves activeIdx across reload before UpdateFallback
HotReload ==
  /\ reloadsDone < MaxReloads
  /\ LET newA == UpdateFallback(activeIdx, healthy, autoFailback)
     IN
     /\ activeIdx'   = newA
     /\ stickyPin'   = NextStickyPin(stickyPin, newA, healthy, autoFailback)
     /\ reloadsDone' = reloadsDone + 1
  /\ UNCHANGED <<autoFailback, healthy, failTicks, recTicks>>

\* Explicit terminal stuttering step (zero deadlocks)
Done ==
  /\ reloadsDone = MaxReloads
  /\ UNCHANGED vars

Next ==
  \/ \E t \in TargetIds : ProbeFail(t) \/ ProbePass(t)
  \/ HotReload
  \/ Done

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

TypeOK ==
  /\ autoFailback \in BOOLEAN
  /\ healthy      \in [TargetIds -> BOOLEAN]
  /\ failTicks    \in [TargetIds -> 0..(FailThreshold - 1)]
  /\ recTicks     \in [TargetIds -> 0..(RecoverThreshold - 1)]
  /\ activeIdx    \in TargetIds
  /\ reloadsDone  \in 0..MaxReloads
  /\ stickyPin    \in ({-1} \cup TargetIds)

\* 1. activeIdx is ALWAYS within valid target bounds 0..(NumTargets - 1)
ValidActiveIndex ==
  activeIdx \in TargetIds

\* 2. Whenever at least one target is healthy, activeIdx ALWAYS points to a healthy target
ActiveHealthyWhenAnyHealthy ==
  (\E t \in TargetIds : healthy[t]) => healthy[activeIdx]

\* 3. Sticky activeIndex invariant (CEX-7): with AutoFailback=false, a healthy pinned active target NEVER loses selection
StickyActivePreserved ==
  (~autoFailback /\ stickyPin \in TargetIds /\ healthy[stickyPin]) => activeIdx = stickyPin

\* 4. Hysteresis counters are mutually exclusive and consistent with current health state
HysteresisCountersConsistent ==
  \A t \in TargetIds :
    /\ (healthy[t]  => recTicks[t] = 0)
    /\ (~healthy[t] => failTicks[t] = 0)

=============================================================================
