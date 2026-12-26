------------------------- MODULE AtomicUpgradeRollout -------------------------
(*
 * TLA+ specification for JustForward immediate full-batch agent upgrades,
 * crash-loop-safe binary / Docker overlay rollback, and deadlock-free terminal
 * stuttering.
 *
 * Models: server/agentUpgradeRollout.ts, agent/upgrade.go,
 *         server/dockerSelfUpgrade.ts, scripts/docker-entrypoint.sh
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
  Hosts,          \* e.g., {1, 2, 3}
  OldVersion,     \* e.g., 1
  NewVersion      \* e.g., 2

VARIABLES
  batchDispatched,  \* BOOLEAN: single atomic full-batch push dispatches all hosts at once
  hostVersion,      \* [Hosts -> {OldVersion, NewVersion}]
  hostOnline,       \* [Hosts -> BOOLEAN]
  hasBackup,        \* [Hosts -> BOOLEAN]
  bootAttempts,     \* [Hosts -> 0..2]
  hostDone          \* [Hosts -> BOOLEAN]

vars == <<batchDispatched, hostVersion, hostOnline, hasBackup, bootAttempts, hostDone>>

Init ==
  /\ batchDispatched = FALSE
  /\ hostVersion     = [h \in Hosts |-> OldVersion]
  /\ hostOnline      = [h \in Hosts |-> TRUE]
  /\ hasBackup       = [h \in Hosts |-> FALSE]
  /\ bootAttempts    = [h \in Hosts |-> 0]
  /\ hostDone        = [h \in Hosts |-> FALSE]

\* One-click full-batch upgrade pushes all eligible hosts simultaneously without canary hold
DispatchFullBatch ==
  /\ ~batchDispatched
  /\ batchDispatched' = TRUE
  /\ UNCHANGED <<hostVersion, hostOnline, hasBackup, bootAttempts, hostDone>>

\* Stage + atomic swap keeps .bak / previousReleaseDir on disk across restart
SwapBinary(h) ==
  /\ batchDispatched
  /\ ~hostDone[h]
  /\ hostVersion[h] = OldVersion
  /\ hostOnline[h]
  /\ hostVersion'  = [hostVersion  EXCEPT ![h] = NewVersion]
  /\ hasBackup'    = [hasBackup    EXCEPT ![h] = TRUE]
  /\ hostOnline'   = [hostOnline   EXCEPT ![h] = FALSE]
  /\ bootAttempts' = [bootAttempts EXCEPT ![h] = 1]
  /\ UNCHANGED <<batchDispatched, hostDone>>

\* New binary boots cleanly and completes first register/heartbeat; backup is cleaned up
HealthyBoot(h) ==
  /\ hostVersion[h] = NewVersion
  /\ ~hostOnline[h]
  /\ bootAttempts[h] <= 2
  /\ hostOnline'   = [hostOnline   EXCEPT ![h] = TRUE]
  /\ hasBackup'    = [hasBackup    EXCEPT ![h] = FALSE]
  /\ bootAttempts' = [bootAttempts EXCEPT ![h] = 0]
  /\ hostDone'     = [hostDone     EXCEPT ![h] = TRUE]
  /\ UNCHANGED <<batchDispatched, hostVersion>>

\* New binary crashes on boot; after 2 rapid attempts, rollback restores backup independently per host
CrashBoot(h) ==
  /\ hostVersion[h] = NewVersion
  /\ ~hostOnline[h]
  /\ hasBackup[h]
  /\ IF bootAttempts[h] < 2
     THEN /\ bootAttempts' = [bootAttempts EXCEPT ![h] = @ + 1]
          /\ UNCHANGED <<hostVersion, hostOnline, hasBackup, hostDone>>
     ELSE /\ hostVersion'  = [hostVersion  EXCEPT ![h] = OldVersion]
          /\ hostOnline'   = [hostOnline   EXCEPT ![h] = TRUE]
          /\ hasBackup'    = [hasBackup    EXCEPT ![h] = FALSE]
          /\ bootAttempts' = [bootAttempts EXCEPT ![h] = 0]
          /\ hostDone'     = [hostDone     EXCEPT ![h] = TRUE]
  /\ UNCHANGED <<batchDispatched>>

\* Explicit terminal stuttering step so TLC & BFS have ZERO deadlocks upon completion
Done ==
  /\ batchDispatched
  /\ \A h \in Hosts : hostDone[h]
  /\ UNCHANGED vars

Next ==
  \/ DispatchFullBatch
  \/ \E h \in Hosts : SwapBinary(h) \/ HealthyBoot(h) \/ CrashBoot(h)
  \/ Done

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

TypeOK ==
  /\ batchDispatched \in BOOLEAN
  /\ hostVersion     \in [Hosts -> {OldVersion, NewVersion}]
  /\ hostOnline      \in [Hosts -> BOOLEAN]
  /\ hasBackup       \in [Hosts -> BOOLEAN]
  /\ bootAttempts    \in [Hosts -> 0..2]
  /\ hostDone        \in [Hosts -> BOOLEAN]

\* 1. Backup MUST remain available whenever any host is booting an unverified NewVersion
BackupRetainedUntilHealthy ==
  \A h \in Hosts : (hostVersion[h] = NewVersion /\ ~hostOnline[h]) => hasBackup[h]

\* 2. No host ever swaps binary before the full-batch dispatch occurs
SwapRequiresBatchDispatch ==
  \A h \in Hosts : (hostVersion[h] = NewVersion \/ hasBackup[h] \/ hostDone[h]) => batchDispatched

\* 3. Every host that finishes (upgraded or rolled back) is online, clean of backup, with 0 bootAttempts
CompletedHostClean ==
  \A h \in Hosts : hostDone[h] => (hostOnline[h] /\ ~hasBackup[h] /\ bootAttempts[h] = 0)

\* 4. An online host on OldVersion never retains a stale rollback backup
OldVersionNoStaleBackup ==
  \A h \in Hosts : (hostVersion[h] = OldVersion) => (~hasBackup[h] /\ hostOnline[h])

=============================================================================
