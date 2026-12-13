------------------------- MODULE AtomicUpgradeRollout -------------------------
(*
 * TLA+ specification for JustForward canary-gated batch agent upgrades
 * and crash-loop-safe binary / Docker overlay rollback.
 *
 * Models: server/agentUpgradeRollout.ts, agent/upgrade.go,
 *         server/dockerSelfUpgrade.ts, scripts/docker-entrypoint.sh
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
  CanaryHost,     \* e.g., 1
  WaveHosts,      \* e.g., {2, 3}
  OldVersion,     \* e.g., 1
  NewVersion      \* e.g., 2

AllHosts == {CanaryHost} \cup WaveHosts

VARIABLES
  hostVersion,      \* [AllHosts -> {OldVersion, NewVersion}]
  hostOnline,       \* [AllHosts -> BOOLEAN]
  hasBackup,        \* [AllHosts -> BOOLEAN]
  bootAttempts,     \* [AllHosts -> 0..3]
  waveDispatched,   \* [WaveHosts -> BOOLEAN]
  rolloutHalted     \* BOOLEAN

vars == <<hostVersion, hostOnline, hasBackup, bootAttempts, waveDispatched, rolloutHalted>>

Init ==
  /\ hostVersion    = [h \in AllHosts |-> OldVersion]
  /\ hostOnline     = [h \in AllHosts |-> TRUE]
  /\ hasBackup      = [h \in AllHosts |-> FALSE]
  /\ bootAttempts   = [h \in AllHosts |-> 0]
  /\ waveDispatched = [h \in WaveHosts |-> FALSE]
  /\ rolloutHalted  = FALSE

\* Stage + atomic swap keeps .bak / previousReleaseDir on disk across restart
SwapBinary(h) ==
  /\ hostVersion[h] = OldVersion
  /\ (h = CanaryHost \/ waveDispatched[h])
  /\ hostVersion'  = [hostVersion  EXCEPT ![h] = NewVersion]
  /\ hasBackup'    = [hasBackup    EXCEPT ![h] = TRUE]
  /\ hostOnline'   = [hostOnline   EXCEPT ![h] = FALSE]
  /\ bootAttempts' = [bootAttempts EXCEPT ![h] = 1]
  /\ UNCHANGED <<waveDispatched, rolloutHalted>>

\* New binary boots cleanly and completes first register/heartbeat -> cleans up .bak
HealthyBoot(h) ==
  /\ hostVersion[h] = NewVersion
  /\ ~hostOnline[h]
  /\ bootAttempts[h] <= 2
  /\ hostOnline'   = [hostOnline EXCEPT ![h] = TRUE]
  /\ hasBackup'    = [hasBackup  EXCEPT ![h] = FALSE]
  /\ bootAttempts' = [bootAttempts EXCEPT ![h] = 0]
  /\ UNCHANGED <<hostVersion, waveDispatched, rolloutHalted>>

\* New binary crashes on boot; after >2 rapid attempts, entrypoint/rollback restores backup
CrashBoot(h) ==
  /\ hostVersion[h] = NewVersion
  /\ ~hostOnline[h]
  /\ hasBackup[h]
  /\ IF bootAttempts[h] < 2
     THEN /\ bootAttempts' = [bootAttempts EXCEPT ![h] = @ + 1]
          /\ UNCHANGED <<hostVersion, hostOnline, hasBackup>>
     ELSE /\ hostVersion'  = [hostVersion  EXCEPT ![h] = OldVersion]
          /\ hostOnline'   = [hostOnline   EXCEPT ![h] = TRUE]
          /\ hasBackup'    = [hasBackup    EXCEPT ![h] = FALSE]
          /\ bootAttempts' = [bootAttempts EXCEPT ![h] = 0]
  /\ UNCHANGED <<waveDispatched, rolloutHalted>>

\* Canary gate: only dispatch wave host if canary is healthy (online or already upgraded)
DispatchWave(h) ==
  /\ h \in WaveHosts
  /\ ~waveDispatched[h]
  /\ ~rolloutHalted
  /\ IF ~hostOnline[CanaryHost] /\ hostVersion[CanaryHost] = NewVersion
     THEN /\ rolloutHalted' = TRUE
          /\ UNCHANGED waveDispatched
     ELSE /\ hostOnline[CanaryHost] /\ hostVersion[CanaryHost] = NewVersion
          /\ waveDispatched' = [waveDispatched EXCEPT ![h] = TRUE]
          /\ UNCHANGED rolloutHalted
  /\ UNCHANGED <<hostVersion, hostOnline, hasBackup, bootAttempts>>

Next ==
  \/ \E h \in AllHosts : SwapBinary(h) \/ HealthyBoot(h) \/ CrashBoot(h)
  \/ \E h \in WaveHosts : DispatchWave(h)

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

TypeOK ==
  /\ hostVersion    \in [AllHosts -> {OldVersion, NewVersion}]
  /\ hostOnline     \in [AllHosts -> BOOLEAN]
  /\ hasBackup      \in [AllHosts -> BOOLEAN]
  /\ bootAttempts   \in [AllHosts -> 0..3]
  /\ waveDispatched \in [WaveHosts -> BOOLEAN]
  /\ rolloutHalted  \in BOOLEAN

\* 1. Backup MUST remain available whenever a host is booting an unverified NewVersion
BackupRetainedUntilHealthy ==
  \A h \in AllHosts : (hostVersion[h] = NewVersion /\ ~hostOnline[h]) => hasBackup[h]

\* 2. No wave host is ever dispatched while the canary is offline/unverified on NewVersion
CanaryGatesWaves ==
  (~hostOnline[CanaryHost] /\ hostVersion[CanaryHost] = NewVersion) =>
    \A h \in WaveHosts : ~waveDispatched[h]

=============================================================================
