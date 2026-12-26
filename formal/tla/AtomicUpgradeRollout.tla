------------------------- MODULE AtomicUpgradeRollout -------------------------
(*
 * TLA+ specification for JustForward canary-soak-gated batch agent upgrades,
 * crash-loop-safe binary / Docker overlay rollback, and deadlock-free terminal
 * stuttering.
 *
 * Models: server/agentUpgradeRollout.ts, agent/upgrade.go,
 *         server/dockerSelfUpgrade.ts, scripts/docker-entrypoint.sh
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
  CanaryHost,     \* e.g., 1
  WaveHosts,      \* e.g., {2, 3}
  OldVersion,     \* e.g., 1
  NewVersion,     \* e.g., 2
  SoakTicks       \* e.g., 2

AllHosts == {CanaryHost} \cup WaveHosts

VARIABLES
  hostVersion,      \* [AllHosts -> {OldVersion, NewVersion}]
  hostOnline,       \* [AllHosts -> BOOLEAN]
  hasBackup,        \* [AllHosts -> BOOLEAN]
  bootAttempts,     \* [AllHosts -> 0..2]
  canarySoakTicks,  \* 0..SoakTicks
  canarySoaked,     \* BOOLEAN
  waveDispatched,   \* [WaveHosts -> BOOLEAN]
  rolloutHalted     \* BOOLEAN

vars == <<hostVersion, hostOnline, hasBackup, bootAttempts,
          canarySoakTicks, canarySoaked, waveDispatched, rolloutHalted>>

Init ==
  /\ hostVersion     = [h \in AllHosts |-> OldVersion]
  /\ hostOnline      = [h \in AllHosts |-> TRUE]
  /\ hasBackup       = [h \in AllHosts |-> FALSE]
  /\ bootAttempts    = [h \in AllHosts |-> 0]
  /\ canarySoakTicks = 0
  /\ canarySoaked    = FALSE
  /\ waveDispatched  = [h \in WaveHosts |-> FALSE]
  /\ rolloutHalted   = FALSE

\* Stage + atomic swap keeps .bak / previousReleaseDir on disk across restart
SwapBinary(h) ==
  /\ ~rolloutHalted
  /\ hostVersion[h] = OldVersion
  /\ (h = CanaryHost /\ ~canarySoaked) \/ (h \in WaveHosts /\ waveDispatched[h])
  /\ hostVersion'  = [hostVersion  EXCEPT ![h] = NewVersion]
  /\ hasBackup'    = [hasBackup    EXCEPT ![h] = TRUE]
  /\ hostOnline'   = [hostOnline   EXCEPT ![h] = FALSE]
  /\ bootAttempts' = [bootAttempts EXCEPT ![h] = 1]
  /\ UNCHANGED <<canarySoakTicks, canarySoaked, waveDispatched, rolloutHalted>>

\* New binary boots cleanly and completes first register/heartbeat.
\* Wave hosts clean up .bak immediately; CanaryHost retains .bak until soak passes!
HealthyBoot(h) ==
  /\ hostVersion[h] = NewVersion
  /\ ~hostOnline[h]
  /\ bootAttempts[h] <= 2
  /\ hostOnline'   = [hostOnline EXCEPT ![h] = TRUE]
  /\ hasBackup'    = [hasBackup  EXCEPT ![h] = IF h = CanaryHost THEN TRUE ELSE FALSE]
  /\ bootAttempts' = [bootAttempts EXCEPT ![h] = 0]
  /\ UNCHANGED <<hostVersion, canarySoakTicks, canarySoaked, waveDispatched, rolloutHalted>>

\* New binary crashes on boot; after 2 rapid attempts, rollback restores backup.
\* Canary rollback halts wave rollout permanently.
CrashBoot(h) ==
  /\ hostVersion[h] = NewVersion
  /\ ~hostOnline[h]
  /\ hasBackup[h]
  /\ IF bootAttempts[h] < 2
     THEN /\ bootAttempts' = [bootAttempts EXCEPT ![h] = @ + 1]
          /\ UNCHANGED <<hostVersion, hostOnline, hasBackup, rolloutHalted>>
     ELSE /\ hostVersion'   = [hostVersion  EXCEPT ![h] = OldVersion]
          /\ hostOnline'    = [hostOnline   EXCEPT ![h] = TRUE]
          /\ hasBackup'     = [hasBackup    EXCEPT ![h] = FALSE]
          /\ bootAttempts'  = [bootAttempts EXCEPT ![h] = 0]
          /\ rolloutHalted' = IF h = CanaryHost THEN TRUE ELSE rolloutHalted
  /\ UNCHANGED <<canarySoakTicks, canarySoaked, waveDispatched>>

\* Canary soak gate: canary must stay healthy on NewVersion for SoakTicks before waves unlock
CanarySoakStep ==
  /\ ~rolloutHalted
  /\ ~canarySoaked
  /\ hostVersion[CanaryHost] = NewVersion
  /\ hostOnline[CanaryHost]
  /\ canarySoakTicks < SoakTicks
  /\ canarySoakTicks' = canarySoakTicks + 1
  /\ canarySoaked'    = (canarySoakTicks + 1 = SoakTicks)
  /\ hasBackup'       = [hasBackup EXCEPT ![CanaryHost] = IF canarySoakTicks + 1 = SoakTicks THEN FALSE ELSE @]
  /\ UNCHANGED <<hostVersion, hostOnline, bootAttempts, waveDispatched, rolloutHalted>>

\* Canary fails health/latency check during soak window -> roll back to OldVersion & halt wave rollout
CanarySoakFail ==
  /\ ~rolloutHalted
  /\ ~canarySoaked
  /\ hostVersion[CanaryHost] = NewVersion
  /\ hostOnline[CanaryHost]
  /\ hasBackup[CanaryHost]
  /\ hostVersion'     = [hostVersion EXCEPT ![CanaryHost] = OldVersion]
  /\ hasBackup'       = [hasBackup   EXCEPT ![CanaryHost] = FALSE]
  /\ canarySoakTicks' = 0
  /\ rolloutHalted'   = TRUE
  /\ UNCHANGED <<hostOnline, bootAttempts, canarySoaked, waveDispatched>>

\* Wave expansion is strictly gated by completed canary soak + canary online on NewVersion
DispatchWave(h) ==
  /\ h \in WaveHosts
  /\ ~waveDispatched[h]
  /\ ~rolloutHalted
  /\ canarySoaked
  /\ hostOnline[CanaryHost]
  /\ hostVersion[CanaryHost] = NewVersion
  /\ waveDispatched' = [waveDispatched EXCEPT ![h] = TRUE]
  /\ UNCHANGED <<hostVersion, hostOnline, hasBackup, bootAttempts, canarySoakTicks, canarySoaked, rolloutHalted>>

\* Explicit terminal stuttering step so TLC & BFS have ZERO deadlocks upon completion or halt
Done ==
  /\ (rolloutHalted \/ (\A h \in AllHosts : hostVersion[h] = NewVersion /\ hostOnline[h] /\ ~hasBackup[h]))
  /\ UNCHANGED vars

Next ==
  \/ \E h \in AllHosts : SwapBinary(h) \/ HealthyBoot(h) \/ CrashBoot(h)
  \/ CanarySoakStep
  \/ CanarySoakFail
  \/ \E h \in WaveHosts : DispatchWave(h)
  \/ Done

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

TypeOK ==
  /\ hostVersion     \in [AllHosts -> {OldVersion, NewVersion}]
  /\ hostOnline      \in [AllHosts -> BOOLEAN]
  /\ hasBackup       \in [AllHosts -> BOOLEAN]
  /\ bootAttempts    \in [AllHosts -> 0..2]
  /\ canarySoakTicks \in 0..SoakTicks
  /\ canarySoaked    \in BOOLEAN
  /\ waveDispatched  \in [WaveHosts -> BOOLEAN]
  /\ rolloutHalted   \in BOOLEAN

\* 1. Backup MUST remain available whenever any host is booting an unverified NewVersion
BackupRetainedUntilHealthy ==
  \A h \in AllHosts : (hostVersion[h] = NewVersion /\ ~hostOnline[h]) => hasBackup[h]

\* 2. Canary MUST retain its rollback backup throughout the entire pre-wave soak window
CanaryBackupRetainedDuringSoak ==
  (hostVersion[CanaryHost] = NewVersion /\ ~canarySoaked) => hasBackup[CanaryHost]

\* 3. No wave host is ever dispatched until the canary finishes soaking healthy on NewVersion
CanarySoakGatesWaves ==
  (\E h \in WaveHosts : waveDispatched[h]) =>
    (canarySoaked /\ hostVersion[CanaryHost] = NewVersion /\ hostOnline[CanaryHost] /\ ~rolloutHalted)

\* 4. A halted rollout NEVER dispatches any wave host
HaltedBlocksWaves ==
  rolloutHalted => (\A h \in WaveHosts : ~waveDispatched[h])

=============================================================================
