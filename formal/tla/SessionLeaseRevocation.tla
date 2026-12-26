------------------------- MODULE SessionLeaseRevocation -------------------------
(*
 * TLA+ specification for concurrent user auth session checks, atomic
 * claimSessionLease, single-session replacement, and password-reset / account
 * disable revocation. Proves revoked sessions can NEVER transition back to
 * active or reclaim a user session lease (CEX-8).
 *
 * Models: server/_core/context.ts, server/repositories/sessionRepository.ts,
 *         server/session.ts
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
  Sessions,     \* e.g., {1, 2}
  Workers,      \* e.g., {1, 2}
  MaxTokenVer   \* e.g., 2

SessionStatuses == {"unissued", "active", "revoked"}
WorkerPcs       == {"idle", "verified", "granted", "rejected"}

VARIABLES
  sessionStatus,        \* [Sessions -> SessionStatuses]
  sessionVer,           \* [Sessions -> 0..MaxTokenVer]
  everRevoked,          \* [Sessions -> BOOLEAN]
  userTokenVer,         \* 0..MaxTokenVer
  accountEnabled,       \* BOOLEAN
  leaseOwner,           \* {0} \cup Sessions (0 = null/cleared)
  workerPc,             \* [Workers -> WorkerPcs]
  workerSid,            \* [Workers -> {0} \cup Sessions]
  workerVer,            \* [Workers -> 0..MaxTokenVer]
  revokedGrantObserved  \* BOOLEAN (ghost violation flag)

vars == <<sessionStatus, sessionVer, everRevoked, userTokenVer, accountEnabled,
          leaseOwner, workerPc, workerSid, workerVer, revokedGrantObserved>>

Init ==
  /\ sessionStatus        = [s \in Sessions |-> "unissued"]
  /\ sessionVer           = [s \in Sessions |-> 0]
  /\ everRevoked          = [s \in Sessions |-> FALSE]
  /\ userTokenVer         = 0
  /\ accountEnabled       = TRUE
  /\ leaseOwner           = 0
  /\ workerPc             = [w \in Workers |-> "idle"]
  /\ workerSid            = [w \in Workers |-> 0]
  /\ workerVer            = [w \in Workers |-> 0]
  /\ revokedGrantObserved = FALSE

\* User logs in and receives a fresh unissued session s (replaces any prior active session)
IssueSession(s) ==
  /\ accountEnabled
  /\ sessionStatus[s] = "unissued"
  /\ sessionStatus' = [x \in Sessions |->
       IF x = s THEN "active"
       ELSE IF sessionStatus[x] = "active" THEN "revoked"
       ELSE sessionStatus[x]]
  /\ everRevoked' = [x \in Sessions |->
       IF x # s /\ sessionStatus[x] = "active" THEN TRUE ELSE everRevoked[x]]
  /\ sessionVer' = [sessionVer EXCEPT ![s] = userTokenVer]
  /\ leaseOwner' = s
  /\ UNCHANGED <<userTokenVer, accountEnabled, workerPc, workerSid, workerVer, revokedGrantObserved>>

\* Worker w executes getAuthSessionIdentity and sees an active session before lease claim (TOCTOU window)
StartAuthCheck(w, s) ==
  /\ workerPc[w] = "idle"
  /\ accountEnabled
  /\ sessionStatus[s] = "active"
  /\ sessionVer[s] = userTokenVer
  /\ workerPc'  = [workerPc  EXCEPT ![w] = "verified"]
  /\ workerSid' = [workerSid EXCEPT ![w] = s]
  /\ workerVer' = [workerVer EXCEPT ![w] = sessionVer[s]]
  /\ UNCHANGED <<sessionStatus, sessionVer, everRevoked, userTokenVer, accountEnabled, leaseOwner, revokedGrantObserved>>

\* Concurrent password reset / revoke-all bumps userTokenVer, revokes all active sessions, clears lease
RevokePasswordReset ==
  /\ accountEnabled
  /\ userTokenVer < MaxTokenVer
  /\ userTokenVer'  = userTokenVer + 1
  /\ sessionStatus' = [s \in Sessions |-> IF sessionStatus[s] = "active" THEN "revoked" ELSE sessionStatus[s]]
  /\ everRevoked'   = [s \in Sessions |-> IF sessionStatus[s] = "active" THEN TRUE ELSE everRevoked[s]]
  /\ leaseOwner'    = 0
  /\ UNCHANGED <<sessionVer, accountEnabled, workerPc, workerSid, workerVer, revokedGrantObserved>>

\* Admin disables user account: revokes all active sessions and clears lease
DisableAccount ==
  /\ accountEnabled
  /\ accountEnabled' = FALSE
  /\ sessionStatus'  = [s \in Sessions |-> IF sessionStatus[s] = "active" THEN "revoked" ELSE sessionStatus[s]]
  /\ everRevoked'    = [s \in Sessions |-> IF sessionStatus[s] = "active" THEN TRUE ELSE everRevoked[s]]
  /\ leaseOwner'     = 0
  /\ UNCHANGED <<sessionVer, userTokenVer, workerPc, workerSid, workerVer, revokedGrantObserved>>

\* Atomic claimSessionLease (CEX-8 fix): verifies inside lock/tx that account is enabled,
\* session is still active & unrevoked, tokenVersion matches, and no conflicting lease exists
ClaimSessionLease(w) ==
  /\ workerPc[w] = "verified"
  /\ LET s == workerSid[w]
         v == workerVer[w]
         canClaim ==
           /\ accountEnabled
           /\ sessionStatus[s] = "active"
           /\ ~everRevoked[s]
           /\ sessionVer[s] = userTokenVer
           /\ v = userTokenVer
           /\ (leaseOwner = 0 \/ leaseOwner = s)
     IN
     IF canClaim
     THEN /\ leaseOwner'           = s
          /\ workerPc'             = [workerPc EXCEPT ![w] = "granted"]
          /\ revokedGrantObserved' = (revokedGrantObserved \/ everRevoked[s] \/ ~accountEnabled \/ sessionStatus[s] # "active" \/ v # userTokenVer)
          /\ UNCHANGED <<sessionStatus, sessionVer, everRevoked, userTokenVer, accountEnabled, workerSid, workerVer>>
     ELSE /\ workerPc'      = [workerPc EXCEPT ![w] = "rejected"]
          /\ sessionStatus' = [sessionStatus EXCEPT ![s] = IF @ = "active" THEN "revoked" ELSE @]
          /\ everRevoked'   = [everRevoked   EXCEPT ![s] = IF sessionStatus[s] = "active" THEN TRUE ELSE @]
          /\ UNCHANGED <<sessionVer, userTokenVer, accountEnabled, leaseOwner, workerSid, workerVer, revokedGrantObserved>>

\* Worker completes handling HTTP request and returns to idle
FinishRequest(w) ==
  /\ workerPc[w] \in {"granted", "rejected"}
  /\ workerPc'  = [workerPc  EXCEPT ![w] = "idle"]
  /\ workerSid' = [workerSid EXCEPT ![w] = 0]
  /\ workerVer' = [workerVer EXCEPT ![w] = 0]
  /\ UNCHANGED <<sessionStatus, sessionVer, everRevoked, userTokenVer, accountEnabled, leaseOwner, revokedGrantObserved>>

\* Explicit terminal stuttering step once account is disabled and all in-flight workers have drained
Done ==
  /\ ~accountEnabled
  /\ \A w \in Workers : workerPc[w] = "idle"
  /\ UNCHANGED vars

Next ==
  \/ \E s \in Sessions : IssueSession(s)
  \/ \E w \in Workers, s \in Sessions : StartAuthCheck(w, s)
  \/ RevokePasswordReset
  \/ DisableAccount
  \/ \E w \in Workers : ClaimSessionLease(w)
  \/ \E w \in Workers : FinishRequest(w)
  \/ Done

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

TypeOK ==
  /\ sessionStatus        \in [Sessions -> SessionStatuses]
  /\ sessionVer           \in [Sessions -> 0..MaxTokenVer]
  /\ everRevoked          \in [Sessions -> BOOLEAN]
  /\ userTokenVer         \in 0..MaxTokenVer
  /\ accountEnabled       \in BOOLEAN
  /\ leaseOwner           \in ({0} \cup Sessions)
  /\ workerPc             \in [Workers -> WorkerPcs]
  /\ workerSid            \in [Workers -> ({0} \cup Sessions)]
  /\ workerVer            \in [Workers -> 0..MaxTokenVer]
  /\ revokedGrantObserved \in BOOLEAN

\* 1. CEX-8 core invariant: once a session is revoked, it can NEVER transition back to active
RevokedNeverResurrects ==
  \A s \in Sessions : everRevoked[s] => sessionStatus[s] # "active"

\* 2. Active lease owner is ALWAYS an unrevoked active session matching current userTokenVer on an enabled account
LeaseNeverHeldByRevoked ==
  leaseOwner # 0 =>
    /\ accountEnabled
    /\ sessionStatus[leaseOwner] = "active"
    /\ ~everRevoked[leaseOwner]
    /\ sessionVer[leaseOwner] = userTokenVer

\* 3. Disabled account NEVER holds any active session or session lease
DisabledAccountClean ==
  ~accountEnabled => (leaseOwner = 0 /\ \A s \in Sessions : sessionStatus[s] # "active")

\* 4. No worker EVER grants access to a revoked, disabled, or stale-tokenVersion session
NoRevokedGrant ==
  ~revokedGrantObserved

=============================================================================
