# WireStride Architecture

WireStride is a transport-level SSH orchestration library. It is not an
application, scheduler, credential manager, packet-analysis engine, or security
sandbox. The library models explicit routes, remote sessions, execution specs,
tool adapters, detached job handles, and batch orchestration.

## Layering

1. Route and session layer
   - `AuthSpec`, `HopSpec`, `RouteSpec`
   - `RouteConnector`
   - `RemoteSession`
2. Execution model
   - `CommandSpec`, `ScriptSpec`, `InteractionSpec`, `ArtifactSpec`
   - `JobRunner`, `InteractiveRunner`
   - `JobHandle`, `JobStatus`, `JobResult`, `InteractiveResult`
3. Tool adapters
   - `CommandAdapter`, `ScriptAdapter`
   - `TcpdumpAdapter`, `DumpcapAdapter`
4. Batch orchestration
   - `ExecutionRequest`
   - `RoutePlan`, `CapturePlan`
   - `BatchRunner`, `BatchObserver`
   - `BatchHandle`, `BatchResult`
   - `ObservationOutcome`, `JobObservation`, `BatchObservation`
5. Optional crash supervision
   - `SupervisionPolicy`, `RecoveryTarget`, `HandleSnapshot`
   - local guardian journal and CLI
   - remote watchdog registry
6. External inventory adapters live outside the core package and should convert
   their own data models into normal `RouteSpec`, `ExecutionRequest`, or
   `CapturePlan` objects.

## Route And Session Boundary

`RouteConnector` is the only component that opens Paramiko SSH connections. It
uses Paramiko `direct-tcpip` channels for jump hosts and exposes a
`ConnectedRoute`. `RemoteSession` wraps the final target client only.

Execution is target-only for the route used to build the session. `RouteConnector`
does not run commands while traversing jump hosts, and `RemoteSession` does not
accept per-call hop overrides. Work on an intermediate hop is represented by a
shorter route: `RouteSpec.prefix_to(index)` creates a route whose target is
that hop.

Topology helpers are pure planning layers. `RoutePlan` and `CapturePlan`
produce ordinary `ExecutionRequest`s with prefix routes; they do not own SSH
connections, remote lifecycle, process stopping, or artifact collection.
`JobRunner` and `BatchRunner` remain the only detached lifecycle owners.

Host-key behavior belongs to `AuthSpec` and `RouteConnector`. The default is
strict host-key checking.

## Execution Boundary

Specs are data. Adapters translate specs into concrete remote commands. Runners
own remote lifecycle.

Detached execution is owned by `JobRunner`:

- atomically reserves an isolated remote workdir before uploading or changing job assets; a reused
  job id fails closed without deleting the existing workdir
- uploads `runner.sh` and `payload.sh`
- writes PID, child PID, exit, stdout, stderr, identity, and artifact metadata
- returns a `JobHandle`
- verifies identity before treating a PID as a WireStride job

Interactive execution is owned by `InteractiveRunner`:

- atomically reserves its remote workdir before uploading payload or credential assets
- opens a PTY-backed SSH channel
- drives configured prompts and inputs
- removes password files on failure paths
- returns an `InteractiveResult`

## Serialization Contract

Built-in spec `to_dict()` and `to_resume_dict()` exports replace environment
values with `[REDACTED]` and omit inline script content by default. Nonempty
environments add `redacted_env=True`; omitted inline content adds
`redacted_content=True`. Built-in `from_dict()` methods reject these marked
payloads rather than executing placeholder values. Missing markers and explicit
`False` remain accepted for unredacted dictionaries; marker values must be
booleans. Environment-free, file-backed non-privileged specs still round-trip
by default. Lossless spec persistence, including `sudo`/`su` credentials,
requires `include_secrets=True`.

Default handle and batch-handle exports still omit credential material that is
required for privileged resume. They redact or omit:

- SSH passwords and key passphrases
- sudo and su passwords
- sensitive interactive input text
- job identity tokens
- secret-bearing serialized batch specs
- env values and inline script content in specs and default handle exports

Sensitive resume capsules require:

```python
handle.to_resume_dict(include_secrets=True)
```

Callers must store those files as secrets. Default handle dictionaries are
useful for diagnostics but may not contain enough information to rehydrate
adapters or verify job identity. Handles can still be deserialized without
rehydrating their redacted specs for status/observation attempts; the normal
job identity checks still apply. Redaction is field-specific: argv/args,
capture filters, environment names, route/artifact paths, and custom adapter
fields remain caller-controlled and are not automatically safe for logs.

## Job Identity Contract

A `JobHandle` contains:

- wrapper PID path
- child PID path
- payload path
- identity marker path
- identity token

`status()` verifies running PIDs against the identity marker, the wrapper's
persisted Linux `(PID, /proc start time)` tuple, and the exact payload argv.
`stop(..., force=False)` refuses to signal a process whose identity cannot be
verified. `force=True` exists for explicit recovery of damaged payload argv
checks, but still requires the handle's token, runner path containment, remote
identity-file verification, and matching process start time before signaling.
Both client paths are gated by the exact PID/start-time lifecycle protocol marker
advertised by the runner and dispatch through a marker-validating lifecycle
subcommand. The action-specific protocol probe alone is not authority to signal:
an unmarked legacy runner, an unsupported marker, or a runner that only spoofs
the probe value fails closed before its legacy `status` or `stop` implementation
can run. Status maps that incompatibility to unknown identity; stop and strict
cleanup status map it to `JobIdentityError`. Forced stop cannot bypass the gate.
For normal dispatched-job cleanup, `JobRunner.cleanup()` and collected-entry
batch cleanup require a compatible `EXITED` result before adapter cleanup,
supervision retirement, or workdir removal; every other `UNKNOWN` result remains
non-terminal and fails without those mutations.

Retained pre-handoff start cleanup instead uses the original in-process
reservation proof and generation checks, without requiring `EXITED` for the
never-dispatched preparation. Serialized handles do not carry this cleanup
authority. See [Failed Detached Starts](api.md#failed-detached-starts) for its
recovery checks and retry boundaries.

The managed batch callback acknowledges ownership after its complete local entry
is published and before supervision side effects begin. Earlier callback failures
remain runner-owned and use the same bounded rollback as preparation interrupts.
An ordinary lost initial reservation reply also retains that fenced recovery
context. Plain custom callbacks keep their existing error behavior: control-flow
interrupts leave their state for callback-owned recovery, while ordinary exceptions
still trigger the existing best-effort start-failure rollback.

Linux is the documented detached-job target. When `setsid` is available,
WireStride starts detached payloads in a new process group and signals that
group during stop/timeout handling.
The payload wrapper owns, cancels, and reaps its timeout and escalation sleepers before publishing
the terminal marker, including the zero-timeout path. If the initial timeout-sleeper
identity read fails, cancellation retries only after proving the process is the
monitor's direct `sleep` child and revalidating its start token before signaling.
An identity that remains unavailable is not signaled; completion may wait for
the sleeper's natural exit. After a valid token-bound exit, direct and
batch `stop_and_collect()` may poll only the exact group-still-visible transition within the
remaining status/terminal-confirmation budget; every other proof failure remains immediate and no
final artifact is exposed before the group is absent.

## Observation Boundary

Batch observation is an explicit query layer over the existing detached-job
identity protocol. `BatchRunner.observe()` returns one side-effect-free
snapshot and does not depend on crash supervision. It opens no background
monitor: polling, freshness, history, and UI delivery belong to the calling
application.

All local inputs are validated before the first SSH connection. Invalid or
duplicate labels, untrusted workdir paths, malformed routes, missing identity
tokens, and invalid observation arguments fail the complete call locally. Once
remote work begins, failures are isolated per route and projected to each label
on that route. A transport timeout, connection failure, or remote-command error
is an `ObservationOutcome`, not a synthetic `JobStatus`.

The distinction is deliberate. `JobState.UNKNOWN` is a successfully received
remote status result whose process identity could not be proven as either
running or exited. A missing remote status response is materially different from
a successfully received `JobState.UNKNOWN` and never proves that a capture
stopped. Similarly, `RUNNING` proves identity-bound process
liveness only, not packet arrival or artifact growth.

For one snapshot, entries are grouped by complete `RouteSpec`. Each route owns
one SSH session, and labels on that route reuse it. Distinct routes execute with
bounded parallelism. Connection setup and all status commands share one
monotonic overall deadline; per-route or per-label work does not receive a
fresh timeout. `BatchRunner.observe()` retains no connection for reuse between
calls; normally completed route tasks close their context-managed sessions
before returning.

For repeated polling, a `BatchObserver` fixes one batch handle and scopes a
small route-session cache to its explicit lifetime. It connects lazily and
reuses at most one healthy session for each complete `RouteSpec` across
sequential snapshots. Each `observe(timeout=...)` call still has an independent
overall deadline and returns an ordinary immutable `BatchObservation`. A cached
session used by a probe with a `TIMEOUT` or `CONNECTION_FAILED` outcome is
discarded and may reconnect on the next poll; unstarted routes keep their
sessions, and a `REMOTE_ERROR` can retain a transport that remains usable.
`close()` is idempotent and context-manager exit closes all cached sessions.
The observer is not a shared concurrent service: callers do not overlap its
operations, and no thread-safety guarantee is made.

For finite deadlines, the built-in route connector receives the remaining
timeout cap, switches first-hop resolution to its bounded path, and is actively
cancelled when the snapshot deadline expires. Each status call receives the
remaining budget as `timeout=`. Injected connectors must cooperate through
`_set_timeout_cap()`/`_enable_bounded_first_hop_resolution()` and `_cancel()` or
`cancel()`; injected runners must honor the status timeout.

Arbitrary extension code cannot be force-killed safely. Observation workers and
connector-cancellation fallbacks are therefore daemon threads. If an injected
connector or runner ignores its bounds, it may outlive the returned snapshot
without blocking process exit. Workers and cancellation helpers each have a
limit of `max_parallel_routes`; at expiry, up to twice that number of threads
can coexist so blocked workers do not prevent cancellation. Helpers do not open
new routes. The `BatchRunner` tracks both live workers and
live cancellation fallbacks and counts them against subsequent calls'
`max_parallel_routes` capacity, preventing unbounded background-thread
accumulation. A call with no free slot produces sanitized `REMOTE_ERROR`
observations. Callers avoid concurrent or overlapping polls on the same runner.

Neither path makes WireStride a scheduler. No observation heartbeat exists
between polls, and session reuse does not extend the point-in-time liveness
claim. Poll cadence, freshness, history, and UI delivery remain application
policy. Observation remains independent of crash supervision.

## Crash Supervision Boundary

Crash supervision is an opt-in layer over detached Linux jobs. It does not
change the default `JobRunner` or `BatchRunner` lifecycle. The strict default
is `SupervisionPolicy(enabled=True, mode="required")`; `mode="best_effort"`
keeps a batch running when daemon or watchdog setup is unavailable and exposes
the reduced protection through `BatchRunner.last_supervision_status`.

Supervision is protection and recovery, not a recording heartbeat. The owner
heartbeat tells the local guardian that its controller is alive, while the
remote lease lets the watchdog stop work after controller loss. Neither signal
replaces a current, identity-verified `observe()` result.

The local guardian owns recovery state. It writes an owner-only SQLite journal
before each remote start, records planned `HandleSnapshot` values immediately,
and marks them start-confirmed after `runner.sh start` succeeds. It stores the
sensitive route/request material needed to reconnect. This material stays local.

Before dispatch, the watchdog publisher creates one generation-bound row without replacing an
existing row. Only a freshly and successfully published Planned row receives the local startup
grace `planned_grace_seconds = max(ceil(remote_lease), 30)` seconds; the sensor publishes that
row with a wire TTL of `planned_grace_seconds + 1` seconds. That single sensor-second
publication-boundary guard does not extend the local controller deadline or create an additional
start-time budget; the journal's `lease_duration` remains the configured live value.
An exact same-generation row is retained only while its lease is strictly later than the remote
host's current epoch; retention does not reset its remaining sensor-lease window or grant new
grace. A due or expired exact row remains unchanged, returns its canonical lease epoch, and
becomes recovery-owned locally while refusing the start in both modes, immediately due
controller-side without new grace. Never-dispatched proof
then drives exact-generation unregister and a durable fence before destructive cleanup; the local
guardian can resume that sequence after controller failure. The floor is bounded expiry grace, not
a start-time budget: slower starts may still fail safely.
After dispatch, confirmation proves the dedicated process group, revalidates the unchanged running
snapshot and registration generation, and republishes that generation with the configured live
lease under the same per-job lock. The local row becomes start-confirmed only after that active
publication is acknowledged. Scanner retirement wins the lock race and makes confirmation fail in
both modes. An ambiguous activation remains remotely exposed and durably unconfirmed so recovery,
rather than a successful caller handle, owns the generation.

An interrupt after a recovery-owned planned-publication callback returns but before runner dispatch
first attempts exact-generation never-dispatched proof. Only a successfully returned proof makes
synchronous batch rollback ready: it fences and unregisters that generation before destructive
cleanup, retires completed rollbacks, and stops the heartbeat. After ownership acknowledgment,
ambiguous callback completion, failed proof, or attempted runner dispatch retains all active
journal generations and workdirs for guardian
recovery without artifact/workdir cleanup or retirement. If a later unregister or journal fence
fails, that affected generation and workdir remain recoverable even when completed sibling
rollbacks retire. Heartbeat shutdown remains best-effort, and no secondary failure masks the
original `KeyboardInterrupt` or `SystemExit` object.

During recovery collection, a guardian temp directory remains disposable until
its artifact source paths are durably recorded in the journal. Any exception,
including process interruption, removes an unjournaled temp directory. If a
journal operation may have committed before its refetch failed, the guardian
preserves the files rather than deleting possibly referenced recovery data.

The remote watchdog owns only remote stop safety. It runs below
`remote_base_dir/.wirestride-watchdog`, receives no SSH credentials and no
sudo/su passwords, and can only use registered stop metadata to terminate jobs
whose local lease expired. The remote registry does not store the job identity
token. Its stop command reads the existing remote identity marker and checks it
with a token digest before signalling. The watchdog preserves remote artifacts
for later local collection; it cannot copy files to the operator machine.
If the local guardian cannot be verified, the remote watchdog is not registered
because no independent process would renew the lease. If only remote watchdog
setup fails in best-effort mode, the local guardian remains active for later
stop/collect recovery but remote lease expiry cannot stop the job.
Lease timing has two explicit clock domains. The sensor owns the authoritative
wall-clock expiry: registration uploads a relative TTL, samples `date +%s`
under the per-job lock, and atomically publishes the derived `LEASE_UNTIL`.
The controller owns only renewal scheduling: it records a `CLOCK_BOOTTIME`
deadline plus Linux boot identity and either a time-namespace identity bound to the
namespace's validated `boottime` offset or a verified release-bound legacy identity.
The acknowledged sensor
epoch is observational and is never ordered against a controller value or an
epoch from another host. Journal metadata also records the lease protocol and
whether publication was confirmed.

Successful publication is acknowledged only after the atomic move with an
exact nonce- and registration-bound marker; remote-stopped and generation
conflict refusals bind the same nonce. A missing, duplicate, malformed, or
transport-lost acknowledgement remains ambiguous and cannot become confirmed
local state. HUP/INT/TERM exit through cleanup before any later CAS step, and a
best-effort controller cleanup removes the unique uploaded temp file even when
the remote shell never starts. If that transport remains unavailable, a later
successful watchdog setup scavenges aged job-upload temps. Retrying the same
generation can safely confirm an already committed publication.

Protocol 5 derives a full SHA-256 job key and a full SHA-256 registration-generation key. Its
active row is the non-hidden `jobs/\v5-<job-key>-<generation-key>.job`, so the frozen Protocol 4
scanner still discovers it through `jobs/*.job`, while a delayed Protocol 4 mutation of the
historical `jobs/<job-id>.job` path cannot touch a newer Protocol 5 generation. The literal
backslash prefix is POSIX-valid but has always been rejected in public remote leaf names, making
the internal and historical namespaces disjoint. Legacy rows keep the historical path. Every
current sidecar, lock, and transaction temporary uses only those fixed-length keys in its
basename; caller-controlled job ids and registration ids therefore do not consume remote
`NAME_MAX` space.

Protocol 5 performs a root-wide generation-admission transaction before the journal can enter its
remote-exposure state or any wrapper/row upload can begin. Under a separate nonblocking global
`flock`—never nested with a job or operation lock—it atomically publishes a private, byte-exact
reservation binding the frozen admission protocol and limit, job key, generation key, and
registration id. Only an exact acknowledgement persists `remote_generation_admitted=True`.
Every Protocol 5 mutator and generation-bound stop wrapper revalidates that immutable reservation
before allocating or changing row, wrapper, operation-lock, receipt, intent, or tombstone state.
An already admitted generation remains usable after sealing. The admission scan counts every
directory entry conservatively with shell builtins and reads/hashes only the exact current-generation
path. Foreign, malformed, directory, or symlink entries consume slots but are never trusted; more
than K entries fails closed without a per-entry external-process fanout.

The frozen admission limit is 4096 generations per watchdog root. The Kth reservation seals the
root before success is acknowledged; a crash that leaves K exact reservations without the seal is
repaired by the next admission pass, and K+1 receives exact capacity without a reservation.
Reservations, the global admission lock/seal, stable per-job operation locks, strict receipts, and
terminal tombstones are monotonic safety authorities: they have no TTL, GC, or reuse path. This
bounds permanent Protocol 5 safety files to approximately `3K + O(1)` per root (one reservation per
generation, at most one stable operation lock per admitted job, and one mutually exclusive terminal
tombstone or strict receipt per terminal generation, plus root-wide authorities). Active rows,
wrappers, intents, compatibility markers, and transaction temporaries are not permanent terms in
that bound and retain their own lifecycle. Capacity exhaustion is pre-exposure: required mode fails,
while best-effort remains local-only, and neither path creates a strict receipt or invokes a remote
stop. Recovery requires a never-before-used `remote_base_dir`, and rotation is permitted only after
the old root has no jobs, owner/guardian, controller or renewer, or in-flight/orphan remote helper.
The old root and its admission or safety authorities must never be deleted, reset, or reused.

Initial planned or active registration, and any publication while a current row is unconfirmed,
upload a private, attempt-unique mode-`0600` stop-wrapper candidate and a registry template
without an expiry. For an already confirmed current generation, a subsequent publication
(including activation or renewal) initially uploads only the registry template; the helper
validates the existing exact canonical generation-bound wrapper and requests a candidate only with
the exact nonce- and registration-bound `WIRESTRIDE_STOP_WRAPPER_REQUIRED_V1` marker. WireStride then
uploads that private candidate and retries the publication once. Under the job lock and stable
operation `flock`, the helper validates an existing exact canonical wrapper or atomically
publishes the candidate when needed; only then does it publish the row. The row stores only a short,
conservatively size-bounded loader. That loader opens the
canonical wrapper, checks the path as a non-symlink regular file without localized `stat` labels,
binds its inherited descriptor through the same locale-neutral regular-file predicate plus inode,
owner, mode, link count, byte size, and SHA-256, and executes it through that descriptor. The
larger wrapper embeds the runner stop directly rather than placing it in another `sh -c` argument.
While holding the per-job lock and stable operation `flock`, the remote host adds the applicable
relative TTL to its own current epoch immediately before atomic row publication. The live TTL is
`ceil(remote_lease) + 1` seconds, including exactly one sensor-second publication-boundary guard.
Only a freshly and successfully published Planned row uses the local
`planned_grace_seconds = max(ceil(remote_lease), 30)` startup grace and publishes
`planned_grace_seconds + 1` seconds as its wire TTL; that guard does not extend the local
controller deadline or create an additional start-time budget. Planned creation never overwrites
an existing row. A same-generation planned retry reads and validates the remote epoch under those
locks and acknowledges retention only for a strictly future existing lease; retention does not
reset that lease window or grant new grace. Active registration and renewal
use the guarded live TTL. A fresh nonce and the registration generation bind every publication,
retention, expiry, and refusal acknowledgement. Only one exact acknowledgement line confirms the
mutation; its sensor epoch is copied into the local journal solely as the authoritative remote
watchdog expiry for that sensor.
Before each registry upload, the controller takes one `CLOCK_BOOTTIME` snapshot bound to the current
boot ID and either the time-namespace inode plus validated `boottime` offset or the verified
release-bound legacy identity. A confirmed live attempt records a
local scheduling deadline at attempt start plus the configured duration; a planned attempt uses its
startup-grace duration. A missing,
duplicate, malformed, or transport-lost acknowledgement records the current attempt as unconfirmed
and due immediately, so uncertainty cannot create apparent renewal headroom. Successful
republication migrates legacy, malformed, unconfirmed, and old-clock metadata on
otherwise decodable current Protocol 5 rows. A well-formed lease protocol version newer than the
guardian supports is never migrated or renewed; its journal payload remains untouched until
WireStride and the guardian are upgraded.
If registry or wrapper upload/publication raises, WireStride best-effort removes only the exact
randomized row and wrapper-upload paths. The scan loop also sweeps owner-owned, mode-`0600`,
single-link regular current temporaries matching the fixed hashed row-upload, wrapper-upload,
strict-upload, wrapper-publication, claim, strict-receipt, terminal-tombstone, and compatibility
marker patterns after ten minutes, at most once per minute. The predecessor's original
`jobs/*.job.tmp-*` sweep remains byte-for-byte reconstructable; fresh uploads and every unsafe or
nonmatching filesystem entry remain untouched. Current temp and row gates use locale-neutral
regular-file predicates rather than localized `stat` type names. Deterministic writers use a single
atomic write or an already-open, inode-validated descriptor and revalidate beneath the stable
operation `flock`, so a concurrent stale-temp unlink cannot recreate or publish partial canonical
state.
Final unregister writes both a minimal compatibility marker outside the active `jobs/*.job` scan
path and a permanent current-protocol tombstone before it removes the row and exact wrapper under
the per-job lock and operation `flock`. Each record contains only the job id, a random non-secret
32-character lowercase-hex registration generation, `remote_stopped` status, and retirement time.
The locks make a concurrent renewal either publish before those records or observe them and refuse
publication; the tombstone continues to fence a delayed same-generation writer after the
compatibility marker's cleanup TTL. A new generation may safely reuse the same job id, while late
renewals or unregisters from the retired generation cannot replace or remove it. Legacy journal
entries without a generation use their job id as a stable compatibility generation.
Stale per-job locks are moved through a fixed sibling reclaim barrier and
revalidated by directory identity plus owner PID after the move. Every scanner,
register, and unregister acquisition treats that barrier as contended, so a
reclaimer that raced with a replacement restores the replacement before any
second critical section can enter. If a reclaimer is interrupted after the
rename, the next acquisition restores that quarantined generation before
applying the normal identity-bound stale-lock decision. A releasing owner also
recognizes its own quarantined generation by directory identity, PID,
process-start token, and boot ID, restores it atomically, and removes it before
returning.
If both the canonical lock and its reclaim barrier survive a crash, the
reclaim generation is removed only after the same liveness and inode/identity
checks prove it stale. It is first moved to a per-operation recovery name whose
job-path component is hashed to remain below `NAME_MAX`. A later acquisition
first validates the repairer's boot ID, PID, and process-start token encoded in
the candidate name. Only a definitely abandoned repair can be cleaned; a live,
malformed, or temporarily unverifiable repair identity remains a contention
barrier.
If that bounded release cannot remove the exact owned generation, the scan
worker exits so its process identity becomes stale and a replacement can
reclaim the lock instead of leaving a live owner that skips the job forever.
New locks bind their owner PID to its Linux process-start token and boot ID,
preventing PID reuse within one boot or matching PID/start-token values after a
reboot from making an abandoned generation appear live. Legacy locks without a
boot ID but with a process-start token also validate the owner role and command:
either an exact watchdog `run` process for the same root or a recognized
one-shot registry helper for the same root and job. The older PID-only format
retains its conservative command-line compatibility path. An unreadable current
boot ID or owner command is treated as contention while the recorded PID remains
live. Linux `Z`, `X`, and `x` process states are
non-executable and therefore stale; reclaim still revalidates the complete
lock identity before mutation.
New per-job lock generations are assembled with PID, process-start token, and
boot ID in a private, path-length-bounded sibling directory. An atomic rename
publishes that complete generation, so the canonical lock path never exposes a
partially written identity. The staging name carries the publisher identity and
therefore remains a live contention barrier or becomes safely recoverable after
a publisher crash. Cleanup of an unpublished staging generation retries only
while its captured directory identity remains unchanged. If bounded cleanup
still fails, the publishing helper or scanner exits so a later owner can reclaim
the now-abandoned candidate instead of preserving it behind a live owner.
An active-generation conflict is treated as a failed renewal, not as evidence
that the local generation reached `remote_stopped`; only its terminal marker can
drive that lifecycle transition.
Retired markers are retained for ten minutes and swept at most once per minute.
They are Protocol 4 compatibility copies rather than the current protocol's sole
terminal authority: each retired Protocol 5 generation also has a permanent,
generation-bound tombstone beside the registry path. The tombstone prevents a
late same-generation publisher from crossing the cleanup TTL, while neither it
nor the stable per-job operation-lock file is added to the active watchdog scan.
An expired lease is terminal only after `runner.sh watchdog-stop` verifies the
remote process tree exit. Current rows retain `STATUS=running` and carry
`ROW_PROTOCOL=claim-before-stop-v1`, so either the current worker or the allowlisted
frozen Protocol 4 predecessor can dispatch them. While holding the per-job lock,
their generation-bound stop command attempts a nonblocking exclusive kernel `flock` on a stable,
owner-only per-job operation file, proves the exact registration and current row/stop
protocols, and creates a persistent generation-bound stop intent with a shell builtin.
It then atomically inserts `STOP_CLAIMED=<registration_id>` immediately before the
final canonical lease line and only then invokes the runner stop. Controller mutators
acquire the outer job lock and then attempt the same nonblocking operation `flock`.
Contention fails closed promptly and a fresh pass retries after release. The lock descriptor is
inherited by external mutation and stop children, so killing either a Protocol 4
scanner parent or a controller shell cannot expose the row while its orphan can still
publish, remove, or stop. Failed or interrupted attempts remain `running` with their
exact claim and intent and are retryable by either scanner generation.

After verified stop, the wrapper publishes the exact compatibility retired marker,
then the permanent tombstone, revalidates and removes the claimed row, verifies its
absence, removes the exact wrapper sidecar, and removes the stop intent last. The
permanent tombstone retains replay protection after wrapper removal. If an exact
tombstone and compatibility marker disagree only on retirement time, the tombstone is
authoritative and the compatibility copy is atomically repaired under both locks.
Verified-stop retirement remains separate from nonterminal cancellation. An ordinary
strict unregister accepts only the byte-exact unclaimed template plus canonical lease,
using a complete `sed`-reconstructed prefix and whole-stream `cmp` rather than GNU `cmp -n`;
its independent size and canonical positive lease-suffix checks remain part of the CAS. It then
atomically commits a permanent generation-bound `STRICT_UNREGISTER` receipt before removing the
row and wrapper. A trusted durable never-dispatched record broadens only the
accepted states: its local lease may be absent, and the exact remote generation may be
absent, wrapper-only, unclaimed with its own zero-byte intent, or self-claimed with that
intent. After the receipt commits, cleanup removes the intent before the row and wrapper
without invoking the raw stop. Either the controller or a scanner-dispatched wrapper can
finish that receipt transaction after a crash, and acknowledgement loss is an idempotent
retry. The permanent receipt is the cancellation fence; this path creates no compatibility
retired marker or Protocol 5 terminal tombstone. An already verified exact stop record is
instead repaired as a stop record pair and its safe residue is removed without creating a
receipt. Lease publication still accepts only the byte-exact unclaimed template plus
canonical lease, every mutator refuses an unreconciled active stop intent, and generic
unregister refuses a claimed nonterminal generation.
Markerless Protocol 4 rows remain drainable only by their frozen Protocol 4 scanner.
The Protocol 5 scanner ignores them before reading status, all current mutators reject
them before remote I/O, and they are never strict-unregister candidates. When
`setsid` creates an isolated group, runner start
persists its ID in a private marker derived from the PID-file path. The payload
wrapper is the sole publisher of a mode-`0600` Linux start-time sidecar for its
PID; runner start only returns after that identity is present and matches the
live wrapper, or after a fast wrapper exit has left its self-published sidecar.
Stop keeps the start-time check mandatory even for forced recovery and adds the
exact payload argv check for ordinary stops. It sends the configured signal,
uses a 50-poll budget with 100-millisecond sleeps (plus process-check time), and
repeats that budget with `KILL` for a still-live verified tree. The watchdog
retires the active registration only when the
runner prints the exact terminal marker after the wrapper, persisted process
group, and recorded child are no longer live. An individual terminal zombie
counts as stopped, but a scan that sees no executable group member is not
enough to retire the persisted group: the final atomic kernel group probe must
return unambiguous `ESRCH`. A zombie-only or otherwise hidden group therefore
remains ambiguous until the kernel reports it absent. If a hard stop prevents
the wrapper's EXIT trap from writing
`job.exit`, the verified stop atomically publishes the signal-derived status
(`137` after KILL) before emitting the marker, preserving later collection.
For `SUDO_LIFECYCLE`, root performs only the verified stop and reports the
signal-derived status without publishing the marker. The unprivileged identity
owner then atomically publishes the new mode-`0600` exit file; root performs no
path-based `chown` or `chmod` in the user-controlled private directory. Normal
collection also treats a terminal zombie as already stopped
rather than trying to verify its empty command line again. Status rechecks the
atomic exit marker if the wrapper finishes between the first marker lookup and
the live identity probe.
A missing group identity, unreadable or malformed process state, failed
signalling, and PID-identity changes fail closed. The current watchdog generation
requires its exact row protocol before reading status and therefore never evaluates
or mutates a markerless legacy/custom row. A safe markerless leftover makes current
startup require a controlled drain; an unsafe or malformed row fails closed. Only
the frozen Protocol 4 worker may drain its row, and a conflicting current
registration remains rejected in the meantime.
The first verified stop attempt snapshots all live group members by PID and
Linux process start time. That snapshot authorizes a same-invocation group KILL
after TERM removes the wrapper and direct child, but only while at least one
member still matches its original PID, start time, and PGID. A group first seen
without such an anchor is retained for manual recovery rather than signalled;
an unversioned child PID alone never authorizes a group signal.
The watchdog launches its scan loop as a distinct shell process and publishes
that worker's real PID in both its process identity and global lock. Repeated
starts reuse the same live worker, and cleanup removes PID/lock state only when
it still belongs to that exact process. `watchdog.sh stop` signals that worker,
waits up to five seconds for the verified identity to disappear, and reports a
failure instead of claiming success while the scan loop remains live.
The watchdog script is uploaded to a SHA-256-addressed, create-once path. The
caller verifies the staged and published bytes remotely, and `start` executes
that immutable source. While holding the start lock, it atomically publishes a
verified copy at the canonical `watchdog.sh` name and starts the scan-loop `run`
process through that canonical path. The child confirms that the canonical bytes
it opened match the immutable source digest before publishing readiness. The
canonical name is therefore an argv identity surface, not the execution
authority; replacing its directory entry cannot change a loaded worker or its
retained source identity. Content-addressed scripts are retained while their
worker can reference them. The worker publishes its real PID, Linux process-start
token, host boot ID, protocol version, script digest, and script path in mirrored
global and lock identity files. Identity validation requires the five-field
worker process form and exact `sh`, canonical process path, `run`, and root
arguments, plus matching immutable source bytes; the interval value is not an
identity field. A start reports success only when two consecutive probes retain
one complete PID/start/boot/source/protocol generation. After launching a worker,
the starter additionally requires that generation to match the direct child's
captured PID, process-start token, and boot ID, then revalidates the child's exact
process identity before returning. A different compatible worker cannot satisfy
that launch and remains untouched when the starter cleans up only its own
identity-verified child.
Each scan and job handoff also revalidates the lock inode and the full mirrored
PID/start/boot/source/protocol generation, so a worker exits after losing its
published generation. Those checks reject a PID that was already reused, a
substring lookalike, or a worker running incompatible loaded code.

Protocol 5 is the current remote-watchdog generation. Repeated starts
reuse only a live worker whose protocol and source digest match the current
packaged script. One compatibility ledger entry recognizes the immediately
preceding verified Protocol-4 release with source digest
`dcf02085561238518cf01a506abf8a1b590f7ca8852adbb31bd0807ae8d57026`.
Recognition requires owner-only, non-symlinked lock and identity paths; exact
mirrored PID, process-start, boot, immutable source path/digest, and protocol
metadata; the immutable file's actual SHA-256; and the exact canonical
five-argument watchdog `run` process. Even after that proof, current provisioning
does not signal or replace the predecessor automatically. It fails closed until
a controlled drain stops the predecessor. Under the existing remote start lock,
the exact predecessor identify/retain-or-refuse decision runs before Protocol 5's
`flock` and procfs capability gate. In each legacy renewal pass, an upgraded guardian
verifies that predecessor exactly once and returns without process-group proof, publication, renewal,
unregister, acknowledgement-field changes, or a journal CAS.
Operators must follow the authoritative
[Controlled Protocol 4 -> Protocol 5 remote-watchdog migration](api.md#controlled-protocol-4---protocol-5-remote-watchdog-migration)
runbook. Its maintenance-window drain and identity-safe predecessor stop are
mandatory in both supervision modes; an exactly received controlled-drain refusal
cannot be bypassed by `mode="best_effort"`. A lost refusal/setup response, ordinary
Protocol 5 pre-exposure capacity exhaustion, or ambiguous admission may still leave
a best-effort start local-only. That is never proof of migration success, never lifts
the admission freeze, and is why the runbook canary uses required mode. The last
rollback point precedes every current
provisioning or canary call. Invoking the first current `BatchRunner.start` or
other provisioner is itself the forward-only point of no return; whether it
returns, raises, or times out, the old controller and guardian must never run
against that watchdog root again and the root must never be downgraded.
There is no migration for unversioned, protocol-v2, protocol-v3, future, or any
other Protocol-4/5 digest. Such a coherent live incompatible generation is never
adopted, stopped, signaled, downgraded, or cleaned up automatically; startup
fails closed rather than launching a parallel scanner. Partial, divergent, or
temporarily unreadable live identity also fails closed. Dead, zombie, prior-boot,
or token-mismatched generations remain reclaimable through the existing
identity-bound compare-and-swap checks, and cleanup removes PID/lock state only
when it still belongs to the exact observed generation.
Start-lock generations and their pre-publication candidates bind the starter PID
to both its process-start token and host boot ID. This prevents a matching
PID/token after reboot from preserving an abandoned start, while an unreadable
boot identity for a live process remains fail-closed. Zombie starters are
non-executable and can be reclaimed. A fresh publication candidate may reuse a
directory inode during retry. A previously resolved
observation permits that live fresh generation only if the earlier observation
proved a complete, safe fresh layout and current owner identity; final layout,
generation, marker, and owner checks still apply. Unknown or nonfresh prior
observations do not gain that permission.
While the contender holds the start lock, a candidate can retire before,
during, or after its final read. The contender pins the directory identity
before reading and can wait for that exact path to disappear within the
remaining startup budget. A present candidate stays a barrier; this wait does
not adopt it, signal its owner, or remove its files. A visible directory
replacement during the wait fails closed. Preserved abandoned candidates continue through
their separate owner and generation checks without waiting for disappearance.
A transitional start lock or publication
candidate with a start token but no boot identity must also match an exact
watchdog `start` command for the same root. Older PID-only locks retain their
conservative command-line compatibility checks. Before moving a stale start
lock to its reclaim barrier, the contender atomically publishes a strict
PID/process-start/boot identity manifest inside the observed lock generation.
If it exits while writing the private manifest candidate, after publishing the
manifest, or after renaming the lock, a later contender removes that state only
after the reclaimer identity is definitely abandoned and the directory,
manifest, and starter identity still match the observed generation. A live or
temporarily unverifiable reclaimer remains a contention barrier. Reclaim
removal first moves the verified directory to a PID/process-start/boot-bound
recovery name, so interruption during exact identity-bound cleanup leaves an
immediately recoverable candidate instead of a partially deleted fixed barrier.
Reclaim directories created by older scripts without a reclaimer manifest retain the
conservative sixty-second age fallback before that same crash-safe removal. A contender
uses one non-resetting fifteen-second budget, covering the complete bounded
stale-reclaim and worker-readiness path. During that budget it
rechecks stable readiness, retries atomic lock publication, and attempts only
generation- and owner-validated stale-lock reclamation; if the observed owner
finishes, the contender acquires and revalidates instead of failing from the
earlier observation.
If a newly spawned worker does not become ready, its starter uses the direct
child relationship and attempts to capture the Linux process-start token and
boot ID immediately after spawn. Cleanup proceeds only when that tuple was
captured and those values plus the exact worker command still match immediately
before signaling `TERM`. The starter polls that same identity for a bounded
interval; if it remains exact, it revalidates once more before escalating to
`KILL`, then reaps the direct child only after observing its exit or zombie
state. An unverified live identity is never signaled or waited on as though it
were still the owned child. A direct child already observed to have exited or
become a zombie may still be reaped.
The watchdog `stop` command revalidates the PID/token immediately before signaling,
waits up to five seconds for the verified identity to disappear or become a
non-executable zombie, and reports a failure instead of claiming success while
the scan loop remains live. The
portable remote-shell contract cannot make the final `/proc` check and `kill`
one kernel-atomic operation: on a host without a guaranteed pidfd helper, a
process could theoretically exit and its PID be reused in that final interval.
The scan
sleep runs as a tracked child with signal-safe startup publication. When the
parent/start-time identity can be captured and revalidated, TERM promptly
signals and reaps that child, interrupting long configured intervals immediately.
If that identity is unavailable or no longer matches, the worker fails closed
without signalling the timer child and waits for its natural exit; consequently,
`watchdog.sh stop` may report failure after its five-second budget while the
worker remains blocked on the timer child. A failed sleep terminates the worker
instead of starting another scan without delay. Intervals below 50 milliseconds
are rejected to prevent a remote filesystem hot loop, and accepted values are rendered without
scientific notation and capped at one trillion seconds for remote `sleep`
compatibility. A scan interval may not exceed its remote lease, bounding the
configured idle sleep between scan rounds to one lease duration. Total
observation latency can additionally include serial job processing, live
per-job locks, and remote process scheduling.

The local guardian separately advertises
`sensor_relative_watchdog_leases_v1` only when `CLOCK_BOOTTIME`, a readable Linux
boot ID, and either matching current/children time-namespace inodes with a validated
`boottime` offset or a verified pre-5.6 leading release from
`/proc/sys/kernel/osrelease` can all be verified. The legacy proof additionally requires
`/proc/self/ns` to be a verified directory and `/proc/self/ns/time`,
`/proc/self/ns/time_for_children`, and `/proc/self/timens_offsets` all to return
`ENOENT`, and binds that release into the clock identity. Modern, malformed, missing,
non-ASCII, or unreadable release data fails closed. Non-empty supervised starts fence out an
older running guardian until it is restarted with the current code.
One concrete verified clock snapshot at guardian startup controls the advertised capability,
the exact clock ID persisted in the guardian identity, and the service's strict clock binding.
The service revalidates that supplied ID against the current strict clock before the identity
is published, and the run loop reuses that already-verified service instance.
Controllers requiring sensor-relative leases compare their own once-captured clock ID with
that identity before SSH; missing, malformed, or different IDs fail closed. If the verified
clock is initially unavailable, the daemon and
one-shot recovery use process monotonic time only for recovery waits and backoff and do
not schedule or dispatch remote sensor-lease renewals. Generation- and
host-reboot-bound recovery proofs use a separate bounded SSH recovery connection with
no process-monotonic lease deadline. Local-only, terminal, and
owner-loss recovery remains usable, but existing live sensor-relative leases can expire
and should be drained with a compatible environment before such a restart when continuity
is required. If the strict service starts with a verified clock, later clock loss or
identity change remains fail-closed and never degrades in place.

Crash supervision is deliberately Linux-only and detached-only. Passwordless sudo
is supported for detached `SUDO_LIFECYCLE` stops through `sudo -n`, and for
`SUDO_COMMAND_ONLY` captures with `TcpdumpSpec.privilege_drop_user` (tcpdump `-Z`
drops to the SSH user, so the watchdog stops them with an unprivileged signal; no
generic root). Password sudo and `su` cleanup are rejected because they would
require storing secrets on the remote host. The Python watchdog preflight requires
only `setsid`. Protocol 5 `run` gates immediately on `flock(1)` and Linux procfs
descriptor identity; Protocol 5 `start` applies that gate after exact predecessor
identification under the start lock. Current operation also requires GNU `stat -c` and `mv -T`,
so BusyBox-userland sensors should run
local-guardian-only.
Publishing the planned watchdog lease makes `setsid` mandatory for the runner launch.
Start confirmation and every renewal of a current identity-bound registration additionally
require the runner's `.pgrp` marker, PID, Linux PGID, and process-start token to agree, or a
valid token-bound terminal marker for a fast exit plus an atomic kernel group probe returning
unambiguous `ESRCH`. A registry with no `row_protocol` key takes a separate, verify-and-retain-only
path. Each guardian renewal pass verifies the exact rendered, digest-bound Protocol 4 predecessor once and
does not renew or unregister its row or mutate its journal registry. A `nohup` fallback is not
eligible for remote watchdog supervision. Final collection
repeats the terminal-only group probe before final artifacts are downloaded, journaled, or moved
into a guardian recovery target. Cleanup repeats the probe before artifacts, watchdog state, or
the remote workdir can be removed. The proof requirement is persisted in owner-only remote runner
context under a job-token-bound authenticator, so reconstructed batch handles and extracted job
handles cannot bypass it when the original in-memory supervisor registry is absent. Current
markers fail closed on malformed, partial, or invalid authentication; absent/pre-marker contexts
narrowly infer the requirement from a valid persisted `.pgrp` file.
Start confirmation attempts to capture the sensor's canonical
`/proc/sys/kernel/random/boot_id` while the group is confirmed live and stores a baseline only
when that file is readable and its value is valid. Token-bound fast-terminal confirmation makes the
same optional attempt. Reboot-only cleanup is available only when such a baseline was stored and a
later cleanup probe reads a different canonical boot ID. If either observation is unavailable or
noncanonical, or the later value equals the baseline, this shortcut is unavailable: recovery falls
back to the ordinary token-bound exit-marker plus terminal-group proof and remains non-destructive
unless that proof succeeds. A job whose runner group dies across a proved host reboot without ever
publishing its exit marker -- including a reboot that wipes the workdir -- can therefore be retired
instead of sticking in `CLEANUP_FAILED` forever. A same-boot kill without an otherwise valid terminal
proof leaves the boot ID equal and still fails closed. The escape is cleanup-only, never relaxes live
confirmation, and refreshes an already cached terminal proof for the first later reboot while
cleanup remains pending. After that reboot is recorded with a surviving workdir, later path loss is
not attributed to the reboot without a new canonical boot-ID baseline. Like the rest of remote
supervision, the escape assumes the route pins to a single host, since the boot ID is a host
attribute rather than a job-bound marker; registrations without a stored baseline keep the ordinary
token-bound exit-marker plus terminal-group proof.
When the rebooted host preserves the remote workdir, recovery can resume normal
collection under stricter conditions. It first honors a valid existing terminal marker; for an otherwise unknown
status it may publish `137` only after the current runner script digest, token digest, identity and
runner ownership/modes, and runner-owned-only artifact paths all validate. External manifests,
legacy or changed runner scripts, and absent identity proof stay fail-closed. This path is private
to guardian recovery and does not change `JobRunner.status()` or serialized handle semantics.
SSH-agent authentication is also outside the crash-supervision boundary:
Paramiko performs the initial agent identity query synchronously, so it cannot
be bounded or cancelled. Required supervision therefore rejects routes
with `AuthSpec.allow_agent=True` before SSH, while best-effort mode continues
without supervision and reports the reduction. Ordinary non-supervised routes
may still enable the agent explicitly.

## Resource Limits

Default production timeout and resource constants live in `wirestride.utils`:

- `DEFAULT_OPERATION_TIMEOUT`
- `DEFAULT_TRANSFER_IDLE_TIMEOUT`
- `DEFAULT_MAX_OUTPUT_BYTES`
- `DEFAULT_MAX_TRANSCRIPT_BYTES`
- `DEFAULT_MAX_LOG_BYTES`
- `DEFAULT_MAX_ARTIFACT_FILES`
- `DEFAULT_MAX_ARTIFACT_BYTES`
- `DEFAULT_MAX_ARTIFACT_TOTAL_BYTES`

Public resource policy models live in `wirestride.models` and are exported from
the top-level package:

- `ArtifactLimits`
- `TransferLimits`

`RemoteSession` enforces command and interactive output limits plus artifact
file-count, per-file, and aggregate byte budgets. `JobRunner` enforces
stdout/stderr log read limits during collection and validates restored handle
paths before status, stop, collect, stop-and-collect, or cleanup. Normal restored
capture stop, collect, and `BatchRunner.harvest()` operations also compare the
supplied or serialized capture spec to the remote payload script before
signalling, collecting, downloading, or removing capture slices. These are
library guardrails, not a substitute for caller-level workload limits.

`TcpdumpSpec` and `DumpcapSpec` reject unbounded captures by default. Callers
must provide a packet count, timeout, or supported rotation size/count
combination, or explicitly set `allow_unbounded_capture=True`. `TcpdumpSpec`
also accepts timed rotation with `rotation_file_duration_seconds`, which bounds
each file duration but can still create unlimited files without a packet count,
timeout, or rotation file count.
That capture-length opt-in does not disable artifact download budgets; callers
must pass an explicit `ArtifactLimits` override to `RemoteSession`, `JobRunner`,
`BatchRunner`, `AttachedRunner`, or `AttachedBatchRunner` where large local
collection is intentional. For least-privilege rotated tcpdump captures,
`BatchRunner.harvest()` bounds *sensor* disk during a long capture by pulling
completed slices to the controller and removing them remotely as it goes;
controller-side accumulation is bounded by the configured `ArtifactLimits`,
including existing files in each per-entry harvest directory. Once local
`max_files` or `max_total_bytes` is exhausted, harvest stops downloading and
therefore stops removing additional sensor slices until the caller raises the
budget or drains the local directory. A slice exceeding
`ArtifactLimits.max_file_bytes` is never harvested and keeps occupying sensor
disk; `stop()`/`collect()` apply the same cap, so they do not drain it either
unless the caller raises the cap. Size the per-file cap at or above the rotation
size, and size local count/total budgets for the retained capture set, so slices
remain harvestable.

`ArtifactLimits` and `TransferLimits` are local controller download policies,
not remote job identity. Both are intentionally not serialized into public
resume handles. Detached manual recovery must create its new session and
`JobRunner` or `BatchRunner` with the same policies before collection.
Interactive execution has no resumable handle, and attached handles remain
bound to their live runner/session. `TransferLimits` is separate download
pacing for WireStride-managed SFTP artifact reads; its default is unlimited, and
`transfer_idle_timeout` remains an idle socket timeout rather than a bandwidth
cap.

Active crash-supervised batches store explicit artifact and transfer policies
only in the local guardian journal so owner-loss recovery can reconstruct the
same budgets and pacing. An omitted policy remains absent and therefore uses the
normal recovery-runner default. `ArtifactLimits()` is explicit despite matching
the standard defaults, and an all-`None` instance remains distinguishable as
explicitly unlimited. Guardian identity metadata advertises separate recovery
capabilities for both policies. An explicit policy with `mode="required"` is
rejected before SSH when a running guardian lacks its capability.
With `mode="best_effort"`, `BatchRunner` reports reduced protection and
continues without crash supervision. `BatchRunner` provides no automatic attached fallback.

A paced download has no wall-clock ceiling. Pacing alone makes it take at least
roughly `file_bytes / max_bytes_per_second` seconds; network, SFTP/server, and
local-I/O limits can make it longer because the configured rate is only a
throughput ceiling. Paced transfers use bounded sequential SFTP reads. They do
not use Paramiko prefetch because a remote file can shrink after its initial
size check, and Paramiko may otherwise retain unanswered prefetch extents past
the newly observed EOF.
The guardian recovers journaled records one at a time and collects artifacts
inline, so a slow paced recovery download also delays the remaining recovery
records in that scan. Healthy jobs are different: their
remote-watchdog lease renewals use an eight-worker, earliest-deadline-first pool
while recovery is blocked. Confirmed records from the current boot/time
namespace are ordered by their controller `CLOCK_BOOTTIME` deadlines; sensor
epochs never participate. Otherwise decodable current Protocol 5 rows with
legacy, unconfirmed, malformed, or old-clock lease metadata form an urgent
migration class ordered by the shorter persisted duration before normal EDF entries.
After a worker successfully starts for an exact current-row registry snapshot,
an unchanged snapshot becomes a least-recently-attempted retry. When fresh
urgent/EDF work and unchanged current retries are both dispatch-eligible, the
pool alternates one fresh start with the oldest retry, bounding delay in both
directions. Each route-capped contention set retains its own owed class turn
through starts on other routes, while global class alternation covers fresh and
retry work separated across routes. Changes limited to the volatile confirmation
flag, sensor or legacy lease epoch, and controller clock/deadline fields leave the
same unconfirmed generation's retry identity unchanged, so repeated ambiguity cannot
regain fresh priority. A confirmed successful renewal, a new generation, or a change
to a stable registry or policy field makes the work fresh again.
Wholly undecodable or corrupt rows are isolated row-locally and skipped rather than
scheduled, so healthy renewals continue. Here, legacy means a decodable current Protocol 5 lease row
carrying older lease metadata. A genuine Protocol 4 predecessor remains
verify-and-retain-only for controlled drain and is not migrated in place. Predecessor
verification is a background class after both urgent current-row migration and
confirmed current Protocol 5 EDF renewal, including their unchanged retries.
Fresh predecessors are ordered by shorter persisted duration, batch, and label;
unchanged predecessor retries are least-recently-attempted first. The
in-recovery maintainer uses the configured guardian
cadence subject to a 50-millisecond minimum poll interval, so a job added after
the initial scan is seen with renewal headroom; one-shot recovery uses a
one-third-second poll ceiling. Between recovery scans, the daemon also caps its
sleep at one third of the shortest live lease, including leases retained from
an older guardian configuration. A renewal
first verifies the current worker, or for a genuine v1 row verifies and retains
the allowlisted predecessor, and rechecks the journal winner before registering
the lease. Provisioning failure therefore
publishes no lease and commits no new lease deadline to the journal. Published
registries from the first supervision version also omitted both watchdog
control flags. For `running` and `owner_suspect` rows only, publication-only
registration, process/identity, payload, stop, lease, privilege/artifact, or
publication metadata distinguishes those registries from the smaller flagless
pre-publication shape. Any surviving publication-only field keeps a damaged row
on the full fail-closed validation path. Published rows renew with
default-required unregister semantics; pre-publication and explicit false rows
remain local-only. Flagless cleanup rows are not inferred as live renewals;
explicit enabled rows retain full registry validation in every state. A transient journal or
worker-scheduling failure uses
the 50-millisecond minimum lease interval for its retry rather than falling back
to a cadence that could consume a short lease. During the daemon's bounded
worker drain, the lease maintainer remains active and a final journal poll runs
before sleeping, so registrations published after recovery are not hidden by
drain time. If the maintainer thread cannot start, the daemon skips that drain
and recovery, waits at most one second for already tracked asynchronous renewal
workers, and fails the cycle so the daemon can schedule again after its recovery
backoff. At most seven workers may serve
one complete explicit route at once, reserving cross-route capacity, and
duplicate work for one job is coalesced. Each attempt applies one network
deadline (at most one third of its
lease and no more than 30 seconds), capped by the last confirmed lease deadline
when it belongs to the same fenced controller clock. Maintenance, recovery
backoff, ready/gate waits, and the network-abort watcher sample that absolute
`CLOCK_BOOTTIME` deadline in at most 50-millisecond awake-time slices. Suspend
time therefore expires work immediately after resume instead of being replayed;
a suspend beyond the sensor lease still intentionally leaves the remote watchdog
responsible for stopping the job. First-hop DNS runs in a killable local
resolver process under that deadline, including bounded terminate, kill, and
reap attempts. The terminate drain may use at most half of its cleanup budget,
reserving a positive post-kill reap window; WireStride then gives Paramiko a
tracked, numerically addressed socket while retaining the original hostname for
host-key verification. Socket creation, initialization, or connect failures for
one numeric address fall through to the remaining resolver candidates within
the same deadline, including IPv6-to-IPv4 fallback. The
same deadline caps the remaining Paramiko connection phases and closes the
active route on expiry. Resolver concurrency is bounded by the eight-worker
lease pool rather than abandonable timeout threads. Local
known-hosts and private-key reads are filesystem operations outside that network
deadline, so those files must remain on responsive storage. The long-running
daemon bounds how long one scan waits; one-shot recovery drains both active and
queued renewals before exiting. An exception that escapes one daemon recovery
cycle does not end the daemon: consecutive failures use exponential retry
delays capped at five seconds while healthy remote-lease scheduling continues
at its independent lease-derived cadence. Guardian identity metadata advertises
this behavior, and every new non-empty supervised batch rejects an older running guardian
that lacks the capability until it is stopped and restarted. A bounded owner-only
`guardian.last-error.json` file best-effort records non-secret failure metadata
and identifies its source guardian by PID/start time. Recovery readiness instead
uses a separate owner-only advisory `guardian.recovery.lock` gate held across
each scan and any failure backoff. Capability-aware non-empty supervised starts wait
through a transient held gate and reject it if no successful cycle releases it
within their verification timeout; best-effort diagnostic publication therefore
cannot make readiness fail open. The gate's device and inode are bound to the
live PID/start-time identity, so a missing, replaced, linked, or non-regular
gate fails closed. Diagnostic publication or cleanup failure cannot stop the
retry loop, and a successful scan releases the gate even when diagnostic
cleanup remains pending. Publish cleanup is attempted again on a later failure,
while failed successful-cycle cleanup is retried after later successful cycles.
Pool capacity is finite rather than a guarantee
for arbitrarily many simultaneously slow routes or jobs, so lease duration and
job count must leave renewal headroom. Size
`max_bytes_per_second` against the expected artifact size rather than treating
it as a background throttle.

Pacing state belongs to one `RemoteSession.download()` call. WireStride's built-in
collection loops transfer their files synchronously, but independently
parallelized calls each receive the full configured rate; there is no shared
session- or process-level bandwidth bucket.

## Adapter Resume Registry

`BatchRunner` serializes built-in adapters through a public resume registry.
Custom adapters can participate by calling:

```python
from wirestride import register_adapter_resume

register_adapter_resume(
    MyAdapter,
    adapter_key="my-adapter",
    spec_cls=MySpec,
)
```

If a serialized batch handle lacks registered adapter context, collection fails
with `ResumeContextError` rather than silently skipping `stage_artifacts()` or
`parse_result()`.

Adapters are rehydrated with a zero-argument constructor unless the registration
provides `adapter_factory=...`. Custom adapters with constructor configuration
must provide that factory so resumed batch handles preserve adapter behavior.

Adapter serializers are called with `include_secrets=False` for diagnostic
handles and `include_secrets=True` only for explicit sensitive resume exports.
Custom serializers must follow that flag for adapter-specific credentials.
The callback may accept the flag as a keyword or a legacy positional argument.

Adapters that implement staging, cleanup, harvest, or final-collect filtering
hooks are assumed to need trusted live start context. This prevents serialized
handles from turning caller-provided specs into remote copy/delete authority. An
adapter may override the `requires_trusted_*_context()` hooks only when its paths
are fully recomputable from safe spec fields and the runner-owned workdir.

## Artifact Staging

`ArtifactSpec.name` is a result key, not a remote path segment. Privileged
staging derives internal remote directory and archive names from sanitized
versions of that key. `ArtifactSpec.local_name` requests the local filename
when a single artifact is downloaded; the session still normalizes Windows
reserved or invalid leaf names and adds deterministic suffixes for local
collisions.
Artifact downloads reject symlinked remote artifact paths when available from
SFTP `lstat()`, reject symlinked local destination components, and stage through
a temporary sibling file before replacing the final local artifact path.

`ScriptAdapter` can also stage `ArchiveArtifactSpec` outputs after script
completion. Archive staging is a post-run collection step: scripts write normal
files/directories, then the adapter packages configured paths into `.tar.gz`
files that flow through the same artifact download limits as other artifacts.
When privilege escalation is active, nested workdir archive sources are rejected
so a script cannot trick privileged archiving through symlinked parent paths.

For path-wide captures, `CapturePlan` intentionally returns requests
upstream-to-target. Operators should stop captures target-to-upstream by using
`BatchRunner.stop(..., entry_order="reverse")` or
`BatchRunner.stop_and_collect(..., entry_order="reverse")`.

## Scale Boundary

`BatchRunner` lifecycle phases remain sequential. They reuse a route connection
within one batch phase but do not provide general-purpose session pooling.
Observation is the deliberate exception: it uses bounded concurrency across
routes and one session per route so multi-host snapshots do not serialize every
connection. One-shot `BatchRunner.observe()` never caches a session for reuse by
a later snapshot; normally completed route tasks close before it returns. An
explicitly scoped `BatchObserver` can retain healthy sessions only for its fixed
handle until `close()`. `BatchRunner` retains request context only
for recent batches and forgets that context after collection by default.
Broader lifecycle pooling and concurrency remain future architecture targets.
