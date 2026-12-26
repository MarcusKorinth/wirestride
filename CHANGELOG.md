# Changelog

All notable changes to this project are documented here.

## 0.4.0 - 2026-12-27

This is the first public release under the WireStride name. Install and
import `wirestride`, catch `WireStrideError` and use `wirestride-guardian`
for supervised jobs. Configuration variables now use `WIRESTRIDE_`. Finish
and collect jobs from earlier development builds with the original
installation before switching to the new state directories.

### Added

- Added scoped `BatchObserver` polling through `BatchRunner.observer(...)`. An observer fixes one
  batch handle, lazily reuses one healthy SSH session per complete route across sequential
  snapshots, gives every poll its own overall deadline, and explicitly releases cached sessions
  through its idempotent `close()` or context-manager exit. A session used by a probe that times out
  or loses its connection is discarded for reconnect on a later poll. The observer remains
  supervision-independent and provides neither a background watch loop nor a heartbeat between
  polls.
- Added `BatchRunner.observe(batch_handle, timeout=30.0, max_parallel_routes=4)` and the
  `ObservationOutcome`, `JobObservation`, and `BatchObservation` models for side-effect-free,
  supervision-independent batch status snapshots. Observation validates the complete handle before
  SSH, reuses one connection per route with bounded route concurrency and one overall deadline, and
  reports transport or remote failures per label without conflating them with a verified remote
  `JobState.UNKNOWN` result. Finite deadlines actively cancel the built-in connector and pass the
  remaining budget to status probes; non-cooperative injected extensions are isolated in bounded
  daemon worker and cancellation capacity tracked by that runner.
- Added `TransferLimits(max_bytes_per_second=...)` for optional WireStride-managed SFTP download
  pacing on direct downloads, artifact collection, `JobRunner` and `InteractiveRunner`
  collection, batch harvest, and attached runners.

### Compatibility

- WireStride now requires Paramiko 5. Check every SSH hop for a modern key
  exchange and a supported host key. Existing RSA keys and `ssh-rsa`
  known-hosts entries work with RSA/SHA-2 signatures. Upgrade hosts that rely
  on SHA-1 key exchange, RSA/SHA-1 signatures or DSA keys, and move GSSAPI
  authentication to a supported method before upgrading WireStride.
- Built-in command, script and capture spec exports now redact environment
  values by default. Script exports also omit inline content. Built-in
  deserializers reject payloads marked as redacted. For executable spec
  round trips, use `spec.to_resume_dict(include_secrets=True)` and protect the
  result as a secret. Existing unmarked spec dictionaries remain accepted.
- On POSIX, run the guardian as the owner of its state directory. For a new
  guardian use a fresh private directory under trusted parents. Drain remote
  jobs before stopping their guardian. Stopping a live Linux guardian now
  requires pidfd support and waits for process exit and lock release within
  `--timeout` (10 seconds by default).
- `AuthSpec.password` no longer implicitly unlocks an encrypted private key when
  `passphrase` is omitted. Callers intentionally sharing one secret must now set
  both fields explicitly to that value.
- Public handle resume dictionaries still omit `ArtifactLimits` and `TransferLimits`; active
  crash-supervised batches persist only explicit download policies in the local guardian journal so
  owner-loss recovery reconstructs the same artifact budgets and pacing.
- Payload scripts now contain the wrapper's process-start identity publisher. A capture payload
  created by an earlier WireStride release therefore does not byte-match a payload reconstructed by
  this release; restored operations that require payload verification need their original live
  runner context or explicit recovery and cleanup.
- `ArtifactLimits()` is an explicit default-valued policy, while setting all three fields to `None`
  is explicitly unlimited. Omitting `artifact_limits` remains distinct and preserves the owning
  runner default. Each non-`None` artifact-limit field must be a non-negative integer; booleans,
  floats, and strings are now rejected at policy construction so supervised recovery cannot accept
  a policy that its guardian would later reject. Passing `TransferLimits()` is an explicit unlimited
  override; omitting `transfer_limits` preserves the owning session or runner default.
- Non-empty supervised starts with either explicit download policy reject an older incompatible
  guardian before SSH in `mode="required"`. In `mode="best_effort"`, `BatchRunner` warns and
  continues without crash supervision. `BatchRunner` provides no automatic attached fallback.
  Ordinary guardian upgrades still require a restart.
- Every non-empty supervised start now requires a guardian advertising
  `sensor_relative_watchdog_leases_v1`. Restart a guardian that was already running before the
  upgrade. `mode="required"` rejects an incompatible guardian before SSH; `mode="best_effort"`
  reports reduced protection and continues unsupervised.
  The capability is available only when the Linux controller exposes `CLOCK_BOOTTIME`, a
  readable boot ID, and either matching current/children time-namespace inodes with a
  validated `boottime` offset or a verified pre-5.6 release read from
  `/proc/sys/kernel/osrelease` with all three time-namespace interfaces returning
  `ENOENT`. The verified leading release is bound into the legacy clock identity; modern
  or unverifiable release data fails closed.
- Guardian startup and one-shot recovery now remain available in a recovery-only mode
  when that verified lease clock is initially unavailable. The same startup snapshot
  omits the sensor-relative capability and disables remote lease renewals while preserving
  local-only, terminal, and owner-loss recovery. Existing live sensor-relative leases can
  expire in this mode and should be drained with a compatible environment before restart
  when lease continuity is required; a later clock failure in strict mode remains fail-closed.
- Sensor-relative guardian compatibility now binds the advertised capability to the exact
  verified controller lease-clock ID captured at startup. Required supervision rejects a
  missing, malformed, or different guardian clock identity before SSH; best-effort follows
  its existing controlled reduced-protection fallback. The daemon identity and strict service
  reuse the same snapshot, and the service revalidates it before the identity is published,
  including the existing no-clock recovery-only mode.
- Protocol 4 to Protocol 5 remote-watchdog upgrades require the maintenance-window
  [controlled migration runbook](docs/api.md#controlled-protocol-4---protocol-5-remote-watchdog-migration),
  including a complete old-controller/guardian drain and identity-safe predecessor stop before
  current startup. An exactly received controlled-drain refusal cannot be bypassed by
  `mode="best_effort"`; a lost refusal/setup response, ordinary Protocol 5 pre-exposure capacity,
  or ambiguous admission may still remain local-only, which is never migration success and never
  lifts the admission freeze. The runbook therefore requires a required-mode canary. The first current
  provisioning or canary `BatchRunner.start` invocation is the forward-only point of no return,
  even if it raises or times out. Operators must not delete remote safety state, signal an
  incompatible worker, reuse the old controller or guardian after that dispatch, or downgrade that
  watchdog root.
- Supervision policies now reject non-finite timing values, heartbeats that are not shorter than the
  owner timeout, remote leases shorter than one second or three heartbeat intervals, and remote
  leases above the watchdog shell-safe one-trillion-second ceiling. Timing values that cannot be
  converted to floats now consistently raise `RouteValidationError` instead of raw conversion
  exceptions.
- Supervision policies now reject heartbeat intervals below the coordinator's 10-millisecond
  scheduling floor, preventing a live owner from being recovered before its first effective beat.
- Remote watchdog scan intervals below 50 milliseconds are rejected before setup, preventing a
  remote filesystem hot loop while retaining longer caller-selected cadences. Intervals above one
  trillion seconds are also rejected, and accepted values are rendered as exponent-free decimal
  seconds for remote `sleep` compatibility. A scan interval may not exceed its remote lease, so the
  configured idle sleep between scan rounds is bounded by that lease; job processing, locks, and
  remote scheduling can add latency. Guardian renewal clamps legacy values to both the supported
  range and their persisted lease instead of losing updates; previously accepted positive infinity
  and NaN values migrate to the lease ceiling and the lease-capped two-second default,
  respectively. Positive finite legacy leases outside the current one-second to
  one-trillion-second range are migrated before renewal timing is calculated.
- The three-heartbeat lease boundary now tolerates binary floating-point representation error, so
  exact decimal policies such as `2.1` seconds and `6.3` seconds remain valid and reusable.
- Hop connect, banner, and authentication timeouts now reject non-positive or non-finite values;
  unrepresentably large integers follow the same validation path, and `None` remains the explicit
  unbounded setting.
- Public `AuthSpec`/`HopSpec` construction and `RouteSpec` reconstruction now require non-empty
  string hosts/users, integer ports from 1 through 65535, and string-or-`None` host-key aliases and
  password/passphrase values. `HopSpec.auth` must be a concrete `AuthSpec`; `RouteSpec.hops` must be
  an immutable tuple containing only concrete `HopSpec` objects. SSH identifiers reject Unicode
  control, format, surrogate, line-separator, and paragraph-separator characters; authentication
  paths reject non-`Path` direct values and NUL, and serialized authentication
  paths must be `None` or non-empty strings.
  Malformed persisted routes fail closed before guardian lease workers start, while decodable
  sibling leases continue to renew.
- Running guardians now publish their actual scan cadence; old identities without it and guardians
  whose cadence is too slow for a requested remote lease must be restarted before reuse.
- Running guardians also publish their daemon-wide owner timeout and are reused only for policies
  requesting the same value, preventing one batch from inheriting another batch's recovery window.
- Remote-watchdog protocol 4 was the first supported generation; Protocol 5 is the current generation.
  The one exact released Protocol 4 digest is recognized only as an allowlisted predecessor for
  controlled drain, never adopted or reused. The unreleased, never-deployed unversioned,
  protocol-v2, and protocol-v3 migration history has been removed instead of becoming
  a permanent compatibility surface. A coherent live incompatible generation is not adopted,
  signaled, or replaced automatically; startup fails closed. Metadata that is provably dead,
  prior-boot, or identity-mismatched remains reclaimable through the hardened ownership checks.
  The crash-supervision hardening for ownership, startup, leases, publication, and cleanup remains
  intact.
- Guardian verification now uses one deadline across waiting for an existing daemon and starting a
  replacement; an exhausted positive timeout is not reset for a second auto-start wait.
- Guardian owner-timeout reuse no longer applies an absolute tolerance that could collapse distinct
  sub-picosecond positive values into the same recovery window.
- Manual guardian CLI interval and owner-timeout arguments now reject zero, negative, NaN, and
  infinite values instead of starting a tight loop or persisting an unusable daemon identity.
- Crash supervision rejects routes with SSH-agent authentication before SSH because Paramiko's
  initial agent identity query cannot be bounded or cancelled. In best-effort mode it runs unsupervised,
  and upgraded guardians reject legacy journal payloads that enabled agent authentication.
- Published first-version watchdog registries omitted both `remote_watchdog_enabled` and
  `remote_unregister_required`. Running or owner-suspect rows now infer flagless registries as active
  only when registration, process/identity, payload, stop, lease, privilege/artifact, or publication
  metadata proves publication; the smaller flagless pre-publication shape and explicit false markers
  remain local-only. Inferred active rows are fully validated and retain default-required unregister
  cleanup.
- The Python remote-watchdog preflight now requires only `setsid`. Protocol 5 `run` gates
  immediately on `flock(1)` and Linux procfs descriptor identity, while Protocol 5 `start`
  applies that current-only gate after exact predecessor identification under the start lock.
  Current operation also requires GNU `stat -c` and `mv -T`. Sensors without those capabilities
  (for example BusyBox-only systems) must use
  local-guardian-only best-effort supervision; required remote supervision fails closed.
- Remote watchdog planned-job registration now makes `setsid` mandatory for the subsequent
  runner launch. Start confirmation and every lease renewal of a current identity-bound
  registration require either the runner's persisted `.pgrp` marker, PID, Linux PGID, and
  process-start identity to agree or a valid token-bound terminal marker plus an atomic kernel
  process-group probe returning unambiguous `ESRCH`. A genuine allowlisted Protocol 4 predecessor
  uses a verify-and-retain-only path. Each guardian renewal pass verifies it once and performs
  no group proof, row publication/renewal/unregister, lease/deadline/acknowledgement mutation, or
  journal CAS.
  A runner that falls back to `nohup` cannot be remotely supervised.

### Fixed

- Interrupted attached starts roll back acquired workers, channels, and batch
  sessions. Collection checks the worker's final error and exit code before cleanup.
- A custom adapter converting a nonzero exit code to success can no longer trigger
  cleanup after a failed artifact transfer or staging operation.
- Batch cleanup retries remember confirmed workdir removals on the same runner.
  A custom session setup failure also releases the connected route.
- Continuous stdout and stderr respect command and interactive timeouts. Long
  artifact names receive bounded, distinct names on repeated collection or harvest.
- Interactive prompts stay tied to one stream. Interleaved output can no longer
  split a sensitive echo into visible fragments in a redacted transcript.
- An interrupted SSH connection attempt releases the sockets, clients, and channels it
  opened. Other routes opened by the same connector stay usable.
- Collecting or stopping and collecting a subset of a detached batch preserves the live
  runner context and heartbeat for jobs that remain.
- `RemoteSession.download_artifacts()` reports failed discovery commands and I/O errors
  for optional files. SFTP downloads use a short, private temporary filename so a valid
  long destination name can be written.
- Multi-interface dumpcap captures apply the configured filter, snapshot length, and
  promiscuous-mode setting to every interface. Ring collection recognizes dumpcap's
  numbered and timestamped filenames. A ring file count requires a rotation size,
  which is now passed to dumpcap in decimal megabytes. For a ring without a file
  count, explicit gzip compression is rejected before start to avoid losing segments.
  See the [upgrade instructions for active dumpcap jobs](docs/api.md#capture-specs-and-adapters).
- If a detached start fails or is interrupted, read
  `runner.last_start_recovery_handle` before the next start. Keep the original
  runner to retry incomplete cleanup or recover work that may already have
  started. This covers lost reservation replies and interrupted batch
  handoffs. If teardown also raises, the original lifecycle exception propagates.
  See [failed-start recovery](docs/api.md#failed-detached-starts).
- `stop_and_collect()` on detached jobs and batches retries transitional
  `UNKNOWN` status within its status-wait budget. Persistent uncertainty
  leaves artifacts and workdirs in place. `BatchRunner.last_supervision_status`
  describes the last successful start, including after a later failed attempt.
- Concurrent watchdog starts now tolerate a peer removing its candidate
  directory or publication marker during the final startup check.
- SSH connection errors now redact configured key paths, known-hosts paths,
  passwords and passphrases in both raw and Python `repr()`-escaped forms.
- Remote watchdog leases are now published from a relative TTL: the sensor samples its own clock
  under the per-job lock, calculates the authoritative expiry, atomically replaces the job file,
  and returns a nonce- and generation-bound acknowledgement. Controller/sensor clock offset no
  longer shortens or extends the requested lease, and ambiguous acknowledgements remain
  unconfirmed instead of becoming healthy local state.
- Guardian EDF renewal now uses a controller `CLOCK_BOOTTIME` deadline fenced by boot identity plus
  either matching current/children time-namespace identity with a validated `boottime` offset or a
  verified release-bound pre-5.6 legacy identity, rather than comparing sensor epochs. Otherwise
  decodable current Protocol 5 rows with
  legacy, malformed, old-clock, or unconfirmed lease metadata receive urgent migration priority.
  A well-formed lease protocol newer than a guardian that already implements this version fence
  fails closed with an upgrade-required diagnostic and is left byte-for-byte untouched. Guardians
  from before this fence cannot recognize the sensor-relative protocol and may rewrite its rows
  with the older epoch lease. After the first sensor-relative publication, completely drain
  supervised jobs and stop all controllers and guardians before downgrading across that boundary.
  Wholly undecodable or corrupt rows are isolated row-locally and skipped rather than scheduled,
  so healthy renewals continue. Here, legacy means lease metadata on a decodable current Protocol 5
  row and is replaced after a confirmed renewal. A genuine Protocol 4 predecessor remains
  verify-and-retain-only for controlled drain and is not migrated in place; its verification is
  scheduled in a background class after current Protocol 5 lease-safety work.
- Watchdog job-publication cleanup is armed before fallible remote setup, exits on HUP/INT/TERM,
  and also removes the uploaded temp file best-effort when transport fails before the shell starts.
  A later successful setup removes aged job-upload temps when the failed transport could not, while
  publish retries retain the same registration generation without deleting an already committed
  final job.
- SSH account passwords and private-key passphrases now remain distinct through
  `AuthSpec` and Paramiko authentication, preventing an account password from
  silently selecting key authentication.
- Owner-loss recovery now reconstructs explicit `ArtifactLimits` exactly from the guardian journal,
  preserving lower caps, higher caps, and all-`None` unlimited policies instead of silently using
  `BatchRunner` defaults.
- Best-effort start confirmation now disables remote supervision only after a strict, exact-generation
  unregister acknowledgement for a Protocol 5 row bound to the `claim-before-stop-v1` row protocol.
  New rows remain `running` and therefore dispatchable by either the current scanner or the allowlisted
  Protocol 4 predecessor. Current rows and every sidecar use fixed-length SHA-256-derived basenames;
  their non-hidden generation-bound `.job` path remains visible to the frozen scanner while orphaned
  Protocol 4 mutations of the historical job-id path cannot reach it. An attempt-unique private
  digest-bound wrapper upload is atomically published before the row, whose short loader validates
  the wrapper path and descriptor with locale-neutral regular-file predicates before execution;
  current row and temporary-file gates likewise avoid localized `stat` type labels. The wrapper
  atomically inserts an exact `STOP_CLAIMED` fence before any destructive stop.
  A stable per-job `flock`, inherited by every mutation and stop child, and a persistent generation
  stop intent serialize orphaned children with publication and unregister. Operation-lock acquisition
  is nonblocking: contention fails closed promptly and a fresh pass retries after release rather than
  tying up a controller or scanner shell. Verified stops publish both
  the Protocol 4 retirement marker and a permanent Protocol 5 terminal tombstone before deleting the
  row, deleting the wrapper, and removing the intent last; the tombstone authoritatively repairs a
  mismatched compatibility timestamp and preserves replay protection. Interrupted or failed stops
  retain the intent and claim for safe retry, while unregister and lease renewal refuse them. Every
  successful current strict unregister now commits a permanent nonterminal receipt before cleanup;
  its byte-exact unclaimed-row prefix CAS now uses a full stream comparison and keeps the independent
  size and canonical lease-suffix guards without depending on GNU `cmp -n`.
  Trusted never-dispatched recovery additionally accepts an absent or exactly self-claimed generation
  with its own intent. Receipt retries are acknowledgement-loss safe, never stop the runner, and create
  neither verified-stop retired markers nor terminal tombstones. Existing verified-stop records stay
  separate and are repaired without being reclassified as strict cancellation receipts.
- Protocol 5 now admits each generation through a byte-exact, permanent reservation before any
  wrapper or row exposure. A separate nonblocking root-wide lock serializes admission without nesting
  job locks; the 4096th reservation seals that watchdog root, existing admitted generations remain
  usable, and later admissions fail before exposure. Required mode fails at capacity, while
  best-effort remains genuinely local-only without a strict receipt or remote stop. Reservations,
  the admission lock/seal, stable operation locks, and mutually exclusive strict receipts or terminal
  tombstones are never garbage-collected or reused, bounding permanent Protocol 5 safety files to
  approximately `3 * 4096 + O(1)` per root. Capacity recovery requires a never-before-used
  `remote_base_dir` after the old root has no jobs, guardian/owner, controller/renewer, or in-flight
  helper; deleting, resetting, or reusing the old root is unsupported. Admission counts every private
  reservation-directory entry as a slot but reads and hashes only the exact current-generation path,
  avoiding per-entry helper-process fanout while treating foreign or malformed entries conservatively.
- Verified hard-stop failures now report stable, non-sensitive phase diagnostics on stderr for
  unknown state, unverifiable signaling, live targets, and exit-status publication failures.
- Verified hard stops now retry transiently unknown process-group snapshots within their existing
  bounded terminal wait; persistent ambiguity still fails closed without publishing an exit status.
- Verified hard stops now re-probe the exact kernel PID after a missing, failed, or malformed
  `/proc` identity read and accept absence only for unambiguous `ESRCH`. A process-group scan that
  finds no executable member likewise requires a final atomic group `ESRCH`; hidden members, fork
  handoffs, permission failures, and zombie-only groups remain fail-closed instead of publishing a
  terminal marker, while a genuine reap race still completes normally.
- A supervised start in either `required` or `best_effort` mode whose watchdog lease was
  published but whose acknowledgement was lost, or whose remaining setup failed, before runner
  dispatch now records that exact
  pre-dispatch generation, strict-cancels it through its permanent nonterminal receipt before
  planned-workdir cleanup, and remains safely retryable if either unregister acknowledgement or
  journal fencing is ambiguous. This cancellation does not create verified-stop tombstones. Other
  unconfirmed or legacy starts still require terminal process-group proof.
- A due or expired exact planned generation now returns its canonical remote lease epoch, remains
  recovery-owned in both supervision modes, and is generation-bound unregistered and durably
  fenced before pre-dispatch cleanup. Guardian recovery can finish that sequence after controller
  failure, and no successful handle is returned for the expired start.
- `KeyboardInterrupt` and `SystemExit` after a recovery-owned planned-publication callback returns
  but before dispatch now attempt the same generation-bound never-dispatched proof. Only successful
  proof enables rollback, which fences and unregisters the lease before cleanup and stops the batch
  heartbeat. An ambiguous callback, failed proof, or already-attempted dispatch instead retains all
  active generations/workdirs without synchronous cleanup or retirement. A later fence failure
  retains the affected generation/workdir even if completed sibling rollbacks retire. The original
  interrupt object is re-raised in every case.
- Token-bound fast-terminal start confirmation now attempts to capture the sensor's canonical
  `/proc/sys/kernel/random/boot_id` and stores it only when the file is readable and the value is
  valid. That optional baseline enables reboot-only cleanup only when a later cleanup probe reads a
  different canonical boot ID; it is not an unconditional reboot or missing-workdir shortcut.
- Planned watchdog publication now uses a create-only, generation-bound startup lease whose
  remote duration is at least 30 seconds. After runner dispatch, start confirmation first proves
  the dedicated process group and then atomically rebases that same generation to the configured
  live lease before confirming the local journal. A retry retains an exact existing generation only
  while its remote lease is still strictly in the future; a due or expired exact generation is left
  unchanged and fails closed in both supervision modes. A scanner retirement, refused or ambiguous
  activation, or incompatible concurrent row likewise fails start confirmation in both modes; an
  ambiguous active publication remains durably unconfirmed for recovery. The 30-second floor is
  bounded expiry grace, not a start-time budget, so a longer start may still fail safely.
- Remotely supervised final collection now proves the dedicated process group terminal before
  downloading or journaling final artifacts. Guardian recovery applies the same proof before
  recording a move plan or publishing recovered artifacts, so a live or ambiguous background
  group member leaves retryable recovery state instead of a potentially incomplete local result.
  Payload timeout and escalation sleepers are cancelled and reaped before terminal-marker
  publication. Direct and batch `stop_and_collect()` retry only the exact valid-exit/group-still-
  visible transition within the remaining existing timeout budget; all other proof failures remain
  immediate, and standalone `collect()` remains single-shot.
  The token-bound remote runner context now preserves this gate across serialized `BatchHandle`
  round trips and direct use of an extracted `JobHandle`, without depending on an in-memory
  supervision registry.
- Restored lifecycle calls now require the remote runner's exact PID/start-time
  identity protocol before status or stop dispatch. Unmarked v0.3 runners and
  unsupported or probe-only spoofed markers fail closed, so `force=True` cannot
  let a legacy runner signal a reused foreign PID. Artifact cleanup, supervision
  retirement, and workdir removal normally require a compatible `EXITED` result
  plus terminal-group proof. A stored canonical boot-ID baseline followed by a different canonical
  cleanup observation is the narrow reboot/workdir-loss cleanup-only exception; external artifact
  paths and protocol-incompatible or other unknown states remain non-destructive.
- Guardian journal transactions now explicitly close their SQLite connections after commit or
  rollback, preventing repeated unclosed-database `ResourceWarning` messages on Python 3.13+.
- Invalid UTF-8 in one guardian journal TEXT field is now isolated to that row, so healthy crash
  recovery and remote lease renewal continue while the corrupt row is reported.
- Root-only watchdog ownership regressions are now discovered across the complete `tests/unit` tree
  in the local quality gate and CI, including marked test-class methods. Both paths verify UID 0,
  and the privileged run fails if any selected root test skips.
- Failed watchdog registry uploads now remove their exact randomized temporary file best-effort.
  The owner-only scan loop also bounds abandoned upload growth by removing only regular,
  non-symlink matching files after a ten-minute TTL.
- Paced downloads without a file-byte cap no longer require SFTP `stat`; they stream to observed
  EOF on servers that permit `lstat` and sequential reads but deny ordinary metadata lookup.
- Connection-error redaction now processes configured authentication values longest-first, so a
  password, passphrase, or key path nested inside another secret cannot leave a visible suffix.
- Wrapped SSH and host-key failures no longer retain the original unredacted exception as their
  structured exception context, keeping custom error serializers from recovering credentials.
- Attached worker failures now redact rendered commands and overlapping environment or privilege
  secrets longest-first, preventing partial values from surviving in lifecycle errors.
- Detached, attached, and interactive starts now reserve remote workdirs atomically before any job
  mutation and never clean up a workdir they did not reserve. Batch-generated job ids also retain
  their full UUID entropy while byte-bounding their label prefixes so watchdog publication suffixes
  also fit POSIX `NAME_MAX`; this prevents a colliding start from overwriting or deleting a live
  job's assets without breaking long labels.
- Empty `BatchRunner.start([])` calls now return an immediately completed empty handle without
  opening remote connections, starting supervision heartbeats, or retaining lifecycle context.
  `harvest()`, `stop()`, `wait()`, `collect()`, `cleanup()`, and `stop_and_collect()` remain
  successful no-ops for that handle.
- Paced SFTP downloads now use bounded sequential reads, so a file that shrinks after its initial
  size check reaches observed EOF without hanging on Paramiko prefetch extents.
- Guardian recovery removes artifact temp directories on any failure before their source paths are
  journaled, while preserving files when a post-commit journal refetch is ambiguous.
- Final watchdog unregister now moves its minimal, ten-minute terminal marker outside the active
  registry scan under the per-job lock, preventing late renewal without unbounded scan growth.
- Per-job watchdog locks now bind owner PIDs to Linux process-start tokens and the host boot ID,
  preventing PID reuse within or across boots from making an abandoned lock generation appear
  live. Transitional locks with a process-start token but no boot ID additionally require an exact
  scanner command for the same watchdog root or a recognized one-shot helper command for the same
  root and job before remaining live. Legacy PID-only locks retain their conservative command-line
  compatibility path, unreadable live identity metadata fails closed, and zombie or dead-task
  process states are reclaimed through the same identity-bound path. New generations publish their
  complete three-field identity atomically from a bounded private staging path.
  Unpublished owned staging generations now retry identity-bound cleanup after transient file or
  directory removal failures; a persistent failure terminates the owner so its candidate becomes
  safely reclaimable instead of blocking a long-lived scanner.
- Interrupted per-job lock reclaims no longer leave a permanent sibling barrier; the next
  acquisition restores the quarantined generation before applying normal stale-lock validation.
- Persisted canonical-plus-reclaim split states now quarantine an identity-verified stale reclaim
  generation under a unique, path-length-bounded recovery name before deletion. Scanner and
  registry acquisitions validate the repair owner encoded in that name, clean only
  crash-abandoned candidates, and fail closed for live, malformed, or temporarily unverifiable
  repair identities.
- A per-job lock owner that releases while its generation is quarantined now restores and removes
  that exact generation, preventing a live watchdog PID from leaving the job permanently locked.
- Watchdog provisioning now rejects symlinked or unsafely writable path components and ancestors
  above the remote base that are owned by neither root nor the SSH user. An existing base itself must
  belong to the SSH user; its safe mode is preserved. New bases and the private directory tree are
  created under `umask 077`, with ownership and modes revalidated immediately before publication.
- Remote watchdog startup now returns success only after the worker PID, process-start token, boot
  ID, lock ownership, command identity, script path, and script SHA-256 remain live across two
  probes. Provisioning verifies uploaded bytes, publishes them once under a content-addressed path,
  and retains that immutable path and digest as the worker's source identity. Under the start lock it
  atomically publishes verified bytes at the canonical `watchdog.sh` process path; the child
  confirms those loaded bytes before readiness. For a launch to succeed, both probes must retain
  the exact direct-child PID, process-start token, and boot ID captured for that launch; another
  compatible worker cannot satisfy it. A later canonical-path replacement cannot change the loaded
  worker or its immutable identity. Each scan and job handoff revalidates the full
  mirrored worker generation and exits after ownership loss. A competing caller with other bytes
  cannot claim the first caller's worker as its own. Early child exit, partial publication,
  cross-boot identity collision, and a contended start lock without a verified worker cause required
  supervision to fail closed. Protocol 5 is the current generation and reuses only its exact current
  script digest. The one exact released Protocol 4 digest is an allowlisted predecessor for verification
  and controlled drain only; Protocol 5 never adopts or reuses it. Live unversioned, protocol-v2,
  protocol-v3, other-digest, malformed, empty, noncanonical, or future generations remain untouched
  rather than being adopted, signaled, or downgraded. Coherent live PID/start/boot generations remain
  fenced even when an incompatible
  worker changes its interpreter or argument schema; dead or identity-mismatched generations stay
  recoverable. Stale start-lock recovery binds new owners to PID, Linux process-start
  token, and boot ID and quarantines the exact observed lock generation before replacement, so PID
  reuse within or across boots and concurrent reclaimers cannot preserve or delete the wrong
  starter. A transitional start lock or publication candidate with a start token but no boot ID
  remains live only for an exact watchdog `start` command at the same root; an unrelated cross-boot
  PID/token collision is reclaimed. Start-lock reclaimers now atomically publish their own
  PID/process-start/boot identity before quarantining a stale generation. A contender killed while
  staging or publishing that identity, or after the quarantine rename, is recovered immediately
  only after its identity and the complete observed generation are revalidated as abandoned. Live
  or temporarily unverifiable reclaimers remain fail-closed. Verified removal first moves the
  reclaim directory to a PID/process-start/boot-bound recovery name, so another interruption during
  cleanup also remains immediately recoverable. Pre-manifest reclaim directories keep their
  conservative sixty-second age fallback before the same crash-safe removal. Contenders now retry publication and
  generation-bound reclaim
  within one non-resetting
  fifteen-second budget, covering the complete bounded stale-reclaim and worker-readiness path before
  reporting a busy start. Failed worker startup cleanup now binds the spawned child to its initial
  parent, process-start token, and boot ID and revalidates that identity immediately before `TERM`.
  Cleanup waits are bounded; a worker that ignores `TERM` receives `KILL` only after its full identity
  is revalidated again, and the direct child is reaped only after a confirmed exit or zombie state.
  Reused, replaced, or unreadable identities are neither signaled nor waited on as trusted children.
  Zombie owners are reclaimable; unreadable live identity remains fail-closed. Later starts also remove
  identity-verified candidates abandoned by a killed pre-publication process. Legacy PID-only locks
  retain conservative command-line detection.
- Watchdog registrations now carry a non-secret generation so a reused job id remains isolated
  from delayed renewals or unregisters belonging to the previous generation.
- Guardian renewal distinguishes an active watchdog generation conflict from a confirmed terminal
  marker, so a conflict no longer advances the local job to `REMOTE_STOPPED` or triggers recovery.
- Initial watchdog registration and lease renewal now calculate the expiry from the remote host's
  clock while holding the per-job lock immediately before atomic publication. The exact
  acknowledged epoch is persisted locally, so slow setup, upload or lock acquisition and
  local/remote clock skew cannot consume the newly published lease; missing or malformed
  acknowledgements remain fail-closed ambiguous publications.
- Guardian EDF scheduling now uses a separate controller-clock deadline captured before each
  registry upload instead of comparing unrelated remote-host epochs. A future local deadline is
  assigned only after an exact confirmed acknowledgement; every ambiguous publication is marked
  unconfirmed and resets the local deadline to the beginning of the current attempt, making it
  immediately urgent. Otherwise decodable current Protocol 5 rows with legacy, malformed, old-clock,
  or otherwise unconfirmed registry state remain urgent until a confirmed publication migrates them.
  Wholly undecodable or corrupt rows are isolated row-locally and skipped rather than scheduled,
  so healthy renewals continue.
- Explicit watchdog registration generations are validated against their generated lowercase
  UUID-hex format, keeping Python publication and shell retirement marker hashing consistent.
- The remote watchdog now records the actual scan worker PID instead of its short-lived launcher,
  preventing repeated lease renewals from spawning unbounded duplicate watchdog loops. The PID is
  bound to its Linux process-start token and required `sh`/script/`run`/root arguments before reuse
  or signaling; the scan interval remains pacing rather than identity metadata. The same lock
  generation now carries an explicit watchdog protocol and exact script digest. Protocol 5 starts
  reuse only the exact Protocol 5 generation; the allowlisted Protocol 4 generation is retained only
  for controlled drain. Incompatible or ambiguous live workers fail closed without being signaled or
  launching a parallel scanner. Global PID/lock cleanup is compare-and-swap guarded by that worker
  and protocol identity.
- Watchdog signal handlers now exit the scan loop after cleanup, and `watchdog.sh stop` waits with a
  bound for the verified worker to disappear rather than returning while it continues to run.
- Watchdog scan sleeps now run as tracked children, so TERM interrupts even a scan interval longer
  than the five-second stop budget and the verified worker exits promptly. A signal arriving while
  that child PID is being published is fenced and reaps the just-started child before exit. Failed
  sleep children terminate the worker instead of turning remote scans into a tight loop.
- Lease-expiry stops now use a 50-poll grace budget with 100-millisecond sleeps for the configured
  signal, then apply the same budget after escalating a still-live verified process group to KILL.
  The payload wrapper atomically publishes its Linux process start time, and every live stop checks
  it against the recorded PID even when forced. The runner persists an isolated process-group
  identity when available and retires a registration only after the wrapper, group, and recorded
  child are no longer live. Unanchored child PIDs cannot authorize group signals. It publishes a
  signal-derived terminal status when a hard stop prevents the wrapper from writing `job.exit`,
  keeps passwordless sudo limited to the verified stop/status phase, and lets the unprivileged
  identity owner atomically publish the mode-`0600` exit marker without root `chown` or `chmod`.
  Terminal zombies are already stopped during later collection. Status also rechecks the marker
  when the wrapper finishes between its initial marker and identity probes. Missing group identity,
  unreadable process state, signal failures, identity changes, and unverified legacy stop commands
  fail closed without a terminal marker.
- Direct `JobRunner.stop()` calls whose effective signal is `KILL` now return only after bounded,
  identity-verified process-group termination and secure exit-marker publication. `INT` and `TERM`
  remain asynchronous signal requests, and `stop_and_collect(timeout=...)` begins its status-wait
  budget after the synchronous KILL phase completes.
- Remote watchdog provisioning now binds current Protocol 5 workers to an exact rendered script
  SHA-256 identity and reuses only that exact current generation. It recognizes one explicitly
  allowlisted, rendered/digest-bound Protocol 4 predecessor but never adopts or reuses it, leaving it
  responsible until a controlled drain stops it;
  concurrent Protocol 4 publication therefore cannot race an automatic replacement. Upgraded
  guardians verify that predecessor once per renewal pass and retain its registry unchanged rather than renewing or
  unregistering it. Protocol 5 scanners require the exact current row protocol before reading status
  and completely ignore markerless rows; startup controlled-drain-refuses safe markerless leftovers
  and fails closed on unsafe or malformed rows. Current mutators define legacy strictly as absence of
  the `row_protocol` key and reject it before I/O, while explicit null or unknown values are corrupt.
- Remote-supervised start confirmation attempts to capture the sensor's canonical
  `/proc/sys/kernel/random/boot_id` and stores a baseline only when the file is readable and its value
  is valid; token-bound fast-terminal confirmation makes the same optional attempt. Reboot-only
  cleanup is available only when that baseline was stored and a later cleanup probe reads a
  different canonical boot ID. If either observation is unavailable or noncanonical, or the later
  value equals the baseline, this shortcut is unavailable: recovery falls back to the ordinary
  token-bound exit-marker plus terminal-group proof and remains non-destructive unless that proof
  succeeds. A supervised job whose runner group dies across a proved host reboot -- which resets
  kernel PIDs -- without ever publishing its token-bound exit marker, including a reboot that wipes
  the remote workdir, can therefore be retired instead of remaining permanently unretirable in
  `CLEANUP_FAILED`. A same-boot kill without an otherwise valid terminal proof leaves the boot ID
  equal and still fails closed. The escape is cleanup-only and additive, assumes the job's route pins
  to a single host as the rest of remote supervision does, and registrations without a stored
  baseline keep the ordinary token-bound exit-marker plus terminal-group proof. Pending cleanup
  refreshes a cached terminal proof for the first later reboot; after a reboot is recorded with the
  workdir still present, later path loss stays fail-closed until a new canonical boot-ID baseline can
  distinguish another reboot.
  When the workdir survives, guardian recovery now validates the exact current runner script,
  token-bound identity, ownership, modes, and internal-only artifact paths before publishing a
  reboot terminal status and harvesting retained artifacts; external paths and unverified runner
  versions remain fail-closed.
- Local guardian lease maintenance now continues for healthy supervised jobs while another job is
  in a slow paced owner-loss recovery, preventing unrelated remote watchdogs from expiring.
- Lease maintenance polls the journal at the configured guardian cadence subject to its
  50-millisecond minimum interval, so healthy jobs registered after a recovery scan starts are
  renewed with lease headroom. The daemon also caps its between-scan sleep from the shortest live
  lease retained in the journal and retries transient scheduling failures at the minimum lease
  interval.
- The daemon now keeps lease maintenance active through its bounded worker drain and polls once
  more before sleeping, closing the window where a newly registered one-second lease could expire.
  If the maintainer thread cannot start, it skips recovery, bounds the wait for already tracked
  workers, and fails the cycle so the next daemon retry schedules leases again.
- Lease upkeep uses an eight-worker EDF pool, caps one explicit route at seven slots, and applies one
  network deadline to each renewal. First-hop DNS runs in a killable local resolver process before a
  tracked numeric socket is handed to Paramiko without changing host-key identity. One-shot
  `wirestride-guardian recover` drains active and queued renewals; the daemon bounds each scan wait.
  Lease maintenance, recovery backoff, ready/gate sleeps, and network cancellation now re-sample
  the fenced controller `CLOCK_BOOTTIME` in at most 50-millisecond awake-time slices. A renewal
  attempt cannot outlive its last confirmed deadline in that clock domain. Suspend longer than the
  sensor lease still intentionally lets the remote watchdog stop the job, without replaying a local
  delay after resume.
  Capacity remains finite under many slow routes. Fresh urgent/EDF current-row work and unchanged
  least-recently-attempted current-row retries now alternate while both are dispatch-eligible, so
  neither sustained successful renewal nor retry waves can starve the other. Changes limited to the
  volatile confirmation flag, sensor or legacy lease epoch, and controller clock/deadline fields
  leave the same unconfirmed generation's retry identity unchanged, so repeated ambiguity cannot
  regain fresh priority. A confirmed successful renewal, a new generation, or a change to a stable
  registry or policy field makes the work fresh again. Per-route debt prevents cross-route starts
  from consuming a route-blocked class turn, and Protocol 4 remains background work.
- Bounded first-hop resolution now terminates and reaps its helper process on every unexpected
  communication failure instead of only on an ordinary timeout.
- Bounded first-hop connections now continue to later numeric resolver candidates when socket
  creation or initialization fails, preserving IPv4 fallback on hosts without IPv6 socket support.
- Resolver terminate, kill, and final reap attempts now share the route deadline, avoiding an
  unbounded post-timeout drain or an extra fixed cleanup delay.
- Resolver cleanup reserves half of its remaining budget for kill and post-kill drain, so a helper
  that ignores graceful termination cannot consume the entire deadline before forced reaping.
- One-shot guardian recovery now takes the daemon's exclusive state-directory lock and refuses to
  run concurrently with another guardian process.
- Recovery claims remain exclusive while their recorded PID and process-start identity are still
  alive, even when a paced artifact recovery runs beyond the legacy claim deadline.
- Recovery claims include a per-service owner id so two recovery service instances in one process
  cannot mistake each other for the same collector.
- The long-running guardian now survives recovery-cycle exceptions with capped exponential
  backoff while continuing healthy remote-lease scheduling. It best-effort exposes bounded
  non-secret failure metadata while failures continue and retries its removal after successful
  cycles, rejects new non-empty supervised work through an authoritative recovery gate while the
  live guardian is busy or degraded, and avoids terminating lease renewal for healthy jobs even when
  diagnostic publication fails. Foreground stderr diagnostics are best-effort and nonblocking, so
  an unread pipe cannot stop lease upkeep. Non-empty supervised starts require this advertised
  capability, so older guardians must be restarted.

## 0.3.0 - 2026-06-15

### Added

- Added `TcpdumpSpec.privilege_drop_user`: a least-privilege, supervised, rotating tcpdump capture
  mode. Under command-scoped sudo (`SUDO_COMMAND_ONLY`) the capture runs `sudo tcpdump -Z <user>`
  to drop privileges to the SSH user and writes rotated slices into the user-owned runner workdir,
  so the least-privilege capture start/stop/harvest path works without generic passwordless root,
  without a root-owned `/tmp` staging dir, and with no GNU `stat -c` dependency. Hardened hosts that grant only
  `sudo tcpdump` can now run supervised rotating captures. The field requires
  `PrivilegeStrategy.SUDO_COMMAND_ONLY` (and is rejected with `env`, since that would need
  `sudo env`); the drop user must be the SSH connection user so it can own and stop the capture.
- Added incremental slice harvesting: `TcpdumpAdapter.harvest_rotated_slices` and
  `BatchRunner.harvest(...)` download completed rotated slices to the controller during the capture
  and remove them from the sensor, helping bound sensor disk while successful harvest polls run and
  artifact limits are sized for the retained slices. The slice tcpdump is still writing is never
  harvested, and oversized or over-budget slices remain on the sensor until limits are raised or the
  files are otherwise drained.
- Added custom adapter final-collect hooks: `final_collect_skip_remote_path()` and
  `requires_trusted_final_collect_context()` let adapter authors declare when restored final
  collection can safely skip already harvested remote paths.
- Added public harvest-state resume arguments: `JobRunner.collect()` and `JobRunner.stop_and_collect()`
  accept `harvest_state_dir=`, while `BatchRunner.collect()` and `BatchRunner.stop_and_collect()`
  accept `harvest_state_base_dir=` to reuse persisted pending-removal state after controller restart.
- Added `JobRunner.stop(..., adapter=)`: direct callers using a custom capture adapter that changes
  command rendering should pass the same adapter to restored `stop()` so the remote payload is
  compared against the adapter that created it, matching `collect()` and `stop_and_collect()`.

### Changed

- Crash supervision now supports command-scoped sudo captures (`SUDO_COMMAND_ONLY`) when
  `privilege_drop_user` is set; the remote watchdog stops them with an unprivileged signal. Plain
  `SUDO_COMMAND_ONLY` without a privilege drop is still unsupervisable (it cannot be stopped without
  sudo), and `SUDO_LIFECYCLE` remains supported for hosts with generic passwordless root.
- `SUDO_COMMAND_ONLY` may now be combined with rotated output when `privilege_drop_user` is set;
  without it, rotated command-scoped sudo is still rejected.
- Planned-start rollback now removes verified exited runner workdirs directly, including planned
  handles whose external artifact manifests would be rejected by generic cleanup without live
  context.

### Compatibility

- Serialization adds a `privilege_drop_user` key to `TcpdumpSpec.to_dict()`. It is backward
  compatible: `from_dict()` defaults it to `None`, so 0.2.0 serialized specs and handles still load.
- 0.2.0 serialized `BatchHandle` exports still load for compatible wait/collect resume paths, but
  restored incremental harvest requires the new `harvest_fingerprint` stored in 0.3.0 handles.
  Recreate the handle or keep the original live runner when resuming harvest for older exports.
- Serialized `BatchHandle` request context does not authorize arbitrary privileged stop by
  itself. Restored least-privilege tcpdump handles may stop, `stop_and_collect()`, wait, collect,
  and harvest runner-owned artifacts when the stored request fingerprint and remote payload match
  the supplied `privilege_drop_user` spec; other privileged stop paths still require the original
  live runner context.
- Serialized `JobHandle` exports now include a non-secret `requires_privileged_stop_context`
  marker. Fresh runners reject restored privileged command/script stop and `stop_and_collect()`
  before remote stop commands run; older command/script handles without the marker, and older
  custom non-capture handles without remote `stop.context.json`, require live context before stop.
- Normal restored capture `stop()`, restored `collect()`, and `BatchRunner.harvest()` now verify
  the remote payload script against the supplied capture spec. `SUDO_COMMAND_ONLY` tcpdump stops
  with `privilege_drop_user` also verify the payload before forced stop signaling, because the
  payload anchors the least-privilege stop semantics. Other `force=True` recovery stops can bypass
  Linux `/proc` payload/cmdline matching and remote payload comparison before signaling, but still
  require the job token, remote identity file, and, for restored capture handles that skip payload
  comparison, the current remote `stop.context.json` marker. Older restored capture handles without
  that marker need a payload-verifying stop path when applicable, the original live context, or
  handle recreation; collection still verifies the restored payload before download or cleanup.
- `TcpdumpAdapter` subclasses now require trusted final-collect context by default, even when they
  inherit the built-in final filter. Subclasses that are safe for restored final artifact filtering
  must explicitly override `requires_trusted_final_collect_context()` after auditing their skip
  behavior.
- Restored unprivileged dumpcap captures may now `collect()` and clean up without the original live
  start context. `DumpcapAdapter` requires trusted live context for cleanup only when the capture
  uses a privileged output directory (privileged capture with rotation or an attached su login
  shell); captures whose output stays in the runner workdir have nothing to clean up and resume from
  a serialized handle. Restored payload verification and path containment still apply.
- Custom `session_cls` implementations used for restored capture recovery or restored
  stop-context verification must support an explicit `read_text(..., max_bytes=...)`
  signature; a `**kwargs` catch-all is not enough. Otherwise restored payload verification
  fails closed instead of reading an unbounded remote payload.
- `ArtifactLimits.max_files` and `max_total_bytes` now count files that already exist in the
  destination artifact directory before a collect or final capture download starts. Use an empty
  caller-controlled directory or raise the limits when resuming into a directory that intentionally
  retains earlier downloads.
- Incremental-harvest pending-remove state now records local slice paths and final collection only
  skips a pending remote slice when that local copy still exists as a regular file inside the
  harvest directory. Older pending state without local paths is discarded rather than replayed and
  does not suppress final re-downloads by itself. Upgrading with such legacy pending state can
  re-download a still-present remote slice; if the pre-upgrade local copy remains in the harvest
  directory the re-download is written beside it under a collision-free name rather than
  overwriting it.
- Live supervised `BatchRunner.harvest()` now journals harvested local paths before sensor slices
  are removed, so owner-death recovery can move both harvested files and final collected artifacts
  into the `RecoveryTarget`. Runners reconstructed from serialized handles cannot retroactively
  journal those harvested files for guardian recovery.
- Repeated `BatchRunner.harvest()` calls must keep using the same `local_base_dir` for each
  batch entry after a successful poll. A changed directory is reported as a per-entry harvest
  failure so final collection keeps using the previously validated pending-remove state.
- The full remote watchdog requires `flock(1)`, Linux procfs descriptor identity, and GNU
  `stat -c` for crash-supervision provisioning. BusyBox-userland sensors should run
  local-guardian-only (`mode="best_effort"`). The
  least-privilege capture start/stop/harvest path has no GNU `stat -c` dependency.
- For rotated sudo captures, caller-specific integrations can opt into `privilege_drop_user` directly when they can
  enforce the SSH-user drop-user contract.

## 0.2.0 - 2026-06-14

### Breaking Changes

- Tcpdump specs now reject field-backed managed tcpdump options in `extra_args`;
  use `rotation_file_size_mb`, `rotation_file_duration_seconds`,
  `rotation_file_count`, `buffer_size_kib`, `direction`,
  `timestamp_precision`, `immediate_mode`, `snaplen`, `promiscuous`, and
  `packet_buffered` instead.
- Tcpdump postrotate, privilege-dropping, secret-bearing, and file-reading
  options such as `-z`, `-Z`, `--relinquish-privileges`, `-E`, `-M`, `-F`,
  `-r`, and `-V` are intentionally unsupported in `extra_args`.
- `TcpdumpSpec(rotation_file_count=...)` now requires timed (`-G`) or size
  (`-C`) rotation, and strict resume/deserialization rejects count-only
  rotation data instead of inferring a rotation mode.
- Tcpdump size rotation (`-C`) cannot be combined with timed rotation (`-G`),
  because tcpdump's combined `-C`/`-G`/`-W` semantics do not provide a reliable
  total-file bound.
- Capture spec constructors and deserializers now reject non-boolean flags and
  integer bounds/options supplied as string-like values instead of silently
  coercing them.
- Core auth, command/script privilege, recovery target, supervision policy, and
  supervision status booleans now reject string-like values instead of relying
  on Python truthiness.

### Added

- Added first-class tcpdump timed rotation and common capture options (`-G`, `-W`, `-Q`, `-B`, timestamp precision, and immediate mode).
- Added `RecoveryTarget.filename_suffix` for duplicate recovered artifact names, and hardened local guardian recovery against symlinked destinations, symlinked sources, and unsafe recovered filename suffixes.

### Changed

- Hardened local guardian recovery so only explicitly unconfirmed planned starts use planned-start cleanup; ambiguous `unknown` jobs now fail conservatively instead of skipping artifact recovery.
- Clarified rotated tcpdump output ownership errors and related API documentation.
- Expanded the quality gate with advisory integration scenario planning and runner support.
- Hardened artifact downloads to reject symlinked remote sources, symlinked local destination components, and local destination symlink races during staged SFTP transfers.
- Documented that local artifact and guardian recovery directories must be caller-controlled and not writable by untrusted local users.
- Tightened capture spec `extra_args` deserialization so bare strings and non-string entries are rejected before command assembly.
- Added Docker integration and quality-gate coverage for tcpdump size rotation with `-C`/`-W`.
- Reported incomplete standalone attached-start rollback cleanup instead of hiding cleanup failures after prepared captures fail to launch.

## 0.1.3 - 2026-05-18

- Added Docker integration coverage for supervised tcpdump crash recovery, remote watchdog lease expiry, reconnect collection, and best-effort fallbacks against an SSH Docker target.

## 0.1.2 - 2026-05-18

- Added opt-in Linux crash supervision for detached batch jobs through `SupervisionPolicy`.
- Added a local guardian journal/CLI and remote watchdog registry for passwordless-sudo cleanup without storing route or sudo/su credentials remotely.
- Added `RecoveryTarget` and `HandleSnapshot` public models for supervised recovery.
- Added best-effort supervision startup so callers can continue with explicit warnings when guardian or watchdog setup is unavailable.
- Hardened supervised recovery against heartbeat, cleanup, and artifact-move races.

## 0.1.1 - 2026-05-10

- Added explicit capture execution strategies for detached and attached PTY lifecycles.
- Added attached tcpdump/dumpcap orchestration with same-PTY Ctrl+C stop support.
- Split command privilege from lifecycle privilege so command-only sudo does not imply privileged stop/collect shell commands.
- Added explicit artifact-limit overrides so selected applications can collect large capture files without changing global download caps.
- Direct spec-level `to_dict()` preserves env values and ordinary non-sensitive fields by default; use `include_secrets=True` for full-fidelity secret-bearing specs, including password-coupled `su` fields, while default handle/batch diagnostic exports redact embedded env values and inline script content.

## 0.1.0 - 2026-04-28

Initial development release.

- Added explicit SSH route modeling with direct and multi-hop jump-host support.
- Added target-only remote sessions plus route-prefix helpers for intermediate-hop workflows.
- Added detached command and script execution through `JobRunner`.
- Added artifact collection for files, globs, and archived script output directories.
- Added first-class `tcpdump` and `dumpcap` adapters with bounded-capture defaults.
- Added topology-aware `RoutePlan` and `CapturePlan` helpers for multi-hop workflows.
- Added sequential batch orchestration with wait, stop, collect, and reverse stop ordering.
- Added safe defaults for SSH agent use, host-key checking, output limits, artifact limits, and restored-handle validation.
- Added README, API reference, architecture notes, examples, unit tests, integration harness, and packaging checks.
