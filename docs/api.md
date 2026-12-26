# WireStride API Reference

This page is a compact reference for the public objects exported from
`wirestride`. Model constructors raise `RouteValidationError` for invalid
route, execution, capture, privilege, and resource-limit configuration.
Operational methods raise `WireStrideError` subclasses for remote failures and
may also surface `TimeoutError` for local wait deadlines.

WireStride 0.4.0 uses the `wirestride` import, the `wirestride-guardian`
command and the `WIRESTRIDE_` prefix for runtime settings. The default remote
base is `/tmp/wirestride`. The guardian stores local state under
`$XDG_STATE_HOME/wirestride/guardian` or `~/.local/state/wirestride/guardian`.
When switching from a build with a different namespace, use its original
installation to finish and collect existing jobs. Do not copy its journal,
rename workdirs or share a custom state directory between installations.
Earlier credential variable names remain reserved to prevent accidental
forwarding as ordinary command or capture environment values.

Capture spec constructors and deserializers keep core field types strict:
boolean capture flags must be real booleans and integer bounds/options must be
integers, not numeric strings.
Security-sensitive core booleans also keep strict typing: `AuthSpec`
agent/key flags, `CommandSpec`/`ScriptSpec` `sudo`, `RecoveryTarget`
`overwrite`, `SupervisionPolicy` booleans, and `SupervisionStartStatus` flags
must be real booleans.

Connection model scalars are also strict. `HopSpec` hosts and users must be
non-empty strings, ports must be integers from 1 through 65535, and host-key
aliases must be strings or `None`. A hop requires a concrete `AuthSpec`, and a
route requires an immutable tuple containing only concrete `HopSpec` objects.
`AuthSpec` passwords and passphrases must be
strings or `None`. Hosts, users, and host-key aliases reject Unicode control,
format, surrogate, line-separator, and paragraph-separator characters; key
filenames and known-hosts paths must be `Path` objects or `None` and reject
embedded NUL characters.
Serialized authentication paths must be `None` or non-empty strings.
`RouteSpec.from_dict()` applies the same rules, so malformed persisted
supervision routes fail closed before SSH.

## Connection And Sessions

| Type | Purpose | Important Defaults |
| --- | --- | --- |
| `AuthSpec` | SSH auth and host-key behavior for one hop. | `allow_agent=False`, `look_for_keys=False`, `strict_host_key_checking=True`. |
| `HopSpec` | One SSH hop. | Port `22`; connect/banner/auth timeouts `10s`, each either positive and finite or `None`. |
| `RouteSpec` | Ordered SSH route. | Must contain at least one hop. |
| `RouteConnector` | Opens Paramiko connections for the route. | Rejects unknown host keys when strict checking is enabled. |
| `ConnectedRoute` | Open route handle. | Must be closed by caller or `RemoteSession`. |
| `RemoteSession` | Low-level target session helper. | Operation timeout `30s`, transfer idle timeout `300s`, finite output/transcript/artifact limits, unlimited transfer rate by default. |

`AuthSpec.password` and `AuthSpec.passphrase` are independent credentials.
Paramiko tries a configured private key before account-password authentication,
but WireStride never uses `password` to unlock an encrypted private key when
`passphrase` is omitted. To intentionally reuse one secret for both purposes,
set both fields explicitly to the same value. A distinct explicit `passphrase`
unlocks the private key without changing the later account-password fallback.

`RemoteSession.exec(timeout=...)` is a transport operation deadline. It closes
the SSH channel when the deadline expires, but it is not a production
process-lifecycle guarantee for commands that fork or ignore hangup. Use
`JobRunner` for long-running or untrusted remote commands.
Both `exec()` and `exec_interactive()` check their deadlines while draining
stdout and stderr, including when a channel continuously reports available
data. Interactive prompt and completion deadlines also apply during output.
With a zero timeout, a nonblocking poll reads up to 64 chunks per stream.
An expected prompt can span chunks on either stream. Fragments from different
streams cannot combine to trigger input. If interleaving would expose pieces
of a sensitive echo, the redacted transcript groups stdout before stderr.

`RemoteSession` always executes on the final hop of its `RouteSpec`. To run on
an intermediate device, pass `RouteSpec.prefix_to(index)` to a separate
`RouteConnector`, or use `RoutePlan`/`CapturePlan` to generate prefix-scoped
`ExecutionRequest`s.

If opening a route is interrupted, the connector closes the resources acquired by
that attempt. Routes already returned to the caller remain usable.

If a `RemoteSession` context body raises, an additional error during session
close does not replace that original exception, including `KeyboardInterrupt`
and `SystemExit`. `BatchRunner` applies the same precedence to injected session
context managers for lifecycle operations. A close error after a successful body
is still reported;
explicit calls to `close()` also continue to report their errors.
If constructing or entering a custom batch session fails, the runner attempts
to close the connected route and propagates the original setup failure.

Artifact downloads reject symlinked remote artifact paths when the SFTP server
supports `lstat()`, reject symlinked local destination components, and transfer
through a temporary sibling file before replacing the final path. This keeps
artifact collection within the caller-provided local directory and avoids
writing through pre-existing destination symlinks. Local artifact and
recovery directories must still be caller-controlled and not
writable by untrusted local users; WireStride rejects unsafe paths it observes but
does not treat a concurrently modified local output tree as a security boundary.
The temporary file has a short name independent of the destination filename and
is created with owner-only permissions on POSIX. `RemoteSession.download_artifacts()`
skips missing optional files and reports failed discovery commands, transfers,
and local writes.
Direct `download()` replaces the requested destination on success.
`download_artifacts()` and `TcpdumpAdapter.harvest_rotated_slices()` choose
a distinct filename on collision. Generated names longer than 255 UTF-8 bytes use a
shortened prefix and a digest of the candidate name. Use the paths in the
result to locate the files.

## Execution Models

Built-in command, script, and capture spec exports redact all environment
values by default. `ScriptSpec` also omits inline `content`. These diagnostic
payloads carry boolean `redacted_env`/`redacted_content` markers, and built-in
`from_dict()` rejects marked payloads. Use
`spec.to_resume_dict(include_secrets=True)` for a lossless executable round
trip and protect the resulting file as secret material. Existing unmarked
spec dictionaries remain accepted. Arguments, filters, paths, environment
names, and custom fields are not automatically redacted; arbitrary exports
are not guaranteed safe for logging.

| Type | Purpose | Key Contract |
| --- | --- | --- |
| `ArtifactLimits` | Artifact download budget. | Defaults: `max_files=100`, `max_file_bytes=512 MiB`, `max_total_bytes=1 GiB`; fields accept non-negative integers or `None`, which disables that cap. Existing files in the local artifact directory count against `max_files` and `max_total_bytes`. |
| `TransferLimits` | Artifact download pacing. | `max_bytes_per_second=None` by default and in explicit `TransferLimits()`; pass a positive integer to cap one WireStride SFTP download call without external traffic shaping. Parallel calls do not share an aggregate cap. |
| `ArtifactSpec` | One remote artifact by path or glob. | Exactly one of `remote_path` or `remote_glob` is required. |
| `ArchiveArtifactSpec` | Script output path archived before download. | `remote_path` is relative to the script workdir unless absolute; downloaded through normal artifact limits. |
| `CommandSpec` | Remote argv execution. | `timeout` is enforced by detached payloads when used through `JobRunner`. |
| `ScriptSpec` | Uploaded script execution. | Exactly one of `local_path` or `content` is required. |
| `ExecutionLifecycle` | Lifecycle ownership enum. | `DETACHED` uses remote runner scripts; `ATTACHED_PTY` keeps a live PTY channel. |
| `PrivilegeStrategy` | Privilege boundary enum. | `SUDO_COMMAND_ONLY` scopes sudo to the tool command; `SUDO_LIFECYCLE` permits privileged stop/collect. |
| `ExecutionStrategy` | Explicit lifecycle and privilege policy. | Defaults to detached/no privilege when constructed directly; capture specs with `strategy=None` keep legacy behavior. Explicit capture strategies must match `sudo`/`su_user` fields. |
| `InteractionStep` | One PTY automation input. | `sensitive=True` redacts exact echoed input values from result surfaces. |
| `InteractionSpec` | PTY automation policy. | `redact_sensitive_output=True`, `step_timeout=30s`, `idle_timeout=30s`. |
| `CommandResult` | Synchronous command result. | Contains command, exit code, stdout, stderr. |
| `InteractiveResult` | PTY command result. | Contains transcript, stdout, stderr, sent step count, optional artifacts. |

## Detached Jobs

| Type | Purpose | Key Contract |
| --- | --- | --- |
| `JobRunner` | Starts, stops, waits for, collects, and cleans detached jobs. | Validates handle paths before all lifecycle operations. |
| `JobHandle` | Serializable detached job handle. | Treat resume dictionaries as secrets when exported with `include_secrets=True`. The non-secret `requires_privileged_stop_context` marker controls restored `stop()` / `stop_and_collect()` eligibility; legacy command/script handles without the marker, and older custom non-capture handles without remote `stop.context.json`, require the original live runner context before restored stop. |
| `JobStatus` | Current observed state. | `running`, `exited`, or `unknown`. |
| `JobResult` | Collected detached result. | Includes stdout/stderr and downloaded artifact paths. |
| `StopSignal` | Supported stop signal enum. | `INT`, `TERM`, `KILL`. |

Serialized handles are resumable for non-privileged jobs and explicit
command-only privilege strategies such as `SUDO_COMMAND_ONLY` when artifacts stay
inside the runner-owned workdir and the remote command exits by itself. Detached
`SUDO_COMMAND_ONLY` does not by itself grant the runner permission to signal a
sudo-owned child process; long-running sudo captures that need Ctrl+C semantics
should use `AttachedRunner`, while privileged detached stop/collect requires
`SUDO_LIFECYCLE` plus the original live `JobRunner` context retained from start.
The exception is `TcpdumpSpec.privilege_drop_user`: combined with
`SUDO_COMMAND_ONLY` it adds tcpdump `-Z <user>`, dropping the capture to the SSH
user, so the live runner or supervised watchdog can stop the detached job with
an unprivileged signal - no `SUDO_LIFECYCLE` required. A restored serialized
`BatchHandle` can stop, `stop_and_collect()`, wait, collect, and harvest
runner-owned artifacts on that path when the stored request fingerprint and
remote payload match the supplied drop-user capture spec. Other privileged stop
paths still require the original live `BatchRunner`/`JobRunner` context. Completed rotated slices can also be harvested; see the
harvest recovery scope below for how already-harvested local files are journaled.
Serialized resume is intentionally limited to non-privileged work, command-only
captures that exit on their own and can be waited/collected without privileged
lifecycle commands, or the `privilege_drop_user` path for
stop/wait/collect/stop-and-collect/harvest.
Legacy capture specs with `strategy=None` and `sudo=True` preserve privileged
lifecycle compatibility and should keep the original live runner context until
collection and cleanup.
When collecting a subset of a live batch, `collect()` and `stop_and_collect()`
retain the remaining entries' privilege context and any active supervision.
The remaining entries can be collected later on the same runner.
If cleanup is interrupted or a session fails to close after removing a
workdir, retry `cleanup()` on the same `BatchRunner` with the original handle
and the same `cleanup_artifacts` setting. The runner tracks confirmed removals
per job in memory, subject to `max_retained_batches`. A missing workdir alone
cannot establish that cleanup succeeded.
Serialized `BatchHandle` exports created before 0.3.0 still load for compatible
wait/collect paths, but they do not contain the `harvest_fingerprint` needed to
resume incremental harvest on a fresh runner. Keep the original live
`BatchRunner` for those harvest polls, or recreate the handle with 0.3.0 before
depending on restored harvest.

`ArtifactLimits` and `TransferLimits` are local runner/session download policy,
not job identity or remote lifecycle state, so neither is serialized into
`JobHandle`, `ExecutionHandle`, or `BatchHandle` resume dictionaries. To resume
detached work manually after restart, create the new `RemoteSession` and
`JobRunner` or `BatchRunner` with the same `artifact_limits=...` and
`transfer_limits=...` before collection. `InteractiveRunner`
has no resumable handle. For new interactive runs that download expected
artifacts, pass `InteractiveRunner(..., transfer_limits=...)` at construction.
Attached handles are live-only; configure their transfer limits only on the
still-live attached runner/session. Passing `TransferLimits()`
is an explicit unlimited override when the session or runner default is capped.
Per-call overrides are also available on
`RemoteSession.download(..., transfer_limits=...)` and
`RemoteSession.download_artifacts(..., transfer_limits=...)`; omitting the
argument uses the session default, while passing `TransferLimits()` explicitly
disables a capped default for that call. Custom `session_cls` implementations
that replace download methods should accept and honor `transfer_limits` when
they need to preserve WireStride-managed pacing. Existing legacy signatures remain
callable through the optional-keyword compatibility path, but cannot enforce a
pacing policy they do not accept.
For active crash-supervised batches, the local guardian journal stores only
explicit artifact and transfer policies so owner-loss recovery can reconstruct
the batch runner with the same download budgets and pacing. `ArtifactLimits()`
is an explicit default-valued policy; setting all three fields to `None` is an
explicit unlimited policy. Omitting `artifact_limits` leaves the journal field
absent and lets recovery use the normal `BatchRunner` default. The same
omitted-versus-explicit distinction applies to `transfer_limits`, where
`TransferLimits()` is explicitly unlimited. Guardian state is local recovery
metadata, not part of public handle serialization.

A non-empty supervised start with either explicit policy requires a guardian advertising
the matching recovery capability. After an in-place WireStride upgrade, stop and
restart an older guardian first. With `mode="required"`, WireStride fails before
SSH rather than allowing policy drift during owner-loss recovery. With
`mode="best_effort"`, `BatchRunner` warns and continues without crash supervision.
`BatchRunner` provides no automatic attached fallback.

Detached `SUDO_COMMAND_ONLY` jobs **without** `privilege_drop_user` that exit
naturally should use `wait()` and `collect()` after the remote command finishes;
for those, `stop()` and `stop_and_collect()` issue a stop signal the runner cannot
deliver to the sudo-owned child, so they are not the right lifecycle. With
`privilege_drop_user` set the capture is owned by the SSH user, so `stop()` /
`stop_and_collect()` are the correct lifecycle for the long-running rotating case
on the original live runner, supervised recovery path, or a restored handle whose
stored fingerprint and remote payload still match the supplied capture spec.

Restored handles are trusted recovery capsules, but lifecycle operations reject
handles whose runner paths do not stay in the expected runner-owned workdir.
Normal restored capture `stop()` and `collect()` calls, plus restored
`BatchRunner.harvest()`, also verify that the remote payload script still
matches the supplied capture spec before they signal, collect, download, or
remove capture slices. Direct `JobRunner` callers using a custom capture adapter
that changes command rendering should pass the same adapter to restored `stop()`,
`collect()`, and `stop_and_collect()` so the remote payload is compared against
the adapter that created it. `TcpdumpAdapter` subclasses also require trusted
final-collect context by default, even when they inherit the built-in final
filter; subclass authors must explicitly override
`requires_trusted_final_collect_context()` after auditing that their inherited
or customized skip behavior derives paths only from runner-owned state.
`force=True` can bypass Linux `/proc` payload argv matching for recovery stops,
but it cannot bypass the wrapper's persisted `(PID, start time)` identity. It
also still requires the handle's job token, local path containment, remote
identity-file verification, the current runner's exact PID/start-time lifecycle
protocol marker, and, for
restored capture handles that skip remote payload comparison, the remote
`stop.context.json` marker written by current WireStride releases. Older restored
capture handles without that marker need a payload-verifying stop path when
applicable, the original live runner context, or handle recreation before a
forced payload-skipping stop. `force=True` also does not bypass restored collect
payload verification. For restored capture handles, forced non-drop-user
`stop()` alone does not validate payload presence. The
`SUDO_COMMAND_ONLY` + `privilege_drop_user` tcpdump path still verifies the
restored payload before a forced `stop()`, because the payload anchors the
least-privilege stop semantics. Later `collect()` and forced
`stop_and_collect()` also require the payload path so WireStride can compare the
remote job with the supplied local capture spec before download or final
filtering. `cleanup()` verifies job identity and path containment before remote
removal, but does not accept a spec for restored payload comparison.
Custom `session_cls` implementations used for restored capture recovery or
restored stop-context verification must declare `read_text(..., max_bytes=...)`
explicitly; a `**kwargs` catch-all is not enough for restored payload
verification. Otherwise WireStride fails closed instead of reading an unbounded
remote payload for verification.

## Attached PTY Jobs

| Type | Purpose | Key Contract |
| --- | --- | --- |
| `AttachedRunner` | Starts one live PTY-owned job. | `stop()` sends Ctrl+C/ETX through the same PTY channel. |
| `AttachedHandle` | Live-only handle for an attached job. | Cannot be serialized or resumed. |
| `AttachedBatchRunner` | Runs multiple attached jobs behind label-keyed batch results. | Keeps sessions open until final cleanup; use `cleanup(..., cleanup_artifacts=False)` to remove runner workdirs while preserving external capture artifacts and live cleanup context, or add `finalize=True` to preserve artifacts while closing contexts. |
| `AttachedBatchHandle` | Live-only attached batch handle. | Cannot be serialized or resumed. |
| `AttachedExecutionHandle` | One labeled attached batch entry. | Binds a label to a live attached handle and local artifact directory. |

Attached execution is intended for tools that should behave like a human left a
terminal open, especially `ExecutionStrategy(ExecutionLifecycle.ATTACHED_PTY,
PrivilegeStrategy.SUDO_COMMAND_ONLY)`. The handle is intentionally process-local:
if resume is required, use detached execution.

An interrupted attached start attempts to stop workers and close channels it
has acquired. Batch rollback also closes the sessions it opened. A worker
that is still running after rollback keeps its workdir. The original
`KeyboardInterrupt` or `SystemExit` propagates. A worker error or missing exit
code raises `JobStateError` before collection can trigger automatic cleanup.

For capture specs, `PrivilegeStrategy.NONE` requires `sudo=False` and no
`su_user`, sudo strategies require `sudo=True`, and `SU_LOGIN_SHELL` requires
`su_user` and `su_password` with `sudo=False`. Leaving `strategy=None` preserves
legacy behavior.

## Capture Specs And Adapters

| Type | Purpose | Safe Default |
| --- | --- | --- |
| `TcpdumpSpec` | Options for `TcpdumpAdapter`. | Requires `packet_count`, `timeout`, rotation duration, or rotation size/count unless `allow_unbounded_capture=True`. |
| `TcpdumpDirection` | Literal values for `TcpdumpSpec.direction`. | `in`, `out`, or `inout`. |
| `TcpdumpTimestampPrecision` | Literal values for `TcpdumpSpec.timestamp_precision`. | `micro` or `nano`. |
| `DumpcapSpec` | Options for `DumpcapAdapter`. | Requires `packet_count`, `timeout`, or `rotation_file_size_mb` unless `allow_unbounded_capture=True`. |
| `TcpdumpAdapter` | Builds and stages `tcpdump` jobs. | Uses `StopSignal.INT`; stages privileged artifacts into owner-readable paths. |
| `DumpcapAdapter` | Builds and stages `dumpcap` jobs. | Uses `StopSignal.INT`; stages privileged artifacts into owner-readable paths. |

Runners call adapter preflight first, then compute the command and artifact
manifest, perform runner-owned safety validation, and only then call
`prepare_remote_assets()`. Custom adapters should make `build_command()` and
`artifact_manifest()` pure functions of the spec and remote workdir; remote
side effects belong in `prepare_remote_assets()` after validation succeeds.

`TcpdumpSpec.remote_output_dir` is for explicit external capture directories.
For privileged captures it is intentionally limited to `/tmp/...` or
`/var/tmp/...`, matching the expected temporary capture use case and preventing
privileged directory creation or chmod on system paths. For rotated tcpdump
output, leave `TcpdumpSpec.remote_output_dir` unset so WireStride uses its
managed per-job output path; explicit caller-managed directories are not
supported because prefix cleanup cannot distinguish files created by this run
from older captures.

`TcpdumpSpec` exposes common tcpdump capture controls directly:
`rotation_file_duration_seconds` maps to `-G`, `rotation_file_count` maps to
`-W`, `direction` maps to `-Q`, `buffer_size_kib` maps to `-B`,
`timestamp_precision` maps to `--time-stamp-precision`, and `immediate_mode`
maps to `--immediate-mode`. Valid `direction` values are `in`, `out`, and
`inout`; valid `timestamp_precision` values are `micro` and `nano`. WireStride
validates those values but does not feature-detect every tcpdump/libpcap build
option during preflight, so older targets that lack `-Q`,
`--time-stamp-precision`, or `--immediate-mode` can still fail when tcpdump is
started. New `TcpdumpSpec` construction rejects tcpdump options in `extra_args`
that conflict with WireStride-managed capture behavior. Migrate field-backed
options such as `-C`, `-G`, `-W`, `-B`/`--buffer-size`, `-Q`/`--direction`,
`--time-stamp-precision`/`--micro`/`--nano`, `--immediate-mode`, `-s`, `-p`,
and `-U` to the first-class fields. `TcpdumpSpec` also rejects postrotate,
privilege-dropping, secret-bearing, and file-reading tcpdump options such as
`-z`, `-Z`, `--relinquish-privileges`, `-E`, `-M`, `-F`, `-r`, and `-V`;
these are intentionally unsupported in `extra_args`, not migrated to
first-class fields. (`-Z` privilege-dropping is driven exclusively through the
managed `privilege_drop_user` field, never raw `extra_args`.) `TcpdumpSpec.from_dict()`
uses the same strict validation as direct construction, so serialized specs
with these tcpdump options in `extra_args` are rejected rather than inferred.
Use `rotation_file_size_mb`, `rotation_file_duration_seconds`, and
`rotation_file_count` instead of `extra_args` for tcpdump file rotation.
`-G` does not require `-W`; this rotates output files by time but can create
unlimited files until another stop condition ends the capture.
`rotation_file_count` requires either timed rotation (`-G`) or size rotation
(`-C`). Direct `TcpdumpSpec` callers choose `output_filename`
subject to WireStride's leaf-name and timed-rotation safety checks: use a
`strftime` pattern such as `capture-%Y%m%d-%H%M%S.pcap` when timed rotation
should preserve multiple distinct files. Without a time-varying filename,
tcpdump may reuse or overwrite the same output name on each interval. Timed
rotation patterns must include some literal alphanumeric anchor. Prefer a
stable prefix such as `capture-`; relying only on the `.pcap` suffix is valid
but produces a broader collection glob. Directives that can expand to path
separators or control characters, such as `%D`, `%x`, `%n`, `%t`, and locale
composite `%c`, are rejected.
Timed rotation patterns whose collection glob could match WireStride runner
lifecycle files are also rejected.
`TcpdumpSpec.from_dict()` and new specs reject count-only rotation; define the
rotation unit explicitly.
WireStride rejects combining tcpdump size rotation (`-C`) with timed rotation
(`-G`), because tcpdump's `-W` behavior in that mode does not provide a
reliable total-file bound.

With `PrivilegeStrategy.SUDO_COMMAND_ONLY` and no managed privilege drop, capture
adapters run only the capture tool through `sudo`; the SSH user's shell opens the
output file via stdout redirection. Stop and collect therefore do not require
`sudo sh -c`, and root does not open files in user-controlled capture directories.
For `TcpdumpSpec` rotated output, use `SUDO_COMMAND_ONLY` with `privilege_drop_user`
(least-privilege), `SUDO_LIFECYCLE`, root `su`, or an unprivileged capture setup.
The `SUDO_COMMAND_ONLY` + `privilege_drop_user` tcpdump path is different:
WireStride gives tcpdump a managed `-w <runner workdir/...>` output and `-Z <user>`.
Tcpdump opens the capture device while privileged, then drops privileges to the SSH
user before writing managed output slices, so rotated slices land user-owned in the runner
workdir - no root-owned `/tmp` staging and no GNU `stat -c` provisioning, so only
`sudo tcpdump` is required on the sensor. (`privilege_drop_user` is not limited to
rotated output; it applies equally to finite single-file captures, but it cannot
be combined with `TcpdumpSpec.env`.) Privileged
managed tcpdump rotation
(without `privilege_drop_user`) instead adds `-Z root` so tcpdump keeps creating
root-owned rotated files for later staging; callers cannot override either managed
`-Z` with `extra_args`. The unprivileged stop on the `privilege_drop_user` path
signals tcpdump (now SSH-user-owned) directly; it assumes the sensor's sudoers does
not force `Defaults use_pty` for the capture command, which would keep tcpdump under
a root pty monitor in a separate session and require `SUDO_LIFECYCLE` instead.
`DumpcapSpec` applies `capture_filter`, `snaplen`, and `promiscuous` to each
selected interface. For a ring, set `rotation_file_size_mb` to the number of
decimal megabytes (1,000,000 bytes each) at which dumpcap opens the next file.
Add `rotation_file_count` to limit how many files the ring retains. The
output needs a nonempty filename stem. With size rotation and no file count,
explicit gzip compression is rejected. Some dumpcap versions compress closed
segments asynchronously, so collection could finish before a segment is ready.
To use the literal text `--compress-type=gzip` as a capture comment, pass
`--capture-comment=--compress-type=gzip` as one argument.
For example, `capture.pcapng` yields files such as
`capture_00001_20261212102030.pcapng`. Unprivileged collection returns the
ring files individually. With `SUDO_LIFECYCLE`, collection returns
`capture.tar.gz`. Password-backed `su` is rejected for rotated dumpcap output.

Before upgrading, use the original runner to stop active dumpcap rings and
multi-interface captures that use a filter, snapshot length, or disabled
promiscuous mode. For an older ring, copy and verify its numbered files before
cleanup. The old manifest could miss them. Use the original version for saved
specs that specify only a ring file count or use explicit gzip with size
rotation and no file count. A fresh runner rejects restored capture operations
when the saved manifest or remote payload differs from the current spec.

Unbounded capture is an expert opt-in. It only permits the remote capture to
run without a packet, time, or rotation bound; artifact download budgets still
use `ArtifactLimits` unless the runner/session is given an explicit override.
Download bandwidth is controlled separately with `TransferLimits`; the default
is unlimited, and `transfer_idle_timeout` remains an idle SFTP/socket timeout,
not a total transfer deadline or bandwidth control. It bounds each individual
SFTP read, so pacing sleeps between reads never trip it and no wall-clock
ceiling applies to a paced download. Pacing therefore imposes a minimum of about
`file_bytes / max_bytes_per_second` seconds. Network latency,
SFTP/server throughput, and local I/O can make it arbitrarily longer because
the rate is a throughput ceiling, not a completion-time bound. Choose the rate
against `ArtifactLimits.max_file_bytes` and the expected artifact set without
treating that estimate as a total-transfer deadline.
Pacing does not bank delay from a slow read as unlimited catch-up credit: after
a network, server, or local-write stall, each later chunk is paced independently.
The counter and clock are local to each `RemoteSession.download()` call. Built-in
collection loops download files synchronously, but concurrent calls made by
separate runners or caller threads can each consume the configured rate; this is
not a process-wide or session-wide token bucket.
Even with artifact byte caps, an unbounded remote capture can consume remote
disk before collection. Timed tcpdump rotation (`-G`) satisfies the default
per-file-duration guard, but total disk use remains unbounded without
`rotation_file_count`, `timeout`, or `packet_count`.

### Incremental slice harvesting

`BatchRunner.harvest(batch_handle, local_base_dir=...)` incrementally collects completed
rotated tcpdump slices from the least-privilege capture path (`SUDO_COMMAND_ONLY` +
`privilege_drop_user`) while the capture is still running, and removes each harvested
slice from the sensor, helping bound sensor disk while successful harvest polls run and
artifact limits admit retained slices. It is intended to be called from a single poller at
the rotation cadence (e.g. once per rotation interval), not concurrently with itself or
with `stop`/`collect` on the same `BatchRunner`. Contracts:

- The slice tcpdump is currently writing (the newest, or any tied with the newest whole-second
  mtime) is never harvested; only strictly-older closed slices are taken.
- A slice is removed from the sensor only after it is successfully downloaded, so a slice is
  never lost; a failed remove is recorded in `.wirestride-harvest-state/pending-removals.json`
  under the per-entry local harvest directory. Later polls, including polls with a freshly
  reconstructed `TcpdumpAdapter`, retry those removals before applying artifact-limit checks or
  downloading the same slice again. The hidden state is bound to the originating job id, remote
  workdir, and a non-secret digest of the job identity token; mismatched or legacy state is discarded
  instead of being replayed. The state does not count as a harvested artifact, and should stay with
  that per-entry harvest directory until the capture is finally collected or cleaned up.
- On the same live `BatchRunner`, final collection uses the previously recorded
  harvest directory for pending-removal state even when final artifacts are downloaded
  into a different local directory. A fresh runner restored only from a serialized
  `BatchHandle` can reuse persisted pending-removal state when callers pass
  `harvest_state_base_dir=` to `collect()` with the same base directory previously
  used for `harvest()`. `collect()` treats stale pending-removal state as
  untrusted: a remote slice is skipped during final collection only when the
  pending state also points at a still-existing regular local slice file inside
  that harvest directory. If the pending local copy is missing, symlinked, or
  escaped and the remote slice is still present, `collect()` downloads the
  remote slice again; if both the pending local copy and pending remote slice are
  gone, final collection fails closed instead of silently dropping that slice.
  `stop_and_collect(..., harvest_state_base_dir=...)` validates supplied
  pending-removal state before signaling the job; stale state fails closed before
  the stop rather than falling through to remote re-download. It can use the
  state only for entries whose restored stop is otherwise allowed; the built-in
  `SUDO_COMMAND_ONLY` + `privilege_drop_user` path permits restored
  `stop_and_collect()` when the serialized request fingerprint and remote
  payload still match the supplied capture spec. Without that explicit base
  directory, the fresh runner has no recorded harvest directory and re-downloads
  any remaining remote slices instead of trusting caller-supplied local state.
  Skipped slices are not listed in the later
  `JobResult.downloaded_artifacts`; callers that need the complete capture set should
  combine retained harvest results, or the harvest directory contents, with final
  collection results.
- Direct `JobRunner` callers can pass a per-job harvest directory through
  `collect(..., harvest_state_dir=...)` or
  `stop_and_collect(..., harvest_state_dir=...)` when reusing pending-removal
  state outside `BatchRunner`. The directory is the entry-specific harvest
  directory that contains `.wirestride-harvest-state/`, not the batch base
  directory.
- The remote job identity is verified before any removal, mirroring `stop`/`collect`/`cleanup`.
- Serialized handles may resume incremental harvest only for adapters that declare their harvest
  paths safe without live start context. The built-in least-privilege `TcpdumpAdapter` does this;
  custom adapters with `harvest_rotated_slices()` require the original live `BatchRunner` unless
  they explicitly override `requires_trusted_harvest_context()`. Handles serialized before 0.3.0
  do not include `harvest_fingerprint`; they still load, but restored incremental harvest is
  rejected for harvestable captures because the fresh runner cannot prove the serialized request
  matches the remote job.
- `ArtifactLimits.max_file_bytes`, `max_files`, and `max_total_bytes` are enforced during
  harvest, while `TransferLimits.max_bytes_per_second` paces slice downloads when configured.
  Existing local files in the per-entry harvest directory count against `max_files` and
  `max_total_bytes` across repeated polls, so callers should use a dedicated harvest directory per
  batch entry and size these budgets for the full expected retained capture set. Once a successful
  poll records a per-entry harvest directory, later polls for that batch entry must use the same
  `local_base_dir`; a changed directory is rejected as a per-entry failure and the previous state
  remains the final-collect source of truth. Per-entry failures are best-effort and recorded in
  `BatchRunner.last_harvest_failures` without aborting the batch.
- With the built-in `TcpdumpAdapter`, a live supervised `BatchRunner` that started the batch records
  harvested local paths in the guardian journal before sensor slices are removed, so owner-death
  recovery can move both already-harvested files and final collected artifacts to the
  `RecoveryTarget`. Custom adapters that remove remote harvest slices must call the supplied
  `post_download_recorder` before deleting those remote slices to provide the same recovery
  guarantee. A runner reconstructed only from a resume-capable serialized `BatchHandle` (for example,
  exported with `include_secrets=True`) can still harvest and remove least-privilege tcpdump slices,
  but it cannot retroactively journal those local paths for owner-death recovery. Keep the original
  supervised runner/poller alive until final collection, or manage files harvested by a reconstructed
  runner as caller-owned artifacts.
- With built-in `RemoteSession` downloads, a slice larger than `max_file_bytes` is rejected before
  transfer and is not removed. Custom session implementations that cannot enforce a pre-transfer cap
  may transfer an oversized slice, but WireStride discards the local file after download and still
  leaves the remote slice in place. Later valid slices can still be harvested, but `stop()`/`collect()`
  apply the *same* `max_file_bytes` cap, so the oversized slice is not drained there either unless
  the caller raises the cap at or above its size. Size `max_file_bytes` at or above the configured
  rotation size so slices are harvestable.
- Timestamp-templated rotation is safe for incremental harvest only when the chosen template
  produces a distinct leaf name for every completed slice over the whole capture window. WireStride
  only treats full date-time templates such as `capture-%Y%m%d-%H%M%S.pcap` (or year plus
  day-of-year plus `-%H%M%S`) as safe for incremental harvest; coarser timed templates are rejected
  before listing sensor files. Harvest-time local filename collisions are saved under a suffixed
  controller filename (`<name>.1`, ...) rather than overwriting an earlier generation. Size-based
  count rotation (`rotation_file_size_mb` plus `rotation_file_count`, tcpdump `-C/-W`) reuses names
  while the capture is still running, so incremental harvest rejects it; stop and collect the
  bounded set terminally, or prefer unique-name rotation when relying on incremental harvest.

Adapters opt in by exposing `harvest_rotated_slices(...)`; only `TcpdumpAdapter` on the
privilege-drop path does. Non-rotated, non-drop, and privileged-staging captures are not
harvested (they are collected at `stop()`/`collect()`).

## Topology Planning

| Type | Purpose | Key Contract |
| --- | --- | --- |
| `RoutePlanStep` | One labeled action for a zero-based hop index. | Labels must be unique in a plan. |
| `RoutePlan` | Builds prefix-route `ExecutionRequest`s. | `to_requests()` is pure request generation; it does not connect or execute. |
| `CapturePlan` | Builds capture requests for one or more route hops. | `hops="all"` returns upstream-to-target requests; use reverse batch stop order for collection. |

Intermediate-hop execution is expressed by route prefixes. `RouteSpec.prefix_to(0)`
targets the first hop, and `RouteSpec.prefix_to(len(route.hops) - 1)` is the
original target route. This keeps `RemoteSession` target-only and keeps
execution lifecycle in `JobRunner`/`BatchRunner`.

## Batch And Extension Points

| Type | Purpose | Key Contract |
| --- | --- | --- |
| `ExecutionRequest` | Labeled route, adapter, and spec. | Labels must be unique inside a batch. |
| `ExecutionHandle` | Serializable handle for one request. | Stores redacted and optional resume-capable request context. |
| `BatchHandle` | Serializable batch handle. | Contains all execution handles and a batch id. |
| `BatchResult` | Batch collection result. | Separates successful results from per-label failures. |
| `ObservationOutcome` | Result of attempting one remote status observation. | `observed`, `timeout`, `connection_failed`, or `remote_error`. It is separate from `JobState`. |
| `JobObservation` | One label's status observation. | Contains label, job id, tool, outcome, optional status/observation time, latency, and sanitized error fields. |
| `BatchObservation` | One batch status snapshot. | Contains the batch id, snapshot start/completion times, and label-keyed `jobs`. |
| `BatchObserver` | Scoped repeated observation of one fixed batch handle. | Lazily reuses one healthy session per complete route across sequential snapshots; use it as a context manager or call its idempotent `close()`. |
| `BatchRunner` | Sequential lifecycle orchestration with bounded-concurrency observation. | `observe()` is side-effect-free; `wait()` observes finite jobs without stopping them; `stop_and_collect()` is for jobs that should be terminated before collection. `harvest()` incrementally downloads completed rotated slices from least-privilege captures and removes them from the sensor, helping bound sensor disk while polls succeed and artifact limits allow drainage; per-entry errors are recorded in `last_harvest_failures`; see "Incremental slice harvesting". Retains live request context until successful cleanup of all entries unless cleanup is deferred. |
| `EntryOrder` | Literal stop ordering for batch operations. | `as_started` preserves start-order grouping; `reverse` stops in reverse batch entry order. |
| `RoutePlanStep` | One labeled step targeting a zero-based hop index. | Expanded into a normal `ExecutionRequest` using a route prefix. |
| `RoutePlan` | Immutable helper for building topology-aware request batches. | Does not execute anything; `to_requests()` returns normal batch requests. |
| `ToolAdapter` | Extension base for custom tools. | Implement preflight, command building, artifact staging, stop signal, and parse hooks as needed. |
| `CommandAdapter` | Built-in generic command adapter. | Passes through `CommandSpec`. |
| `ScriptAdapter` | Built-in script adapter. | Uploads script assets before execution. |

### Failed Detached Starts

Before remote reservation, `JobRunner` finishes pure command/manifest planning
and handle construction. Interrupting those steps creates no job workdir.
`KeyboardInterrupt` or `SystemExit` during reservation, preparation, or upload
before planned-handle ownership transfers triggers one best-effort rollback
attempt. `BatchRunner`'s managed callback acknowledges that transfer only after
publishing its complete local entry and before supervision side effects. An
interrupt on callback entry or during local publication therefore still has
generation-bound rollback and retained recovery when that rollback is incomplete.
Ordinary managed-callback failures before acknowledgment use that same fenced
rollback and recovery path.
`KeyboardInterrupt` and `SystemExit` are re-raised as the same exception object,
even if rollback is interrupted too. In these fenced rollback paths, `JobRunner`
also preserves the original ordinary exception. `BatchRunner` retains its
ordinary-error behavior: incomplete rollback can raise a `RuntimeError` chained
from the original start exception through `__cause__`.
Remote cleanup calls share a finite budget capped at 30 seconds (or the smaller
`operation_timeout`); setting `operation_timeout=None` does not disable this
interrupt-cleanup bound. Custom cleanup hooks and session implementations must
cooperate with the supplied timeouts; arbitrary Python callback execution cannot
be forcibly interrupted safely.

Plain custom planned-handle callbacks retain their existing error behavior.
`KeyboardInterrupt` or `SystemExit` during their invocation does not trigger
automatic runner rollback; callbacks must retain the supplied handle and arrange
recovery for their published state. Ordinary callback exceptions still use the
existing best-effort start-failure rollback. WireStride does not infer arbitrary
custom callback side effects or add cleanup authority for them.

Rollback opens the random-generation reservation marker read-only and takes an
exclusive, nonblocking `flock` before each destructive child. After taking the
lock it verifies that the same marker inode remains at the expected nonsymlink
path, contains the expected generation, and has no job PID. The lock-owning
helper stays alive until the child exits, including across ordinary SSH
HUP/TERM interruption, and the final workdir removal is its last destructive
command. A busy lock or a target without working `flock` and `/proc/self/fd`
support fails closed and retains live recovery for a later retry; normal starts
do not require or acquire this lock.
This does not protect against an administrator forcibly killing remote cleanup
processes.

Only the adapter's `cleanup_start_failure_artifacts()` hook runs: caller-owned
capture output is not treated as newly produced job artifacts. Its calls through
the supplied session's `exec()`, `exec_argv()`, and `remove_tree()` methods use
the same reservation fence and shared deadline, including built-in managed
tcpdump/dumpcap stage cleanup and privilege passwords sent through stdin. Custom
hooks must route destructive commands through those methods; arbitrary custom
session methods are only deadline-bounded. An incomplete artifact rollback keeps
the workdir reservation. Completed artifact cleanup is not repeated when retrying
a failed workdir deletion.

If this pre-dispatch rollback remains incomplete,
`JobRunner.last_start_recovery_handle` exposes its handle. Retain the original
runner and call `cleanup(handle)` to retry; its session can be replaced with a
connected session for the same route. The private proof binds the unchanged
handle, live adapter/spec, reservation generation, and completed cleanup steps.
A fresh runner or serialized handle alone does not carry that proof. Do not
use `stop()` for these never-dispatched jobs. `cleanup_artifacts=False` cannot
release a reservation while start-failure artifact cleanup remains pending.
An ordinary exception while receiving the initial reservation reply, including
`ConnectionError` or `TimeoutError`, also triggers one bounded, generation-fenced
rollback attempt. Direct `JobRunner` calls preserve the original exception object;
batch calls use the ordinary-error behavior described above. A definitive
nonzero reservation reply retains the existing refusal behavior. If an ordinary
transport error or `KeyboardInterrupt`/`SystemExit` obscures the reservation
reply, a missing or mismatched marker remains unresolved: the remote reservation
could still finish later, or the path could belong to another generation. Retain
the handle for a later retry or inspect the remote reservation explicitly;
WireStride never removes an unverified path through this recovery path.

A transport error or interruption after dispatch does not prove that remote
work failed to start. `JobRunner.last_start_recovery_handle` exposes the
token-bound `JobHandle` whenever dispatch was attempted but no handle was
returned. The runner retains the original adapter, spec, and privilege context,
and preserves remote control files and artifacts. The original exception type
is preserved, including `KeyboardInterrupt` and `SystemExit`. Even a nonzero
start response is treated as uncertain until lifecycle checks establish a safe
terminal state.

`BatchRunner.last_start_recovery_handle` similarly exposes a `BatchHandle` for
the entries whose rollback remains incomplete. Entries whose cleanup completed
before a later rollback interruption or session-close error are excluded, and
their live cleanup context is released. Entries whose cleanup has not completed
remain retained. Batch rollback attempts an
identity-bound stop and requires an exit code before deleting dispatched jobs'
artifacts or workdirs. These guarantees also apply without supervision and
after `best_effort` falls back to unsupervised execution. Interrupted supervised
starts may remain owned by the guardian journal and are also exposed locally.
An interrupted entry whose preparation never transferred ownership to the managed
planned callback is
also retained when its rollback fails. `BatchRunner.cleanup(handle)` reconnects
and retries with the original in-process reservation proof and artifact-cleanup
progress, without stopping that entry or publishing a supervised job. A pending
supervision label is retired only after cleanup succeeds. This proof requires
the original `BatchRunner`; it is not serialized and is released by successful
cleanup or explicit `forget()`. Confirmed-started siblings still follow normal
identity-bound stop and terminal-state checks.
If remote cleanup succeeds but retiring an empty pending-start journal row
fails, the original runner retains a handle-bound local retirement retry. The
retained recovery handle omits route passwords and key passphrases. The retry
accepts the original entry or that redacted entry only when the token and all
non-secret handle and route fields match. It performs no remote stop, status,
wait, artifact, or workdir operation and opens no new route. Partial journal
progress is preserved until every retained pending label is retired or until
the batch is explicitly forgotten.
Custom job runners must honor the optional planned-handle callback to expose
ownership before their own remote dispatch and the separate optional
`on_start_not_dispatched` callback when they can positively establish that
dispatch did not occur.

When `on_start_not_dispatched` positively reports that an exact planned entry
was never dispatched, its in-process recovery proof is retained across a failed rollback
and permits a later `cleanup()` retry to remove that entry's workdir without a
PID or identity record. The proof is not serialized, applies only to the
unchanged original entry, and is discarded by successful cleanup or explicit
`forget()`. Under supervision, the durable guardian snapshot and fenced
never-dispatched marker remain the authority for this retry.

Read and retain this property immediately after a start exception. It is `None`
when no recovery is retained, and every new start attempt resets it. Batch live
request contexts for incomplete rollback are pinned against `max_retained_batches`
eviction until successful cleanup or explicit `forget()`. Retain the original
runner until recovery completes: `BatchRunner` reconnects on `stop()`/`cleanup()`;
for a direct `JobRunner`, replace its `session` with a connected session for the
same route. A fresh runner built from a serialized handle cannot recover the
original live privileged stop authority. Never log a resume-capable handle or
publish it to a UI. These are in-process recovery guarantees; process-crash
recovery still requires supervision.

`BatchRunner.start([])` is valid and returns an immediately completed `BatchHandle`
with no entries. `harvest()`, `stop()`, `wait()`, `collect()`, `cleanup()`, and
`stop_and_collect()` are successful no-ops for that handle; `observe()` returns
an empty `jobs` mapping without opening SSH. The runner retains no request,
artifact, identity, harvest, or supervision context. If an enabled
supervision policy was passed,
`last_supervision_status` reports `requested=True, active=False`; no guardian,
remote watchdog, or heartbeat thread is started because there is no remote work
to protect.

### Batch Observation

`BatchRunner.observe(batch_handle, timeout=30.0, max_parallel_routes=4)` returns
one side-effect-free `BatchObservation`. Observation is available for detached
batches regardless of whether supervision is enabled. It does not stop, wait
for, collect, clean up, or otherwise mutate a remote job.

Before opening SSH, WireStride validates the complete batch handle, including
duplicate labels, workdir containment, routes, and the identity tokens required
for status verification. A local handle or argument error raises immediately,
before any route is contacted. Operational failures do not abort observations
of unrelated routes: each affected label receives `timeout`,
`connection_failed`, or `remote_error`, with sanitized error details.

`timeout` must be a non-negative number representable as a finite `float`, or
`None`; `None` explicitly
removes the overall deadline. `max_parallel_routes` must be an integer of at
least one. Invalid values raise `ValueError` before SSH. A zero timeout returns
per-label timeout observations without contacting a route.

The returned fields are:

- `BatchObservation.batch_id`, `started_at`, `completed_at`, and `jobs`.
- `JobObservation.label`, `job_id`, `tool`, `status`, `outcome`,
  `observed_at`, `latency_seconds`, `error_code`, and `message`.

`jobs` is keyed by batch label and iterates in the original
`batch_handle.entries` order, including entries whose observation failed or is
unavailable. `started_at`, `completed_at`, and successful
`observed_at` values are timezone-aware timestamps. `latency_seconds` reports
the entry-level probe latency when measured individually. For a connection or
deadline failure propagated to the remaining labels on a route, it reports the
route's elapsed handling time through failure detection, including connection
setup and any earlier labels on that route. It must be representable as a finite
non-negative `float`; the batch timestamps bound
the complete snapshot. For `observed`, `status` and `observed_at` are populated
while `error_code` and `message` are `None`. For a failed outcome, `status` and
`observed_at` are `None`. `BatchRunner.observe()` sets `error_code` to
`outcome.value` and supplies a sanitized `message`. A directly constructed
`JobObservation` may use another non-empty `error_code` and may leave
`message=None`; if supplied, `message` must be a string.

For an observed result, `JobObservation.status.job_id` must match
`JobObservation.job_id`. Every `BatchObservation.jobs` key must match the
contained observation's `label`. Construction accepts a `Mapping`, defensively
copies and validates its entries, and exposes a read-only mapping. An existing
snapshot's `jobs` can be reused when constructing another snapshot, including
through `dataclasses.replace()`.

Entries with the same complete `RouteSpec` share one SSH session for that
snapshot. `BatchRunner.observe()` never retains a connection for reuse between
calls; normally completed route tasks close it before returning. Distinct
routes are observed with at most `max_parallel_routes` workers, and `timeout`
is one deadline for the whole call, including connection setup and status
commands; it is not reset for every host or label. A route that cannot finish
inside the remaining budget receives per-label timeout outcomes.

With a finite deadline, the built-in `RouteConnector` receives the remaining
timeout cap, enables bounded first-hop name resolution, and is actively
cancelled at expiry. Injected connector implementations should provide
`_set_timeout_cap()` and `_enable_bounded_first_hop_resolution()` plus either
`_cancel()` or `cancel()`. An injected `job_runner_cls` should accept and honor
the remaining `timeout=` passed to `status()`.

Python cannot forcibly terminate arbitrary injected code. If a custom connector
ignores its bounds and cancellation contract, or a custom runner ignores its
status timeout, its probe or cancellation callback may continue in a daemon
thread after the snapshot returns. It does not block process exit. Cancellation
has a separate limit of `max_parallel_routes` helper threads so blocked probes
can still be interrupted: at expiry, up to that many workers and that many
cancellation helpers can coexist. Helpers only cancel existing connectors;
they do not start additional route probes. The `BatchRunner` tracks both
lingering workers and cancellation threads against
subsequent calls' `max_parallel_routes`; a later poll with no available
background slot returns sanitized `REMOTE_ERROR` observations. Applications
should not overlap observation calls on one runner.

For repeated polling, `BatchRunner.observer(batch_handle,
max_parallel_routes=4)` returns a `BatchObserver` bound to that fixed handle.
Construction snapshots the handle entries, so later mutation of a supplied list
does not change the observer's scope. It opens no SSH connection. Use it as a
context manager:

```python
with runner.observer(handle, max_parallel_routes=4) as observer:
    snapshot = observer.observe(timeout=10.0)
```

Each call returns the same ordinary `BatchObservation` model and receives its
own overall `timeout` deadline. The observer lazily keeps one healthy SSH
session per complete `RouteSpec` and reuses it across sequential snapshots. A
cached session actually used by a probe producing `timeout` or
`connection_failed` is removed; the failed snapshot is not retried, and the
route can reconnect on the next poll. A route that the expired poll never
started keeps its cached session. A `remote_error` may leave the transport
healthy, so it does not necessarily discard that session.

`BatchObserver.close()` closes all cached sessions and is idempotent;
`__exit__` calls it. A closed observer is not reusable. `BatchObserver` does not
promise thread safety, and callers must not overlap its operations. In
particular, `close()` raises `RuntimeError` while `observe()` is running.
Observation calls sharing one `BatchRunner` must not overlap either. The
observer does not run a background watch loop, choose a polling interval, or
publish UI updates.

`ObservationOutcome.OBSERVED` means the remote status operation returned a
`JobStatus`. Its `JobState` retains the normal identity contract:

- `RUNNING` means the process was identity-verified as alive at the observation
  instant.
- `EXITED` means a terminal marker and exit status were verified.
- `UNKNOWN` means the sensor answered but WireStride could not verify either
  running or exited state.

`UNKNOWN` is therefore not a connection failure and must not be used as one.
Conversely, a missing or failed remote observation has no `JobStatus` and must
not be presented as `EXITED`. A `RUNNING` snapshot proves process liveness only;
it does not prove packet flow, capture-file growth, or application-level health.

Both observation entry points perform snapshots and start no persistent monitor
or watch loop. There is no WireStride heartbeat between polls. The calling
application owns polling cadence, overlap prevention, freshness thresholds,
last-known-state retention, history, and presentation. Session reuse changes
connection overhead, not the point-in-time liveness semantics of an observation.
Resume-capable handle dictionaries created with `include_secrets=True` contain
sensitive identity and possibly authentication material. Keep them in trusted
backend storage; never expose them to a browser or other untrusted UI client.

`SupervisionPolicy(enabled=True)` enables Linux-only crash supervision for
detached batch jobs. By default the policy uses `mode="required"`: unsupported
platforms, missing guardian daemon support, or remote watchdog setup failures
raise instead of silently reducing crash protection. Use
`mode="best_effort"` when the job should continue and report reduced
supervision through `BatchRunner.last_supervision_status`.
This property is the snapshot from the last successful `start()` (including an
empty batch), or `None` before the first success. A failed or interrupted start
restores the previous snapshot; it is not live health telemetry for that batch.
Use observation and guardian status APIs to assess current health.
Crash supervision does not support `AuthSpec(allow_agent=True)`: Paramiko's
initial SSH-agent identity query cannot be bounded or cancelled. Required
mode rejects such routes before SSH; best-effort mode reports reduced
protection and starts the batch without crash supervision. Non-supervised
connections may still opt into SSH-agent authentication explicitly. Guardian
recovery also rejects legacy journal payloads that enabled agent auth, so an
upgrade cannot reintroduce an unbounded agent query through persisted state.
All supervision time values must be finite and positive. The heartbeat interval
must be at least 10 milliseconds and shorter than `owner_timeout`, and
`remote_scan_interval` must be at least 50 milliseconds to avoid a remote
filesystem hot loop and at most 1,000,000,000,000 seconds to remain portable to
the remote `sleep` implementation. It must also be no greater than
`remote_lease`, so the configured idle sleep before the next scan is no longer
than one lease duration. Actual observation may take longer while the watchdog
processes other jobs, waits for job locks, or is delayed by remote scheduling.
WireStride renders accepted values as exponent-free decimal seconds for the remote
shell. The watchdog promptly interrupts its scan sleep when the timer's
parent/start-time identity can be captured and revalidated. If that identity is
unavailable or no longer matches, it does not signal the timer and waits for its
natural exit; `watchdog.sh stop` may report failure after five seconds while the
worker remains blocked. See the [crash supervision boundary](architecture.md#crash-supervision-boundary).

The `remote_lease` must be at least the
greater of one second or three heartbeat intervals so a healthy guardian has a
full renewal cadence before the remote deadline. It must also be at most
1,000,000,000,000 seconds, keeping the sensor-side integer calculation within
the supported shell/awk range. For active registration and renewal, the
controller uploads a relative `ceil(remote_lease) + 1` second TTL. Under the
per-job lock, the sensor samples
`date +%s`, calculates `LEASE_UNTIL`, atomically publishes the final registry,
and returns a nonce- and registration-bound acknowledgement. The transmitted
integer TTL is between one and almost two seconds longer than the configured
duration. Because `date +%s` samples whole seconds, the resulting elapsed-time
headroom is greater than zero but less than two seconds before watchdog scan,
lock, and scheduling latency; it does not guarantee a full extra second. Static
controller/sensor clock offset does not change the lease length; a sensor
wall-clock adjustment after publication can still move that expiry until the
next renewal republishes it.

Local EDF scheduling never compares the acknowledged sensor epoch. Its deadline
starts at the beginning of the publication attempt and uses Linux
`CLOCK_BOOTTIME`, fenced by boot identity plus either the time-namespace inode and its
validated `boottime` offset or the verified release-bound legacy proof described below.
Lease-maintenance, retry, and connection-abort waits re-sample that same fenced
clock at least every 50 milliseconds of awake time, so suspend time is not
replayed after resume. A renewal attempt is also capped by the last confirmed
controller deadline in that clock domain. Suspending longer than the sensor
lease still intentionally lets the remote watchdog stop the job; resume adds no
second local grace period.
Otherwise decodable current Protocol 5 rows with
missing, unconfirmed, malformed, legacy, or old-clock lease metadata receive urgent
migration priority ahead of confirmed entries from the current clock domain.
Once a worker successfully starts for an exact current-row registry snapshot,
an unchanged snapshot becomes a least-recently-attempted retry. While both
classes remain dispatch-eligible, the pool alternates one fresh urgent or EDF
start with the oldest unchanged current-row retry. Thus neither a continuous
stream of successful fresh renewals nor a retry wave can starve the other class.
Each explicit route retains its own fresh-start debt while a retry is
temporarily blocked by that route's cap; starts on another route cannot consume
the owed class turn. A global class alternation still arbitrates fresh and retry
work that does not contend on one route.
Changes limited to the volatile confirmation flag, sensor or legacy lease epoch,
and controller clock/deadline fields leave the same unconfirmed generation's retry
identity unchanged, so repeated ambiguity cannot regain fresh priority. A confirmed
successful renewal, a new generation, or a change to a stable registry or policy
field makes the work fresh again.
Wholly undecodable or corrupt rows are isolated row-locally and skipped rather than
scheduled, so healthy renewals continue. Here, legacy means lease metadata on a decodable
current Protocol 5 row. A successful renewal replaces that legacy lease
metadata. A genuine Protocol 4 predecessor remains verify-and-retain-only for
controlled drain and is not migrated in place. Its verification runs as background
work only after urgent current-row migration and confirmed current Protocol 5 EDF
renewals and their unchanged retries, so pending controlled-drain checks do not
displace current lease-safety work.
An ambiguous acknowledgement persists
the current attempt as unconfirmed and due immediately, so uncertainty cannot
gain renewal headroom.
Published `running` and `owner_suspect` journal rows from the first supervision
version omitted both watchdog control flags. With no enabled flag, explicit
unregister true remains active and explicit false remains local-only. If both
flags are absent, WireStride infers an active legacy publication only when
registration, process/identity, payload, stop, lease, privilege/artifact, or
publication metadata distinguishes it from that version's smaller
pre-publication registry. Inferred active rows receive complete validation;
even a damaged row retaining only one such field is isolated as row-local
journal corruption. Flagless cleanup states remain decodable without becoming
live-renewal candidates; an explicit enabled marker keeps its existing
full-validation behavior.
Guardian renewal clamps scan intervals outside the current range or above their
persisted lease duration in legacy journals before republishing the lease.
Previously accepted positive infinity is clamped to that ceiling; a legacy NaN
uses the two-second default, also capped by the persisted lease.
Positive finite legacy lease durations outside the current one-second to
one-trillion-second range are clamped before the renewal deadline and remote
TTL are calculated, and the migrated lease and scan cadence are persisted
together.
When provisioning launches a new remote watchdog, `watchdog.sh start` attempts
to capture that direct child's PID, Linux process-start token, and host boot ID.
A launch can succeed only when two consecutive fully compatible probes retain
one worker generation and match that captured tuple; a different compatible
worker cannot satisfy the launch. If capture fails, or if a live child identity
becomes unreadable, cleanup fails closed without signaling or waiting on an
unverified live process as the owned child. A direct child already observed to
have exited or become a zombie may still be reaped. Exit during publication,
partial state, PID reuse, or a mismatched worker causes `watchdog.sh start` to fail
with exit status 75. Cleanup may signal
and reap only the starter's repeatedly revalidated child; ambiguous or different
live workers and their state remain untouched. Required supervision propagates
this failure before job registration; best-effort supervision reports the reduction and
continues with local-only guardian protection.
After a remote lease expires, the watchdog asks the verified runner process
tree to stop with the configured signal. Each grace phase uses up to 50 polls
separated by 100-millisecond sleeps; process-state checks add to that roughly
five-second polling budget. If a verified target remains after the first phase,
the runner escalates to `KILL` and repeats the budget. When `setsid` establishes
an isolated group, the runner records that identity beside the PID file. The
payload wrapper also atomically publishes its Linux process start time in an
owner-only sidecar before applying caller environment or umask settings. Stop
requires the persisted `(PID, start time)` identity and exact payload argv to
still match; `force=True` may bypass only the argv comparison, not the start-time
identity. The active registration is retired only after the wrapper, that group,
and the recorded child are confirmed no longer live. An individual terminal
zombie counts as stopped, but a group whose scan contains no executable member
remains ambiguous until an atomic kernel group probe returns unambiguous
`ESRCH`; this also fails closed for hidden members and fork handoffs. If the
wrapper finishes after `status()` first checks `job.exit` but
before its identity probe, status rechecks the atomic exit marker instead of
reporting a transient unknown identity.

Current client `status()` and `stop()` calls first require the runner's exact,
capability-specific PID/start-time lifecycle protocol response and then dispatch
through its marker-validating lifecycle subcommand. An unmarked v0.3 runner, an
unsupported marker, or a runner that merely prints the current probe value
without implementing that dispatcher cannot claim a running identity or receive
a stop signal. Public status returns `UNKNOWN`; stop and cleanup's strict status
check raise `JobIdentityError`. For normal dispatched-job cleanup,
`JobRunner.cleanup()` and collected-entry batch cleanup perform artifact removal,
supervision retirement, and workdir removal only after a compatible `EXITED`
status; `UNKNOWN` from any other cause is also non-terminal and fails before
mutation. Retained pre-handoff start cleanup uses its original in-process
reservation proof and generation checks instead; see
[Failed Detached Starts](#failed-detached-starts).
`force=True` does not bypass this gate.
The runner atomically publishes a signal-derived exit status when the wrapper
cannot publish its own, including status `137` after KILL escalation, so later
Guardian recovery can still collect retained artifacts. For passwordless
`SUDO_LIFECYCLE`, root only verifies and stops the process tree, then reports the
signal-derived status without creating the marker. The unprivileged identity
owner atomically publishes the owner-only mode-`0600` exit file, so root performs
no path-based `chown` or `chmod` in the user-controlled private directory before
the terminal marker is emitted. A missing group
identity, unreadable or malformed process state, signal failures, and
PID-identity changes fail closed without the terminal marker.

Before the first signal, the runner snapshots every live member of the verified
group as PID plus Linux process start time. If TERM removes the wrapper and
recorded child but an anchored member remains, that same invocation may safely
send group `KILL`. A group that is already detached from all verifiable anchors
when a later invocation begins—including one referenced only by an unversioned
child PID—remains registered for explicit recovery rather than risking a signal
to a reused process group.

Registrations created by older or custom runners that do not carry the current
identity-bound stop-protocol marker cannot self-confirm terminal state. Protocol 5
never evaluates or mutates a markerless Protocol 4 row. Only the already-running,
frozen Protocol 4 scanner may drain it. Current publication, renewal, generic or
strict unregister, and validate-only mutation planning reject a registry whose
`row_protocol` key is absent with a controlled-drain requirement before remote I/O;
an explicitly null or unknown key is corrupt rather than legacy. Protocol 5 startup
also refuses a safe markerless `jobs/*.job` leftover and fails closed on unsafe or
malformed rows, so the two scanner generations cannot coexist. An exactly returned
controlled-drain refusal is fatal in both supervision modes. If that refusal response
or another setup response is lost, the resulting unclassified transport/setup failure
can still take the ordinary `best_effort` local-only fallback; it is not evidence that
the boundary was crossed or that migration succeeded. A conflicting new registration
remains rejected until the frozen predecessor has completed the controlled drain.
An effective `INT` or `TERM` for `JobRunner.stop()` remains an asynchronous
signal request. An effective `KILL` is different: the call waits for the
bounded, identity-verified hard-stop checks and secure terminal-marker
publication before it returns. Consequently,
`stop_and_collect(timeout=...)` starts its shared status-wait and terminal-process-group
confirmation budget only after that synchronous KILL phase completes; the timeout is not a
bound on the entire method call. After requesting a stop, both `JobRunner` and
`BatchRunner` retry transitional `UNKNOWN` status within the status-wait budget.
An unresolved `UNKNOWN`, including an identity mismatch, never permits collection
or cleanup; malformed state and transport errors still fail immediately. Plain
`JobRunner.wait()` keeps its immediate-`UNKNOWN` behavior unless the caller opts
into `retry_unknown=True`. Custom batch job runners receive this optional wait
keyword when supported; legacy runners retain their own wait behavior.
Once a token-bound exit marker is valid, the method retries only
the exact transitional result that the dedicated group is still visible, and only within the
remaining budget. Other terminal-proof errors fail immediately, and `collect()` remains a
single-shot proof rather than waiting.
The watchdog scan worker separately publishes an owner-only Protocol 5
identity bound to its rendered script SHA-256. Provisioning reuses a worker
only when it is the exact current generation. The one explicitly allowlisted,
rendered and digest-bound predecessor is recognized under the remote start lock
but is not stopped automatically. This exact identify/retain-or-refuse decision
runs before Protocol 5's `flock` and procfs capability gate. In each legacy renewal
pass, an upgraded guardian verifies the exact predecessor once and returns without renewing or unregistering
its row, proving its process group, changing lease/deadline/publication fields, or
CAS-writing the journal. New current-generation provisioning fails closed until
that predecessor and every markerless row have been drained. Unknown, different,
future, incompatible, or ambiguous live generations are likewise left untouched.
When reusing a guardian already running for the same state directory, WireStride
checks the cadence recorded in its identity against the requested remote lease.
Guardians from older versions without cadence metadata, or guardians scanning
too slowly for that lease, must be stopped and restarted first.
The identity also records the daemon-wide owner timeout. A policy requesting a
different owner timeout cannot reuse that process because doing so could recover
a live owner too early or delay the requested recovery window.
Every non-empty supervised start also requires the guardian capability
`sensor_relative_watchdog_leases_v1`. It is advertised only when the controller
provides Linux `CLOCK_BOOTTIME`, a readable boot ID, and either matching
current/children time-namespace inodes with a validated `boottime` offset or a verified
pre-5.6 release read directly from `/proc/sys/kernel/osrelease` while `/proc/self/ns` is
a verified directory and `/proc/self/ns/time`, `/proc/self/ns/time_for_children`, and
`/proc/self/timens_offsets` all return `ENOENT`. The verified leading major/minor
release is bound into the legacy clock identity; a modern, malformed, missing,
non-ASCII, or unreadable release does not advertise the capability. Restart a guardian
already running from an older WireStride version.
Without the capability, required mode fails before SSH and best-effort mode
reports reduced protection and follows its normal fallback.
The guardian identity also binds that capability to the exact verified controller
lease-clock ID captured at daemon startup. Each non-empty supervised start captures its
local ID once and compares it before SSH; a missing, malformed, or different ID is
incompatible even when the capability name is present. The same startup snapshot seeds
the guardian service's strict clock binding. The strict service revalidates that ID against
the current verified clock before the capability-bearing identity is published; a changed or
unavailable clock therefore never becomes externally ready.
At guardian or one-shot `recover` startup, an unavailable verified lease clock selects
a recovery-only mode whose identity omits the capability. That mode uses process
monotonic time only for local waits and backoff and never schedules remote sensor-lease
renewal. Generation- and host-reboot-bound recovery proofs use a separate bounded SSH
recovery connection without treating process monotonic time as a lease deadline;
local-only, terminal, and owner-loss recovery remains available. Existing live
sensor-relative leases can consequently expire. Drain them with a compatible environment
before restarting when uninterrupted lease renewal is required. A guardian that starts
with the verified clock remains strict: later clock loss or identity change fails lease
maintenance closed instead of switching to the recovery-only clock.

The first sensor-relative lease publication makes this lease-protocol boundary
forward-only. The newer-version check protects only guardians that already
implement the lease-version fence; a guardian from before this protocol cannot
recognize the new metadata and may rewrite the row with the older epoch lease.
Before downgrading across this boundary, completely drain every supervised job
and stop all controllers and guardians that can access the state directory or
remote watchdog root.

`BatchRunner.start(..., supervision=policy,
recovery_targets={label: RecoveryTarget(...)})` writes a local SQLite guardian
journal before each remote start, registers planned handles with the remote
watchdog before `runner.sh start` returns, and marks those records start-confirmed
after the remote start succeeds. The default remains unchanged: if no enabled
policy is passed, no guardian state or remote watchdog is created.

The pre-dispatch watchdog row is published create-only for one random registration generation.
Its local startup grace is `planned_grace_seconds = max(ceil(remote_lease), 30)` seconds. The
sensor publishes the planned row with a wire TTL of `planned_grace_seconds + 1` seconds.
That single sensor-second publication-boundary guard does not extend the local controller deadline
or create an additional start-time budget. The journal continues to store the configured live
duration. An exact existing running generation is retained without extending or replacing its
lease only when its canonical remote lease is still strictly later than the current remote epoch.
Before runner dispatch, both supervision modes require exactly one canonical LF-terminated
acknowledgement bound to the publish nonce and registration generation, with a positive canonical
sensor lease epoch. A missing, malformed, mixed, or transport-lost acknowledgement leaves that
exact generation recovery-owned and fails closed, preventing dispatch even in `best_effort` mode.
A due or expired exact generation is left unchanged;
its canonical lease epoch and exact registration are journaled as recovery-owned, and the start
fails closed in both supervision modes. Before any pre-dispatch artifact or workdir cleanup,
WireStride records never-dispatched proof, unregisters that exact generation, and durably fences it;
the guardian can finish this sequence if the controller fails. A different, malformed, retired, or
remote-stopped row also fails closed. The 30-second value is only a bounded startup-grace floor,
not a guaranteed start timeout or execution budget. A start that takes longer can therefore lose
the lease and fail safely.

After dispatch succeeds, confirmation first proves the token-bound dedicated process group,
re-reads the same running snapshot and registration generation, and publishes a normal lease with
the configured live duration under the per-job lock. Only an acknowledged activation can set
`start_confirmed=True`. If the scanner retires the planned generation first, activation is refused
and both `required` and `best_effort` modes fail the start rather than silently dropping remote
protection. A transport-ambiguous activation likewise fails and keeps the remotely exposed
generation durably unconfirmed for guardian recovery. A guardian may renew such an unconfirmed
post-dispatch generation only after the existing dedicated-group proof succeeds; a truly
pre-dispatch row has no such proof and is not renewed.

If dedicated-group proof fails in `best_effort` mode, confirmation disables remote protection only
after a strict per-job-lock operation proves and cancels the exact still-running planned generation.
An absent, retired, `remote_stopped`, unsafe, generation-mismatched, claimed, or byte-divergent row is
a hard failure and remains durably unconfirmed. Protocol 5 maps the job id and job-id/registration pair
to full SHA-256 keys. Its current row is the non-hidden
`jobs/\v5-<job-key>-<generation-key>.job`; legacy Protocol 4 rows retain
`jobs/<job-id>.job`. The POSIX-valid backslash prefix is rejected in public remote leaf names, so
the namespaces are disjoint. The frozen scanner still sees new rows through `jobs/*.job`, but a
delayed Protocol 4 `mv` or `rm` at the historical path cannot mutate a newer Protocol 5 generation.
All current sidecars, locks, and transaction temporaries use only fixed-length hash basenames.

Before any Protocol 5 wrapper or row can be exposed, WireStride reserves that exact generation under
the root-wide frozen `per-root-monotonic-cap-v1` admission protocol. The controller records
`remote_generation_admitted=True` only after the remote helper acknowledges the byte-exact,
generation-bound reservation. Every later row, wrapper, operation-lock, strict-receipt, and terminal-
tombstone mutation revalidates that permanent reservation first. Admission uses a separate
nonblocking root-wide `flock` that is never held with a job or operation lock; an existing exact
reservation remains usable after the root is sealed. Each entry in the private reservation directory
conservatively consumes one slot, but only the exact current generation path is read and hashed;
foreign, malformed, or symlink entries therefore reduce capacity without adding per-entry helper
processes or becoming trusted reservations.

One watchdog root admits at most 4096 Protocol 5 generations for its lifetime. Reservations, the
admission lock and seal, stable operation locks, strict receipts, and terminal tombstones are safety
authorities and are never deleted or reused; the permanent-file bound is approximately
`3 * 4096 + O(1)` per root. Reaching capacity fails required supervision before remote generation
exposure and leaves best-effort supervision genuinely local-only, without a strict receipt or remote
stop. Capacity can be restored only by moving to a never-before-used `remote_base_dir`, and only
after the old root has no jobs, owner/guardian, controller or renewer, or in-flight/orphan remote
helper. Never delete, reset, or reuse the old watchdog root or its admission and safety files.

Before publishing a current row, WireStride atomically publishes a private mode-`0600`,
generation-bound stop-wrapper sidecar whose SHA-256 is bound into the row's short loader. The loader
has a conservative UTF-8 byte limit; it validates the canonical path with a locale-neutral
non-symlink regular-file predicate, then binds the opened descriptor by its own locale-neutral
regular-file predicate, inode, owner, mode, link count, byte size, and digest before executing the
wrapper through that descriptor. The wrapper carries the full stop transaction and embeds the runner
stop directly, without a second large `sh -c` argument.

New Protocol 5 registrations keep both local and remote status `running` and publish
`ROW_PROTOCOL=claim-before-stop-v1`, so the allowlisted frozen Protocol 4 scanner can still recover
them if the current worker dies. The generation-bound wrapper first attempts a nonblocking exclusive
kernel `flock` on a stable, owner-only per-job operation file while the scanner holds the outer per-job
lock. Contention fails closed immediately; a fresh scanner/controller pass retries after release. The
operation file is never replaced or removed, and the descriptor is inherited by every external
mutation or stop child. Killing either a scanner or controller parent therefore cannot release the
operation fence while an orphaned child can still mutate the row. Before starting any orphanable
claim mutation, the wrapper creates a persistent generation-bound stop intent with a shell builtin.
It then requires the exact current registration and row/stop protocols and atomically inserts
`STOP_CLAIMED=<registration_id>` immediately before the final canonical lease line before invoking
the runner stop. A failed or interrupted stop remains `running` with that exact claim and intent,
allowing either scanner generation to retry.

After a verified stop, the wrapper publishes the exact compatibility retired marker, publishes a
permanent generation-bound Protocol 5 terminal tombstone, removes only the revalidated claimed row,
removes its exact wrapper sidecar, and removes the stop intent last. The tombstone remains as replay
protection after wrapper removal. If the tombstone and compatibility marker differ only in
`RETIRED_AT`, the tombstone is authoritative and the marker is repaired under the job lock and
operation `flock`. If the wrapper instead finds an exact controller-published terminal record with
the matching row still present, it completes that marker-first retirement without invoking the
runner stop or returning a false stopped acknowledgement. Every controller-side row mutator takes the
outer job lock and then the same nonblocking operation `flock`, reconciles terminal state, and refuses an active
stop intent. Publication/renewal and ordinary strict unregister accept only the byte-exact unclaimed
row (apart from its canonical lease). Strict unregister reconstructs that complete prefix by removing
the final lease line and performs a whole-stream `cmp`, so it does not require GNU `cmp -n`; the
separate row-size and canonical positive lease-suffix guards remain mandatory. Generic unregister
refuses a claimed nonterminal generation, so none can mistake or overwrite a begun stop. Every
successful current strict unregister first
atomically publishes a permanent generation-bound `STRICT_UNREGISTER` receipt and then removes the
exact row and wrapper without invoking the runner stop. A trusted, durably recorded never-dispatched
cancellation broadens only the accepted input states: its local lease may still be unknown, and the
remote generation may be absent, wrapper-only, unclaimed with its exact intent, or exactly
self-claimed with its exact intent. The receipt makes acknowledgement-loss retries idempotent and is
distinct from verified-stop retirement: a clean cancellation creates neither a compatibility retired
marker nor a Protocol 5 terminal tombstone. If an exact verified-stop record already exists, strict
recovery repairs that stop record pair and finishes safe residue instead of creating a receipt.
Markerless Protocol 4 rows remain drainable only by their frozen Protocol 4 scanner;
the current scanner ignores them before reading status and they are never eligible
for current publication or unregister.

If `KeyboardInterrupt` or `SystemExit` occurs after a recovery-owned planned-publication callback
returns successfully but before the runner start command is dispatched, `JobRunner` first attempts
generation-bound never-dispatched proof. Only after that proof returns successfully does
`BatchRunner.start()` fence and unregister the exact generation before artifact/workdir cleanup,
retire completed rollbacks, and stop its supervision heartbeat. After ownership acknowledgment,
if callback completion is ambiguous, proof persistence fails, or runner dispatch was already
attempted, synchronous cleanup
and retirement are skipped so every active journal generation and remote workdir remains available
for recovery. If a later unregister or journal fence fails, the affected generation and workdir
remain recoverable even when completed sibling rollbacks retire. The original interrupt object is
re-raised in every case, including when heartbeat shutdown or rollback persistence fails.

`SupervisionStartStatus` reports the effective start protection:
`active=False` means the batch ran without supervision, while
`active=True, remote_watchdog=False` means the local guardian journal is active
but remote lease-based stopping is unavailable. If the local guardian is not
verified, WireStride does not register a remote watchdog because no independent
process would renew the remote lease.

`RecoveryTarget(label, local_dir, overwrite=True, filename_suffix=None)` maps a
batch label to the final local recovery directory used by the local guardian.
`filename_suffix` is an advanced portable local filename fragment inserted
before the artifact extension when recovery moves recorded artifacts, for
example to avoid duplicate `capture.tar.gz` names from multiple rotated
captures sharing one destination directory. The journal stores route and
request material locally with owner-only permissions. The local guardian
journal also tracks technical artifact paths for recovery. The uploaded remote
watchdog `.job` file is narrower: job id, status, protocol tag, sensor-computed
expiry, a short digest-bound stop-wrapper loader, identity-bound stop-protocol
marker, and remote workdir, plus a random non-secret lowercase UUID-hex
registration generation that separates safe reuse of the same job id. Current
rows and sidecars use fixed-length SHA-256-derived basenames; only legacy rows
retain the caller-controlled historical basename. The remote registry does not
contain the job
identity token; the stop command reads the existing remote identity marker and
checks it with a token digest before signalling. SSH credentials and sudo/su
passwords stay local. Final unregister removes only the matching generation's active
`.job` file and its exact wrapper sidecar. It keeps a minimal compatibility marker in
the separate watchdog `retired/` directory for ten minutes and a permanent
generation-bound Protocol 5 terminal tombstone beside the registry path. The
tombstone is the authoritative late-writer/ABA fence, including for compatibility
marker timestamp repair, even if the frozen Protocol 4 cleanup removes that marker;
neither tombstones nor stable per-job operation-lock files enter the active lease scan.

Crash supervision is intentionally Linux-only and detached-only. In
`mode="required"` (or during direct validation), `ATTACHED_PTY`, non-Linux local
supervision, password-backed sudo cleanup, and `su` watchdog cleanup raise
`UnsupportedSupervisionError`. In `mode="best_effort"`, the limitation is
reported through `BatchRunner.last_supervision_status`, and the batch continues
without crash supervision. Passwordless sudo is supported for
`PrivilegeStrategy.SUDO_LIFECYCLE` watchdog stops through `sudo -n`, and for
`SUDO_COMMAND_ONLY` with `TcpdumpSpec.privilege_drop_user`, whose watchdog stop is
unprivileged (tcpdump `-Z` already dropped to the SSH user). Note: the Python
provisioning preflight requires only `setsid`. The Protocol 5 asset gates `run`
immediately on `flock(1)` and Linux procfs descriptor identity, and gates a clean
Protocol 5 `start` only after checking for an exact Protocol 4 predecessor under
the start lock. Protocol 5 operation also requires GNU `stat -c` and `mv -T`, so a
sensor without those capabilities
(e.g. BusyBox-only systems) should run
local-guardian-only (`mode="best_effort"`); the least-privilege capture and its
unprivileged stop have no dependency on those provisioning commands.

During concurrent startup, WireStride pins the candidate directory identity before its final
read and can wait for that exact path to disappear within the remaining startup budget
while holding the start lock. A present candidate stays a barrier; visible directory
replacements fail closed. This wait does not adopt the candidate, signal its owner, or
remove its files. Preserved abandoned candidates use their separate owner and generation
checks without waiting for disappearance.

Publishing the planned watchdog lease makes `setsid` mandatory for the subsequent runner
launch. Before start confirmation and each renewal of a current identity-bound registration,
WireStride requires the runner's private `.pgrp` marker to match its PID, Linux process group,
and persisted process-start identity, or a valid token-bound terminal marker for a fast-exited
job together with an atomic kernel process-group probe returning unambiguous `ESRCH`. The sole
legacy compatibility path applies to registries without a `row_protocol` key. Each guardian
renewal pass verifies the exact rendered, digest-bound Protocol 4 predecessor once and performs no row,
lease, deadline, acknowledgement, group-proof, unregister, or journal mutation.
A runner that fell back to `nohup` is therefore never accepted for remote watchdog supervision.
Remotely supervised final collection
repeats the terminal group probe before downloading or journaling final artifacts. Cleanup repeats
it before artifact cleanup, watchdog unregister, or workdir removal. A live or ambiguous group
therefore produces no final `BatchResult` artifact entry, including when
`cleanup_on_success=False`; the retained batch or guardian state can retry after a later terminal
proof. That requirement is also persisted in the remote owner-only runner context with a
job-token-bound authenticator. Fresh `JobRunner`/`BatchRunner` instances and `JobHandle` objects
extracted from a serialized `BatchHandle` therefore repeat the proof without relying on the
original in-memory supervision registry; tampered or incomplete current markers fail closed.
Runner contexts created before this marker derive the requirement only from a valid persisted
`.pgrp` file.
Payload timeout and escalation sleepers are cancelled and reaped before the wrapper publishes its
exit marker, including for a zero-second timeout, so those helpers cannot keep the dedicated group
alive after a successful payload exit. Finalization still treats a valid exit marker with a briefly
visible wrapper group as transitional and never downloads artifacts until the group is absent.
Start confirmation attempts to capture the sensor's canonical
`/proc/sys/kernel/random/boot_id` and stores a baseline only when that file is readable and its
value is valid; token-bound fast-terminal confirmation makes the same optional attempt. Reboot-only
cleanup is available only when such a baseline was stored and a later cleanup probe reads a
different canonical boot ID. If either observation is unavailable or noncanonical, or the later
value equals the baseline, this shortcut is unavailable: recovery falls back to the ordinary
token-bound exit-marker plus terminal-group proof and remains non-destructive unless that proof
succeeds. A supervised job whose runner group dies across a proved host reboot without ever
publishing its exit marker can therefore be retired rather than stuck permanently; a same-boot kill
without an otherwise valid terminal proof leaves the boot ID equal and still fails closed. A cached
terminal-group proof remains eligible for this first later reboot check while cleanup is pending.
Once that reboot is recorded with the workdir still present, a later workdir disappearance is not
reclassified as reboot loss without a new canonical boot-ID baseline. The escape is cleanup-only and
additive, and assumes the route pins to a single host as the rest of remote supervision does.
Registrations without a stored baseline keep the ordinary token-bound exit-marker plus
terminal-group proof. If the runner-owned workdir survives the reboot, guardian recovery
first accepts any genuine terminal marker already present. Otherwise it publishes status `137`
only after checking the current runner script digest, the token-bound identity file, file ownership
and modes, and an internal-only artifact manifest; this lets normal collection harvest the retained
workdir. External artifact paths and runner versions whose script identity cannot be proven remain
fail-closed for manual recovery.

The optional Linux guardian CLI can inspect and recover journaled work:

```bash
wirestride-guardian start --state-dir ~/.local/state/wirestride/guardian --daemonize
wirestride-guardian status --state-dir ~/.local/state/wirestride/guardian
wirestride-guardian recover --state-dir ~/.local/state/wirestride/guardian --owner-timeout 10
wirestride-guardian stop --state-dir ~/.local/state/wirestride/guardian
```

On POSIX, guardian state belongs to the process's effective UID, including when
running as root. Before changing permissions, opening SQLite or locks, or reading
an identity, WireStride rejects a foreign-owned or group/other-writable state
directory. Ancestors must belong to the effective UID or root and must not be
group/other writable, except for trusted sticky directories such as `/tmp`.
Existing guardian control files (including the journal and its SQLite sidecars)
must be regular, singly linked, owned by the effective UID, and not writable by
group/others. Symlinked state paths and control files are rejected. Missing
directories and new lock files are created privately, even with a permissive
umask; existing safe directory permissions are tightened to `0700`.

Do not point a privileged guardian at another user's state or simply `chown` an
untrusted directory to adopt it. Use a fresh private directory under trusted
parents, and operate an existing guardian with its original owning user.
Invalid state raises `PermissionError` from the journal and CLI `start`, `status`,
and `stop`; `recover` returns `1`, and automatic guardian startup reports an
unavailable guardian with a warning. Windows retains its existing filesystem
checks; POSIX UID validation does not establish Windows ACL protection.

Guardian identity files are published atomically and bound to their normalized
absolute state directory. Copying an identity file to another directory does not
make that directory supervised. Missing or unreadable Linux process-start metadata
prevents guardian auto-start and CLI `start` or `recover` from preparing guardian
state or opening its journal; it is never replaced with the current wall time.
Later ownership and identity-publication paths validate that process identity again.

`stop` targets one verified PID/start-time snapshot through a Linux pidfd. It waits
up to `--timeout 10` seconds (configurable) for that process to exit and for the
state-directory lock to become available. Exit code `0` confirms those conditions
for the observed generation; a concurrent successor's identity is retained. An
ignored signal, unverifiable identity, or timeout returns `1` and retains the
identity for inspection/retry. Linux pidfd support must be available to Python and
permitted by the host; there is no numeric-PID signal fallback on older kernels or
restricted hosts. Stop does not collect or stop the guardian's remote jobs; drain
those jobs before stopping their guardian.

### Controlled Protocol 4 -> Protocol 5 remote-watchdog migration

This is the authoritative operator procedure for the Protocol 4 to Protocol 5
remote-watchdog boundary. It is a maintenance-window migration, not an in-place
worker replacement. An exactly received controlled-drain refusal is fatal in both
supervision modes and is not bypassed by `mode="best_effort"`. If its response or
another setup response is lost, or if ordinary Protocol 5 pre-exposure admission is
ambiguous or at capacity, the normal best-effort contract may leave the start genuinely
local-only. None of those local-only outcomes proves that the controlled-drain boundary
was crossed or that migration succeeded, and none permits this migration freeze to be
lifted. The canary below therefore uses `mode="required"`.

1. **Freeze supervised admission.** Block every scheduler, service, and operator
   entry point that can create a supervised start or admit a watchdog generation.
   Record the old local guardian state directory, each sensor's
   `remote_base_dir`, route and SSH identity, and the predecessor scan interval.
   Keep this block in place through the final verification below.

2. **Drain with the old owners.** Retain and use the old WireStride environment,
   controller/runners, serialized handles, and guardian. Stop and collect every
   Protocol 4 handle with its owning runner (for example, `stop_and_collect()`),
   and let the old guardian complete every queued or owner-loss recovery. Use the
   old CLI's `status` output and supported cleanup paths until it contains no
   nonterminal row: every row it prints must end in the exact state `collected`
   (an empty output is also acceptable). Never edit its SQLite database. An unknown
   handle, failed collection, failed recovery, any other or undecodable status row,
   or uncertain ownership blocks migration.

3. **Stop the old local guardian.** Before invoking stop, no-follow inspect the
   private old state directory's `guardian.identity.json`, `guardian.lock`, and
   `guardian.recovery.lock`. Require the state directory to be operator-owned mode
   `0700` and each observed path to be a non-symlink regular single-link file owned
   by that operator; capture the identity's canonical positive PID and
   process start time plus its recovery-gate device/inode, and require that tuple to
   match the live `/proc` process and the gate path. Only then use the old
   environment's `wirestride-guardian stop`. Poll until that exact PID/start-time
   identity is no longer live, then no-follow open the same guardian lock and the
   recorded recovery-gate inode and acquire and release exclusive nonblocking locks
   on both. Identity-file disappearance or a successful stop command alone is not
   proof that the asynchronous guardian shutdown and lock release completed. Run
   the old `wirestride-guardian status` again and require that every row still ends in
   the exact state `collected` (or that no row is printed).

4. **Inspect the sensor read-only.** Connect through the recorded route as the
   recorded SSH owner and use no-follow (`lstat`-style) inspection. The watchdog
   root and `jobs` directory, `watchdog.lock`, all identity files, and both script
   files must be non-symlinks owned by that SSH identity with their expected
   owner-only modes: directories `0700`, identity files `0600`, and scripts
   `0700`. There must be no `jobs/*.job` row. The immutable predecessor must be
   exactly
   `<remote_base_dir>/.wirestride-watchdog/watchdog-dcf02085561238518cf01a506abf8a1b590f7ca8852adbb31bd0807ae8d57026.sh`,
   and both it and the canonical `watchdog.sh` must hash to
   `dcf02085561238518cf01a506abf8a1b590f7ca8852adbb31bd0807ae8d57026`.
   Require protocol `4`; exact equality between the global and lock copies of
   PID, process start time, boot ID, script path, and script digest; agreement
   with the live `/proc` PID/start/boot identity; and exactly five NUL-delimited
   process arguments: `sh`, canonical `watchdog.sh`, `run`, the same watchdog
   root, and the recorded scan interval. Any unsafe, malformed, missing, or
   ambiguous observation blocks migration.

5. **Stop only the proven predecessor.** Run `status` through that verified
   Protocol 4 script. If it reports `RUNNING`, invoke its own identity-validating
   `stop`; then require its `status` to report `STOPPED`. Never signal a PID
   directly, invoke a Protocol 5 stop against a Protocol 4 worker, or manually
   delete or replace rows, locks, metadata, or scripts.

6. **Commit to forward-only Protocol 5.** Before calling the current
   `BatchRunner` or any current provisioner, positively prove that every old
   controller, runner, guardian, and renewer has ended and that no in-flight or
   orphaned remote helper remains. Keep the old environment, controller, local
   guardian, exact predecessor scripts, recorded route, and recorded scan
   interval offline for audit or the still-available rollback; do not run any of
   them. This proof is the last rollback point. Admission remains frozen.

7. **Run one supported current canary.** Use the exact recorded route and
   `remote_base_dir`, a fresh private current `state_dir`, and unique canary label
   and recovery directories. The following workflow uses only public APIs; pass
   it the recorded `RouteSpec` and operator-selected private local directories:

   ```python
   from pathlib import Path
   from uuid import uuid4

   from wirestride import (
       BatchHandle,
       BatchRunner,
       CommandAdapter,
       CommandSpec,
       ExecutionRequest,
       RecoveryTarget,
       RouteSpec,
       SupervisionPolicy,
   )


   def run_protocol5_canary(
       *,
       route: RouteSpec,
       remote_base_dir: str,
       state_dir: Path,
       local_dir: Path,
   ) -> None:
       label = f"protocol5-migration-canary-{uuid4().hex}"
       recovery_dir = local_dir / label
       runner = BatchRunner(remote_base_dir=remote_base_dir)
       request = ExecutionRequest(
           label=label,
           route=route,
           adapter=CommandAdapter(),
           spec=CommandSpec(argv=("/bin/sh", "-c", "while :; do sleep 60; done")),
       )

       # POINT OF NO RETURN: this call may dispatch current remote provisioning.
       handle = runner.start(
           (request,),
           supervision=SupervisionPolicy(
               enabled=True,
               mode="required",
               state_dir=state_dir,
           ),
           recovery_targets={
               label: RecoveryTarget(label=label, local_dir=recovery_dir)
           },
       )
       if not isinstance(handle, BatchHandle):
           raise RuntimeError("current canary did not return a BatchHandle")

       status = runner.last_supervision_status
       status_ok = (
           status is not None
           and status.requested is True
           and status.active is True
           and status.local_guardian is True
           and status.remote_watchdog is True
           and status.mode == "required"
       )
       result = runner.stop_and_collect(handle, local_base_dir=local_dir)
       if not status_ok or result.failures:
           raise RuntimeError(
               f"current canary failed: status={status!r}, failures={result.failures!r}"
           )
   ```

   The invocation of `BatchRunner.start` itself is the point of no return: do
   not wait for an acknowledgement, a returned `BatchHandle`, or any success
   proof before treating the watchdog root as forward-only. A successful canary
   requires that returned handle, a captured `last_supervision_status` with
   `requested`, `active`, `local_guardian`, and `remote_watchdog` all true and
   `mode == "required"`, and `stop_and_collect()` completion without failures.
   Only then may new supervised starts and generation admission be unfrozen. If
   the call raises, times out, or has an ambiguous outcome, keep admission
   frozen and never restore Protocol 4. Use only the current guardian's `status`
   and ordinary current recovery and cleanup paths until the outcome is resolved,
   then retry forward with Protocol 5.

8. **Rollback only before canary dispatch.** Rollback is permitted only before
   any current canary or provisioning call and only with positive proof that no
   current remote start, helper, or generation admission was dispatched. At
   that point, an uncertain earlier proof still keeps admission blocked while
   the retained old environment is restored through its recorded identities.
   Once `BatchRunner.start` or another current provisioner has been invoked,
   remain forward-only even if it raised or timed out: never run the old
   controller or guardian against that watchdog root, never downgrade it, and
   never improvise recovery by deleting remote state or signalling an unverified
   worker.

### Guardian commands after a completed migration

`start` and `stop` are primarily internal plumbing for `auto_start_guardian=True`.
`--interval` controls the guardian scan interval, and `--owner-timeout` controls
how long a missing owner heartbeat/PID liveness signal is tolerated before
recovery begins. Both CLI timing values must be positive and finite.
Every new non-empty supervised batch requires a running guardian that advertises
recovery-backoff support. After an in-place upgrade from an older WireStride
version outside the Protocol 4-to-5 boundary, stop and restart that guardian
before starting more supervised work; required mode fails closed and best-effort
mode reports reduced protection. Protocol 4-to-5 migration instead requires the
controlled procedure above.
The one-shot `recover` command uses the same exclusive state-directory lock as
the daemon and refuses to run while that daemon (or another recovery process)
is active, preventing concurrent stop, download, move, and cleanup work.
Remote watchdog provisioning requires `remote_base_dir` to resolve through
non-symlink ancestors owned by root or the SSH user. Group/world-writable
ancestors are rejected unless root-owned with the sticky bit (for example,
`/tmp`). Root ownership is allowed only for components above the base when the
SSH user is non-root: an existing base itself must belong to that SSH user. A
newly created base uses mode `0700`; an existing base keeps its safe,
non-group/world-writable mode so shared and privilege-drop workspaces remain
traversable. The private watchdog directories are normalized to mode `0700`
and revalidated before script publication.
The long-running daemon survives a failed recovery cycle and retries with an
exponential delay capped at five seconds. Healthy remote-lease scheduling keeps
running at its lease-derived cadence during that recovery backoff. While
failures continue, the daemon best-effort writes `guardian.last-error.json` in
the owner-only state directory. When writable, that file exposes only a fixed
non-secret exception category, timestamp, consecutive count, next retry delay,
and the non-secret guardian PID/start-time identity that identifies which
process emitted it. It never stores the exception message or journal payload
and is best-effort removed after a successful cycle.
An owner-only advisory `guardian.recovery.lock` gate, independent of that
diagnostic file, is held before and during each recovery scan and remains held
across failure backoff. New non-empty supervised starts wait through a transient scan up
to their guardian verification timeout and reject a guardian whose gate remains
held, so diagnostic publication failure cannot make recovery readiness fail
open. That timeout is one shared budget across an existing guardian wait and any
replacement auto-start. Its device and inode are bound into the live
PID/start-time identity;
missing, replaced, linked, or non-regular gate files fail closed. The gate is
released after a successful scan even if diagnostic cleanup remains pending.
Failure to publish or clean up the diagnostic does not terminate recovery
retries. Publish cleanup is attempted again on the next failure;
successful-cycle cleanup retains a pending retry until a later successful cycle
removes the final or temp file.

During start recovery, the guardian only applies planned-start cleanup to
records that were journaled before the runner confirmed the remote start. If a
journaled job later reports `unknown` without that planned-only marker, recovery
fails conservatively so operators can inspect the remote state instead of
silently skipping artifact recovery.

Serialized handles can resume runner-owned artifacts, but external capture
paths such as `remote_output_dir` require retained live runner context so a
caller-provided spec cannot become a forged copy/delete capability.

Use `RoutePlan` when a workflow should run on an intermediate hop rather than
only on the final route target. Each step uses `route.prefix_to(hop_index)`, so
the existing `BatchRunner` and detached job lifecycle remain unchanged.
For path-wide captures, start requests upstream-to-target and call
`stop(..., entry_order="reverse")` or
`stop_and_collect(..., entry_order="reverse")` to stop the target side first.

`ScriptSpec.expected_artifacts` is best for known files. Use
`archive_artifacts` with `ArchiveArtifactSpec` when a script creates an output
directory or an output path whose contents should be collected as one `.tar.gz`.
Archive staging uses the same `RemoteSession.download_artifacts()` resource
limits as ordinary artifacts. With direct `JobRunner` usage, collect with the
same `ScriptAdapter` and `ScriptSpec` (`runner.collect(handle, adapter=adapter,
spec=spec, ...)`) so the archive staging hook runs before download.

`RemoteSession.download_artifacts(..., skip_remote_path=callback)` is an internal
extension point used by final capture collection. The callback receives each
resolved remote path after forbidden-path checks but before the explicit
`remote_path` existence check, file-count checks, and byte-budget checks for newly
selected downloads. For explicit `remote_path` artifacts, a skipped path is
treated as satisfied by the caller's trusted local state, even if the original
remote path has disappeared by final collection time. For `remote_glob`
artifacts, ordinary skip callbacks only see paths returned by remote glob
resolution. A skip callback that also exposes
`satisfies_missing_required_artifact(artifact)` may satisfy a required glob when
remote resolution returns no paths, but only after validating that the missing
remote artifact is durably represented in trusted local state. Existing local
destination files still count against `ArtifactLimits.max_files` and
`max_total_bytes` before any remote skip filtering occurs. Custom callers should
only skip paths that are already durably represented in a trusted local artifact
set. If a skip callback attaches a callable `validate_skipped_paths` attribute,
the runner calls it after artifact download so the adapter can fail closed if a
trusted local artifact disappeared or became unsafe during final collection.
Custom `session_cls` implementations used with capture final collection need to
accept and honor the `skip_remote_path` keyword in `download_artifacts()`;
ignoring it can re-download slices that WireStride intended to treat as already
harvested.

Custom adapters that need serialized batch resume support must call
`register_adapter_resume(...)` and provide a spec class with compatible
serialization.
Adapters are restored with `adapter_cls()` by default. If an adapter has
constructor state, pass `adapter_factory=` so resumed batch handles recreate the
same behavior instead of relying on a zero-argument constructor.
`spec_to_dict` serializers receive the spec plus an `include_secrets` flag; both
`serializer(spec, include_secrets=True)` and legacy positional
`serializer(spec, True)` shapes are supported.

Custom adapters that override `stage_artifacts()` or `cleanup_artifacts()` are
treated as requiring trusted live start context by default. Override
`requires_trusted_stage_context()` or `requires_trusted_cleanup_context()` only
when the adapter can safely recompute every remote path from the spec and
runner-owned workdir without granting a forged copy/delete capability.

Custom adapters that expose `harvest_rotated_slices()` are also treated as
requiring trusted live start context by default. Override
`requires_trusted_harvest_context()` only when the adapter can safely list,
download, record, and remove harvest slices from a serialized spec and
runner-owned workdir without trusting caller-controlled remote paths.

Custom adapters that override `final_collect_skip_remote_path()` are treated as
requiring trusted live start context by default. Override
`requires_trusted_final_collect_context()` only when the adapter can safely
derive any skipped remote paths from runner-owned state and verify that the
corresponding local artifacts already exist. The hook may receive
`harvest_state_dir=` when `BatchRunner.harvest()` previously recorded a
per-entry harvest directory; it should fall back to `local_dir` only when the
final collection directory is also the harvest-state directory.
`TcpdumpAdapter` is the only built-in opt-out for its own final filter;
subclasses must override `requires_trusted_final_collect_context()` explicitly
after auditing their final-filter behavior.

For a command with a nonzero exit code, the runners can return diagnostics
even if artifact staging or download fails. If a custom `parse_result()`
converts that exit to success after such a failure, collection raises
`JobStateError` and keeps the remote files for retry. This also applies when
the caller defers cleanup.

Adapters that create external artifacts during start planning can override
`cleanup_start_failure_artifacts()`. Runners call this rollback hook after a
start failure for artifacts that were already included in that start's manifest,
and cleanup failures may be surfaced as incomplete rollback errors. The hook
should remove only files owned by the failed start attempt and leave
caller-managed paths outside that manifest untouched.

## Exceptions

| Exception | Meaning |
| --- | --- |
| `WireStrideError` | Base class for package operational errors. |
| `RouteValidationError` | Invalid route/spec/configuration. |
| `ConnectionHopError` | Failure while opening one hop. |
| `RemoteCommandError` | Remote command returned a failing exit code. |
| `RemoteStateError` | Malformed or inconsistent remote runner state. |
| `JobIdentityError` | Refused lifecycle action because remote identity was not verified. |
| `JobStateError` | Operation does not match the job state. |
| `ResourceLimitError` | Output, transcript, log, or artifact budget exceeded. |
| `ResumeContextError` | Serialized/resumed context is missing, unsafe, or invalid. |
| `InteractiveLaunchError` | PTY-backed command could not be launched. |
| `ToolPreflightError` | Adapter prerequisite check failed. |
| `UnsupportedSupervisionError` | Requested crash supervision is unsupported for the platform, lifecycle, or privilege mode. |
