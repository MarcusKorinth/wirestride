<h1>
  <picture>
    <source media="(min-width: 1px)" srcset="./docs/assets/readme/route.svg">
    <img src="https://raw.githubusercontent.com/MarcusKorinth/wirestride/main/docs/assets/readme/route.svg" width="100%" alt="WireStride — Python sends jobs through an SSH jump host to a Linux server and collects their results">
  </picture>
</h1>

**WireStride** is a Python library for running jobs over SSH on Linux hosts.
Connect directly or through a chain of jump hosts. Run commands, upload scripts
and respond to terminal prompts. Detached jobs can outlive the SSH connection,
so you can return later to check their status and collect output and files.

[Examples](#examples) · [API][api] · [Security][security] · [Changelog][changes] · [MIT license][license]

## Get started

Use **Python 3.10+** to install WireStride and its dependency, Paramiko 5.

```bash
python -m pip install wirestride
```

From a checkout or unpacked release, use `python -m pip install .`.

### One route, two jobs

You need the uptime of a gateway and a disk usage report from an application
server behind it. Define the route and preview both jobs locally, without
opening an SSH connection or reading a private key.

```python
from pathlib import Path

import wirestride as ws

ssh = Path.home() / ".ssh"
hosts = ssh / "known_hosts"
auth = ws.AuthSpec(
    key_filename=ssh / "id_ed25519",
    known_hosts_path=hosts,
)

def hop(host):
    return ws.HopSpec(host, "ops", auth)

gateway = hop("gateway.example")
app = hop("app.example")
route = ws.RouteSpec.chain(gateway, app)
```

A session on this route runs commands on the application server. The gateway
forwards SSH channels. To run a job on the gateway itself, select it explicitly
with `on_hop(0)`.

```python
plan = ws.RoutePlan(route).on_hop(
    0,
    label="uptime",
    adapter=ws.CommandAdapter(),
    spec=ws.CommandSpec(
        argv=("uptime",),
        timeout=15,
    ),
)

report = ws.ArtifactSpec(
    name="report",
    remote_path="disk.txt",
)
plan = plan.on_target(
    label="disk",
    adapter=ws.ScriptAdapter(),
    spec=ws.ScriptSpec(
        content="df -h / > disk.txt\n",
        expected_artifacts=(report,),
        timeout=15,
    ),
)

requests = plan.to_requests()
for job in requests:
    host = job.route.target.host
    print(job.label, host)
```

```text
uptime gateway.example
disk app.example
```

For a single host, use `ws.RouteSpec.direct(app)` and plan only the target job.

### Start the batch and collect the report

Replace the hostnames, username and key path above, then rebuild the plan.
Verify both host keys and add them to `known_hosts`. This example runs a job on
each host, so both accounts need shell access, SFTP and a writable job directory.

The next block opens the SSH connections. The two jobs run independently.
WireStride returns the command output as text and downloads `disk.txt` into
a directory for the labeled job under `results/`.

```python
runner = ws.BatchRunner()
handle = runner.start(requests)
errors = runner.wait(handle, timeout=30)

if errors:
    for label in errors:
        print("Check job", label)
else:
    batch = runner.collect(
        handle,
        local_base_dir=Path("results"),
    )
    jobs = batch.results
    for label, job in jobs.items():
        print(label, job.exit_code)
        if job.stdout:
            print(job.stdout.strip())
        files = job.downloaded_artifacts
        if "report" in files:
            print(*files["report"])
    for label in batch.failures:
        print("Failed", label)
```

A wait error can leave a job running. Keep the runner and handle, then inspect
`runner.observe(handle)` before retrying. After collection, check both
`batch.failures` and each job's exit code. A job can produce a file even if it fails.

## Examples

| What you want to do | Where to start |
| --- | --- |
| Run a command and read its output | [Detached command][ex1] |
| Upload a script and retrieve files or a directory archive | [Script artifacts][ex2] |
| Manage commands and scripts as a group | [Batch jobs][ex5] |
| Answer prompts in an interactive terminal | [Interactive script][ex6] |
| Add a tool with its own setup and result parser | [Custom adapters][extensions] |
| Capture packets on selected hosts | [Single host][ex3] · [Multiple hops][ex4] |

## Choose how a job runs

- **Short commands** — `RemoteSession.exec()` runs on the last hop. Its timeout
  closes the SSH channel, but a remote process can survive the channel closing.
- **Long-running jobs** — [`JobRunner`][jobs] starts detached work in a remote
  directory. Use the handle to check status, wait, stop or collect later.
- **Interactive sessions** — `InteractiveRunner` matches prompts and sends replies.
  Use `AttachedRunner` for jobs that need a live terminal and Ctrl+C.
- **Multiple hosts** — `BatchRunner` runs labeled jobs across routes.
  Use `observe()` for a single snapshot or a [scoped observer][observation] for
  repeated polls that reuse healthy SSH sessions.
- **Crash recovery** — Enable supervision for detached batches on supported
  Linux systems to stop jobs and recover files if the owner process dies.
- **Custom tools** — A [`ToolAdapter`][extensions] can check prerequisites,
  build the command, stage files and parse the result.

If a detached start fails, check `runner.last_start_recovery_handle` before retrying.
Keep the original runner for [privileged recovery][recovery].

<details>
<summary>Resuming jobs and recovering from controller failures</summary>

Default exports redact sensitive fields and can lose information needed to resume.
Store `handle.to_resume_dict(include_secrets=True)` as a secret in trusted backend
storage. Review arguments, filters and paths before logging even a redacted export.

On supported Linux systems, a local guardian can stop and collect a detached batch
after the owner process dies. A remote watchdog can stop a job if its lease expires,
leaving files on the host for recovery. Choose `mode="required"` when a start must
fail without supervision. With `mode="best_effort"`, inspect
`runner.last_supervision_status` for reduced protection.

Observation and supervision serve different purposes. A `RUNNING` snapshot confirms
process identity at that instant. Polling alone sends no heartbeats between calls.

</details>

<details>
<summary>Packet capture with tcpdump and dumpcap</summary>

### Start tcpdump, Stop Later, Collect Locally

- [**Attached captures**][ex7] let you stop `tcpdump` with Ctrl+C through `AttachedRunner`.
  The attached handles are live-only and belong to the current Python process.
- **Detached non-privileged captures** are resume-capable. For direct
  tool collection, pass the original adapter and spec again. For output outside
  the managed work directory, keep the original runner until collection and cleanup.
- **Command-only sudo** — Finite detached `SUDO_COMMAND_ONLY` captures can be resumed
  for `wait()` and `collect()` if they exit on their own and write to the managed
  work directory. Stopping a sudo-owned child can fail. See the [capture guide][capture]
  for lifecycle privileges, dropping privileges to the SSH user and `dumpcap`.

Set a time, packet or rotation limit. Timed rotation alone
limits each file and can still fill the disk. Use a changing filename such as
`capture-%Y%m%d-%H%M%S.pcap` to preserve successive intervals.

### Supervise Detached Tcpdump Captures

The [supervised batch example][ex8] shows how to configure the guardian to stop
a capture and collect its files if the owner process dies. Check the recording
itself to confirm packets are arriving.

</details>

<details>
<summary>Upgrading an existing controller or remote watchdog</summary>

Finish and collect active jobs with the installation that started them. Keep its
guardian running until supervised jobs have drained. WireStride uses its own state
directories and does not migrate running jobs, saved handles or guardian journals.

Do not treat a Protocol 4 to Protocol 5 remote-watchdog upgrade as a generic
guardian stop/restart. It requires a complete maintenance-window drain, and
an exactly received controlled-drain refusal is not bypassed by
`mode="best_effort"`. If the refusal or setup response is lost, the ordinary
best-effort contract may still start genuinely local-only. This is never migration
success and must never lift the admission freeze. Follow the required-mode
[controlled migration runbook](https://github.com/MarcusKorinth/wirestride/blob/main/docs/api.md#controlled-protocol-4---protocol-5-remote-watchdog-migration)
before starting current supervised work. The first invocation of a current
provisioner or canary `BatchRunner.start` is the point of no return. Even if it
raises or times out, never run the old controller or guardian against that
watchdog root and never downgrade it.

</details>

## Operational safeguards

- **SSH** — Host-key checks are strict. SSH agent access and automatic key discovery
  are off by default. Supply an explicit `known_hosts_path` for a host-key alias.
  Set a key passphrase separately from the account password.
  [Paramiko 5][paramiko] requires modern SSH algorithms.
- **Downloads** — `ArtifactLimits` sets file and byte budgets. `TransferLimits`
  controls download speed. Keep local output and recovery directories private.
  Choose filenames that remain distinct on case-insensitive filesystems.

Read the [security policy][security] before deploying. The [API reference][api]
covers authentication, job control and recovery. The [architecture guide][architecture]
explains how the SSH routes and job lifecycle fit together.

[api]: https://github.com/MarcusKorinth/wirestride/blob/main/docs/api.md
[architecture]: https://github.com/MarcusKorinth/wirestride/blob/main/docs/architecture.md
[security]: https://github.com/MarcusKorinth/wirestride/blob/main/SECURITY.md
[changes]: https://github.com/MarcusKorinth/wirestride/blob/main/CHANGELOG.md
[license]: https://github.com/MarcusKorinth/wirestride/blob/main/LICENSE
[jobs]: https://github.com/MarcusKorinth/wirestride/blob/main/docs/api.md#detached-jobs
[recovery]: https://github.com/MarcusKorinth/wirestride/blob/main/docs/api.md#failed-detached-starts
[extensions]: https://github.com/MarcusKorinth/wirestride/blob/main/docs/api.md#batch-and-extension-points
[capture]: https://github.com/MarcusKorinth/wirestride/blob/main/docs/api.md#capture-specs-and-adapters
[observation]: https://github.com/MarcusKorinth/wirestride/blob/main/docs/api.md#batch-observation
[paramiko]: https://www.paramiko.org/changelog.html#5.0.0
[ex1]: https://github.com/MarcusKorinth/wirestride/blob/main/examples/01_direct_command.py
[ex2]: https://github.com/MarcusKorinth/wirestride/blob/main/examples/02_script_artifacts.py
[ex3]: https://github.com/MarcusKorinth/wirestride/blob/main/examples/03_detached_tcpdump.py
[ex4]: https://github.com/MarcusKorinth/wirestride/blob/main/examples/04_multihop_path_capture.py
[ex5]: https://github.com/MarcusKorinth/wirestride/blob/main/examples/05_batch_run.py
[ex6]: https://github.com/MarcusKorinth/wirestride/blob/main/examples/06_interactive_script.py
[ex7]: https://github.com/MarcusKorinth/wirestride/blob/main/examples/07_attached_tcpdump.py
[ex8]: https://github.com/MarcusKorinth/wirestride/blob/main/examples/08_supervised_tcpdump_batch.py
