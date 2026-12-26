"""Regressions for ambiguous detached lifecycle transitions."""

import json
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.unit.test_batch import (
    FakeConnector,
    FakeJobRunner,
    UnknownJobRunner,
    make_route,
    reset_fakes,
)
from tests.unit.test_batch import (
    FakeSession as BatchSession,
)
from tests.unit.test_runner import FakeSession
from wirestride import (
    BatchHandle,
    BatchRunner,
    CommandAdapter,
    CommandResult,
    CommandSpec,
    ExecutionRequest,
    ExecutionStrategy,
    JobRunner,
    JobState,
    JobStateError,
    JobStatus,
    PrivilegeStrategy,
    SupervisionPolicy,
    SupervisionStartStatus,
    TcpdumpAdapter,
    TcpdumpSpec,
    UnsupportedSupervisionError,
)


@pytest.mark.parametrize("force", (False, True))
def test_stop_collect_waits_for_durable_exit_after_unknown(tmp_path: Path, force: bool) -> None:
    session = FakeSession(
        [
            CommandResult("start", 0, "", ""),
            CommandResult("stop", 0, "", ""),
            CommandResult("status", 3, "UNKNOWN\n", ""),
            CommandResult("status", 0, "EXIT:0\n", ""),
            CommandResult("status", 0, "EXIT:0\n", ""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), preflight=False)
    session.reads[handle.stdout_path] = ""
    session.reads[handle.stderr_path] = ""

    result = runner.stop_and_collect(handle, local_dir=tmp_path, poll_interval=0, force=force)

    assert result.exit_code == 0
    assert session.removed == [handle.remote_workdir]


@pytest.mark.parametrize("remote_state", ("UNKNOWN", "IDENTITY_MISMATCH"))
def test_stop_collect_preserves_remote_state_on_ambiguous_timeout(
    tmp_path: Path,
    remote_state: str,
) -> None:
    session = FakeSession(
        [
            CommandResult("start", 0, "", ""),
            CommandResult("stop", 0, "", ""),
            CommandResult("status", 3, remote_state + "\n", ""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), preflight=False)

    with pytest.raises(JobStateError, match="timeout"):
        runner.stop_and_collect(handle, local_dir=tmp_path, timeout=0)

    assert session.removed == []
    assert session.download_artifact_args is None


def test_batch_stop_collect_requests_unknown_retry_without_changing_plain_wait(tmp_path: Path) -> None:
    reset_fakes()
    observed = []

    class RetryAwareRunner(FakeJobRunner):
        def wait(self, handle, *, timeout=30.0, poll_interval=0.25, retry_unknown=False):
            observed.append(retry_unknown)
            return super().wait(handle, timeout=timeout, poll_interval=poll_interval)

    runner = BatchRunner(connector_cls=FakeConnector, session_cls=BatchSession, job_runner_cls=RetryAwareRunner)
    handle = runner.start(
        [
            ExecutionRequest(
                label="job",
                route=make_route("target"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("sleep", "30")),
            )
        ]
    )
    assert runner.wait(handle) == {}
    assert runner.stop_and_collect(handle, local_base_dir=tmp_path).failures == {}
    assert observed == [False, True]


def _committed_start_session(error: BaseException, *, stop_ambiguous: bool):
    """A shared remote sentinel; local calls use the real JobRunner lifecycle."""
    state = SimpleNamespace(
        live=False,
        stopped=False,
        terminal=False,
        events=[],
        fail_start=True,
        stop_ambiguous=stop_ambiguous,
        stop_commands=[],
        stop_stdin=[],
        reads={},
    )

    class Session(FakeSession):
        def __init__(self, connected_route=None):
            super().__init__([])
            if connected_route is not None:
                self.connected_route = connected_route
            self.reads = state.reads

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def upload_text(self, path, content, **kwargs):
            super().upload_text(path, content, **kwargs)
            state.reads[path] = content

        def exec(self, command, **kwargs):
            if command.startswith("umask 077; mkdir -- "):
                # A failed initial reservation can remove its own empty marker;
                # this is not rollback of an already dispatched capture.
                return super().exec(command, **kwargs)
            if "runner.sh start " in command:
                state.live = True
                state.events.append("start")
                if state.fail_start:
                    raise error
                return CommandResult(command, 0, "", "")
            if "/runner.sh stop-protocol " in command:
                state.events.append("stop")
                state.stop_commands.append(command)
                state.stop_stdin.append(kwargs.get("stdin_data"))
                if state.stop_ambiguous:
                    raise ConnectionError("stop acknowledgement unavailable")
                state.live = False
                state.stopped = True
                return CommandResult(command, 0, "", "")
            if "/runner.sh status-protocol " in command:
                state.events.append("status")
                if state.live:
                    return CommandResult(command, 0, "RUNNING\n", "")
                state.terminal = True
                return CommandResult(command, 0, "EXIT:0\n", "")
            if "rm -" in command:
                assert state.stopped and state.terminal and not state.live
                state.events.append("artifact-cleanup")
            return super().exec(command, **kwargs)

        def remove_tree(self, path):
            assert state.stopped and state.terminal and not state.live
            state.events.append("workdir-cleanup")
            super().remove_tree(path)

    return Session, state


def _capture_spec(privilege: str):
    if privilege == "none":
        return CommandAdapter(), CommandSpec(argv=("sleep", "30"))
    return TcpdumpAdapter(), TcpdumpSpec(
        interface="lo",
        packet_count=100,
        strategy=ExecutionStrategy(privilege=PrivilegeStrategy.SUDO_LIFECYCLE),
        sudo_password="live-only-secret" if privilege == "password" else None,
    )


@pytest.mark.parametrize("error_type", (ConnectionError, TimeoutError, KeyboardInterrupt, SystemExit))
@pytest.mark.parametrize("privilege", ("none", "sudo", "password"))
def test_direct_ambiguous_start_exposes_handle_and_live_privilege_context(error_type, privilege) -> None:
    error = error_type("post-commit failure")
    session_cls, state = _committed_start_session(error, stop_ambiguous=True)
    runner = JobRunner(session_cls())
    adapter, spec = _capture_spec(privilege)

    with pytest.raises(error_type) as raised:
        runner.start_tool(adapter, spec, preflight=False)

    assert raised.value is error
    handle = runner.last_start_recovery_handle
    assert handle is not None and state.live
    assert state.events == ["start"]
    assert runner._trusted_job_context(handle).spec is spec
    assert handle.job_token not in str(raised.value)
    assert "live-only-secret" not in str(raised.value)
    assert "live-only-secret" not in json.dumps(handle.to_dict())
    # Rebind transport while retaining the original runner's live authority.
    runner.session = session_cls()
    state.stop_ambiguous = False
    runner.stop(handle)
    runner.cleanup(handle)
    assert not state.live
    assert state.events.index("stop") < state.events.index("status") < state.events.index("workdir-cleanup")
    assert all(handle.job_token in command for command in state.stop_commands)
    if privilege != "none":
        assert "sudo " in state.stop_commands[-1]
    if privilege == "password":
        assert state.stop_stdin[-1] == "live-only-secret\n"
        assert all("live-only-secret" not in command for command in state.stop_commands)
    state.fail_start = False
    runner.start_command(CommandSpec(argv=("true",)), preflight=False)
    assert runner.last_start_recovery_handle is None


def test_rejected_direct_supervised_start_clears_recovery_handle_without_losing_authority() -> None:
    error = ConnectionError("post-commit failure")
    session_cls, state = _committed_start_session(error, stop_ambiguous=True)
    runner = JobRunner(session_cls())

    with pytest.raises(ConnectionError) as raised:
        runner.start_command(CommandSpec(argv=("sleep", "30")), preflight=False)

    assert raised.value is error
    saved_handle = runner.last_start_recovery_handle
    assert saved_handle is not None and state.live

    with pytest.raises(UnsupportedSupervisionError, match="BatchRunner"):
        runner.start_command(
            CommandSpec(argv=("true",)),
            supervision=SupervisionPolicy(enabled=True),
        )

    assert runner.last_start_recovery_handle is None
    assert state.events == ["start"]
    assert runner._trusted_job_context(saved_handle) is not None

    state.stop_ambiguous = False
    runner.stop(saved_handle)
    runner.cleanup(saved_handle)
    assert not state.live
    assert state.events == ["start", "stop", "status", "workdir-cleanup"]


@pytest.mark.parametrize("error_type", (RuntimeError, KeyboardInterrupt, SystemExit))
@pytest.mark.parametrize(
    ("cleanup_artifacts", "retry_failure"),
    ((False, "connection"), (True, "connection"), (True, "artifact")),
)
def test_batch_callback_proven_never_dispatched_cleanup_retries_after_rollback_route_failure(
    error_type,
    cleanup_artifacts,
    retry_failure,
) -> None:
    """A callback proof survives an interrupted rollback without becoming resumable state."""

    state = SimpleNamespace(reads={}, removed=[], events=[], sessions=0)

    class Session(FakeSession):
        def __init__(self, route):
            super().__init__([])
            self.connected_route = SimpleNamespace(route=route)
            self.reads = state.reads

        def upload_text(self, path, content, **kwargs):
            super().upload_text(path, content, **kwargs)
            state.reads[path] = content

        def exec(self, command, **kwargs):
            if "runner.sh start" in command:
                state.events.append("dispatch")
            if "/runner.sh status-protocol " in command:
                state.events.append("unknown-status")
                return CommandResult(command, 3, "UNKNOWN\n", "")
            if "identity_file=${1:?missing identity file}" in command:
                return CommandResult(command, 1, "", "")
            if command.startswith("test -e "):
                return CommandResult(command, 1, "", "")
            return super().exec(command, **kwargs)

        def remove_tree(self, path):
            state.removed.append(path)
            state.events.append("workdir-cleanup")
            for remote_path in tuple(state.reads):
                if remote_path.startswith(path + "/"):
                    del state.reads[remote_path]

    class FailBeforeDispatch(JobRunner):
        def _remember_trusted_job(self, *args, **kwargs):
            raise error_type("local failure after planned callback")

    class TrackingAdapter(CommandAdapter):
        cleanup_calls = 0

        def cleanup_start_failure_artifacts(self, session, spec, handle, artifact_manifest) -> None:
            del session, spec, handle, artifact_manifest
            self.__class__.cleanup_calls += 1
            if retry_failure == "artifact" and self.__class__.cleanup_calls == 1:
                raise RuntimeError("transient artifact cleanup failure")

    class Runner(BatchRunner):
        @contextmanager
        def _open_session(self, route, **kwargs):
            state.sessions += 1
            if state.sessions == 2 or (state.sessions == 3 and retry_failure == "connection"):
                raise ConnectionError("rollback reconnect unavailable")
            yield Session(route)

    runner = Runner(job_runner_cls=FailBeforeDispatch, max_retained_batches=0)
    request = ExecutionRequest(
        label="job",
        route=make_route("target"),
        adapter=TrackingAdapter(),
        spec=CommandSpec(argv=("true",)),
    )

    with pytest.raises(error_type):
        runner.start([request], preflight=False)

    handle = runner.last_start_recovery_handle
    assert handle is not None
    assert state.events == []
    assert state.sessions == 2
    # A later start clears the public property, while the pinned in-process
    # proof and live cleanup context remain available to the retained handle.
    runner.start([])
    assert runner.last_start_recovery_handle is None
    first_retry = runner.cleanup(handle, cleanup_artifacts=cleanup_artifacts)
    expected_error = (
        "transient artifact cleanup failure" if retry_failure == "artifact" else "rollback reconnect unavailable"
    )
    assert expected_error in first_retry["job"]
    assert runner._never_dispatched_entry(handle.batch_id, handle.entries[0]) is not None
    assert runner._lookup_request(handle, "job") is request
    partial_cleanups = int(retry_failure == "artifact")
    assert len(state.removed) == partial_cleanups
    assert TrackingAdapter.cleanup_calls == partial_cleanups
    assert runner.cleanup(handle, cleanup_artifacts=cleanup_artifacts) == {}
    assert len(state.removed) == partial_cleanups + 1
    assert TrackingAdapter.cleanup_calls == partial_cleanups + int(cleanup_artifacts)
    assert "unknown-status" not in state.events
    assert runner._never_dispatched_entry(handle.batch_id, handle.entries[0]) is None
    assert runner._lookup_request(handle, "job") is None
    assert handle.batch_id not in runner._start_recovery_batch_ids


def test_batch_callback_proof_is_revoked_by_forget() -> None:
    reset_fakes()
    runner = BatchRunner(connector_cls=FakeConnector, session_cls=BatchSession, job_runner_cls=UnknownJobRunner)
    handle = runner.start(
        [
            ExecutionRequest(
                label="job",
                route=make_route("target"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("true",)),
            )
        ]
    )
    entry = handle.entries[0]
    runner._remember_never_dispatched_entry(handle.batch_id, entry)

    assert runner.forget(handle.batch_id)
    failures = runner.cleanup(handle)

    assert "terminal state could not be verified" in failures["job"]
    assert FakeJobRunner.cleanup_planned_calls == []


@pytest.mark.parametrize("mutation", ("route", "workdir", "path", "token", "request", "redacted"))
def test_batch_callback_proof_requires_the_unchanged_entry(mutation) -> None:
    reset_fakes()
    runner = BatchRunner(connector_cls=FakeConnector, session_cls=BatchSession, job_runner_cls=UnknownJobRunner)
    handle = runner.start(
        [
            ExecutionRequest(
                label="job",
                route=make_route("target"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("true",)),
            )
        ]
    )
    entry = handle.entries[0]
    runner._remember_never_dispatched_entry(handle.batch_id, entry)
    if mutation == "route":
        changed = replace(entry, job_handle=replace(entry.job_handle, route=make_route("other")))
    elif mutation == "workdir":
        changed = replace(
            entry,
            job_handle=replace(entry.job_handle, remote_workdir="/tmp/wirestride/other"),
        )
    elif mutation == "path":
        changed = replace(entry, job_handle=replace(entry.job_handle, pid_path="/tmp/wirestride/other.pid"))
    elif mutation == "token":
        changed = replace(entry, job_handle=replace(entry.job_handle, job_token="other-token"))
    elif mutation == "redacted":
        changed = BatchHandle.from_dict(handle.to_dict()).entries[0]
    else:
        changed = replace(entry, serialized_request={"adapter": "command", "spec": {}})

    failures = runner.cleanup(BatchHandle(entries=(changed,), batch_id=handle.batch_id))

    assert failures
    assert FakeJobRunner.cleanup_planned_calls == []


@pytest.mark.parametrize(
    ("entry_order", "expected_labels"),
    (("as_started", ("confirmed", "planned")), ("reverse", ("planned", "confirmed"))),
)
def test_batch_public_cleanup_mixes_confirmed_and_callback_proven_entries(
    entry_order,
    expected_labels,
) -> None:
    reset_fakes()

    class MixedRunner(FakeJobRunner):
        planned_job_id = ""

        def status(self, handle):
            state = JobState.UNKNOWN if handle.job_id == self.__class__.planned_job_id else JobState.EXITED
            return JobStatus(job_id=handle.job_id, state=state, exit_code=0 if state is JobState.EXITED else None)

    runner = BatchRunner(connector_cls=FakeConnector, session_cls=BatchSession, job_runner_cls=MixedRunner)
    handle = runner.start(
        [
            ExecutionRequest("confirmed", make_route("target"), CommandAdapter(), CommandSpec(argv=("true",))),
            ExecutionRequest("planned", make_route("target"), CommandAdapter(), CommandSpec(argv=("true",))),
        ]
    )
    planned = handle.entries[1]
    MixedRunner.planned_job_id = planned.job_handle.job_id
    runner._remember_never_dispatched_entry(handle.batch_id, planned)

    assert runner.cleanup(handle, entry_order=entry_order) == {}
    labels_by_job_id = {entry.job_handle.job_id: entry.label for entry in handle.entries}
    assert tuple(labels_by_job_id[job_id] for job_id in FakeJobRunner.cleanup_calls) == expected_labels
    assert FakeJobRunner.cleanup_planned_calls == [planned.job_handle.job_id]


@pytest.mark.parametrize("error_type", (ConnectionError, TimeoutError, KeyboardInterrupt, SystemExit))
@pytest.mark.parametrize("fallback", ("disabled", "guardian", "create", "pending", "credentials"))
@pytest.mark.parametrize("privileged", (False, True))
@pytest.mark.parametrize("stop_ambiguous", (False, True))
def test_batch_ambiguous_start_keeps_ownership_until_verified_rollback(
    monkeypatch,
    tmp_path,
    error_type,
    fallback,
    privileged,
    stop_ambiguous,
) -> None:
    reset_fakes()
    error = error_type("post-commit failure")
    session_cls, state = _committed_start_session(error, stop_ambiguous=stop_ambiguous)
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    monkeypatch.setattr("wirestride.supervision.ensure_supervision_supported", lambda *args, **kwargs: None)

    def guardian(*args, **kwargs):
        return SimpleNamespace(running=fallback != "guardian", warnings=())

    class Coordinator:
        def add_warnings(self, warnings):
            pass

        def record_pending(self, **kwargs):
            raise RuntimeError("pending denied")

        def stop_heartbeat(self):
            pass

        def discard_labels(self, labels):
            pass

    def create(**kwargs):
        if fallback == "create":
            raise RuntimeError("journal denied")
        assert fallback == "pending"
        return Coordinator()

    monkeypatch.setattr("wirestride.guardian.ensure_guardian_running", guardian)
    monkeypatch.setattr("wirestride.supervision.SupervisionCoordinator.create", create)
    runner = BatchRunner(connector_cls=FakeConnector, session_cls=session_cls, max_retained_batches=0)
    adapter, spec = _capture_spec("password" if fallback == "credentials" else "sudo" if privileged else "none")
    request = ExecutionRequest(label="capture", route=make_route("target"), adapter=adapter, spec=spec)
    policy = None if fallback == "disabled" else SupervisionPolicy(enabled=True, mode="best_effort", state_dir=tmp_path)
    expected_error = RuntimeError if stop_ambiguous and issubclass(error_type, Exception) else error_type

    with pytest.raises(expected_error) as raised:
        runner.start([request], supervision=policy, preflight=False)

    assert "live-only-secret" not in str(raised.value)
    assert state.stop_commands
    if expected_error is error_type:
        assert raised.value is error
    handle = runner.last_start_recovery_handle
    if stop_ambiguous:
        assert handle is not None and state.live
        assert len(handle.entries) == 1
        entry = handle.entries[0]
        assert entry.job_handle.job_token in state.stop_commands[-1]
        assert entry.job_handle.job_token not in str(raised.value)
        assert "live-only-secret" not in json.dumps(handle.to_dict())
        runner._prune_retained_batch_contexts()
        assert runner._snapshot_batch_context(handle.batch_id).request_context["capture"] is request
        # A later successful attempt clears the public last-attempt property but
        # must not evict the previous unresolved capture's live stop authority.
        runner.start([])
        assert runner.last_start_recovery_handle is None
        state.stop_ambiguous = False
        assert runner.stop(handle) == {}
        assert not state.live
        assert runner.cleanup(handle) == {}
        assert handle.batch_id not in runner._start_recovery_batch_ids
    else:
        assert handle is None and not state.live
        assert not runner._start_recovery_batch_ids
    assert state.events.index("stop") < state.events.index("status") < state.events.index("workdir-cleanup")
    if privileged or fallback == "credentials":
        assert "sudo " in state.stop_commands[-1]
    if fallback == "credentials":
        assert state.stop_stdin[-1] == "live-only-secret\n"
    assert all("live-only-secret" not in command for command in state.stop_commands)


@pytest.mark.parametrize("failure_stage", ("guardian", "preflight", "create", "pending", "ssh", "partial_start"))
@pytest.mark.parametrize("previous_success", (False, True))
def test_failed_batch_start_restores_last_successful_supervision_status(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    failure_stage: str,
    previous_success: bool,
) -> None:
    reset_fakes()
    provisional_status = SupervisionStartStatus(requested=True, active=True, local_guardian=True)

    class Supervisor:
        stopped = False

        def add_warnings(self, warnings):
            pass

        def record_pending(self, **kwargs):
            if failure_stage == "pending":
                raise RuntimeError("pending failure")

        def start_status(self):
            return provisional_status

        def record_started(self, **kwargs):
            return False

        def mark_start_confirmed(self, *args, **kwargs):
            pass

        def retire_labels(self, labels):
            pass

        def mark_collected(self, *args, **kwargs):
            return True

        def stop_heartbeat(self):
            self.stopped = True

    supervisor = Supervisor()

    def guardian(*args, **kwargs):
        if failure_stage == "guardian":
            raise RuntimeError("guardian failure")
        return SimpleNamespace(running=True, warnings=())

    def create(**kwargs):
        if failure_stage == "create":
            raise RuntimeError("create failure")
        return supervisor

    monkeypatch.setattr("wirestride.guardian.ensure_guardian_running", guardian)
    monkeypatch.setattr("wirestride.supervision.ensure_supervised_spec_supported", lambda *args: None)
    monkeypatch.setattr("wirestride.supervision.SupervisionCoordinator.create", create)
    runner = BatchRunner(connector_cls=FakeConnector, session_cls=BatchSession, job_runner_cls=FakeJobRunner)
    previous = SupervisionStartStatus(requested=True, active=True, local_guardian=True) if previous_success else None
    runner.last_supervision_status = previous
    monkeypatch.setattr(
        runner, "preflight", lambda requests: {"job": "preflight failure"} if failure_stage == "preflight" else {}
    )
    if failure_stage == "ssh":
        FakeConnector.fail_hosts = {"target"}
    if failure_stage == "partial_start":
        FakeJobRunner.fail_on_argv = ("fail",)
    requests = [
        ExecutionRequest(label=label, route=make_route("target"), adapter=CommandAdapter(), spec=CommandSpec(argv=argv))
        for label, argv in (("first", ("sleep", "30")), ("second", ("fail",)))
    ]

    with pytest.raises(RuntimeError):
        runner.start(requests, supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path))

    assert runner.last_supervision_status is previous
    assert runner.last_supervision_status is not provisional_status
    reset_fakes()


@pytest.mark.parametrize("error_type", (KeyboardInterrupt, SystemExit))
def test_batch_preserves_jobs_when_local_publication_is_interrupted(monkeypatch, error_type) -> None:
    reset_fakes()
    runner = BatchRunner(connector_cls=FakeConnector, session_cls=BatchSession, job_runner_cls=FakeJobRunner)
    remember = runner._remember_batch_requests
    error = error_type("local publication interrupted")
    failed = False

    def interrupt_publication(*args, **kwargs):
        nonlocal failed
        if not failed:
            failed = True
            raise error
        return remember(*args, **kwargs)

    monkeypatch.setattr(runner, "_remember_batch_requests", interrupt_publication)
    request = ExecutionRequest(
        label="job", route=make_route("target"), adapter=CommandAdapter(), spec=CommandSpec(argv=("sleep", "30")),
    )
    with pytest.raises(error_type) as raised:
        runner.start([request])

    assert raised.value is error
    handle = runner.last_start_recovery_handle
    assert handle is not None
    assert runner._snapshot_batch_context(handle.batch_id).request_context["job"] is request
    assert runner.stop(handle) == {}
