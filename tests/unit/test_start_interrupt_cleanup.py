"""Pre-dispatch interrupt rollback and generation-bound retry regressions."""

import builtins
import gc
import inspect
import os
import shlex
import signal
import subprocess
import sys
import time
import weakref
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

import wirestride.batch as batch_module
import wirestride.runner as runner_module
from tests.unit.test_batch import (
    FakeConnector,
    WatchdogFakeSession,
    make_route,
    mark_guardian_running,
    reset_fakes,
)
from tests.unit.test_runner import FakeSession
from wirestride import (
    AuthSpec,
    BatchHandle,
    BatchRunner,
    CommandAdapter,
    CommandResult,
    CommandSpec,
    DumpcapAdapter,
    DumpcapSpec,
    ExecutionRequest,
    HopSpec,
    JobHandle,
    JobIdentityError,
    JobRunner,
    JobState,
    JobStateError,
    JobStatus,
    RemoteStateError,
    ResumeContextError,
    RouteSpec,
    RouteValidationError,
    SupervisionPolicy,
    SupervisionStartStatus,
    TcpdumpAdapter,
    TcpdumpSpec,
)
from wirestride.session import RemoteSession
from wirestride.supervision import (
    GuardianJournal,
    RemoteWatchdog,
    SupervisionState,
)


class ReservationSession(FakeSession):
    def __init__(self, connected_route=None):
        super().__init__([])
        if connected_route is not None:
            self.connected_route = connected_route
        self.generation = None
        self.deletions = []
        self.delete_error = None
        self.lose_delete_reply = False
        self.flock_busy = False
        self.flock_unavailable = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def exec(self, command, **kwargs):
        result = super().exec(command, **kwargs)
        args = shlex.split(command)
        if command.startswith("umask 077; mkdir -- "):
            if self.generation is not None:
                return CommandResult(command, 1, "", "existing reservation")
            self.generation = args[args.index("printf") + 2]
        if "cleanup_command=${4:?missing cleanup command}" in command:
            if self.flock_unavailable:
                return CommandResult(command, 123, "", "")
            if self.generation is None:
                return CommandResult(command, 120, "", "")
            if self.flock_busy:
                return CommandResult(command, 121, "", "")
            if args[-2] != self.generation:
                return CommandResult(command, 122, "", "foreign generation")
            child_command = args[-1]
            if child_command.startswith("rm -rf -- ") and shlex.split(child_command)[-1] == args[-4]:
                if self.delete_error is not None and not self.lose_delete_reply:
                    raise self.delete_error
                self.generation = None
                self.deletions.append(shlex.split(child_command)[-1])
                if self.delete_error is not None:
                    raise self.delete_error
            return result
        if "missing reservation marker" in command:
            if self.generation is None:
                return CommandResult(command, 3, "", "")
            if args[-1] != self.generation:
                return CommandResult(command, 5, "", "foreign generation")
            if '\nrm -rf -- "$workdir"' in args[2]:
                if self.delete_error is not None and not self.lose_delete_reply:
                    raise self.delete_error
                self.generation = None
                self.deletions.append(args[4])
                if self.delete_error is not None:
                    raise self.delete_error
        return result


@pytest.mark.parametrize("kind,stage,cleanup_fails", [
    (kind, stage, cleanup_fails)
    for kind in ("keyboard", "exit")
    for stage in ("entry", "partial", "entry-stored")
    for cleanup_fails in (False, True)
] + [("ordinary", "entry", True), ("ordinary", "partial", True), ("ordinary", "partial", False)])
def test_batch_callback_boundary_retains_actionable_generation_recovery(
    monkeypatch, kind, stage, cleanup_fails,
) -> None:
    reset_fakes()
    interrupt = RuntimeError("planned callback failed") if kind == "ordinary" else interrupt_for(kind)
    session = ReservationSession()
    session.delete_error = OSError("cleanup unavailable") if cleanup_fails else None
    runner = BatchRunner(connector_cls=FakeConnector, session_cls=lambda *args, **kwargs: session)
    request = ExecutionRequest(
        label="capture", route=session.connected_route.route, adapter=CommandAdapter(),
        spec=CommandSpec(argv=("true",)),
    )
    callback_lines, first_line = inspect.getsourcelines(BatchRunner._start)
    partial_line = first_line + next(
        index for index, line in enumerate(callback_lines)
        if ("acknowledge()" if stage == "entry-stored"
            else "request_map[request_for_hook.label] = request_for_hook") in line
    )
    fired = False

    def trace(frame, event, arg):
        nonlocal fired
        if (
            not fired and frame.f_code.co_name == "on_planned_handle"
            and ((stage == "entry" and event == "call")
                 or (stage != "entry" and event == "line" and frame.f_lineno == partial_line))
        ):
            fired = True
            raise interrupt
        return trace

    previous_trace = sys.gettrace()
    try:
        sys.settrace(trace)
        with pytest.raises(type(interrupt)) as raised:
            runner.start([request], preflight=False)
    finally:
        sys.settrace(previous_trace)
    assert fired
    if kind == "ordinary" and cleanup_fails:
        assert type(raised.value) is RuntimeError
        assert raised.value is not interrupt
        assert raised.value.__cause__ is interrupt
    else:
        assert raised.value is interrupt
    assert not any(
        marker in command
        for command in session.exec_calls
        for marker in ("runner.sh start", "stop-protocol", "status-protocol")
    )
    if cleanup_fails:
        handle = runner.last_start_recovery_handle
        assert handle is not None
        assert [entry.label for entry in handle.entries] == ["capture"]
        assert session.generation is not None
        session.delete_error = None
        assert runner.cleanup(handle) == {}
        assert len(FakeConnector.calls) == 2
        assert session.deletions == [handle.entries[0].job_handle.remote_workdir]
    else:
        assert len(session.deletions) == 1
    assert session.generation is None
    assert runner.last_start_recovery_handle is None


@pytest.mark.parametrize("error_type", (ConnectionError, TimeoutError))
@pytest.mark.parametrize("committed,batch,cleanup_fails", [
    (committed, batch, True)
    for committed in (False, True)
    for batch in (False, True)
] + [(True, False, False)])
def test_lost_reservation_reply_retains_cleanup_authority(
    monkeypatch, error_type, committed, batch, cleanup_fails,
) -> None:
    reset_fakes()
    error = error_type("reservation response lost")
    session = ReservationSession()
    session.delete_error = OSError("route unavailable for automatic rollback") if cleanup_fails else None
    original_exec = session.exec

    def exec_command(command, **kwargs):
        if command.startswith("umask 077; mkdir -- "):
            if committed:
                original_exec(command, **kwargs)
            raise error
        return original_exec(command, **kwargs)

    monkeypatch.setattr(session, "exec", exec_command)
    if batch:
        runner = BatchRunner(connector_cls=FakeConnector, session_cls=lambda *args, **kwargs: session)
        request = ExecutionRequest(
            label="capture", route=session.connected_route.route, adapter=CommandAdapter(),
            spec=CommandSpec(argv=("true",)),
        )
        with pytest.raises(RuntimeError) as raised:
            runner.start([request], preflight=False)
        assert type(raised.value) is RuntimeError
        assert raised.value is not error
        assert raised.value.__cause__ is error
    else:
        runner = JobRunner(session)
        with pytest.raises(error_type) as raised:
            runner.start_command(CommandSpec(argv=("true",)), preflight=False)
        assert raised.value is error
    assert not any("runner.sh start" in command for command in session.exec_calls)
    if not cleanup_fails:
        assert session.generation is None
        assert len(session.deletions) == 1
        assert runner.last_start_recovery_handle is None
        assert runner._interrupted_start_cleanup == {}
        return
    handle = runner.last_start_recovery_handle
    assert handle is not None
    session.delete_error = None
    if not committed:
        # A reconnect still cannot claim a successor that reused this job ID.
        session.generation = "successor-generation"
        if batch:
            assert runner.cleanup(handle)
        else:
            with pytest.raises(JobIdentityError):
                runner.cleanup(handle)
        assert session.generation == "successor-generation"
        assert session.deletions == []
    else:
        if batch:
            assert runner.cleanup(handle) == {}
            assert len(FakeConnector.calls) == 2
        else:
            runner.cleanup(handle)
        assert session.generation is None
        assert len(session.deletions) == 1
        assert runner.last_start_recovery_handle is None


@pytest.mark.parametrize("body_type", (ValueError, KeyboardInterrupt, SystemExit))
@pytest.mark.parametrize("close_type", (OSError, KeyboardInterrupt, SystemExit))
@pytest.mark.parametrize("custom", (False, True))
def test_route_teardown_preserves_original_body_exception(body_type, close_type, custom) -> None:
    body_error = body_type("body failure")
    close_error = close_type("close failure")
    closed = []

    class FailingSession(ReservationSession):
        def __exit__(self, *args):
            closed.append(args[1])
            raise close_error

    def close():
        closed.append(body_error)
        raise close_error

    session = FailingSession() if custom else RemoteSession(SimpleNamespace(close=close, target_client=object()))
    runner = BatchRunner(connector_cls=FakeConnector, session_cls=lambda *args, **kwargs: session)
    with pytest.raises(BaseException) as raised:
        with runner._open_session(make_route("target")):
            raise body_error
    assert raised.value is body_error
    assert closed == [body_error]


@pytest.mark.parametrize("close_type", (OSError, KeyboardInterrupt, SystemExit))
def test_remote_session_reports_successful_body_teardown_failure(close_type) -> None:
    close_error = close_type("close failure")

    def close():
        raise close_error

    with pytest.raises(close_type) as raised:
        with RemoteSession(SimpleNamespace(close=close, target_client=object())):
            pass
    assert raised.value is close_error


@pytest.mark.parametrize("body_type", (ValueError, KeyboardInterrupt, SystemExit))
@pytest.mark.parametrize("close_type", (OSError, KeyboardInterrupt, SystemExit))
def test_remote_session_preserves_original_body_exception(body_type, close_type) -> None:
    original = body_type("body failure")
    close_error = close_type("close failure")

    def close():
        raise close_error

    with pytest.raises(BaseException) as raised:
        with RemoteSession(SimpleNamespace(close=close, target_client=object())):
            raise original
    assert raised.value is original


@pytest.mark.parametrize("body_type", (ValueError, KeyboardInterrupt, SystemExit))
@pytest.mark.parametrize("suppresses", (None, False, True))
def test_custom_route_exit_preserves_suppression_semantics(body_type, suppresses) -> None:
    error = body_type("body failure")
    exits = []

    class CustomSession(ReservationSession):
        def __exit__(self, exc_type, exc, traceback):
            exits.append(exc)
            return suppresses

    runner = BatchRunner(connector_cls=FakeConnector, session_cls=CustomSession)

    def use_session():
        with runner._open_session(make_route("target")):
            raise error

    if suppresses:
        use_session()
    else:
        with pytest.raises(body_type) as raised:
            use_session()
        assert raised.value is error
    assert exits == [error]


def test_custom_exit_truth_conversion_failure_preserves_body_error() -> None:
    original = KeyboardInterrupt("operation interrupted")

    class BrokenTruth:
        def __bool__(self):
            raise SystemExit("exit result failed")

    class CustomSession(ReservationSession):
        def __exit__(self, *args):
            return BrokenTruth()

    runner = BatchRunner(connector_cls=FakeConnector, session_cls=CustomSession)
    with pytest.raises(BaseException) as raised:
        with runner._open_session(make_route("target")):
            raise original
    assert raised.value is original


@pytest.mark.parametrize("batch", (False, True))
def test_definite_reservation_refusal_does_not_retain_foreign_cleanup_authority(batch) -> None:
    reset_fakes()
    session = ReservationSession()
    session.generation = "existing-generation"
    if batch:
        runner = BatchRunner(connector_cls=FakeConnector, session_cls=lambda *args, **kwargs: session)
        with pytest.raises(RemoteStateError):
            runner.start([ExecutionRequest(
                "capture", session.connected_route.route, CommandAdapter(), CommandSpec(argv=("true",)),
            )], preflight=False)
    else:
        runner = JobRunner(session)
        with pytest.raises(RemoteStateError):
            runner.start_command(CommandSpec(argv=("true",)), preflight=False)
    assert runner.last_start_recovery_handle is None
    assert session.generation == "existing-generation"
    assert session.deletions == []


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
def test_managed_callback_ack_interrupt_retains_batch_owned_state(kind) -> None:
    reset_fakes()
    interrupt = interrupt_for(kind)
    session = ReservationSession()
    session.responses = [CommandResult("stop", 1, "", "dispatched identity unavailable")]
    runner = BatchRunner(
        connector_cls=FakeConnector, session_cls=lambda *args, **kwargs: session, operation_timeout=0.01,
    )
    request = ExecutionRequest(
        "capture", session.connected_route.route, CommandAdapter(), CommandSpec(argv=("true",)),
    )
    fired = False

    def trace(frame, event, arg):
        nonlocal fired
        if (
            not fired and event == "return"
            and frame.f_code is runner_module._PlannedHandleHandoff.acknowledge.__code__
        ):
            fired = True
            raise interrupt
        return trace

    previous_trace = sys.gettrace()
    try:
        sys.settrace(trace)
        with pytest.raises(type(interrupt)) as raised:
            runner.start([request], preflight=False)
    finally:
        sys.settrace(previous_trace)
    assert fired
    assert raised.value is interrupt
    handle = runner.last_start_recovery_handle
    assert handle is not None
    assert [entry.label for entry in handle.entries] == ["capture"]
    assert runner._lookup_request(handle, "capture") is request
    assert runner._snapshot_interrupted_starts(handle.batch_id) == {}
    assert session.generation is not None
    assert session.deletions == []
    assert not any("runner.sh start" in command for command in session.exec_calls)


@pytest.mark.parametrize("error_type", (ConnectionError, TimeoutError))
def test_supervised_lost_reservation_reply_reconnects_and_retires_pending_labels(
    monkeypatch, tmp_path, error_type,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    session = ReservationSession()
    session.delete_error = OSError("rollback unavailable")
    error = error_type("reservation response lost")
    original_exec = session.exec

    def exec_command(command, **kwargs):
        result = original_exec(command, **kwargs)
        if command.startswith("umask 077; mkdir -- "):
            raise error
        return result

    monkeypatch.setattr(session, "exec", exec_command)
    runner = BatchRunner(connector_cls=FakeConnector, session_cls=lambda *args, **kwargs: session)
    requests = [ExecutionRequest(
        label, session.connected_route.route, CommandAdapter(), CommandSpec(argv=("true",)),
    ) for label in ("capture", "later")]
    with pytest.raises(RuntimeError) as raised:
        runner.start(requests, preflight=False, supervision=SupervisionPolicy(
            enabled=True, state_dir=tmp_path, auto_start_guardian=False, mode="required",
        ))
    assert raised.value.__cause__ is error
    handle = runner.last_start_recovery_handle
    assert handle is not None
    assert [entry.label for entry in handle.entries] == ["capture"]
    records = {record.label: record for record in GuardianJournal(tmp_path).list_jobs()}
    assert records["capture"].state is SupervisionState.PENDING_START
    assert records["later"].state is SupervisionState.COLLECTED
    session.delete_error = None
    assert runner.cleanup(handle) == {}
    assert len(FakeConnector.calls) == 2
    assert all(record.state is SupervisionState.COLLECTED for record in GuardianJournal(tmp_path).list_jobs())
    assert session.deletions == [handle.entries[0].job_handle.remote_workdir]
    assert runner.last_start_recovery_handle is None
    assert not any("runner.sh start" in command for command in session.exec_calls)


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("cleanup_fails", (False, True))
@pytest.mark.parametrize("close_type", (OSError, SystemExit))
def test_batch_start_rollback_survives_session_teardown(
    monkeypatch, kind, cleanup_fails, close_type,
) -> None:
    reset_fakes()
    interrupt = interrupt_for(kind)
    close_error = close_type("teardown failure")

    class FailingExitSession(ReservationSession):
        fail_exit = True

        def __exit__(self, *args):
            if self.fail_exit:
                raise close_error

    session = FailingExitSession()
    session.delete_error = OSError("rollback unavailable") if cleanup_fails else None
    adapter = CommandAdapter()
    monkeypatch.setattr(adapter, "prepare_remote_assets", lambda *args: (_ for _ in ()).throw(interrupt))
    runner = BatchRunner(connector_cls=FakeConnector, session_cls=lambda *args, **kwargs: session)
    with pytest.raises(BaseException) as raised:
        runner.start([ExecutionRequest(
            "capture", session.connected_route.route, adapter, CommandSpec(argv=("true",)),
        )], preflight=False)
    assert raised.value is interrupt
    if cleanup_fails:
        handle = runner.last_start_recovery_handle
        assert handle is not None
        session.delete_error = None
        session.fail_exit = False
        assert runner.cleanup(handle) == {}
        assert len(FakeConnector.calls) == 2
    assert session.generation is None
    assert len(session.deletions) == 1
    assert runner.last_start_recovery_handle is None


class CompletionPublicationInterruptRunner(JobRunner):
    def __setattr__(self, name, value):
        if (
            name == "_last_start_completed_cleanup"
            and value is not None
            and not self.__dict__.get("_completion_publication_interrupted", False)
        ):
            self.__dict__["_completion_publication_interrupted"] = True
            raise SystemExit("secondary bookkeeping interrupt")
        super().__setattr__(name, value)


class PostCompletionPublicationInterruptRunner(JobRunner):
    def __setattr__(self, name, value):
        super().__setattr__(name, value)
        if (
            name == "_last_start_completed_cleanup"
            and value is not None
            and not self.__dict__.get("_post_completion_publication_interrupted", False)
        ):
            self.__dict__["_post_completion_publication_interrupted"] = True
            raise SystemExit("secondary bookkeeping interrupt")


def interrupt_for(kind: str) -> BaseException:
    return KeyboardInterrupt("pre-dispatch interrupted") if kind == "keyboard" else SystemExit(27)


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("stage", ("build", "manifest", "signal", "construct"))
def test_interrupt_before_handle_never_reserves_workdir(monkeypatch, kind, stage) -> None:
    interrupt = interrupt_for(kind)
    session = ReservationSession()
    runner = JobRunner(session)
    adapter = CommandAdapter()

    def stop(*args, **kwargs):
        raise interrupt

    target = {
        "build": (adapter, "build_command"),
        "manifest": (runner, "_manifest_for_handle"),
        "signal": (adapter, "stop_signal"),
        "construct": (runner_module, "JobHandle"),
    }[stage]
    monkeypatch.setattr(*target, stop)

    with pytest.raises(type(interrupt)) as raised:
        runner.start_tool(adapter, CommandSpec(argv=("true",)), preflight=False)

    assert raised.value is interrupt
    assert session.created == session.exec_calls == session.deletions == []
    assert runner.last_start_recovery_handle is None


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("record_type", ("_InterruptedStartCleanup", "_CompletedInterruptedStartCleanup"))
def test_interrupt_allocating_cleanup_records_never_reserves_workdir(monkeypatch, kind, record_type) -> None:
    interrupt = interrupt_for(kind)
    session = ReservationSession()
    runner = JobRunner(session)
    monkeypatch.setattr(runner_module, record_type, lambda **kwargs: (_ for _ in ()).throw(interrupt))

    with pytest.raises(type(interrupt)) as raised:
        runner.start_tool(CommandAdapter(), CommandSpec(argv=("true",)), preflight=False)

    assert raised.value is interrupt
    assert session.created == session.exec_calls == session.deletions == []
    assert runner.last_start_recovery_handle is None
    assert runner._interrupted_start_cleanup == {}


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("stage", ("chmod", "prepare", "runner", "payload", "context"))
def test_interrupt_after_reservation_cleans_once_without_dispatch(monkeypatch, kind, stage) -> None:
    interrupt = interrupt_for(kind)
    session = ReservationSession()
    runner = JobRunner(session)
    adapter = CommandAdapter()
    cleanups = []
    planned = []
    original_exec = session.exec
    original_upload = session.upload_text

    def exec_command(command, **kwargs):
        result = original_exec(command, **kwargs)
        if stage == "chmod" and command.startswith("chmod 0700 -- "):
            raise interrupt
        return result

    def upload(path, content, **kwargs):
        original_upload(path, content, **kwargs)
        suffix = {"runner": "runner.sh", "payload": "payload.sh", "context": "stop.context.json"}.get(stage)
        if suffix is not None and path.endswith(suffix):
            raise interrupt

    def prepare(*args):
        if stage == "prepare":
            raise interrupt

    monkeypatch.setattr(session, "exec", exec_command)
    monkeypatch.setattr(session, "upload_text", upload)
    monkeypatch.setattr(adapter, "prepare_remote_assets", prepare)
    monkeypatch.setattr(adapter, "cleanup_start_failure_artifacts", lambda *args: cleanups.append(args[2]))

    with pytest.raises(type(interrupt)) as raised:
        runner.start_tool(
            adapter, CommandSpec(argv=("true",)), job_id="interrupted", on_planned_handle=planned.append,
        )

    assert raised.value is interrupt
    assert len(cleanups) == (0 if stage == "chmod" else 1)
    assert session.deletions == ["/tmp/wirestride/interrupted"]
    assert runner.last_start_recovery_handle is None
    assert runner._interrupted_start_cleanup == {}
    assert planned == []
    assert not any("runner.sh start" in command for command in session.exec_calls)


def test_completed_interrupt_cleanup_evidence_resets_at_next_start(monkeypatch) -> None:
    interrupt = KeyboardInterrupt("pre-dispatch interrupted")
    session = ReservationSession()
    runner = JobRunner(session)
    adapter = CommandAdapter()
    interrupted_spec = CommandSpec(argv=("true",))
    monkeypatch.setattr(
        adapter,
        "prepare_remote_assets",
        lambda *args: (_ for _ in ()).throw(interrupt),
    )

    with pytest.raises(KeyboardInterrupt) as raised:
        runner.start_tool(adapter, interrupted_spec, job_id="interrupted")

    assert raised.value is interrupt
    completed_cleanup = runner._last_start_completed_cleanup
    assert completed_cleanup is not None
    handle = completed_cleanup.matching_handle(
        spec=interrupted_spec,
        job_id="interrupted",
        remote_workdir="/tmp/wirestride/interrupted",
        route=session.connected_route.route,
    )
    assert handle is not None
    assert completed_cleanup.matching_handle(
        spec=CommandSpec(argv=("true",)),
        job_id=handle.job_id,
        remote_workdir=handle.remote_workdir,
        route=handle.route,
    ) is None

    monkeypatch.setattr(adapter, "prepare_remote_assets", lambda *args: None)
    runner.start_tool(adapter, CommandSpec(argv=("true",)), job_id="next")

    assert runner._last_start_completed_cleanup is None


def test_completed_interrupt_cleanup_evidence_does_not_retain_handle_or_spec(monkeypatch) -> None:
    class Credential:
        pass

    class UnweakrefableSpec:
        __slots__ = ("credential",)

        def __init__(self, credential) -> None:
            self.credential = credential

    class CustomAdapter(CommandAdapter):
        def build_command(self, spec, remote_workdir):
            del spec, remote_workdir
            return CommandSpec(argv=("true",))

    def interrupted_start():
        interrupt = KeyboardInterrupt("pre-dispatch interrupted")
        session = ReservationSession()
        runner = JobRunner(session)
        adapter = CustomAdapter()
        credential = Credential()
        spec = UnweakrefableSpec(credential)
        credential_ref = weakref.ref(credential)
        monkeypatch.setattr(
            adapter,
            "prepare_remote_assets",
            lambda *args: (_ for _ in ()).throw(interrupt),
        )

        try:
            runner.start_tool(adapter, spec, job_id="interrupted")
        except KeyboardInterrupt as raised:
            assert raised is interrupt
            completed_cleanup = runner._last_start_completed_cleanup
            assert completed_cleanup is not None
            handle = completed_cleanup.matching_handle(
                spec=spec,
                job_id="interrupted",
                remote_workdir="/tmp/wirestride/interrupted",
                route=session.connected_route.route,
            )
            assert handle is not None
            handle_ref = weakref.ref(handle)
            raised.__traceback__ = None
        else:
            pytest.fail("start must propagate the interrupt")
        return runner, completed_cleanup, handle_ref, credential_ref

    runner, completed_cleanup, handle_ref, credential_ref = interrupted_start()
    gc.collect()

    assert runner._last_start_completed_cleanup is completed_cleanup
    assert handle_ref() is None
    assert credential_ref() is None


def context_publication_trace(interrupt: BaseException):
    source, first_line = inspect.getsourcelines(JobRunner.start_tool)
    target_line = max(
        first_line + offset
        for offset, line in enumerate(source)
        if "self._interrupted_start_cleanup[self._trusted_job_key(handle)] = interrupted_cleanup" in line
    )
    fired = False

    def trace(frame, event, arg):
        nonlocal fired
        if (
            event == "line"
            and frame.f_code is JobRunner.start_tool.__code__
            and frame.f_lineno == target_line
            and not fired
        ):
            fired = True
            raise interrupt
        return trace

    return trace


def one_shot_line_trace(callable_, fragment: str, interrupt: BaseException):
    source, first_line = inspect.getsourcelines(callable_)
    target_line = next(
        first_line + offset
        for offset, line in enumerate(source)
        if fragment in line
    )
    fired = False

    def trace(frame, event, arg):
        nonlocal fired
        if event == "line" and frame.f_code is callable_.__code__ and frame.f_lineno == target_line and not fired:
            fired = True
            raise interrupt
        return trace

    return trace


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("stage", ("context-publication", "completion-publication"))
def test_secondary_bookkeeping_interrupt_preserves_direct_recovery(monkeypatch, kind, stage) -> None:
    original = interrupt_for(kind)
    secondary = SystemExit("secondary bookkeeping interrupt")
    session = ReservationSession()
    runner_cls = CompletionPublicationInterruptRunner if stage == "completion-publication" else JobRunner
    runner = runner_cls(session)
    adapter = CommandAdapter()
    monkeypatch.setattr(
        adapter,
        "prepare_remote_assets",
        lambda *args: (_ for _ in ()).throw(original),
    )
    previous_trace = sys.gettrace()
    if stage == "context-publication":
        sys.settrace(context_publication_trace(secondary))
    try:
        with pytest.raises(type(original)) as raised:
            runner.start_tool(adapter, CommandSpec(argv=("true",)), job_id="secondary")
    finally:
        sys.settrace(previous_trace)

    assert raised.value is original
    handle = runner.last_start_recovery_handle
    assert handle is not None
    assert runner._interrupted_start_context(handle) is not None
    assert session.deletions == ([] if stage == "context-publication" else [handle.remote_workdir])

    runner.cleanup(handle)

    assert session.deletions == [handle.remote_workdir]
    assert runner.last_start_recovery_handle is None
    assert runner._interrupted_start_cleanup == {}


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("stage", ("context-publication", "completion-publication"))
def test_secondary_bookkeeping_interrupt_retains_batch_retirement(
    monkeypatch, tmp_path, kind, stage,
) -> None:
    reset_fakes()
    original = interrupt_for(kind)
    secondary = SystemExit("secondary bookkeeping interrupt")
    session = ReservationSession()
    adapter = CommandAdapter()
    retirements = []
    monkeypatch.setattr(
        adapter,
        "prepare_remote_assets",
        lambda *args: (_ for _ in ()).throw(original),
    )

    class Coordinator:
        def add_warnings(self, warnings):
            pass

        def record_pending(self, **kwargs):
            pass

        def start_status(self):
            return SupervisionStartStatus(
                requested=True, active=True, local_guardian=True, remote_watchdog=True, mode="best_effort",
            )

        def record_started(self, **kwargs):
            pytest.fail("preparation failure must never publish a supervised job")

        def mark_cleanup_failed(self, *args, **kwargs):
            pass

        def verify_terminal_group_for_cleanup(self, *args, **kwargs):
            pytest.fail("unpublished job has no remote group to verify")

        def retire_labels(self, labels):
            retirements.extend(labels)

        def _retire_pending_start_labels(self, labels):
            retirements.extend(labels)
            return {}

        def stop_heartbeat(self):
            pass

    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    monkeypatch.setattr("wirestride.supervision.ensure_supervision_supported", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        "wirestride.guardian.ensure_guardian_running",
        lambda *args, **kwargs: SimpleNamespace(running=True, warnings=()),
    )
    monkeypatch.setattr("wirestride.supervision.SupervisionCoordinator.create", lambda **kwargs: Coordinator())
    runner_cls = CompletionPublicationInterruptRunner if stage == "completion-publication" else JobRunner
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=lambda *args, **kwargs: session,
        job_runner_cls=runner_cls,
    )
    request = ExecutionRequest(
        label="capture",
        route=session.connected_route.route,
        adapter=adapter,
        spec=CommandSpec(argv=("true",)),
    )
    policy = SupervisionPolicy(enabled=True, mode="best_effort", state_dir=tmp_path)
    previous_trace = sys.gettrace()
    if stage == "context-publication":
        sys.settrace(context_publication_trace(secondary))
    try:
        with pytest.raises(type(original)) as raised:
            runner.start([request], preflight=False, supervision=policy)
    finally:
        sys.settrace(previous_trace)

    assert raised.value is original
    handle = runner.last_start_recovery_handle
    assert handle is not None
    assert [entry.label for entry in handle.entries] == ["capture"]
    assert retirements == []

    assert runner.cleanup(handle) == {}

    assert session.deletions == [handle.entries[0].job_handle.remote_workdir]
    assert retirements == ["capture"]
    assert runner.last_start_recovery_handle is None


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("supervision", (False, True), ids=("unsupervised", "supervised"))
@pytest.mark.parametrize(
    "stage",
    ("handler-entry", "entry-construction", "registry-publication", "recovery-publication"),
)
def test_batch_retries_interrupted_precallback_handoff(
    monkeypatch,
    tmp_path,
    kind,
    supervision,
    stage,
) -> None:
    reset_fakes()
    if supervision:
        monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
        mark_guardian_running(monkeypatch)
    original = interrupt_for(kind)
    secondary = SystemExit("secondary handoff interrupt") if kind == "keyboard" else KeyboardInterrupt(
        "secondary handoff interrupt"
    )
    session = ReservationSession()
    adapter = CommandAdapter()
    cleanup_state = SimpleNamespace(failing=True, calls=0)

    def prepare(*args):
        raise original

    def cleanup(*args):
        cleanup_state.calls += 1
        if cleanup_state.failing:
            raise RuntimeError("artifact rollback unavailable")

    monkeypatch.setattr(adapter, "prepare_remote_assets", prepare)
    monkeypatch.setattr(adapter, "cleanup_start_failure_artifacts", cleanup)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=lambda *args, **kwargs: session,
        max_retained_batches=0,
    )
    requests = (
        ExecutionRequest("capture", session.connected_route.route, adapter, CommandSpec(argv=("true",))),
        ExecutionRequest(
            "later",
            session.connected_route.route,
            CommandAdapter(),
            CommandSpec(argv=("true",)),
        ),
    )
    policy = (
        SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            auto_start_guardian=False,
            mode="required",
        )
        if supervision
        else None
    )
    fired = False
    previous_trace = sys.gettrace()
    if stage == "recovery-publication":
        real_retain = runner._retain_start_recovery

        def interrupt_retain(*args, **kwargs):
            nonlocal fired
            if not fired:
                fired = True
                raise secondary
            return real_retain(*args, **kwargs)

        monkeypatch.setattr(runner, "_retain_start_recovery", interrupt_retain)
    else:
        source, first_line = inspect.getsourcelines(BatchRunner._start)
        handoff_start = next(
            index for index, line in enumerate(source) if "def handoff_interrupted_start" in line
        )
        handoff_end = next(
            index
            for index, line in enumerate(source[handoff_start:], handoff_start)
            if "pending_start_handoff = handoff_interrupted_start" in line
        )
        if stage == "handler-entry":
            start_wrapper = next(
                index for index, line in enumerate(source) if "def start_current_tool" in line
            )
            target_index = next(
                index
                for index in range(start_wrapper, len(source))
                if source[index].strip() == "pending_start_primary_exc = exc"
            )
            target_code_name = "start_current_tool"
        elif stage == "entry-construction":
            target_index = next(
                index
                for index in range(handoff_start, handoff_end)
                if source[index].strip() == "entry = ExecutionHandle("
            )
            target_code_name = "handoff_interrupted_start"
        else:
            target_index = next(
                index
                for index in range(handoff_start, handoff_end)
                if "self._interrupted_start_registry.setdefault" in source[index]
            )
            target_code_name = "handoff_interrupted_start"
        target_line = first_line + target_index

        def trace(frame, event, arg):
            del arg
            nonlocal fired
            if (
                event == "line"
                and frame.f_code.co_name == target_code_name
                and frame.f_lineno == target_line
                and not fired
            ):
                fired = True
                raise secondary
            return trace

        sys.settrace(trace)
    try:
        with pytest.raises(type(original)) as raised:
            runner.start(requests, preflight=False, supervision=policy)
    finally:
        sys.settrace(previous_trace)

    assert fired
    assert raised.value is original
    raised.value.__traceback__ = None
    del raised
    recovery = runner.last_start_recovery_handle
    assert recovery is not None
    assert [entry.label for entry in recovery.entries] == ["capture"]
    retained = runner._snapshot_interrupted_starts(recovery.batch_id)
    assert list(retained) == ["capture"]
    assert retained["capture"].entry == recovery.entries[0]
    assert retained["capture"].pending_labels == ("capture", "later")
    assert cleanup_state.calls == 1
    assert session.generation is not None
    if supervision:
        records = {record.label: record for record in GuardianJournal(tmp_path).list_jobs()}
        assert records["capture"].state is SupervisionState.PENDING_START
        assert records["capture"].snapshot is None
        assert records["capture"].remote_registry == {}
        assert records["later"].state is SupervisionState.COLLECTED

    cleanup_state.failing = False
    assert runner.cleanup(recovery) == {}

    assert cleanup_state.calls == 2
    assert session.generation is None
    assert runner.last_start_recovery_handle is None
    assert runner._snapshot_interrupted_starts(recovery.batch_id) == {}
    assert recovery.batch_id not in runner._request_registry
    assert recovery.batch_id not in runner._start_recovery_batch_ids
    assert recovery.batch_id not in runner._supervision_registry
    if supervision:
        assert all(
            record.state is SupervisionState.COLLECTED
            for record in GuardianJournal(tmp_path).list_jobs()
        )


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("completed_cleanup", (False, True))
@pytest.mark.parametrize("supervision", (False, True), ids=("unsupervised", "supervised"))
def test_batch_preserves_original_through_two_precallback_handoff_interrupts(
    monkeypatch,
    tmp_path,
    kind,
    completed_cleanup,
    supervision,
) -> None:
    reset_fakes()
    if supervision:
        monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
        mark_guardian_running(monkeypatch)
    original = interrupt_for(kind)
    prior = SystemExit("prior context") if kind == "keyboard" else KeyboardInterrupt(
        "prior context"
    )
    original.__context__ = prior
    assert original.__context__ is prior
    secondary = (
        SystemExit("first secondary handoff"),
        KeyboardInterrupt("second secondary handoff"),
    )
    session = ReservationSession()
    adapter = CommandAdapter()
    cleanup_state = SimpleNamespace(calls=0, failing=not completed_cleanup)

    def prepare(*args):
        raise original

    def cleanup(*args):
        cleanup_state.calls += 1
        if cleanup_state.failing:
            raise RuntimeError("artifact rollback unavailable")

    monkeypatch.setattr(adapter, "prepare_remote_assets", prepare)
    monkeypatch.setattr(adapter, "cleanup_start_failure_artifacts", cleanup)
    handoff_calls = 0

    def interrupt_handoff_getattr(obj, name, *default):
        nonlocal handoff_calls
        frame = inspect.currentframe()
        try:
            in_handoff = (
                frame is not None
                and frame.f_back is not None
                and frame.f_back.f_code.co_name == "handoff_interrupted_start"
            )
        finally:
            del frame
        if name == "last_start_recovery_handle" and in_handoff:
            handoff_calls += 1
            if handoff_calls <= len(secondary):
                raise secondary[handoff_calls - 1]
        return builtins.getattr(obj, name, *default)

    monkeypatch.setattr(batch_module, "getattr", interrupt_handoff_getattr, raising=False)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=lambda *args, **kwargs: session,
        max_retained_batches=0,
    )
    request = ExecutionRequest(
        "capture",
        session.connected_route.route,
        adapter,
        CommandSpec(argv=("true",)),
    )
    policy = (
        SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            auto_start_guardian=False,
            mode="required",
        )
        if supervision
        else None
    )

    with pytest.raises(BaseException) as raised:
        runner.start((request,), preflight=False, supervision=policy)

    assert handoff_calls == 3
    assert raised.value is original
    raised.value.__traceback__ = None
    del raised
    assert cleanup_state.calls == 1
    recovery = runner.last_start_recovery_handle
    assert (recovery is None) is completed_cleanup
    assert (session.generation is None) is completed_cleanup
    if supervision:
        record = GuardianJournal(tmp_path).list_jobs()[0]
        expected_state = (
            SupervisionState.COLLECTED
            if completed_cleanup
            else SupervisionState.PENDING_START
        )
        assert record.state is expected_state
    if recovery is not None:
        cleanup_state.failing = False
        assert runner.cleanup(recovery) == {}


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("secondary_kind", ("keyboard", "exit"))
@pytest.mark.parametrize("completed_cleanup", (False, True))
@pytest.mark.parametrize("supervision", (False, True), ids=("unsupervised", "supervised"))
def test_batch_preserves_original_when_successful_handoff_reraise_is_interrupted(
    monkeypatch,
    tmp_path,
    kind,
    secondary_kind,
    completed_cleanup,
    supervision,
) -> None:
    reset_fakes()
    if supervision:
        monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
        mark_guardian_running(monkeypatch)
    original = interrupt_for(kind)
    secondary = interrupt_for(secondary_kind)
    session = ReservationSession()
    adapter = CommandAdapter()
    cleanup_state = SimpleNamespace(calls=0, failing=not completed_cleanup)

    def prepare(*args):
        raise original

    def cleanup(*args):
        cleanup_state.calls += 1
        if cleanup_state.failing:
            raise RuntimeError("artifact rollback unavailable")

    monkeypatch.setattr(adapter, "prepare_remote_assets", prepare)
    monkeypatch.setattr(adapter, "cleanup_start_failure_artifacts", cleanup)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=lambda *args, **kwargs: session,
        max_retained_batches=0,
    )
    request = ExecutionRequest(
        "capture",
        session.connected_route.route,
        adapter,
        CommandSpec(argv=("true",)),
    )
    policy = (
        SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            auto_start_guardian=False,
            mode="required",
        )
        if supervision
        else None
    )
    source, first_line = inspect.getsourcelines(BatchRunner._start)
    start_wrapper = next(
        index for index, line in enumerate(source) if "def start_current_tool" in line
    )
    target_index = next(
        index + 1
        for index in range(start_wrapper, len(source) - 1)
        if source[index].strip() == "pending_start_handoff = None"
        if source[index + 1].strip() == "raise"
    )
    target_line = first_line + target_index
    injected = False

    def trace(frame, event, arg):
        del arg
        nonlocal injected
        if (
            event == "line"
            and frame.f_code.co_name == "start_current_tool"
            and frame.f_lineno == target_line
        ):
            assert frame.f_locals["pending_start_handoff"] is None
            assert frame.f_locals["precallback_handoff_validated"] is True
            assert frame.f_locals["pending_start_primary_exc"] is original
            injected = True
            raise secondary
        return trace

    previous_trace = sys.gettrace()
    try:
        sys.settrace(trace)
        with pytest.raises(BaseException) as raised:
            runner.start((request,), preflight=False, supervision=policy)
    finally:
        sys.settrace(previous_trace)

    assert injected
    assert raised.value is original
    raised.value.__traceback__ = None
    del raised
    assert cleanup_state.calls == 1
    recovery = runner.last_start_recovery_handle
    assert (recovery is None) is completed_cleanup
    assert (session.generation is None) is completed_cleanup
    if supervision:
        record = GuardianJournal(tmp_path).list_jobs()[0]
        expected_state = (
            SupervisionState.COLLECTED
            if completed_cleanup
            else SupervisionState.PENDING_START
        )
        assert record.state is expected_state
    if recovery is not None:
        cleanup_state.failing = False
        assert runner.cleanup(recovery) == {}
        assert cleanup_state.calls == 2
        assert session.generation is None
        assert runner.last_start_recovery_handle is None
        if supervision:
            record = GuardianJournal(tmp_path).list_jobs()[0]
            assert record.state is SupervisionState.COLLECTED


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("stage", ("anchor-construction", "pending-publication"))
def test_batch_retries_completed_precallback_handoff(
    monkeypatch,
    tmp_path,
    kind,
    stage,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    original = interrupt_for(kind)
    secondary = SystemExit("secondary handoff interrupt") if kind == "keyboard" else KeyboardInterrupt(
        "secondary handoff interrupt"
    )
    session = ReservationSession()
    adapter = CommandAdapter()
    cleanup_calls = 0

    def prepare(*args):
        raise original

    def cleanup(*args):
        nonlocal cleanup_calls
        cleanup_calls += 1

    monkeypatch.setattr(adapter, "prepare_remote_assets", prepare)
    monkeypatch.setattr(adapter, "cleanup_start_failure_artifacts", cleanup)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=lambda *args, **kwargs: session,
        max_retained_batches=0,
    )
    requests = (
        ExecutionRequest("capture", session.connected_route.route, adapter, CommandSpec(argv=("true",))),
        ExecutionRequest(
            "later",
            session.connected_route.route,
            CommandAdapter(),
            CommandSpec(argv=("true",)),
        ),
    )
    retirement_blocked = True
    real_transition_if_current = GuardianJournal.transition_if_current

    def block_later_retirement(self, batch_id, label, **kwargs):
        if (
            label == "later"
            and kwargs.get("state") is SupervisionState.COLLECTED
            and retirement_blocked
        ):
            raise RuntimeError("later retirement unavailable")
        return real_transition_if_current(self, batch_id, label, **kwargs)

    monkeypatch.setattr(GuardianJournal, "transition_if_current", block_later_retirement)
    fired = False
    previous_trace = sys.gettrace()
    if stage == "pending-publication":
        real_remember = runner._remember_pending_start_retirement

        def interrupt_remember(*args, **kwargs):
            nonlocal fired
            if not fired:
                fired = True
                raise secondary
            return real_remember(*args, **kwargs)

        monkeypatch.setattr(runner, "_remember_pending_start_retirement", interrupt_remember)
    else:
        source, first_line = inspect.getsourcelines(BatchRunner._start)
        target_index = next(
            index for index, line in enumerate(source) if line.strip() == "anchor = ExecutionHandle("
        )
        target_line = first_line + target_index

        def trace(frame, event, arg):
            del arg
            nonlocal fired
            if (
                event == "line"
                and frame.f_code.co_name == "handoff_interrupted_start"
                and frame.f_lineno == target_line
                and not fired
            ):
                fired = True
                raise secondary
            return trace

        sys.settrace(trace)
    try:
        with pytest.raises(type(original)) as raised:
            runner.start(
                requests,
                preflight=False,
                supervision=SupervisionPolicy(
                    enabled=True,
                    state_dir=tmp_path,
                    auto_start_guardian=False,
                    mode="required",
                ),
            )
    finally:
        sys.settrace(previous_trace)

    assert fired
    assert raised.value is original
    raised.value.__traceback__ = None
    del raised
    assert cleanup_calls == 1
    assert session.generation is None
    recovery = runner.last_start_recovery_handle
    assert recovery is not None
    assert [entry.label for entry in recovery.entries] == ["capture"]
    assert runner._snapshot_interrupted_starts(recovery.batch_id) == {}
    assert recovery.batch_id not in runner._request_registry
    records = {record.label: record for record in GuardianJournal(tmp_path).list_jobs()}
    assert records["capture"].state is SupervisionState.COLLECTED
    assert records["capture"].snapshot is None
    assert records["later"].state is SupervisionState.PENDING_START
    before_connects = len(FakeConnector.calls)
    before_commands = tuple(session.exec_calls)
    retirement_blocked = False

    assert runner.cleanup(recovery) == {}

    assert len(FakeConnector.calls) == before_connects
    assert tuple(session.exec_calls) == before_commands
    assert cleanup_calls == 1
    assert runner.last_start_recovery_handle is None
    assert runner._pending_start_retirement_registry == {}
    assert recovery.batch_id not in runner._start_recovery_batch_ids
    assert recovery.batch_id not in runner._supervision_registry
    assert all(
        record.state is SupervisionState.COLLECTED
        for record in GuardianJournal(tmp_path).list_jobs()
    )


def test_batch_does_not_retry_recovery_publication_without_precallback_proof(
    monkeypatch,
) -> None:
    reset_fakes()
    original = KeyboardInterrupt("custom runner interrupt")
    secondary = SystemExit("recovery publication interrupt")
    session = ReservationSession()

    class NoProofRunner(JobRunner):
        def start_tool(self, *args, **kwargs):
            del args, kwargs
            raise original

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=lambda *args, **kwargs: session,
        job_runner_cls=NoProofRunner,
    )
    retain_calls = 0

    def interrupt_retain(*args, **kwargs):
        del args, kwargs
        nonlocal retain_calls
        retain_calls += 1
        raise secondary

    monkeypatch.setattr(runner, "_retain_start_recovery", interrupt_retain)
    request = ExecutionRequest(
        "capture",
        session.connected_route.route,
        CommandAdapter(),
        CommandSpec(argv=("true",)),
    )

    with pytest.raises(SystemExit) as raised:
        runner.start((request,), preflight=False)

    assert raised.value is secondary
    assert retain_calls == 1
    assert runner.last_start_recovery_handle is None
    assert runner._interrupted_start_registry == {}


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("supervision", (False, True))
def test_completed_cleanup_evidence_excludes_stale_batch_interrupt_context(
    monkeypatch,
    tmp_path,
    kind,
    supervision,
) -> None:
    reset_fakes()
    if supervision:
        monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
        mark_guardian_running(monkeypatch)
    original = interrupt_for(kind)
    session = ReservationSession()
    adapter = CommandAdapter()
    spec = CommandSpec(argv=("true",))
    spec_ref = weakref.ref(spec)
    monkeypatch.setattr(
        adapter,
        "prepare_remote_assets",
        lambda *args: (_ for _ in ()).throw(original),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=lambda *args, **kwargs: session,
        job_runner_cls=PostCompletionPublicationInterruptRunner,
        max_retained_batches=0,
    )
    request = ExecutionRequest(
        label="capture",
        route=session.connected_route.route,
        adapter=adapter,
        spec=spec,
    )
    policy = (
        SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            auto_start_guardian=False,
            mode="required",
        )
        if supervision
        else None
    )

    with pytest.raises(type(original)) as raised:
        runner.start((request,), preflight=False, supervision=policy)

    assert raised.value is original
    assert session.generation is None
    assert len(session.deletions) == 1
    assert not any("runner.sh start" in command for command in session.exec_calls)
    assert runner.last_start_recovery_handle is None
    assert runner._interrupted_start_registry == {}
    assert runner._never_dispatched_entry_registry == {}
    assert runner._pending_start_retirement_registry == {}
    assert runner._request_registry == {}
    assert runner._artifact_registry == {}
    assert runner._identity_registry == {}
    assert runner._artifact_cleanup_registry == {}
    assert runner._start_recovery_batch_ids == set()
    assert runner._supervision_registry == {}
    if supervision:
        records = GuardianJournal(tmp_path).list_jobs()
        assert len(records) == 1
        assert records[0].state is SupervisionState.COLLECTED

    raised.value.__traceback__ = None
    del raised
    del request
    del spec
    gc.collect()
    assert spec_ref() is None


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("cleanup_kind", ("ordinary", "keyboard", "exit"))
def test_incomplete_artifact_rollback_preserves_original_interrupt_and_retry_context(
    monkeypatch, kind, cleanup_kind,
) -> None:
    interrupt = interrupt_for(kind)
    cleanup_error = RuntimeError("secret cleanup detail") if cleanup_kind == "ordinary" else interrupt_for(cleanup_kind)
    session = ReservationSession()
    runner = JobRunner(session)
    adapter = CommandAdapter()
    cleanups = []
    fail_cleanup = True

    def prepare(*args):
        raise interrupt

    def cleanup(cleanup_session, spec, handle, manifest):
        cleanups.append((spec, handle, manifest))
        if fail_cleanup:
            raise cleanup_error

    spec = CommandSpec(argv=("true",), sudo=True, sudo_password="not-for-logs")
    monkeypatch.setattr(adapter, "prepare_remote_assets", prepare)
    monkeypatch.setattr(adapter, "cleanup_start_failure_artifacts", cleanup)
    with pytest.raises(type(interrupt)) as raised:
        runner.start_tool(adapter, spec, job_id="retry")

    assert raised.value is interrupt
    assert "secret cleanup detail" not in str(raised.value)
    handle = runner.last_start_recovery_handle
    assert handle is not None
    assert session.deletions == []
    assert session.generation is not None
    assert runner._interrupted_start_context(handle).spec is spec
    with pytest.raises(JobStateError, match="artifacts require cleanup"):
        runner.cleanup(handle, cleanup_artifacts=False)

    replacement_session = ReservationSession()
    replacement_session.generation = session.generation
    runner.session = replacement_session
    fail_cleanup = False
    runner.cleanup(handle)

    assert len(cleanups) == 2
    assert cleanups[1] == (spec, handle, handle.artifact_manifest)
    assert replacement_session.deletions == [handle.remote_workdir]
    assert runner.last_start_recovery_handle is None
    assert runner._interrupted_start_cleanup == {}


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("lost_reply", (False, True))
def test_workdir_cleanup_retry_does_not_repeat_completed_artifact_cleanup(monkeypatch, kind, lost_reply) -> None:
    interrupt = interrupt_for(kind)
    session = ReservationSession()
    session.delete_error = SystemExit("cleanup interrupted")
    session.lose_delete_reply = lost_reply
    runner = JobRunner(session)
    adapter = CommandAdapter()
    cleaned = []
    monkeypatch.setattr(adapter, "prepare_remote_assets", lambda *args: (_ for _ in ()).throw(interrupt))
    monkeypatch.setattr(adapter, "cleanup_start_failure_artifacts", lambda *args: cleaned.append(args[2]))

    with pytest.raises(type(interrupt)) as raised:
        runner.start_tool(adapter, CommandSpec(argv=("true",)), job_id="cleanup-retry")
    assert raised.value is interrupt
    handle = runner.last_start_recovery_handle
    assert handle is not None
    session.delete_error = None
    runner.cleanup(handle)
    assert cleaned == [handle]
    assert session.deletions == [handle.remote_workdir]
    assert runner.last_start_recovery_handle is None


def interrupted_runner(monkeypatch):
    session = ReservationSession()
    session.delete_error = RuntimeError("remove failed")
    runner = JobRunner(session)
    adapter = CommandAdapter()
    monkeypatch.setattr(
        adapter, "prepare_remote_assets", lambda *args: (_ for _ in ()).throw(KeyboardInterrupt()),
    )
    with pytest.raises(KeyboardInterrupt):
        runner.start_tool(adapter, CommandSpec(argv=("true",)), job_id="fenced-retry")
    handle = runner.last_start_recovery_handle
    assert handle is not None
    session.delete_error = None
    return runner, session, handle


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("stage", ("before-public-clear", "after-public-clear"))
def test_automatic_cleanup_revocation_interrupt_preserves_original_and_recovery(
    monkeypatch,
    kind,
    stage,
) -> None:
    original = interrupt_for(kind)
    secondary = SystemExit("secondary cleanup revocation interrupt")
    session = ReservationSession()
    runner = JobRunner(session)
    adapter = CommandAdapter()
    monkeypatch.setattr(
        adapter,
        "prepare_remote_assets",
        lambda *args: (_ for _ in ()).throw(original),
    )
    previous_trace = sys.gettrace()
    if stage == "before-public-clear":
        sys.settrace(
            one_shot_line_trace(
                JobRunner._revoke_interrupted_start_cleanup_once,
                "self._forget_trusted_job(handle)",
                secondary,
            )
        )
    else:
        real_forget = runner._forget_trusted_job
        interrupted = False

        def forget_then_interrupt(handle):
            nonlocal interrupted
            real_forget(handle)
            if not interrupted:
                interrupted = True
                raise secondary

        monkeypatch.setattr(runner, "_forget_trusted_job", forget_then_interrupt)
    try:
        with pytest.raises(type(original)) as raised:
            runner.start_tool(adapter, CommandSpec(argv=("true",)), job_id="revoke-interrupted")
    finally:
        sys.settrace(previous_trace)

    assert raised.value is original
    handle = runner.last_start_recovery_handle
    assert handle is not None
    context = runner._interrupted_start_context(handle)
    assert context is not None
    assert context.artifacts_pending is False
    assert runner._last_start_completed_cleanup is not None
    assert session.deletions == [handle.remote_workdir]

    runner.cleanup(handle)

    assert session.deletions == [handle.remote_workdir]
    assert runner.last_start_recovery_handle is None
    assert runner._interrupted_start_cleanup == {}


@pytest.mark.parametrize("latest", ("interrupted", "newer"))
@pytest.mark.parametrize("stage", ("before-public-clear", "after-public-clear"))
def test_explicit_cleanup_revocation_interrupt_restores_exact_context_and_latest_handle(
    monkeypatch,
    latest,
    stage,
) -> None:
    runner, session, handle = interrupted_runner(monkeypatch)
    context = runner._interrupted_start_context(handle)
    assert context is not None
    latest_handle = handle if latest == "interrupted" else replace(handle, job_id="newer")
    runner.last_start_recovery_handle = latest_handle
    secondary = SystemExit("secondary cleanup revocation interrupt")
    previous_trace = sys.gettrace()
    if stage == "before-public-clear":
        sys.settrace(
            one_shot_line_trace(
                JobRunner._revoke_interrupted_start_cleanup_once,
                "self._forget_trusted_job(handle)",
                secondary,
            )
        )
    else:
        real_forget = runner._forget_trusted_job
        interrupted = False

        def forget_then_interrupt(cleanup_handle):
            nonlocal interrupted
            real_forget(cleanup_handle)
            if not interrupted:
                interrupted = True
                raise secondary

        monkeypatch.setattr(runner, "_forget_trusted_job", forget_then_interrupt)
    try:
        with pytest.raises(SystemExit) as raised:
            runner.cleanup(handle)
    finally:
        sys.settrace(previous_trace)

    assert raised.value is secondary
    assert session.deletions == [handle.remote_workdir]
    assert runner.last_start_recovery_handle is latest_handle
    assert runner._interrupted_start_context(handle) is context

    runner.cleanup(handle)

    assert session.deletions == [handle.remote_workdir]
    assert runner.last_start_recovery_handle is (None if latest == "interrupted" else latest_handle)
    assert runner._interrupted_start_cleanup == {}


@pytest.mark.parametrize("change", ("path", "manifest", "route"))
def test_interrupted_start_proof_rejects_changed_handle(monkeypatch, change) -> None:
    runner, session, handle = interrupted_runner(monkeypatch)
    if change == "path":
        forged = replace(handle, payload_path=handle.remote_workdir + "/other")
    elif change == "manifest":
        forged = replace(handle, tool="other")
    else:
        forged = replace(handle, route=replace(handle.route, hops=(replace(handle.route.target, host="other"),)))
    before = len(session.exec_calls)
    with pytest.raises(ResumeContextError, match="unchanged original handle"):
        runner.cleanup(forged)
    assert len(session.exec_calls) == before
    assert runner.last_start_recovery_handle is handle


def test_serialized_handle_on_fresh_runner_has_no_predispatch_cleanup_authority(monkeypatch) -> None:
    _, session, handle = interrupted_runner(monkeypatch)
    restored = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    session.responses = [CommandResult("identity", 5, "", "no dispatched identity")]
    with pytest.raises(JobIdentityError):
        JobRunner(session).cleanup(restored)
    assert session.deletions == session.removed == []


def test_retry_fences_successor_generation_after_lost_delete_reply(monkeypatch) -> None:
    runner, session, handle = interrupted_runner(monkeypatch)
    session.generation = "successor-generation"
    with pytest.raises(JobIdentityError, match="reservation"):
        runner.cleanup(handle)
    assert session.generation == "successor-generation"
    assert session.deletions == []


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("ack_lost", (False, True))
def test_interrupted_reservation_cleans_only_a_confirmed_generation(monkeypatch, kind, ack_lost) -> None:
    interrupt = interrupt_for(kind)
    session = ReservationSession()
    runner = JobRunner(session)
    original_exec = session.exec

    def exec_command(command, **kwargs):
        if command.startswith("umask 077; mkdir -- "):
            if ack_lost:
                original_exec(command, **kwargs)
            raise interrupt
        return original_exec(command, **kwargs)

    monkeypatch.setattr(session, "exec", exec_command)
    with pytest.raises(type(interrupt)) as raised:
        runner.start_command(CommandSpec(argv=("true",)))
    assert raised.value is interrupt
    if ack_lost:
        assert len(session.deletions) == 1
        assert runner.last_start_recovery_handle is None
    else:
        assert session.deletions == []
        handle = runner.last_start_recovery_handle
        assert handle is not None
        with pytest.raises(JobIdentityError, match="reservation"):
            runner.cleanup(handle)
        assert runner.last_start_recovery_handle is handle
        session.generation = runner_module.job_token_digest(handle.job_token)
        runner.cleanup(handle)
        assert session.deletions == [handle.remote_workdir]
        assert runner.last_start_recovery_handle is None


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
def test_interrupt_in_planned_callback_does_not_assume_cleanup_ownership(kind) -> None:
    interrupt = interrupt_for(kind)
    session = ReservationSession()
    runner = JobRunner(session)
    published = []

    def callback(handle):
        published.append(handle)
        raise interrupt

    with pytest.raises(type(interrupt)) as raised:
        runner.start_tool(CommandAdapter(), CommandSpec(argv=("true",)), on_planned_handle=callback)
    assert raised.value is interrupt
    assert len(published) == 1
    assert session.deletions == []
    assert runner._interrupted_start_cleanup == {}


@pytest.mark.parametrize("operation_timeout", (None, 300.0, 2.0))
def test_cleanup_remote_calls_share_finite_budget(monkeypatch, operation_timeout) -> None:
    session = ReservationSession()
    runner = JobRunner(session, operation_timeout=operation_timeout)
    adapter = CommandAdapter()
    monkeypatch.setattr(adapter, "prepare_remote_assets", lambda *args: (_ for _ in ()).throw(KeyboardInterrupt()))
    monkeypatch.setattr(
        adapter, "cleanup_start_failure_artifacts", lambda session, *args: session.exec("cleanup-owned-assets"),
    )
    with pytest.raises(KeyboardInterrupt):
        runner.start_tool(adapter, CommandSpec(argv=("true",)))
    calls = [
        kwargs["timeout"]
        for command, kwargs in zip(session.exec_calls, session.exec_call_kwargs, strict=True)
        if "missing reservation marker" in command or "cleanup-owned-assets" in command
    ]
    assert len(calls) == 3
    assert 0 < calls[2] <= calls[1] <= calls[0] <= (2.0 if operation_timeout == 2.0 else 30.0)


def test_cleanup_budget_exhaustion_preserves_workdir_for_retry(monkeypatch) -> None:
    session = ReservationSession()
    runner = JobRunner(session)
    adapter = CommandAdapter()
    clock = [0.0]
    monkeypatch.setattr(runner_module, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(adapter, "prepare_remote_assets", lambda *args: (_ for _ in ()).throw(KeyboardInterrupt()))
    monkeypatch.setattr(adapter, "cleanup_start_failure_artifacts", lambda *args: clock.__setitem__(0, 31.0))
    with pytest.raises(KeyboardInterrupt):
        runner.start_tool(adapter, CommandSpec(argv=("true",)))
    handle = runner.last_start_recovery_handle
    assert handle is not None
    assert session.deletions == []
    runner.cleanup(handle)
    assert session.deletions == [handle.remote_workdir]


def test_cleanup_exec_argv_and_remove_tree_are_reservation_fenced(monkeypatch) -> None:
    session = ReservationSession()
    runner = JobRunner(session)
    adapter = CommandAdapter()
    cleanup_result = []

    def cleanup(cleanup_session, *args):
        del args
        cleanup_result.append(cleanup_session.exec_argv(["printf", "%s", "owned"]).stdout)
        cleanup_session.remove_tree("/tmp/wirestride-managed-capture")

    monkeypatch.setattr(adapter, "prepare_remote_assets", lambda *args: (_ for _ in ()).throw(KeyboardInterrupt()))
    monkeypatch.setattr(adapter, "cleanup_start_failure_artifacts", cleanup)

    with pytest.raises(KeyboardInterrupt):
        runner.start_tool(adapter, CommandSpec(argv=("true",)), job_id="fenced-methods", preflight=False)

    fenced_commands = [
        command for command in session.exec_calls if "cleanup_command=${4:?missing cleanup command}" in command
    ]
    assert cleanup_result == [""]
    assert any("printf" in command and "owned" in command for command in fenced_commands)
    assert any("/tmp/wirestride-managed-capture" in command for command in fenced_commands)
    assert session.deletions == ["/tmp/wirestride/fenced-methods"]


@pytest.mark.parametrize(
    ("condition", "message"),
    (("flock_busy", "already in progress"), ("flock_unavailable", "requires remote flock")),
)
def test_cleanup_flock_failure_preserves_live_recovery(monkeypatch, condition, message) -> None:
    session = ReservationSession()
    setattr(session, condition, True)
    runner = JobRunner(session)
    adapter = CommandAdapter()
    monkeypatch.setattr(adapter, "prepare_remote_assets", lambda *args: (_ for _ in ()).throw(KeyboardInterrupt()))

    with pytest.raises(KeyboardInterrupt):
        runner.start_tool(adapter, CommandSpec(argv=("true",)), job_id="flock-failure", preflight=False)

    handle = runner.last_start_recovery_handle
    assert handle is not None
    with pytest.raises(JobStateError, match=message):
        runner.cleanup(handle)
    assert runner.last_start_recovery_handle == handle
    assert session.deletions == []

    setattr(session, condition, False)
    runner.cleanup(handle)
    assert runner.last_start_recovery_handle is None
    assert session.deletions == [handle.remote_workdir]


def test_plain_start_does_not_require_remote_flock() -> None:
    session = ReservationSession()
    session.flock_unavailable = True
    runner = JobRunner(session)

    handle = runner.start_tool(
        CommandAdapter(), CommandSpec(argv=("true",)), job_id="plain-start", preflight=False,
    )

    assert handle.job_id == "plain-start"
    assert all("command -v flock" not in command for command in session.exec_calls)


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("capture", ("tcpdump", "dumpcap"))
def test_capture_interrupt_cleans_managed_artifacts_with_live_credentials(monkeypatch, kind, capture) -> None:
    interrupt = interrupt_for(kind)
    session = ReservationSession()
    runner = JobRunner(session)
    if capture == "tcpdump":
        adapter = TcpdumpAdapter()
        spec = TcpdumpSpec(interface="eth0", rotation_file_duration_seconds=60, sudo=True, sudo_password="s3cret")
    else:
        adapter = DumpcapAdapter()
        spec = DumpcapSpec(interfaces=("eth0",), rotation_file_count=2, rotation_file_size_mb=1,
                           sudo=True, sudo_password="s3cret")
    original_prepare = adapter.prepare_remote_assets

    def prepare(*args):
        original_prepare(*args)
        raise interrupt

    monkeypatch.setattr(adapter, "prepare_remote_assets", prepare)
    with pytest.raises(type(interrupt)) as raised:
        runner.start_tool(adapter, spec, job_id="capture-interrupt", preflight=False)
    assert raised.value is interrupt
    cleanup_calls = [
        (command, kwargs)
        for command, kwargs in zip(session.exec_calls, session.exec_call_kwargs, strict=True)
        if "rm -rf -- /tmp/wirestride-captures/" in command
    ]
    assert len(cleanup_calls) == 1
    assert cleanup_calls[0][1]["stdin_data"] == "s3cret\n"
    assert "s3cret" not in cleanup_calls[0][0]
    assert session.deletions == ["/tmp/wirestride/capture-interrupt"]


def test_capture_interrupt_preserves_caller_owned_output(monkeypatch) -> None:
    session = ReservationSession()
    runner = JobRunner(session)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(interface="eth0", packet_count=1, remote_output_dir="/tmp/caller-captures", sudo=False)
    monkeypatch.setattr(adapter, "prepare_remote_assets", lambda *args: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        runner.start_tool(adapter, spec, preflight=False)
    assert len(session.deletions) == 1
    assert not any("rm -f -- /tmp/caller-captures" in command for command in session.exec_calls)


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
def test_batch_prepublication_interrupt_cleans_current_job(monkeypatch, kind) -> None:
    reset_fakes()
    interrupt = interrupt_for(kind)
    session = ReservationSession()
    adapter = CommandAdapter()
    monkeypatch.setattr(adapter, "prepare_remote_assets", lambda *args: (_ for _ in ()).throw(interrupt))
    runner = BatchRunner(connector_cls=FakeConnector, session_cls=lambda *args, **kwargs: session)
    with pytest.raises(type(interrupt)) as raised:
        runner.start([
            ExecutionRequest(label="capture", route=session.connected_route.route, adapter=adapter,
                             spec=CommandSpec(argv=("true",))),
        ])
    assert raised.value is interrupt
    assert len(session.deletions) == 1
    assert runner.last_start_recovery_handle is None
    assert not any("runner.sh start" in command for command in session.exec_calls)


def batch_with_interrupted_cleanup(
    monkeypatch,
    *,
    kind="keyboard",
    supervision=False,
    tmp_path=None,
    job_runner_cls=JobRunner,
):
    reset_fakes()
    interrupt = interrupt_for(kind)
    session = ReservationSession()
    adapter = CommandAdapter()
    state = SimpleNamespace(cleanup_failure=True, cleanups=0, retirements=[])

    def cleanup(*args):
        state.cleanups += 1
        if state.cleanup_failure:
            raise RuntimeError("artifact rollback unavailable")

    monkeypatch.setattr(adapter, "prepare_remote_assets", lambda *args: (_ for _ in ()).throw(interrupt))
    monkeypatch.setattr(adapter, "cleanup_start_failure_artifacts", cleanup)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=lambda *args, **kwargs: session,
        job_runner_cls=job_runner_cls,
        max_retained_batches=0,
    )
    policy = None
    if supervision:
        class Coordinator:
            def add_warnings(self, warnings):
                pass

            def record_pending(self, **kwargs):
                pass

            def record_started(self, **kwargs):
                pytest.fail("preparation failure must never publish a supervised job")

            def start_status(self):
                return SupervisionStartStatus(
                    requested=True, active=True, local_guardian=True, remote_watchdog=True, mode="best_effort",
                )

            def stop_heartbeat(self):
                pass

            def mark_cleanup_failed(self, *args, **kwargs):
                pass

            def verify_terminal_group_for_cleanup(self, *args, **kwargs):
                pytest.fail("unpublished job has no remote group to verify")

            def retire_labels(self, labels):
                state.retirements.extend(labels)

            def _retire_pending_start_labels(self, labels):
                state.retirements.extend(labels)
                return {}

        monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
        monkeypatch.setattr("wirestride.supervision.ensure_supervision_supported", lambda *args, **kwargs: None)
        monkeypatch.setattr(
            "wirestride.guardian.ensure_guardian_running",
            lambda *args, **kwargs: SimpleNamespace(running=True, warnings=()),
        )
        monkeypatch.setattr("wirestride.supervision.SupervisionCoordinator.create", lambda **kwargs: Coordinator())
        policy = SupervisionPolicy(enabled=True, mode="best_effort", state_dir=tmp_path)
    request = ExecutionRequest(
        label="capture", route=session.connected_route.route, adapter=adapter, spec=CommandSpec(argv=("true",)),
    )
    with pytest.raises(type(interrupt)) as raised:
        runner.start([request], preflight=False, supervision=policy)
    assert raised.value is interrupt
    handle = runner.last_start_recovery_handle
    assert handle is not None
    assert [entry.label for entry in handle.entries] == ["capture"]
    assert session.deletions == []
    assert state.retirements == []
    return runner, session, handle, state


@pytest.mark.parametrize(
    "stage, fragment",
    (
        ("private-context", "never_dispatched ="),
        ("public-handle", "request_map ="),
        ("final-release", "not self._request_registry.get(batch_id)"),
    ),
)
def test_batch_cleanup_revocation_interrupt_rolls_local_state_forward(
    monkeypatch,
    stage,
    fragment,
) -> None:
    del stage
    runner, session, handle, state = batch_with_interrupted_cleanup(monkeypatch)
    state.cleanup_failure = False
    secondary = SystemExit("secondary batch revocation interrupt")
    previous_trace = sys.gettrace()
    sys.settrace(
        one_shot_line_trace(
            BatchRunner._forget_batch_labels_once,
            fragment,
            secondary,
        )
    )
    try:
        with pytest.raises(SystemExit) as raised:
            runner.cleanup(handle)
    finally:
        sys.settrace(previous_trace)

    assert raised.value is secondary
    assert session.deletions == [handle.entries[0].job_handle.remote_workdir]
    assert runner.last_start_recovery_handle is None
    assert handle.batch_id not in runner._interrupted_start_registry
    assert handle.batch_id not in runner._request_registry
    assert handle.batch_id not in runner._artifact_registry
    assert handle.batch_id not in runner._identity_registry
    assert handle.batch_id not in runner._artifact_cleanup_registry
    assert handle.batch_id not in runner._harvest_state_registry
    assert handle.batch_id not in runner._start_recovery_batch_ids


def test_batch_cleanup_revocation_interrupt_stops_released_coordinator(monkeypatch) -> None:
    runner, _, handle, _ = batch_with_interrupted_cleanup(monkeypatch)
    batch_id = handle.batch_id
    heartbeat_stops = []
    runner._supervision_registry[batch_id] = SimpleNamespace(
        stop_heartbeat=lambda: heartbeat_stops.append(None)
    )
    secondary = SystemExit("secondary batch revocation interrupt")
    previous_trace = sys.gettrace()
    sys.settrace(
        one_shot_line_trace(
            BatchRunner._forget_batch_labels_once,
            "if supervisor is not None and stop_heartbeat",
            secondary,
        )
    )
    try:
        with pytest.raises(SystemExit) as raised:
            runner._forget_batch_labels(batch_id, (handle.entries[0].label,))
    finally:
        sys.settrace(previous_trace)

    assert raised.value is secondary
    assert runner.last_start_recovery_handle is None
    assert batch_id not in runner._interrupted_start_registry
    assert batch_id not in runner._request_registry
    assert batch_id not in runner._supervision_registry
    assert batch_id not in runner._start_recovery_batch_ids
    assert heartbeat_stops == [None]


def test_batch_cleanup_revocation_interrupt_does_not_republish_mixed_started_entry(monkeypatch) -> None:
    runner, _, handle, _ = batch_with_interrupted_cleanup(monkeypatch)
    batch_id = handle.batch_id
    interrupted = handle.entries[0]
    started = replace(
        interrupted,
        label="started",
        job_handle=replace(interrupted.job_handle, job_id="started"),
    )
    runner.last_start_recovery_handle = BatchHandle(
        entries=(started, interrupted),
        batch_id=batch_id,
    )
    with runner._request_registry_lock:
        runner._request_registry[batch_id][started.label] = runner._request_registry[batch_id][
            interrupted.label
        ]
        runner._artifact_registry[batch_id][started.label] = ()
        runner._identity_registry[batch_id][started.label] = (
            started.job_handle.job_id,
            started.job_handle.job_token,
        )
        runner._artifact_cleanup_registry[batch_id].add(started.label)
    secondary = KeyboardInterrupt("secondary batch revocation interrupt")
    previous_trace = sys.gettrace()
    sys.settrace(
        one_shot_line_trace(
            BatchRunner._forget_batch_labels_once,
            "never_dispatched =",
            secondary,
        )
    )
    try:
        with pytest.raises(KeyboardInterrupt) as raised:
            runner._forget_batch_labels(batch_id, (interrupted.label, started.label))
    finally:
        sys.settrace(previous_trace)

    assert raised.value is secondary
    assert runner.last_start_recovery_handle is None
    assert batch_id not in runner._interrupted_start_registry
    assert batch_id not in runner._request_registry
    assert batch_id not in runner._artifact_registry
    assert batch_id not in runner._identity_registry
    assert batch_id not in runner._artifact_cleanup_registry
    assert batch_id not in runner._start_recovery_batch_ids


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("labels", (("capture",), ("capture", "later")))
@pytest.mark.parametrize("finish", ("cleanup", "forget"))
@pytest.mark.parametrize("retirement_failure", ("ordinary", "control"))
@pytest.mark.parametrize("start_failure", ("prepare", "callback-entry", "callback-published"))
def test_completed_interrupt_cleanup_retains_local_journal_retry(
    monkeypatch,
    tmp_path,
    kind,
    labels,
    finish,
    retirement_failure,
    start_failure,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    interrupt = interrupt_for(kind)
    session = ReservationSession()
    adapter = CommandAdapter()
    if start_failure == "prepare":
        monkeypatch.setattr(
            adapter,
            "prepare_remote_assets",
            lambda *args: (_ for _ in ()).throw(interrupt),
        )
    failed = False
    real_transition_if_current = GuardianJournal.transition_if_current

    def fail_once(self, batch_id, label, **kwargs):
        nonlocal failed
        if (
            label == labels[-1]
            and kwargs.get("state") is SupervisionState.COLLECTED
            and not failed
        ):
            failed = True
            if retirement_failure == "control":
                raise SystemExit("journal retirement interrupted")
            raise RuntimeError("journal retirement unavailable")
        return real_transition_if_current(self, batch_id, label, **kwargs)

    monkeypatch.setattr(GuardianJournal, "transition_if_current", fail_once)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=lambda *args, **kwargs: session,
        max_retained_batches=0,
    )
    requests = tuple(
        ExecutionRequest(
            label=label,
            route=session.connected_route.route,
            adapter=adapter if label == "capture" else CommandAdapter(),
            spec=CommandSpec(argv=("true",)),
        )
        for label in labels
    )
    spec_ref = weakref.ref(requests[0].spec)

    previous_trace = sys.gettrace()

    def trace(frame, event, arg):
        if frame.f_code.co_name == "on_planned_handle":
            if start_failure == "callback-entry" and event == "call":
                raise interrupt
            if (
                start_failure == "callback-published" and event == "line"
                and frame.f_locals["planned_entry_holder_for_hook"][0] is not None
            ):
                raise interrupt
        return trace

    try:
        if start_failure != "prepare":
            sys.settrace(trace)
        with pytest.raises(type(interrupt)) as raised:
            runner.start(
                requests,
                preflight=False,
                supervision=SupervisionPolicy(
                    enabled=True,
                    state_dir=tmp_path,
                    auto_start_guardian=False,
                    mode="required",
                ),
            )
    finally:
        sys.settrace(previous_trace)

    assert raised.value is interrupt
    raised.value.__traceback__ = None
    del raised
    del requests
    # Python 3.10 tracing caches frame locals, including the deleted pytest
    # ExceptionInfo and request tuple. Refresh that test-owned snapshot first.
    locals()
    gc.collect()
    assert spec_ref() is None
    recovery = runner.last_start_recovery_handle
    assert recovery is not None
    assert [entry.label for entry in recovery.entries] == ["capture"]
    assert runner._snapshot_interrupted_starts(recovery.batch_id) == {}
    assert recovery.batch_id not in runner._request_registry
    before_connects = len(FakeConnector.calls)
    before_remote_calls = tuple(session.exec_calls)
    before_deletions = tuple(session.deletions)
    records = {record.label: record for record in GuardianJournal(tmp_path).list_jobs()}
    assert records[labels[-1]].state is SupervisionState.PENDING_START
    if len(labels) > 1:
        assert records["capture"].state is SupervisionState.COLLECTED

    with pytest.raises(RouteValidationError, match="entry_order"):
        runner.cleanup(recovery, entry_order="invalid")
    assert (
        GuardianJournal(tmp_path).get_job(recovery.batch_id, labels[-1]).state
        is SupervisionState.PENDING_START
    )
    runner._prune_retained_batch_contexts()
    assert runner.last_start_recovery_handle == recovery
    if finish == "forget":
        assert runner.forget(recovery.batch_id)
        assert runner.last_start_recovery_handle is None
        assert recovery.batch_id not in runner._pending_start_retirement_registry
        assert recovery.batch_id not in runner._supervision_registry
        return
    assert runner.cleanup(recovery) == {}

    assert len(FakeConnector.calls) == before_connects
    assert tuple(session.exec_calls) == before_remote_calls
    assert tuple(session.deletions) == before_deletions
    assert runner.last_start_recovery_handle is None
    assert all(
        record.state is SupervisionState.COLLECTED
        for record in GuardianJournal(tmp_path).list_jobs()
    )


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize(
    "journal_failure",
    ("ordinary", "keyboard", "exit", "after_keyboard", "after_exit"),
)
def test_explicit_interrupt_cleanup_becomes_local_only_after_journal_failure(
    monkeypatch,
    tmp_path,
    kind,
    journal_failure,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    interrupt = interrupt_for(kind)
    session = ReservationSession()
    adapter = CommandAdapter()
    cleanup_state = SimpleNamespace(failing=True, calls=0)

    def cleanup(*args):
        cleanup_state.calls += 1
        if cleanup_state.failing:
            raise RuntimeError("artifact rollback unavailable")

    monkeypatch.setattr(
        adapter,
        "prepare_remote_assets",
        lambda *args: (_ for _ in ()).throw(interrupt),
    )
    monkeypatch.setattr(adapter, "cleanup_start_failure_artifacts", cleanup)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=lambda *args, **kwargs: session,
        max_retained_batches=0,
    )
    request = ExecutionRequest(
        label="capture",
        route=session.connected_route.route,
        adapter=adapter,
        spec=CommandSpec(argv=("true",)),
    )
    spec_ref = weakref.ref(request.spec)

    with pytest.raises(type(interrupt)) as raised:
        runner.start(
            (request,),
            preflight=False,
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
                mode="required",
            ),
        )

    assert raised.value is interrupt
    raised.value.__traceback__ = None
    del raised
    original_recovery = runner.last_start_recovery_handle
    assert original_recovery is not None
    del request
    gc.collect()
    assert spec_ref() is not None
    cleanup_state.failing = False
    failed = False
    real_transition_if_current = GuardianJournal.transition_if_current
    journal_interrupt = (
        KeyboardInterrupt("journal retirement interrupted")
        if "keyboard" in journal_failure
        else SystemExit("journal retirement interrupted")
    )

    def fail_once(self, batch_id, label, **kwargs):
        nonlocal failed
        if kwargs.get("state") is SupervisionState.COLLECTED and not failed:
            failed = True
            if journal_failure.startswith("after_"):
                real_transition_if_current(self, batch_id, label, **kwargs)
            if journal_failure != "ordinary":
                raise journal_interrupt
            raise RuntimeError("journal retirement unavailable")
        return real_transition_if_current(self, batch_id, label, **kwargs)

    monkeypatch.setattr(GuardianJournal, "transition_if_current", fail_once)

    if journal_failure == "ordinary":
        assert "journal retirement unavailable" in runner.cleanup(original_recovery)["capture"]
    else:
        with pytest.raises(type(journal_interrupt)) as retirement_raised:
            runner.cleanup(original_recovery)
        assert retirement_raised.value is journal_interrupt
        journal_interrupt.__traceback__ = None
        del retirement_raised

    assert cleanup_state.calls == 2
    assert session.deletions == [
        original_recovery.entries[0].job_handle.remote_workdir
    ]
    assert runner._snapshot_interrupted_starts(original_recovery.batch_id) == {}
    assert original_recovery.batch_id not in runner._request_registry
    assert runner.last_start_recovery_handle is not None
    assert [entry.label for entry in runner.last_start_recovery_handle.entries] == ["capture"]
    gc.collect()
    assert spec_ref() is None
    assert (
        GuardianJournal(tmp_path).get_job(original_recovery.batch_id, "capture").state
        is (
            SupervisionState.COLLECTED
            if journal_failure.startswith("after_")
            else SupervisionState.PENDING_START
        )
    )
    before_connects = len(FakeConnector.calls)
    before_remote_calls = tuple(session.exec_calls)
    runner._prune_retained_batch_contexts()

    assert runner.cleanup(original_recovery) == {}

    assert len(FakeConnector.calls) == before_connects
    assert tuple(session.exec_calls) == before_remote_calls
    assert cleanup_state.calls == 2
    assert runner.last_start_recovery_handle is None
    assert runner._pending_start_retirement_registry == {}
    assert original_recovery.batch_id not in runner._supervision_registry
    assert (
        GuardianJournal(tmp_path).get_job(original_recovery.batch_id, "capture").state
        is SupervisionState.COLLECTED
    )


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("handoff_kind", ("keyboard", "exit"))
def test_pending_retirement_retry_releases_context_after_forget_interrupt(
    monkeypatch,
    tmp_path,
    kind,
    handoff_kind,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    original = interrupt_for(kind)
    handoff_interrupt = interrupt_for(handoff_kind)
    session = ReservationSession()
    adapter = CommandAdapter()
    cleanup_state = SimpleNamespace(failing=True, calls=0)

    def cleanup(*args):
        cleanup_state.calls += 1
        if cleanup_state.failing:
            raise RuntimeError("artifact rollback unavailable")

    monkeypatch.setattr(
        adapter,
        "prepare_remote_assets",
        lambda *args: (_ for _ in ()).throw(original),
    )
    monkeypatch.setattr(adapter, "cleanup_start_failure_artifacts", cleanup)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=lambda *args, **kwargs: session,
        max_retained_batches=0,
    )
    request = ExecutionRequest(
        label="capture",
        route=session.connected_route.route,
        adapter=adapter,
        spec=CommandSpec(argv=("true",)),
    )
    spec_ref = weakref.ref(request.spec)

    with pytest.raises(type(original)) as raised:
        runner.start(
            (request,),
            preflight=False,
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
                mode="required",
            ),
        )

    assert raised.value is original
    raised.value.__traceback__ = None
    del raised
    recovery = runner.last_start_recovery_handle
    assert recovery is not None
    batch_id = recovery.batch_id
    del request
    cleanup_state.failing = False
    real_forget = runner._forget_batch_labels

    def interrupt_forget(forget_batch_id, labels):
        assert forget_batch_id == batch_id
        assert labels == ("capture",)
        assert runner._snapshot_pending_start_retirement(batch_id) is not None
        raise handoff_interrupt

    monkeypatch.setattr(runner, "_forget_batch_labels", interrupt_forget)
    with pytest.raises(type(handoff_interrupt)) as handoff_raised:
        runner.cleanup(recovery)

    assert handoff_raised.value is handoff_interrupt
    handoff_raised.value.__traceback__ = None
    del handoff_raised
    assert cleanup_state.calls == 2
    assert session.deletions == [recovery.entries[0].job_handle.remote_workdir]
    assert runner._snapshot_pending_start_retirement(batch_id) is not None
    assert runner.last_start_recovery_handle is not None
    assert runner._snapshot_interrupted_starts(batch_id)
    assert batch_id in runner._request_registry
    assert batch_id in runner._start_recovery_batch_ids
    assert (
        GuardianJournal(tmp_path).get_job(batch_id, "capture").state
        is SupervisionState.PENDING_START
    )
    before_connects = len(FakeConnector.calls)
    before_remote_calls = tuple(session.exec_calls)
    with pytest.raises(type(handoff_interrupt)) as retry_raised:
        runner.cleanup(recovery)
    assert retry_raised.value is handoff_interrupt
    retry_raised.value.__traceback__ = None
    del retry_raised
    assert len(FakeConnector.calls) == before_connects
    assert tuple(session.exec_calls) == before_remote_calls
    assert runner._snapshot_pending_start_retirement(batch_id) is not None
    assert runner.last_start_recovery_handle is not None
    monkeypatch.setattr(runner, "_forget_batch_labels", real_forget)

    assert runner.cleanup(recovery) == {}

    assert len(FakeConnector.calls) == before_connects
    assert tuple(session.exec_calls) == before_remote_calls
    assert cleanup_state.calls == 2
    assert runner.last_start_recovery_handle is None
    assert runner._snapshot_interrupted_starts(batch_id) == {}
    assert batch_id not in runner._never_dispatched_entry_registry
    assert batch_id not in runner._pending_start_retirement_registry
    assert batch_id not in runner._request_registry
    assert batch_id not in runner._artifact_registry
    assert batch_id not in runner._identity_registry
    assert batch_id not in runner._artifact_cleanup_registry
    assert batch_id not in runner._harvest_state_registry
    assert batch_id not in runner._start_recovery_batch_ids
    assert batch_id not in runner._supervision_registry
    assert (
        GuardianJournal(tmp_path).get_job(batch_id, "capture").state
        is SupervisionState.COLLECTED
    )
    gc.collect()
    assert spec_ref() is None


def test_pending_start_retirement_rejects_changed_anchor_without_remote_calls(
    monkeypatch,
    tmp_path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    interrupt = KeyboardInterrupt("pre-dispatch interrupted")
    session = ReservationSession()
    adapter = CommandAdapter()
    monkeypatch.setattr(
        adapter,
        "prepare_remote_assets",
        lambda *args: (_ for _ in ()).throw(interrupt),
    )
    real_transition_if_current = GuardianJournal.transition_if_current
    block_retirement = True

    def block_once(self, batch_id, label, **kwargs):
        nonlocal block_retirement
        if kwargs.get("state") is SupervisionState.COLLECTED and block_retirement:
            block_retirement = False
            raise RuntimeError("journal retirement unavailable")
        return real_transition_if_current(self, batch_id, label, **kwargs)

    monkeypatch.setattr(GuardianJournal, "transition_if_current", block_once)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=lambda *args, **kwargs: session,
    )
    with pytest.raises(KeyboardInterrupt):
        runner.start(
            (
                ExecutionRequest(
                    "capture",
                    session.connected_route.route,
                    adapter,
                    CommandSpec(argv=("true",)),
                ),
            ),
            preflight=False,
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
                mode="required",
            ),
        )
    recovery = runner.last_start_recovery_handle
    assert recovery is not None
    changed = replace(recovery.entries[0], local_dir_name="changed")
    before_connects = len(FakeConnector.calls)
    before_remote_calls = tuple(session.exec_calls)

    failures = runner.cleanup(replace(recovery, entries=(changed,)))

    assert "unchanged original" in failures["capture"]
    assert len(FakeConnector.calls) == before_connects
    assert tuple(session.exec_calls) == before_remote_calls
    assert runner.last_start_recovery_handle == recovery

    newer_recovery = replace(recovery, batch_id="newer-incomplete-batch")
    runner.last_start_recovery_handle = newer_recovery
    assert runner.cleanup(recovery) == {}
    assert runner.last_start_recovery_handle == newer_recovery


@pytest.mark.parametrize("retry_entry", ("original", "published-redacted"))
def test_pending_start_retirement_redacts_route_credentials(
    monkeypatch,
    tmp_path,
    retry_entry,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    interrupt = KeyboardInterrupt("pre-dispatch interrupted")
    secret_route = RouteSpec.chain(
        HopSpec(
            host="jump.example",
            user="jump",
            auth=AuthSpec(password="route-password"),
        ),
        HopSpec(
            host="target.example",
            user="capture",
            auth=AuthSpec(
                key_filename=tmp_path / "id_ed25519",
                passphrase="key-passphrase",
            ),
        ),
    )
    route_ref = weakref.ref(secret_route)
    session = ReservationSession(SimpleNamespace(route=secret_route))
    adapter = CommandAdapter()
    monkeypatch.setattr(
        adapter,
        "prepare_remote_assets",
        lambda *args: (_ for _ in ()).throw(interrupt),
    )
    real_transition_if_current = GuardianJournal.transition_if_current
    retirement_blocked = True

    def block_once(self, batch_id, label, **kwargs):
        nonlocal retirement_blocked
        if kwargs.get("state") is SupervisionState.COLLECTED and retirement_blocked:
            retirement_blocked = False
            raise RuntimeError("journal retirement unavailable")
        return real_transition_if_current(self, batch_id, label, **kwargs)

    monkeypatch.setattr(GuardianJournal, "transition_if_current", block_once)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=lambda *args, **kwargs: session,
        max_retained_batches=0,
    )

    with pytest.raises(KeyboardInterrupt) as raised:
        runner.start(
            (
                ExecutionRequest(
                    "capture",
                    secret_route,
                    adapter,
                    CommandSpec(argv=("true",)),
                ),
            ),
            preflight=False,
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
                mode="required",
            ),
        )

    assert raised.value is interrupt
    raised.value.__traceback__ = None
    del raised
    recovery = runner.last_start_recovery_handle
    assert recovery is not None
    pending = runner._snapshot_pending_start_retirement(recovery.batch_id)
    assert pending is not None
    published_entry = recovery.entries[0]
    original_entry = replace(
        published_entry,
        job_handle=replace(published_entry.job_handle, route=secret_route),
    )
    for entry in (pending.anchor, published_entry):
        assert all(hop.auth.password is None for hop in entry.job_handle.route.hops)
        assert all(hop.auth.passphrase is None for hop in entry.job_handle.route.hops)
        serialized = entry.to_resume_dict(include_secrets=True)
        assert all(
            hop["auth"]["password"] is None
            and hop["auth"]["passphrase"] is None
            for hop in serialized["job_handle"]["route"]["hops"]
        )
        assert serialized["job_handle"]["job_token"] == original_entry.job_handle.job_token

    session.connected_route.route = make_route("released-route")
    FakeConnector.calls.clear()
    if retry_entry == "published-redacted":
        del original_entry
        del secret_route
        gc.collect()
        assert route_ref() is None
    before_connects = len(FakeConnector.calls)
    before_remote_calls = tuple(session.exec_calls)
    changed_token = replace(
        published_entry,
        job_handle=replace(published_entry.job_handle, job_token="changed-token"),
    )
    changed_route = replace(
        published_entry,
        job_handle=replace(
            published_entry.job_handle,
            route=replace(
                published_entry.job_handle.route,
                hops=(
                    replace(
                        published_entry.job_handle.route.hops[0],
                        host="changed.example",
                    ),
                    *published_entry.job_handle.route.hops[1:],
                ),
            ),
        ),
    )
    for changed_entry in (changed_token, changed_route):
        failures = runner.cleanup(replace(recovery, entries=(changed_entry,)))
        assert "unchanged original" in failures["capture"]
        assert runner._snapshot_pending_start_retirement(recovery.batch_id) == pending
        assert runner.last_start_recovery_handle == recovery

    retry = original_entry if retry_entry == "original" else published_entry
    assert runner.cleanup(replace(recovery, entries=(retry,))) == {}
    assert len(FakeConnector.calls) == before_connects
    assert tuple(session.exec_calls) == before_remote_calls
    assert runner.last_start_recovery_handle is None

    if retry_entry == "original":
        del original_entry
        del secret_route
        del retry
        gc.collect()
        assert route_ref() is None


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("start_failure", ("prepare", "callback"))
def test_completed_interrupt_cleanup_retires_started_current_and_later_progress(
    monkeypatch,
    tmp_path,
    kind,
    start_failure,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    monkeypatch.setattr(
        "wirestride.supervision._strict_controller_lease_clock_snapshot",
        lambda: ("test-clock", time.monotonic()),
    )
    mark_guardian_running(monkeypatch)
    monkeypatch.setattr(RemoteWatchdog, "ensure_running", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        RemoteWatchdog,
        "verify_dedicated_process_group",
        lambda *args, **kwargs: None,
    )
    interrupt = interrupt_for(kind)
    current = CommandAdapter()
    if start_failure == "prepare":
        monkeypatch.setattr(
            current,
            "prepare_remote_assets",
            lambda *args: (_ for _ in ()).throw(interrupt),
        )
    stopped: list[str] = []
    cleaned: list[str] = []

    class TrackingRunner(JobRunner):
        def stop(self, handle, **kwargs):
            del kwargs
            stopped.append(handle.job_id)

        def wait(self, handle, **kwargs):
            del kwargs
            return JobStatus(handle.job_id, JobState.EXITED, exit_code=0)

        def cleanup(self, handle, **kwargs):
            if self._interrupted_start_context(handle) is not None:
                return super().cleanup(handle, **kwargs)
            cleaned.append(handle.job_id)
            return None

    class RetirementSession(WatchdogFakeSession):
        def remove_tree(self, remote_path):
            del remote_path

    failed = False
    real_transition_if_current = GuardianJournal.transition_if_current

    def fail_later_once(self, batch_id, label, **kwargs):
        nonlocal failed
        if (
            label == "later"
            and kwargs.get("state") is SupervisionState.COLLECTED
            and not failed
        ):
            failed = True
            raise RuntimeError("later retirement unavailable")
        return real_transition_if_current(self, batch_id, label, **kwargs)

    monkeypatch.setattr(GuardianJournal, "transition_if_current", fail_later_once)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=RetirementSession,
        job_runner_cls=TrackingRunner,
        max_retained_batches=0,
    )
    requests = (
        ExecutionRequest(
            "started",
            make_route("host-a"),
            CommandAdapter(),
            CommandSpec(argv=("true",)),
        ),
        ExecutionRequest(
            "capture",
            make_route("host-a"),
            current,
            CommandSpec(argv=("true",)),
        ),
        ExecutionRequest(
            "later",
            make_route("host-a"),
            CommandAdapter(),
            CommandSpec(argv=("true",)),
        ),
    )

    previous_trace = sys.gettrace()

    def trace(frame, event, arg):
        if (
            event == "call" and frame.f_code.co_name == "on_planned_handle"
            and frame.f_locals["request_for_hook"].label == "capture"
        ):
            raise interrupt
        return trace

    try:
        if start_failure == "callback":
            sys.settrace(trace)
        with pytest.raises(type(interrupt)) as raised:
            runner.start(
                requests,
                preflight=False,
                supervision=SupervisionPolicy(
                    enabled=True,
                    state_dir=tmp_path,
                    auto_start_guardian=False,
                    mode="required",
                ),
            )
    finally:
        sys.settrace(previous_trace)

    assert raised.value is interrupt
    assert len(stopped) == len(cleaned) == 1
    recovery = runner.last_start_recovery_handle
    assert recovery is not None
    assert [entry.label for entry in recovery.entries] == ["capture"]
    records = {record.label: record for record in GuardianJournal(tmp_path).list_jobs()}
    assert records["started"].state is SupervisionState.COLLECTED
    assert records["capture"].state is SupervisionState.COLLECTED
    assert records["later"].state is SupervisionState.PENDING_START
    before_connects = len(FakeConnector.calls)
    before_stopped = tuple(stopped)
    before_cleaned = tuple(cleaned)

    assert runner.cleanup(recovery) == {}

    assert len(FakeConnector.calls) == before_connects
    assert tuple(stopped) == before_stopped
    assert tuple(cleaned) == before_cleaned
    assert all(
        record.state is SupervisionState.COLLECTED
        for record in GuardianJournal(tmp_path).list_jobs()
    )


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("include_started", (False, True), ids=("current-later", "started-current-later"))
@pytest.mark.parametrize("retirement_failures", (1, 2), ids=("unwind-once", "explicit-retry"))
def test_deferred_interrupt_cleanup_retains_all_pending_label_retirement(
    monkeypatch,
    tmp_path,
    kind,
    include_started,
    retirement_failures,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    monkeypatch.setattr(
        "wirestride.supervision._strict_controller_lease_clock_snapshot",
        lambda: ("test-clock", time.monotonic()),
    )
    mark_guardian_running(monkeypatch)
    monkeypatch.setattr(RemoteWatchdog, "ensure_running", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        RemoteWatchdog,
        "verify_dedicated_process_group",
        lambda *args, **kwargs: None,
    )
    original = interrupt_for(kind)
    current = CommandAdapter()
    cleanup_state = SimpleNamespace(failing=True, calls=0)

    def prepare(*args):
        raise original

    def cleanup(*args):
        cleanup_state.calls += 1
        if cleanup_state.failing:
            raise RuntimeError("artifact rollback unavailable")

    monkeypatch.setattr(current, "prepare_remote_assets", prepare)
    monkeypatch.setattr(current, "cleanup_start_failure_artifacts", cleanup)
    started_cleanups: list[str] = []

    class TrackingRunner(JobRunner):
        def stop(self, handle, **kwargs):
            del handle, kwargs

        def wait(self, handle, **kwargs):
            del kwargs
            return JobStatus(handle.job_id, JobState.EXITED, exit_code=0)

        def cleanup(self, handle, **kwargs):
            if self._interrupted_start_context(handle) is not None:
                return super().cleanup(handle, **kwargs)
            started_cleanups.append(handle.job_id)
            return None

    class RetirementSession(WatchdogFakeSession):
        def remove_tree(self, remote_path):
            del remote_path

    remaining_retirement_failures = retirement_failures
    real_transition = GuardianJournal.transition
    real_transition_if_current = GuardianJournal.transition_if_current

    def fail_later_retirement(label, state):
        nonlocal remaining_retirement_failures
        if (
            label == "later"
            and state is SupervisionState.COLLECTED
            and remaining_retirement_failures
        ):
            remaining_retirement_failures -= 1
            raise RuntimeError("later retirement unavailable")

    def fail_later_transition(self, batch_id, label, state, **kwargs):
        fail_later_retirement(label, state)
        return real_transition(self, batch_id, label, state, **kwargs)

    def fail_later_if_current(self, batch_id, label, **kwargs):
        fail_later_retirement(label, kwargs.get("state"))
        return real_transition_if_current(self, batch_id, label, **kwargs)

    monkeypatch.setattr(GuardianJournal, "transition", fail_later_transition)
    monkeypatch.setattr(GuardianJournal, "transition_if_current", fail_later_if_current)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=RetirementSession,
        job_runner_cls=TrackingRunner,
        max_retained_batches=0,
    )
    route = make_route("host-a")
    requests = [
        ExecutionRequest("capture", route, current, CommandSpec(argv=("true",))),
        ExecutionRequest("later", route, CommandAdapter(), CommandSpec(argv=("true",))),
    ]
    if include_started:
        requests.insert(
            0,
            ExecutionRequest("started", route, CommandAdapter(), CommandSpec(argv=("true",))),
        )
    current_spec_ref = weakref.ref(requests[-2].spec)

    with pytest.raises(type(original)) as raised:
        runner.start(
            requests,
            preflight=False,
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
                mode="required",
            ),
        )

    assert raised.value is original
    raised.value.__traceback__ = None
    del raised
    recovery = runner.last_start_recovery_handle
    assert recovery is not None
    assert [entry.label for entry in recovery.entries] == ["capture"]
    retained = runner._snapshot_interrupted_starts(recovery.batch_id)["capture"]
    assert retained.entry == recovery.entries[0]
    assert retained.pending_labels == ("capture", "later")
    del retained
    assert runner._snapshot_pending_start_retirement(recovery.batch_id) is None
    records = {record.label: record for record in GuardianJournal(tmp_path).list_jobs()}
    assert records["capture"].state is SupervisionState.PENDING_START
    assert records["capture"].snapshot is None
    assert records["capture"].remote_registry == {}
    assert records["later"].state is SupervisionState.PENDING_START
    assert records["later"].snapshot is None
    assert records["later"].remote_registry == {}
    if include_started:
        assert records["started"].state is SupervisionState.COLLECTED
        assert len(started_cleanups) == 1
    runner._prune_retained_batch_contexts()
    assert runner.last_start_recovery_handle == recovery
    assert recovery.batch_id in runner._start_recovery_batch_ids

    changed = replace(recovery.entries[0], local_dir_name="changed")
    before_changed_connects = len(FakeConnector.calls)
    assert "unchanged original" in runner.cleanup(replace(recovery, entries=(changed,)))["capture"]
    assert len(FakeConnector.calls) == before_changed_connects
    assert runner._snapshot_pending_start_retirement(recovery.batch_id) is None

    del requests
    cleanup_state.failing = False
    first_cleanup = runner.cleanup(recovery)
    assert cleanup_state.calls == 2
    assert runner._snapshot_interrupted_starts(recovery.batch_id) == {}
    gc.collect()
    assert current_spec_ref() is None

    if retirement_failures == 2:
        assert first_cleanup == {"later": "later retirement unavailable"}
        assert (
            runner._snapshot_pending_start_retirement(recovery.batch_id).labels
            == ("later",)
        )
        states = {
            record.label: record.state
            for record in GuardianJournal(tmp_path).list_jobs()
        }
        assert states["capture"] is SupervisionState.COLLECTED
        assert states["later"] is SupervisionState.PENDING_START
        runner._prune_retained_batch_contexts()
        assert runner.last_start_recovery_handle is not None
        before_retry_connects = len(FakeConnector.calls)
        before_retry_commands = tuple(WatchdogFakeSession.exec_history)
        assert runner.cleanup(recovery) == {}
        assert len(FakeConnector.calls) == before_retry_connects
        assert tuple(WatchdogFakeSession.exec_history) == before_retry_commands
        assert cleanup_state.calls == 2
    else:
        assert first_cleanup == {}

    assert runner.last_start_recovery_handle is None
    assert runner._snapshot_pending_start_retirement(recovery.batch_id) is None
    assert recovery.batch_id not in runner._start_recovery_batch_ids
    assert recovery.batch_id not in runner._supervision_registry
    assert all(
        record.state is SupervisionState.COLLECTED
        for record in GuardianJournal(tmp_path).list_jobs()
    )


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("supervision", (False, True))
def test_batch_retains_prepublication_failure_and_reconnects_for_cleanup(
    monkeypatch, tmp_path, kind, supervision,
) -> None:
    runner, session, handle, state = batch_with_interrupted_cleanup(
        monkeypatch, kind=kind, supervision=supervision, tmp_path=tmp_path,
    )
    assert state.cleanups == 1  # The immediate JobRunner rollback is not retried by BatchRunner.start().
    assert len(FakeConnector.calls) == 1
    assert runner._lookup_request(handle, "capture") is not None
    if not supervision:
        runner.start([])  # Reset public last-handle property, not pinned recovery.
        assert runner.last_start_recovery_handle is None
    state.cleanup_failure = False
    assert runner.cleanup(handle) == {}
    assert state.cleanups == 2
    assert len(FakeConnector.calls) == 2
    assert session.deletions == [handle.entries[0].job_handle.remote_workdir]
    assert runner._snapshot_interrupted_starts(handle.batch_id) == {}
    assert runner._lookup_request(handle, "capture") is None
    assert runner.last_start_recovery_handle is None
    assert state.retirements == (["capture"] if supervision else [])
    assert not any(
        "runner.sh start" in command or "stop-protocol" in command or "status-protocol" in command
        for command in session.exec_calls
    )


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("failure_stage", ("artifact", "workdir"))
def test_supervised_interrupted_cleanup_retry_failure_keeps_pending_start(
    monkeypatch,
    tmp_path,
    kind,
    failure_stage,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    interrupt = interrupt_for(kind)
    session = ReservationSession()
    adapter = CommandAdapter()
    cleanup_state = SimpleNamespace(failing=True, calls=0)

    def cleanup_start_failure_artifacts(*args):
        cleanup_state.calls += 1
        if cleanup_state.failing:
            raise RuntimeError("artifact rollback unavailable")

    monkeypatch.setattr(
        adapter,
        "prepare_remote_assets",
        lambda *args: (_ for _ in ()).throw(interrupt),
    )
    monkeypatch.setattr(
        adapter,
        "cleanup_start_failure_artifacts",
        cleanup_start_failure_artifacts,
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=lambda *args, **kwargs: session,
        max_retained_batches=0,
    )
    request = ExecutionRequest(
        "capture",
        session.connected_route.route,
        adapter,
        CommandSpec(argv=("true",)),
    )

    with pytest.raises(type(interrupt)) as raised:
        runner.start(
            (request,),
            preflight=False,
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
                mode="required",
            ),
        )

    assert raised.value is interrupt
    raised.value.__traceback__ = None
    del raised
    recovery = runner.last_start_recovery_handle
    assert recovery is not None
    batch_id = recovery.batch_id
    journal = GuardianJournal(tmp_path)
    pending = journal.get_job(batch_id, "capture")
    assert pending is not None
    assert pending.state is SupervisionState.PENDING_START
    assert pending.snapshot is None
    assert pending.remote_registry == {}

    if failure_stage == "workdir":
        cleanup_state.failing = False
        session.delete_error = RuntimeError("workdir rollback unavailable")
    expected_error = f"{failure_stage} rollback unavailable"

    assert runner.cleanup(recovery) == {"capture": expected_error}

    pending = journal.get_job(batch_id, "capture")
    assert pending is not None
    assert pending.state is SupervisionState.PENDING_START
    assert pending.snapshot is None
    assert pending.remote_registry == {}
    assert runner.last_start_recovery_handle == recovery
    assert set(runner._snapshot_interrupted_starts(batch_id)) == {"capture"}
    assert runner._lookup_request(recovery, "capture") is request

    cleanup_state.failing = False
    session.delete_error = None
    assert runner.cleanup(recovery) == {}

    collected = journal.get_job(batch_id, "capture")
    assert collected is not None
    assert collected.state is SupervisionState.COLLECTED
    assert session.generation is None
    assert session.deletions == [recovery.entries[0].job_handle.remote_workdir]
    assert cleanup_state.calls == (3 if failure_stage == "artifact" else 2)
    assert runner.last_start_recovery_handle is None
    assert runner._snapshot_interrupted_starts(batch_id) == {}
    assert runner._snapshot_pending_start_retirement(batch_id) is None
    assert batch_id not in runner._never_dispatched_entry_registry
    assert batch_id not in runner._pending_start_retirement_registry
    assert batch_id not in runner._request_registry
    assert batch_id not in runner._artifact_registry
    assert batch_id not in runner._identity_registry
    assert batch_id not in runner._artifact_cleanup_registry
    assert batch_id not in runner._harvest_state_registry
    assert batch_id not in runner._start_recovery_batch_ids
    assert batch_id not in runner._supervision_registry


@pytest.mark.parametrize("supervision", (False, True))
def test_batch_retry_accepts_legacy_interrupted_start_cleanup_signature(
    monkeypatch,
    tmp_path,
    supervision,
) -> None:
    class LegacyCleanupRunner(JobRunner):
        def cleanup(self, handle):
            return super().cleanup(handle)

    runner, session, handle, state = batch_with_interrupted_cleanup(
        monkeypatch,
        supervision=supervision,
        tmp_path=tmp_path,
        job_runner_cls=LegacyCleanupRunner,
    )
    state.cleanup_failure = False

    assert runner.cleanup(handle) == {}

    assert session.deletions == [handle.entries[0].job_handle.remote_workdir]
    assert runner.last_start_recovery_handle is None
    assert runner._snapshot_interrupted_starts(handle.batch_id) == {}
    assert runner._lookup_request(handle, "capture") is None
    assert state.retirements == (["capture"] if supervision else [])


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize(("operation_timeout", "expected_timeout"), ((None, 30.0), (2.0, 2.0)))
def test_batch_defers_timed_out_interrupt_cleanup_until_explicit_retry(
    monkeypatch, kind, operation_timeout, expected_timeout,
) -> None:
    reset_fakes()
    clock = [0.0]
    session = ReservationSession()
    adapter = CommandAdapter()
    spec = CommandSpec(argv=("true",))
    interrupt = interrupt_for(kind)
    cleanup_specs = []
    original_exec = session.exec

    def exec_command(command, **kwargs):
        result = original_exec(command, **kwargs)
        if "cooperative-cleanup" in command:
            clock[0] += kwargs["timeout"]
        return result

    def cleanup(cleanup_session, observed_spec, *args):
        del args
        cleanup_specs.append(observed_spec)
        cleanup_session.exec("cooperative-cleanup")

    monkeypatch.setattr(runner_module, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(session, "exec", exec_command)
    monkeypatch.setattr(adapter, "prepare_remote_assets", lambda *args: (_ for _ in ()).throw(interrupt))
    monkeypatch.setattr(adapter, "cleanup_start_failure_artifacts", cleanup)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=lambda *args, **kwargs: session,
        operation_timeout=operation_timeout,
    )
    request = ExecutionRequest("capture", session.connected_route.route, adapter, spec)

    with pytest.raises(type(interrupt)) as raised:
        runner.start([request], preflight=False)

    assert raised.value is interrupt
    handle = runner.last_start_recovery_handle
    assert handle is not None
    assert cleanup_specs == [spec]
    automatic_timeouts = [
        kwargs["timeout"]
        for command, kwargs in zip(session.exec_calls, session.exec_call_kwargs, strict=True)
        if "missing reservation marker" in command or "cooperative-cleanup" in command
    ]
    assert automatic_timeouts == [expected_timeout, expected_timeout]
    assert len(FakeConnector.calls) == 1
    assert session.deletions == []
    assert set(runner._snapshot_interrupted_starts(handle.batch_id)) == {"capture"}
    assert runner._lookup_request(handle, "capture") is request

    assert runner.cleanup(handle) == {}

    assert cleanup_specs == [spec]  # Completed artifacts stay complete across the explicit retry.
    assert len(FakeConnector.calls) == 2
    assert session.deletions == [handle.entries[0].job_handle.remote_workdir]
    assert runner._snapshot_interrupted_starts(handle.batch_id) == {}
    assert runner._lookup_request(handle, "capture") is None


@pytest.mark.parametrize("mutation", ("entry", "request", "redacted", "route"))
def test_batch_interrupted_cleanup_rejects_mutation_before_reconnecting(monkeypatch, mutation) -> None:
    runner, session, handle, state = batch_with_interrupted_cleanup(monkeypatch)
    entry = handle.entries[0]
    if mutation == "entry":
        changed = replace(entry, local_dir_name="changed")
    elif mutation == "request":
        changed = replace(entry, serialized_request={"adapter": "command", "spec": {}})
    elif mutation == "redacted":
        changed = BatchHandle.from_dict(handle.to_dict()).entries[0]
    else:
        changed = replace(entry, job_handle=replace(
            entry.job_handle,
            route=replace(entry.job_handle.route, hops=(replace(entry.job_handle.route.target, host="other"),)),
        ))
    before = len(FakeConnector.calls)
    failures = runner.cleanup(replace(handle, entries=(changed,)))
    assert failures["capture"]
    assert len(FakeConnector.calls) == before
    assert session.deletions == []
    assert state.cleanups == 1


@pytest.mark.parametrize("fresh", (False, True))
def test_batch_interrupted_cleanup_authority_is_not_serialized_or_retained_after_forget(monkeypatch, fresh) -> None:
    runner, session, handle, state = batch_with_interrupted_cleanup(monkeypatch)
    if fresh:
        runner = BatchRunner(connector_cls=FakeConnector, session_cls=lambda *args, **kwargs: session)
        handle = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    else:
        assert runner.forget(handle.batch_id)
    assert runner._snapshot_interrupted_starts(handle.batch_id) == {}
    session.responses = [CommandResult("identity", 5, "", "no dispatched identity")]
    assert runner.cleanup(handle)["capture"]
    assert session.deletions == []
    assert state.cleanups == 1


def test_batch_cleanup_failure_does_not_repeat_completed_artifact_work(monkeypatch) -> None:
    runner, session, handle, state = batch_with_interrupted_cleanup(monkeypatch)
    state.cleanup_failure = False
    session.delete_error = RuntimeError("workdir rollback unavailable")
    assert runner.cleanup(handle)["capture"] == "workdir rollback unavailable"
    assert state.cleanups == 2
    session.delete_error = None
    assert runner.cleanup(handle) == {}
    assert state.cleanups == 2
    assert session.deletions == [handle.entries[0].job_handle.remote_workdir]


def test_batch_cleanup_keeps_successor_generation(monkeypatch) -> None:
    runner, session, handle, state = batch_with_interrupted_cleanup(monkeypatch)
    session.generation = "successor"
    assert "reservation" in runner.cleanup(handle)["capture"]
    assert state.cleanups == 1
    assert session.generation == "successor"
    assert session.deletions == []


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("ambiguous_sibling", (False, True))
def test_batch_rollback_separates_started_sibling_from_unpublished_failure(
    monkeypatch, ambiguous_sibling, kind,
) -> None:
    reset_fakes()
    sessions = {}
    stopped = []
    prior_cleaned = []
    current_cleanups = []
    interrupt = interrupt_for(kind)
    current = CommandAdapter()
    monkeypatch.setattr(current, "prepare_remote_assets", lambda *args: (_ for _ in ()).throw(interrupt))

    def fail_current_cleanup(*args):
        current_cleanups.append(args[1])
        raise RuntimeError("cleanup failed")

    monkeypatch.setattr(current, "cleanup_start_failure_artifacts", fail_current_cleanup)

    def session_factory(connected_route, **kwargs):
        host = connected_route.route.target.host
        return sessions.setdefault(host, ReservationSession(connected_route))

    class TrackingRunner(JobRunner):
        def stop(self, handle, **kwargs):
            stopped.append(handle.route.target.host)
            if ambiguous_sibling:
                raise ConnectionError("sibling stop uncertain")

        def wait(self, handle, **kwargs):
            return JobStatus(handle.job_id, JobState.EXITED, exit_code=0)

        def cleanup(self, handle, **kwargs):
            if self._interrupted_start_context(handle) is not None:
                return super().cleanup(handle, **kwargs)
            prior_cleaned.append(handle.route.target.host)

    runner = BatchRunner(connector_cls=FakeConnector, session_cls=session_factory, job_runner_cls=TrackingRunner)
    route = ReservationSession().connected_route.route
    other_route = replace(route, hops=(replace(route.target, host="previous"),))
    with pytest.raises(type(interrupt)) as raised:
        runner.start([
            ExecutionRequest("previous", other_route, CommandAdapter(), CommandSpec(argv=("true",))),
            ExecutionRequest("capture", route, current, CommandSpec(argv=("true",))),
        ], preflight=False)
    assert raised.value is interrupt
    assert stopped == ["previous"]
    assert prior_cleaned == ([] if ambiguous_sibling else ["previous"])
    assert len(current_cleanups) == 1
    handle = runner.last_start_recovery_handle
    assert handle is not None
    assert [entry.label for entry in handle.entries] == (["previous", "capture"] if ambiguous_sibling else ["capture"])
    assert set(runner._snapshot_interrupted_starts(handle.batch_id)) == {"capture"}


@pytest.mark.parametrize("kind", ("keyboard", "exit"))
@pytest.mark.parametrize("scenario", ("first", "started-sibling", "custom-without-evidence"))
def test_supervised_batch_uses_explicit_local_interrupt_cleanup_evidence(
    monkeypatch, tmp_path, kind, scenario,
) -> None:
    reset_fakes()
    sessions = {}
    stopped = []
    cleaned = []
    retirements = []
    interrupt = interrupt_for(kind)
    current = CommandAdapter()
    monkeypatch.setattr(current, "prepare_remote_assets", lambda *args: (_ for _ in ()).throw(interrupt))

    def session_factory(connected_route, **kwargs):
        host = connected_route.route.target.host
        return sessions.setdefault(host, ReservationSession(connected_route))

    class TrackingRunner(JobRunner):
        def stop(self, handle, **kwargs):
            stopped.append(handle.route.target.host)

        def wait(self, handle, **kwargs):
            return JobStatus(handle.job_id, JobState.EXITED, exit_code=0)

        def cleanup(self, handle, **kwargs):
            if self._interrupted_start_context(handle) is not None:
                return super().cleanup(handle, **kwargs)
            cleaned.append(handle.route.target.host)

    class CustomRunnerWithoutEvidence(TrackingRunner):
        def start_tool(self, *args, **kwargs):
            try:
                return super().start_tool(*args, **kwargs)
            except BaseException:
                self._last_start_completed_cleanup = None
                raise

    class Coordinator:
        def add_warnings(self, warnings):
            pass

        def record_pending(self, **kwargs):
            pass

        def start_status(self):
            return SupervisionStartStatus(
                requested=True, active=True, local_guardian=True, remote_watchdog=True, mode="best_effort",
            )

        def record_started(self, **kwargs):
            return False

        def mark_start_confirmed(self, *args, **kwargs):
            pass

        def verify_terminal_group_for_cleanup(self, *args, **kwargs):
            pass

        def mark_collected(self, *args, **kwargs):
            return True

        def mark_cleanup_failed(self, *args, **kwargs):
            pytest.fail("completed rollback must not be marked failed")

        def retire_labels(self, labels):
            retirements.extend(labels)

        def _retire_pending_start_labels(self, labels):
            retirements.extend(labels)
            return {}

        def stop_heartbeat(self):
            pass

    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    monkeypatch.setattr("wirestride.supervision.ensure_supervision_supported", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        "wirestride.guardian.ensure_guardian_running",
        lambda *args, **kwargs: SimpleNamespace(running=True, warnings=()),
    )
    monkeypatch.setattr("wirestride.supervision.SupervisionCoordinator.create", lambda **kwargs: Coordinator())
    runner_cls = CustomRunnerWithoutEvidence if scenario == "custom-without-evidence" else TrackingRunner
    runner = BatchRunner(
        connector_cls=FakeConnector, session_cls=session_factory, job_runner_cls=runner_cls,
    )
    route = ReservationSession().connected_route.route
    requests = []
    if scenario != "first":
        previous_route = replace(route, hops=(replace(route.target, host="previous"),))
        requests.append(
            ExecutionRequest("previous", previous_route, CommandAdapter(), CommandSpec(argv=("true",)))
        )
    requests.append(ExecutionRequest("capture", route, current, CommandSpec(argv=("true",))))
    policy = SupervisionPolicy(enabled=True, mode="best_effort", state_dir=tmp_path)

    with pytest.raises(type(interrupt)) as raised:
        runner.start(requests, preflight=False, supervision=policy)

    assert raised.value is interrupt
    if scenario == "custom-without-evidence":
        assert stopped == cleaned == retirements == []
        recovery_handle = runner.last_start_recovery_handle
        assert recovery_handle is not None
        assert [entry.label for entry in recovery_handle.entries] == ["previous"]
    else:
        assert stopped == (["previous"] if scenario == "started-sibling" else [])
        assert cleaned == (["previous"] if scenario == "started-sibling" else [])
        assert retirements == (["previous", "capture"] if scenario == "started-sibling" else ["capture"])
        assert runner.last_start_recovery_handle is None
    assert sessions[route.target.host].generation is None


class PausedCleanupShellSession(FakeSession):
    def __init__(self, ready: Path, release: Path, *, pause_target: str | None = None) -> None:
        super().__init__([])
        self.ready = ready
        self.release = release
        self.pause_target = pause_target
        self.pause_next = pause_target is not None
        self.delayed_cleanup = None
        self.reservation_command = None
        self.path_override = None
        self.managed_capture_root = None

    def mkdir(self, path, **kwargs):
        del kwargs
        Path(path).mkdir(parents=True, exist_ok=True)

    def exec(self, command, **kwargs):
        if command.startswith("umask 077; mkdir -- "):
            self.reservation_command = command
        args = shlex.split(command)
        if "cleanup_command=${4:?missing cleanup command}" in command:
            child_command = args[-1]
            workdir_delete = child_command == shlex.join(["rm", "-rf", "--", args[-4]])
            managed_delete = (
                self.managed_capture_root is not None and self.managed_capture_root in child_command
            )
            should_pause = (
                self.pause_next
                and ((self.pause_target == "workdir" and workdir_delete)
                     or (self.pause_target == "managed-capture" and managed_delete))
            )
            if should_pause:
                self.pause_next = False
                args[-1] = "\n".join(
                    (
                        "exec 9<&-",
                        shlex.join(["touch", str(self.ready)]),
                        f"while [ ! -e {shlex.quote(str(self.release))} ]; do sleep 0.01; done",
                        child_command,
                    )
                )
                self.delayed_cleanup = subprocess.Popen(
                    args,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=self._environment(),
                )
                if kwargs.get("stdin_data") is not None:
                    assert self.delayed_cleanup.stdin is not None
                    self.delayed_cleanup.stdin.write(kwargs["stdin_data"])
                    self.delayed_cleanup.stdin.close()
                    self.delayed_cleanup.stdin = None
                deadline = time.monotonic() + 5
                while not self.ready.exists():
                    if time.monotonic() > deadline:
                        raise TimeoutError("cleanup child did not reach the pause")
                    time.sleep(0.01)
                raise ConnectionError("cleanup acknowledgement lost while child remains in flight")
        result = subprocess.run(
            ["sh", "-c", command],
            input=kwargs.get("stdin_data"),
            capture_output=True,
            text=True,
            timeout=kwargs.get("timeout"),
            env=self._environment(),
        )
        return CommandResult(command, result.returncode, result.stdout, result.stderr)

    def _environment(self):
        environment = os.environ.copy()
        if self.path_override is not None:
            environment["PATH"] = self.path_override
        return environment


@pytest.mark.skipif(sys.platform != "linux", reason="generated POSIX rollback requires a Linux shell")
@pytest.mark.parametrize("pause_target", ("workdir", "managed-capture"))
def test_inflight_cleanup_lock_blocks_retry_and_preserves_successor(
    tmp_path: Path, monkeypatch, pause_target,
) -> None:
    ready = tmp_path / "ready"
    release = tmp_path / "release"
    session = PausedCleanupShellSession(ready, release, pause_target=pause_target)
    runner = JobRunner(session, remote_base_dir=str(tmp_path / "jobs"))
    if pause_target == "workdir":
        adapter = CommandAdapter()
        spec = CommandSpec(argv=("true",))

        def prepare(*args):
            del args
            raise KeyboardInterrupt("original")
    else:
        fake_bin = tmp_path / "bin"
        fake_bin.mkdir()
        fake_sudo = fake_bin / "sudo"
        fake_sudo.write_text(
            "#!/bin/sh\n"
            "if [ \"${1:-}\" = -S ]; then\n"
            "  IFS= read -r password\n"
            "  [ \"$password\" = cleanup-secret ] || exit 97\n"
            "  shift\n"
            "fi\n"
            "if [ \"${1:-}\" = -p ]; then shift 2; fi\n"
            "[ \"${1:-}\" = -- ] && shift\n"
            "exec \"$@\"\n"
        )
        fake_sudo.chmod(0o755)
        session.path_override = f"{fake_bin}{os.pathsep}{os.environ['PATH']}"
        adapter = TcpdumpAdapter()
        managed_capture_root = tmp_path / "managed-captures"
        monkeypatch.setattr(adapter, "_PRIVILEGED_CAPTURE_BASE", str(managed_capture_root))
        session.managed_capture_root = str(managed_capture_root)
        spec = TcpdumpSpec(
            interface="eth0",
            rotation_file_duration_seconds=60,
            sudo=True,
            sudo_password="cleanup-secret",
        )

        def prepare(_session, _spec, remote_workdir):
            Path(adapter._privileged_output_dir(remote_workdir)).mkdir(parents=True)
            raise KeyboardInterrupt("original")

    monkeypatch.setattr(adapter, "prepare_remote_assets", prepare)

    with pytest.raises(KeyboardInterrupt, match="original"):
        runner.start_tool(adapter, spec, job_id="reused", preflight=False)

    handle = runner.last_start_recovery_handle
    assert handle is not None
    assert session.delayed_cleanup is not None
    try:
        os.kill(session.delayed_cleanup.pid, signal.SIGHUP)
        os.kill(session.delayed_cleanup.pid, signal.SIGTERM)
        with pytest.raises(JobStateError, match="already in progress"):
            runner.cleanup(handle)
        assert Path(handle.remote_workdir).is_dir()
    finally:
        release.touch()
        _, cleanup_stderr = session.delayed_cleanup.communicate(timeout=10)
    assert session.delayed_cleanup.returncode == 0, cleanup_stderr
    runner.cleanup(handle)
    assert not Path(handle.remote_workdir).exists()

    assert session.reservation_command is not None
    successor_generation = runner_module.job_token_digest("successor-generation")
    reservation = session.reservation_command.replace(
        runner_module.job_token_digest(handle.job_token), successor_generation,
    )
    assert session.exec(reservation).exit_code == 0
    successor = Path(handle.remote_workdir) / "successor"
    successor.write_text("successor payload")
    if pause_target == "managed-capture":
        capture_dir = Path(adapter._privileged_output_cleanup_dir(spec, handle))
        capture_dir.mkdir(parents=True)
        capture_successor = capture_dir / "successor.pcap"
        capture_successor.write_text("successor capture")
        assert capture_successor.read_text() == "successor capture"
    assert successor.read_text() == "successor payload"


@pytest.mark.skipif(sys.platform != "linux", reason="generated POSIX rollback requires a Linux shell")
def test_generated_cleanup_without_flock_fails_closed(tmp_path: Path, monkeypatch) -> None:
    session = PausedCleanupShellSession(tmp_path / "ready", tmp_path / "release")
    runner = JobRunner(session, remote_base_dir=str(tmp_path / "jobs"))
    adapter = CommandAdapter()
    missing_flock_path = tmp_path / "without-flock"
    missing_flock_path.mkdir()
    (missing_flock_path / "sh").symlink_to("/bin/sh")

    def prepare(*args):
        del args
        session.path_override = str(missing_flock_path)
        raise KeyboardInterrupt()

    monkeypatch.setattr(adapter, "prepare_remote_assets", prepare)

    with pytest.raises(KeyboardInterrupt):
        runner.start_tool(adapter, CommandSpec(argv=("true",)), job_id="missing-flock", preflight=False)

    handle = runner.last_start_recovery_handle
    assert handle is not None
    assert Path(handle.remote_workdir).is_dir()
    with pytest.raises(JobStateError, match="requires remote flock"):
        runner.cleanup(handle)
    assert Path(handle.remote_workdir).is_dir()

    session.path_override = None
    runner.cleanup(handle)
    assert not Path(handle.remote_workdir).exists()


@pytest.mark.skipif(sys.platform != "linux", reason="generated POSIX rollback requires a Linux shell")
@pytest.mark.parametrize(
    "mutation", ("unchanged", "successor", "missing", "pid", "marker-symlink", "between-check-and-delete"),
)
def test_generated_rollback_checks_real_remote_generation(tmp_path: Path, monkeypatch, mutation) -> None:
    class ShellSession(FakeSession):
        fail_cleanup = True

        def mkdir(self, path, **kwargs):
            Path(path).mkdir(parents=True, exist_ok=True)

        def exec(self, command, **kwargs):
            if "missing reservation marker" in command and self.fail_cleanup:
                raise ConnectionError("connection lost before cleanup")
            if mutation == "between-check-and-delete" and "cleanup_command=${4:?missing cleanup command}" in command:
                args = shlex.split(command)
                if args[-1].startswith("rm -rf -- "):
                    Path(args[-3]).write_text("successor-generation\n")
            result = subprocess.run(
                ["sh", "-c", command], capture_output=True, text=True, timeout=kwargs.get("timeout"),
            )
            return CommandResult(command, result.returncode, result.stdout, result.stderr)

    session = ShellSession([])
    runner = JobRunner(session, remote_base_dir=str(tmp_path / "jobs"))
    adapter = CommandAdapter()
    monkeypatch.setattr(adapter, "prepare_remote_assets", lambda *args: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        runner.start_tool(adapter, CommandSpec(argv=("true",)), job_id="interrupted")
    handle = runner.last_start_recovery_handle
    assert handle is not None
    workdir = Path(handle.remote_workdir)
    marker = workdir / ".wirestride-private/start.reservation"
    assert marker.is_file()
    sentinel = workdir / "sentinel"
    sentinel.write_text("preserve unless original generation is clean")
    if mutation == "successor":
        marker.write_text("different-generation\n")
    elif mutation == "missing":
        marker.unlink()
    elif mutation == "pid":
        Path(handle.pid_path).symlink_to("absent-pid")
    elif mutation == "marker-symlink":
        token = marker.read_text()
        marker.unlink()
        other = tmp_path / "other-marker"
        other.write_text(token)
        marker.symlink_to(other)
    session.fail_cleanup = False
    if mutation == "unchanged":
        runner.cleanup(handle)
        assert not workdir.exists()
    else:
        with pytest.raises(JobIdentityError, match="reservation"):
            runner.cleanup(handle)
        assert sentinel.read_text() == "preserve unless original generation is clean"


@pytest.mark.skipif(sys.platform != "linux", reason="generated reservation requires a Linux shell")
@pytest.mark.parametrize("collision", (False, True))
def test_failed_marker_publication_removes_only_new_empty_reservation(tmp_path: Path, collision) -> None:
    workdir = tmp_path / "jobs" / "reserved"
    if collision:
        workdir.mkdir(parents=True)
        (workdir / "sentinel").write_text("existing job")

    class ShellSession(FakeSession):
        def mkdir(self, path, **kwargs):
            Path(path).mkdir(parents=True, exist_ok=True)

        def exec(self, command, **kwargs):
            assert command.startswith("umask 077; mkdir -- ")
            # The redirected marker file is created, then publication fails.
            result = subprocess.run(
                ["sh", "-c", command.replace("printf ", "false ", 1)],
                capture_output=True, text=True, timeout=kwargs.get("timeout"),
            )
            return CommandResult(command, result.returncode, result.stdout, result.stderr)

    runner = JobRunner(ShellSession([]), remote_base_dir=str(tmp_path / "jobs"))
    with pytest.raises(RemoteStateError, match="cannot be reserved"):
        runner.start_command(CommandSpec(argv=("true",)), job_id="reserved", preflight=False)
    if collision:
        assert (workdir / "sentinel").read_text() == "existing job"
    else:
        assert not workdir.exists()
