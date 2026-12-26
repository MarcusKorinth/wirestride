from pathlib import Path

import pytest

from wirestride import (
    ArchiveArtifactSpec,
    ArtifactSpec,
    CommandResult,
    CommandSpec,
    InteractionSpec,
    InteractiveLaunchError,
    InteractiveResult,
    InteractiveRunner,
    RemoteStateError,
    RouteValidationError,
    ScriptAdapter,
    ScriptSpec,
    ToolAdapter,
    TransferLimits,
)


class FakeSession:
    def __init__(
        self,
        interactive_result: InteractiveResult,
        *,
        interactive_exception: Exception | None = None,
    ) -> None:
        self.interactive_result = interactive_result
        self.interactive_exception = interactive_exception
        self.target_user = "hopper"
        self.created: list[str] = []
        self.uploads: dict[str, tuple[str, int | None]] = {}
        self.exec_calls: list[str] = []
        self.exec_kwargs: list[dict] = []
        self.interactive_calls: list[str] = []
        self.interactive_kwargs: list[dict] = []
        self.downloaded = {}
        self.download_artifact_args = None
        self.download_artifact_kwargs = None
        self.removed: list[str] = []

    def mkdir(self, remote_path: str) -> None:
        self.created.append(remote_path)

    def upload_text(self, remote_path: str, content: str, *, mode=None) -> None:
        self.uploads[remote_path] = (content, mode)

    def exec_interactive(self, command: str, **kwargs) -> InteractiveResult:
        self.interactive_calls.append(command)
        self.interactive_kwargs.append(kwargs)
        if self.interactive_exception is not None:
            raise self.interactive_exception
        return self.interactive_result

    def exec(self, command: str, **kwargs) -> CommandResult:
        self.exec_calls.append(command)
        self.exec_kwargs.append(kwargs)
        return CommandResult(command=command, exit_code=0, stdout="", stderr="")

    def download_artifacts(self, artifacts, local_dir: Path, **kwargs):
        self.download_artifact_args = (artifacts, local_dir)
        self.download_artifact_kwargs = kwargs
        return self.downloaded

    def remove_tree(self, remote_path: str) -> None:
        self.removed.append(remote_path)


class LegacyDownloadSession(FakeSession):
    def download_artifacts(self, artifacts, local_dir: Path):
        self.download_artifact_args = (artifacts, local_dir)
        return self.downloaded


class DummyAdapter(ToolAdapter[CommandSpec]):
    def build_command(self, spec: CommandSpec, remote_workdir: str) -> CommandSpec:
        del remote_workdir
        return spec


def test_interactive_runner_runs_command_and_cleans_success(tmp_path: Path) -> None:
    session = FakeSession(
        InteractiveResult(
            command="sh /tmp/wirestride/job-1/interactive.sh",
            exit_code=0,
            transcript="Prompt: done\n",
            stdout="Prompt: done\n",
            stderr="",
            sent_step_count=1,
        )
    )
    runner = InteractiveRunner(session)

    result = runner.run_command(
        CommandSpec(
            argv=("python", "wizard.py"),
            interaction=InteractionSpec.from_inputs(["alpha"]),
        ),
        job_id="job-1",
        cleanup_on_success=True,
    )

    payload, mode = session.uploads["/tmp/wirestride/job-1/interactive.sh"]
    assert "python wizard.py" in payload
    assert "cleanup() {" in payload
    assert mode == 0o700
    assert session.interactive_calls == ["sh /tmp/wirestride/job-1/interactive.sh"]
    assert session.interactive_kwargs[0]["interaction"] == InteractionSpec.from_inputs(["alpha"])
    assert session.interactive_kwargs[0]["timeout"] is None
    assert result.sent_step_count == 1
    assert session.removed == ["/tmp/wirestride/job-1"]


def test_interactive_runner_refuses_existing_workdir_without_mutating_it() -> None:
    class ExistingWorkdirSession(FakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            if command.startswith("umask 077; mkdir -- /tmp/wirestride/collision"):
                self.exec_calls.append(command)
                self.exec_kwargs.append(kwargs)
                return CommandResult(command=command, exit_code=1, stdout="", stderr="File exists")
            return super().exec(command, **kwargs)

    session = ExistingWorkdirSession(
        InteractiveResult(
            command="",
            exit_code=0,
            transcript="",
            stdout="",
            stderr="",
            sent_step_count=0,
        )
    )
    runner = InteractiveRunner(session)

    with pytest.raises(RemoteStateError, match="remote workdir already exists or cannot be reserved"):
        runner.run_command(CommandSpec(argv=("true",)), job_id="collision")

    assert session.created == ["/tmp/wirestride"]
    assert session.uploads == {}
    assert session.interactive_calls == []
    assert session.removed == []


def test_interactive_runner_uses_askpass_for_password_backed_sudo_and_stages_artifacts(tmp_path: Path) -> None:
    session = FakeSession(
        InteractiveResult(
            command="sh /tmp/wirestride/job-2/interactive.sh",
            exit_code=0,
            transcript="Password: done\n",
            stdout="Password: done\n",
            stderr="",
            sent_step_count=1,
        )
    )
    runner = InteractiveRunner(session)
    session.downloaded = {"output": (tmp_path / "out.txt",)}

    result = runner.run_tool(
        ScriptAdapter(),
        ScriptSpec(
            content=(
                "#!/bin/sh\n"
                "printf 'Password: '\n"
                "read value\n"
                "printf '%s' \"$value\" > \"$WIRESTRIDE_WORKDIR/out.txt\"\n"
            ),
            interaction=InteractionSpec.from_inputs(["topsecret"]),
            expected_artifacts=(ArtifactSpec(name="output", remote_path="out.txt"),),
            sudo=True,
            sudo_password="topsecret",
        ),
        job_id="job-2",
        local_dir=tmp_path,
    )

    askpass_script, askpass_mode = session.uploads["/tmp/wirestride/job-2/askpass.sh"]
    password_file, password_mode = session.uploads["/tmp/wirestride/job-2/sudo.password"]
    payload, _ = session.uploads["/tmp/wirestride/job-2/interactive.sh"]
    assert password_file == "topsecret"
    assert password_mode == 0o600
    assert askpass_mode == 0o700
    assert "topsecret" not in askpass_script
    assert "topsecret" not in payload
    assert "env WIRESTRIDE_WORKDIR=/tmp/wirestride/job-2" in payload
    assert "SUDO_ASKPASS=/tmp/wirestride/job-2/askpass.sh sudo -A -k --" in payload
    assert any("sudo -S -p \"\" -- sh -c \"$1\"" in command for command in session.exec_calls)
    assert session.exec_kwargs[-1]["stdin_data"] == "topsecret\n"
    staged_artifacts, download_dir = session.download_artifact_args
    assert download_dir == tmp_path
    assert staged_artifacts[0].remote_path is not None
    assert staged_artifacts[0].remote_path.startswith("/tmp/wirestride/job-2/staged_")
    assert staged_artifacts[0].remote_path.endswith("_0_output/out.txt")
    assert result.downloaded_artifacts["output"] == (tmp_path / "out.txt",)


def test_interactive_runner_forwards_transfer_limits_to_download_artifacts(tmp_path: Path) -> None:
    session = FakeSession(
        InteractiveResult(
            command="sh /tmp/wirestride/job-2/interactive.sh",
            exit_code=0,
            transcript="done\n",
            stdout="done\n",
            stderr="",
            sent_step_count=0,
        )
    )
    transfer_limits = TransferLimits(max_bytes_per_second=2048)
    runner = InteractiveRunner(session, transfer_limits=transfer_limits)
    session.downloaded = {"output": (tmp_path / "out.txt",)}

    result = runner.run_command(
        CommandSpec(
            argv=("sh", "-c", "printf data > out.txt"),
            expected_artifacts=(ArtifactSpec(name="output", remote_path="out.txt"),),
        ),
        job_id="job-2",
        local_dir=tmp_path,
    )

    assert session.download_artifact_kwargs["transfer_limits"] is transfer_limits
    assert result.downloaded_artifacts["output"] == (tmp_path / "out.txt",)


def test_interactive_runner_omits_unset_transfer_limits_for_download_artifacts(tmp_path: Path) -> None:
    session = FakeSession(
        InteractiveResult(
            command="sh /tmp/wirestride/job-2/interactive.sh",
            exit_code=0,
            transcript="done\n",
            stdout="done\n",
            stderr="",
            sent_step_count=0,
        )
    )
    runner = InteractiveRunner(session)
    session.downloaded = {"output": (tmp_path / "out.txt",)}

    runner.run_command(
        CommandSpec(
            argv=("sh", "-c", "printf data > out.txt"),
            expected_artifacts=(ArtifactSpec(name="output", remote_path="out.txt"),),
        ),
        job_id="job-2",
        local_dir=tmp_path,
    )

    assert "transfer_limits" not in session.download_artifact_kwargs


def test_interactive_runner_omits_timeout_when_transfer_idle_timeout_disabled(tmp_path: Path) -> None:
    session = FakeSession(
        InteractiveResult(
            command="sh /tmp/wirestride/job-2/interactive.sh",
            exit_code=0,
            transcript="done\n",
            stdout="done\n",
            stderr="",
            sent_step_count=0,
        )
    )
    transfer_limits = TransferLimits(max_bytes_per_second=2048)
    runner = InteractiveRunner(session, transfer_idle_timeout=None, transfer_limits=transfer_limits)
    session.downloaded = {"output": (tmp_path / "out.txt",)}

    runner.run_command(
        CommandSpec(
            argv=("sh", "-c", "printf data > out.txt"),
            expected_artifacts=(ArtifactSpec(name="output", remote_path="out.txt"),),
        ),
        job_id="job-2",
        local_dir=tmp_path,
    )

    assert "timeout" not in session.download_artifact_kwargs
    assert session.download_artifact_kwargs["transfer_limits"] is transfer_limits


def test_interactive_runner_forwards_explicit_unlimited_transfer_limits(tmp_path: Path) -> None:
    session = FakeSession(
        InteractiveResult(
            command="sh /tmp/wirestride/job-2/interactive.sh",
            exit_code=0,
            transcript="done\n",
            stdout="done\n",
            stderr="",
            sent_step_count=0,
        )
    )
    transfer_limits = TransferLimits()
    runner = InteractiveRunner(session, transfer_limits=transfer_limits)
    session.downloaded = {"output": (tmp_path / "out.txt",)}

    runner.run_command(
        CommandSpec(
            argv=("sh", "-c", "printf data > out.txt"),
            expected_artifacts=(ArtifactSpec(name="output", remote_path="out.txt"),),
        ),
        job_id="job-2",
        local_dir=tmp_path,
    )

    assert session.download_artifact_kwargs["transfer_limits"] is transfer_limits


def test_interactive_runner_preserves_legacy_download_artifacts_signature(tmp_path: Path) -> None:
    session = LegacyDownloadSession(
        InteractiveResult(
            command="sh /tmp/wirestride/job-2/interactive.sh",
            exit_code=0,
            transcript="done\n",
            stdout="done\n",
            stderr="",
            sent_step_count=0,
        )
    )
    runner = InteractiveRunner(session, transfer_limits=TransferLimits(max_bytes_per_second=2048))
    session.downloaded = {"output": (tmp_path / "out.txt",)}

    result = runner.run_command(
        CommandSpec(
            argv=("sh", "-c", "printf data > out.txt"),
            expected_artifacts=(ArtifactSpec(name="output", remote_path="out.txt"),),
        ),
        job_id="job-2",
        local_dir=tmp_path,
    )

    assert session.download_artifact_args[1] == tmp_path
    assert result.downloaded_artifacts["output"] == (tmp_path / "out.txt",)


def test_interactive_runner_rejects_invalid_sudo_env_names() -> None:
    session = FakeSession(
        InteractiveResult(
            command="noop",
            exit_code=0,
            transcript="",
            stdout="",
            stderr="",
        )
    )
    runner = InteractiveRunner(session)

    with pytest.raises(ValueError, match="invalid environment variable name"):
        runner.run_command(
            CommandSpec(argv=("echo", "hello"), env={"BAD=KEY": "value"}, sudo=True),
            job_id="job-invalid-env",
        )

    assert session.removed == ["/tmp/wirestride/job-invalid-env"]


def test_interactive_runner_rejects_su_for_now_and_cleans_up() -> None:
    session = FakeSession(
        InteractiveResult(
            command="noop",
            exit_code=0,
            transcript="",
            stdout="",
            stderr="",
        )
    )
    runner = InteractiveRunner(session)

    with pytest.raises(RouteValidationError, match="does not yet support su"):
        runner.run_command(
            CommandSpec(
                argv=("echo", "hello"),
                su_user="root",
                su_password="secret",
            ),
            job_id="job-su",
        )

    assert session.removed == ["/tmp/wirestride/job-su"]


def test_interactive_runner_forwards_command_timeout_to_session() -> None:
    session = FakeSession(
        InteractiveResult(
            command="sh /tmp/wirestride/job-timeout/interactive.sh",
            exit_code=0,
            transcript="done\n",
            stdout="done\n",
            stderr="",
        )
    )
    runner = InteractiveRunner(session)

    runner.run_command(
        CommandSpec(
            argv=("echo", "hello"),
            interaction=InteractionSpec(steps=(), idle_timeout=None),
            timeout=12.5,
        ),
        job_id="job-timeout",
    )

    assert session.interactive_kwargs[-1]["timeout"] == 12.5


def test_interactive_runner_rejects_unsupported_adapter() -> None:
    session = FakeSession(
        InteractiveResult(
            command="noop",
            exit_code=0,
            transcript="",
            stdout="",
            stderr="",
        )
    )
    runner = InteractiveRunner(session)

    with pytest.raises(RouteValidationError, match="only supports"):
        runner.run_tool(DummyAdapter(), CommandSpec(argv=("echo", "hello")))


def test_interactive_runner_requires_local_dir_for_artifacts() -> None:
    session = FakeSession(
        InteractiveResult(
            command="noop",
            exit_code=0,
            transcript="",
            stdout="",
            stderr="",
        )
    )
    runner = InteractiveRunner(session)

    with pytest.raises(RouteValidationError, match="require local_dir"):
        runner.run_command(
            CommandSpec(
                argv=("echo", "hello"),
                expected_artifacts=(ArtifactSpec(name="output", remote_path="/tmp/out.txt"),),
            )
        )


def test_interactive_runner_rejects_script_archive_artifacts() -> None:
    session = FakeSession(
        InteractiveResult(
            command="noop",
            exit_code=0,
            transcript="",
            stdout="",
            stderr="",
        )
    )
    runner = InteractiveRunner(session)

    with pytest.raises(RouteValidationError, match="archive_artifacts require JobRunner"):
        runner.run_tool(
            ScriptAdapter(),
            ScriptSpec(
                content="echo hi",
                interaction=InteractionSpec.from_inputs(["go"]),
                archive_artifacts=(ArchiveArtifactSpec(name="results", remote_path="results"),),
            ),
            job_id="job-archive",
            local_dir=Path("artifacts"),
        )

    assert session.removed == ["/tmp/wirestride/job-archive"]


def test_interactive_runner_cleans_up_when_interactive_launch_fails() -> None:
    session = FakeSession(
        InteractiveResult(
            command="noop",
            exit_code=0,
            transcript="",
            stdout="",
            stderr="",
        ),
        interactive_exception=InteractiveLaunchError("failed to launch interactive command: noop"),
    )
    runner = InteractiveRunner(session)

    with pytest.raises(InteractiveLaunchError, match="failed to launch"):
        runner.run_command(
            CommandSpec(
                argv=("python", "wizard.py"),
                sudo=True,
                sudo_password="topsecret",
                interaction=InteractionSpec.from_inputs(["alpha"]),
            ),
            job_id="job-launch-error",
        )

    assert "/tmp/wirestride/job-launch-error/sudo.password" in session.uploads
    assert session.removed == ["/tmp/wirestride/job-launch-error"]


def test_interactive_runner_removes_secret_files_when_run_times_out() -> None:
    session = FakeSession(
        InteractiveResult(
            command="noop",
            exit_code=0,
            transcript="",
            stdout="",
            stderr="",
        ),
        interactive_exception=TimeoutError("timed out"),
    )
    runner = InteractiveRunner(session)

    with pytest.raises(TimeoutError):
        runner.run_command(
            CommandSpec(
                argv=("python", "wizard.py"),
                sudo=True,
                sudo_password="topsecret",
                interaction=InteractionSpec.from_inputs(["alpha"]),
            ),
            job_id="job-timeout-cleanup",
        )

    assert any(
        command == (
            "rm -f -- /tmp/wirestride/job-timeout-cleanup/askpass.sh "
            "/tmp/wirestride/job-timeout-cleanup/sudo.password"
        )
        for command in session.exec_calls
    )
    assert session.removed == []


def test_interactive_runner_rejects_reserved_script_remote_names() -> None:
    session = FakeSession(
        InteractiveResult(
            command="noop",
            exit_code=0,
            transcript="",
            stdout="",
            stderr="",
        )
    )
    runner = InteractiveRunner(session)

    with pytest.raises(RouteValidationError, match="reserved for interactive runner assets"):
        runner.run_tool(
            ScriptAdapter(),
            ScriptSpec(content="echo hi", remote_name="interactive.sh"),
            job_id="job-reserved",
        )

    assert session.created == []
