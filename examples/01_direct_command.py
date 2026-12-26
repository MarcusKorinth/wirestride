"""Run one detached command on a routed target and collect its result."""

from __future__ import annotations

from pathlib import Path

from wirestride import AuthSpec, CommandSpec, HopSpec, JobRunner, RemoteSession, RouteConnector, RouteSpec


def build_route() -> RouteSpec:
    auth = AuthSpec(
        key_filename=Path.home() / ".ssh" / "id_ed25519",
        known_hosts_path=Path.home() / ".ssh" / "known_hosts",
        allow_agent=False,
        look_for_keys=False,
    )
    return RouteSpec.direct(HopSpec(host="target.internal", user="hopper", auth=auth))


def build_command_spec() -> CommandSpec:
    return CommandSpec(argv=("sh", "-c", "printf 'hello from wirestride'"))


def run_command(route: RouteSpec, local_dir: Path):
    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_command(build_command_spec())
        runner.wait(handle, timeout=30.0)
        return runner.collect(handle, local_dir=local_dir)


def main() -> None:
    result = run_command(build_route(), Path("command-artifacts"))
    print(result.exit_code)
    print(result.stdout)


if __name__ == "__main__":
    main()
