"""Self-contained example for interactive multi-hop command/script execution."""

from __future__ import annotations

from pathlib import Path

from wirestride import (
    ArtifactSpec,
    AuthSpec,
    CommandSpec,
    HopSpec,
    InteractionSpec,
    InteractionStep,
    InteractiveRunner,
    RemoteSession,
    RouteConnector,
    RouteSpec,
    ScriptAdapter,
    ScriptSpec,
)


def build_shared_auth() -> AuthSpec:
    return AuthSpec(
        key_filename=Path.home() / ".ssh" / "id_ed25519",
        known_hosts_path=Path.home() / ".ssh" / "known_hosts",
        allow_agent=False,
        look_for_keys=False,
    )


def build_route() -> RouteSpec:
    auth = build_shared_auth()
    return RouteSpec(
        hops=(
            HopSpec(host="jump-1.example.net", user="jump", auth=auth),
            HopSpec(host="jump-2.internal", user="jump", auth=auth),
            HopSpec(host="target.internal", user="hopper", auth=auth),
        )
    )


def run_interactive_command(route: RouteSpec) -> None:
    spec = CommandSpec(
        argv=(
            "sh",
            "-c",
            "printf 'Name: '; IFS= read -r name; printf 'Hello %s\\n' \"$name\"",
        ),
        interaction=InteractionSpec.from_inputs(["alice"]),
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = InteractiveRunner(session)
        result = runner.run_command(spec, job_id="interactive-command")

    print("interactive command exit:", result.exit_code)
    print(result.stdout)


def run_interactive_sudo_script(route: RouteSpec) -> None:
    output_path = "/tmp/wirestride-interactive-example.txt"
    spec = ScriptSpec(
        content=(
            "#!/bin/sh\n"
            "printf 'User: '\n"
            "IFS= read -r user\n"
            "printf 'Password: '\n"
            "IFS= read -r password\n"
            f"printf '%s:%s' \"$user\" \"$password\" > {output_path}\n"
        ),
        interaction=InteractionSpec(
            steps=(
                InteractionStep(input_text="alice", wait_for="User:"),
                InteractionStep(input_text="s3cr3t", wait_for="Password:", sensitive=True),
            ),
        ),
        expected_artifacts=(ArtifactSpec(name="result", remote_path=output_path),),
        sudo=True,
        sudo_password="replace-me",
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = InteractiveRunner(session)
        result = runner.run_tool(
            ScriptAdapter(),
            spec,
            job_id="interactive-script",
            local_dir=Path("interactive-artifacts"),
        )

    print("interactive sudo script exit:", result.exit_code)
    print(result.downloaded_artifacts)


def main() -> None:
    route = build_route()
    run_interactive_command(route)
    run_interactive_sudo_script(route)


if __name__ == "__main__":
    main()
