"""Run a script and collect both known files and generated directories."""

from __future__ import annotations

from pathlib import Path

from wirestride import (
    ArchiveArtifactSpec,
    ArtifactSpec,
    AuthSpec,
    HopSpec,
    JobRunner,
    RemoteSession,
    RouteConnector,
    RouteSpec,
    ScriptAdapter,
    ScriptSpec,
)


def build_route() -> RouteSpec:
    auth = AuthSpec(
        key_filename=Path.home() / ".ssh" / "id_ed25519",
        known_hosts_path=Path.home() / ".ssh" / "known_hosts",
        allow_agent=False,
        look_for_keys=False,
    )
    return RouteSpec.chain(
        HopSpec(host="jump-1.example.net", user="jump", auth=auth),
        HopSpec(host="target.internal", user="hopper", auth=auth),
    )


def build_script_spec() -> ScriptSpec:
    return ScriptSpec(
        content=(
            "#!/bin/sh\n"
            "mkdir -p \"$WIRESTRIDE_WORKDIR/results\"\n"
            "printf 'summary' > \"$WIRESTRIDE_WORKDIR/summary.txt\"\n"
            "printf 'payload' > \"$WIRESTRIDE_WORKDIR/results/payload.txt\"\n"
        ),
        expected_artifacts=(ArtifactSpec(name="summary", remote_path="summary.txt"),),
        archive_artifacts=(ArchiveArtifactSpec(name="results", remote_path="results"),),
    )


def run_script(route: RouteSpec, local_dir: Path):
    adapter = ScriptAdapter()
    spec = build_script_spec()
    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_tool(adapter, spec)
        runner.wait(handle, timeout=30.0)
        return runner.collect(handle, local_dir=local_dir, adapter=adapter, spec=spec)


def main() -> None:
    result = run_script(build_route(), Path("script-artifacts"))
    print(result.downloaded_artifacts)


if __name__ == "__main__":
    main()
