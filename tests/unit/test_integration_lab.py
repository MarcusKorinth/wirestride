from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib  # Pytest 8 provides tomli on Python 3.10.

import pytest

from tests.integration._lab import (
    DOCKER_BUILD_RETRY_DELAY_SECONDS,
    LocalKeyMaterial,
    NodeRuntime,
    SshLab,
    build_docker_image,
)
from wirestride.errors import ConnectionHopError


class FakeContainer:
    def __init__(self, name: str) -> None:
        self.name = name
        self.removed = False
        self.exec_runs = []

    def remove(self, *, force: bool = False) -> None:
        assert force is True
        self.removed = True

    def exec_run(self, command):
        self.exec_runs.append(command)
        return 0, b""


class FakeImages:
    def __init__(self) -> None:
        self.built = False
        self.removed = []

    def build(self, *, path: str, tag: str, rm: bool) -> None:
        assert path
        assert tag
        assert rm is True
        self.built = True

    def remove(self, tag: str, *, force: bool) -> None:
        assert force is True
        self.removed.append(tag)


class FakeDockerApi:
    def create_endpoint_config(self, *, aliases):
        return {"aliases": aliases}

    def create_networking_config(self, config):
        return {"EndpointsConfig": config}


class FakeNetworks:
    def __init__(self) -> None:
        self.created = []
        self.fail_on_call: int | None = None

    def create(self, name: str, *, driver: str):
        if self.fail_on_call == len(self.created) + 1:
            raise RuntimeError("network create boom")
        network = SimpleNamespace(
            name=name,
            driver=driver,
            removed=False,
            connected=[],
            connect=lambda container, aliases: network.connected.append((container, aliases)),
            remove=lambda: setattr(network, "removed", True),
        )
        self.created.append(network)
        return network


class FakeContainers:
    def __init__(self, container: FakeContainer) -> None:
        self.container = container
        self.run_kwargs = []

    def run(self, *args, **kwargs):
        self.run_kwargs.append((args, kwargs))
        return self.container


class FakeDockerClient:
    def __init__(self, *, container: FakeContainer | None = None) -> None:
        self.images = FakeImages()
        self.networks = FakeNetworks()
        self.containers = FakeContainers(container or FakeContainer("node"))
        self.api = FakeDockerApi()
        self.closed = False

    def ping(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True


def test_build_docker_image_retries_transient_build_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    attempts = 0
    sleeps = []

    class FlakyImages:
        def build(self, **kwargs):
            nonlocal attempts
            attempts += 1
            assert kwargs == {"path": str(tmp_path), "tag": "wirestride-test", "rm": True}
            if attempts < 3:
                raise RuntimeError("apt index 404")
            return "image"

    monkeypatch.setattr("tests.integration._lab._sleep", lambda seconds: sleeps.append(seconds))

    result = build_docker_image(SimpleNamespace(images=FlakyImages()), path=tmp_path, tag="wirestride-test")

    assert result == "image"
    assert attempts == 3
    assert sleeps == [DOCKER_BUILD_RETRY_DELAY_SECONDS, DOCKER_BUILD_RETRY_DELAY_SECONDS]


def test_build_docker_image_reraises_last_build_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    attempts = 0
    sleeps = []

    class FailingImages:
        def build(self, **kwargs):
            nonlocal attempts
            attempts += 1
            raise RuntimeError(f"apt index 404 attempt {attempts}")

    monkeypatch.setattr("tests.integration._lab._sleep", lambda seconds: sleeps.append(seconds))

    with pytest.raises(RuntimeError, match="attempt 3"):
        build_docker_image(SimpleNamespace(images=FailingImages()), path=tmp_path, tag="wirestride-test")

    assert attempts == 3
    assert sleeps == [DOCKER_BUILD_RETRY_DELAY_SECONDS, DOCKER_BUILD_RETRY_DELAY_SECONDS]


def test_supervision_scenario_accepts_wrapped_host_key_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scenario_path = (
        Path(__file__).parents[1]
        / "integration"
        / "assets"
        / "supervision-node"
        / "scenario.py"
    )
    spec = importlib.util.spec_from_file_location("supervision_node_scenario_test", scenario_path)
    assert spec is not None
    assert spec.loader is not None
    scenario = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scenario)

    class FakeConnector:
        def __init__(self, route) -> None:
            self.route = route

        def connect(self):
            raise ConnectionHopError(0, "127.0.0.1", "Server not found in known_hosts")

    monkeypatch.setattr(scenario, "RouteConnector", FakeConnector)

    assert scenario._expect_connection_failure(object(), "empty known_hosts") is True


def test_supervision_scenario_distinguishes_host_key_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scenario_path = (
        Path(__file__).parents[1]
        / "integration"
        / "assets"
        / "supervision-node"
        / "scenario.py"
    )
    spec = importlib.util.spec_from_file_location("supervision_node_scenario_mismatch_test", scenario_path)
    assert spec is not None
    assert spec.loader is not None
    scenario = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scenario)

    class MissingHostConnector:
        def __init__(self, route) -> None:
            self.route = route

        def connect(self):
            raise ConnectionHopError(0, "127.0.0.1", "Server not found in known_hosts")

    monkeypatch.setattr(scenario, "RouteConnector", MissingHostConnector)
    assert scenario._expect_connection_failure(object(), "wrong host key", expected="mismatch") is False

    class MismatchConnector:
        def __init__(self, route) -> None:
            self.route = route

        def connect(self):
            raise ConnectionHopError(0, "127.0.0.1", "Bad host key for server")

    monkeypatch.setattr(scenario, "RouteConnector", MismatchConnector)
    assert scenario._expect_connection_failure(object(), "wrong host key", expected="mismatch") is True


def test_supervision_scenario_missing_host_key_ignores_unrelated_not_found(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scenario_path = (
        Path(__file__).parents[1]
        / "integration"
        / "assets"
        / "supervision-node"
        / "scenario.py"
    )
    spec = importlib.util.spec_from_file_location("supervision_node_scenario_missing_test", scenario_path)
    assert spec is not None
    assert spec.loader is not None
    scenario = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scenario)

    class MissingIdentityConnector:
        def __init__(self, route) -> None:
            self.route = route

        def connect(self):
            raise ConnectionHopError(0, "127.0.0.1", "private key file not found")

    monkeypatch.setattr(scenario, "RouteConnector", MissingIdentityConnector)
    assert scenario._expect_connection_failure(object(), "empty known_hosts", expected="missing") is False


def test_supervision_scenario_wrong_host_key_uses_default_port_host_pattern() -> None:
    scenario_path = (
        Path(__file__).parents[1]
        / "integration"
        / "assets"
        / "supervision-node"
        / "scenario.py"
    )
    source = scenario_path.read_text(encoding="utf-8")

    assert "_wrong_host_key_known_hosts_lines" in source
    assert 'wrong_known_hosts.write_text(f"[127.0.0.1]:22 ' not in source
    assert 'Path(f"{KEY}.pub")' not in source


def test_supervision_scenario_wrong_host_key_matches_scanned_key_types(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    scenario_path = (
        Path(__file__).parents[1]
        / "integration"
        / "assets"
        / "supervision-node"
        / "scenario.py"
    )
    spec = importlib.util.spec_from_file_location("supervision_node_scenario_wrong_key_test", scenario_path)
    assert spec is not None
    assert spec.loader is not None
    scenario = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scenario)
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text(
        "\n".join(
            (
                "127.0.0.1 ssh-rsa real-rsa",
                "127.0.0.1 ecdsa-sha2-nistp256 real-ecdsa",
                "127.0.0.1 ssh-ed25519 real-ed25519",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    generated: list[tuple[str, list[str]]] = []

    def fake_run(args, **kwargs):
        assert kwargs["check"] is True
        assert kwargs["text"] is True
        key_kind = args[args.index("-t") + 1]
        key_path = Path(args[args.index("-f") + 1])
        public_type = {
            "rsa": "ssh-rsa",
            "ecdsa": "ecdsa-sha2-nistp256",
            "ed25519": "ssh-ed25519",
        }[key_kind]
        key_path.with_name(f"{key_path.name}.pub").write_text(
            f"{public_type} wrong-{public_type}\n",
            encoding="utf-8",
        )
        generated.append((key_kind, list(args)))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(scenario.subprocess, "run", fake_run)

    lines = scenario._wrong_host_key_known_hosts_lines(known_hosts, "127.0.0.1")

    assert lines == [
        "127.0.0.1 ssh-rsa wrong-ssh-rsa",
        "127.0.0.1 ecdsa-sha2-nistp256 wrong-ecdsa-sha2-nistp256",
        "127.0.0.1 ssh-ed25519 wrong-ssh-ed25519",
    ]
    assert [key_kind for key_kind, _args in generated] == ["rsa", "ecdsa", "ed25519"]
    assert any("-b" in args and "2048" in args for key_kind, args in generated if key_kind == "rsa")
    assert any("-b" in args and "256" in args for key_kind, args in generated if key_kind == "ecdsa")


def test_supervision_scenario_owner_status_omits_resume_handle_secrets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    scenario_path = (
        Path(__file__).parents[1]
        / "integration"
        / "assets"
        / "supervision-node"
        / "scenario.py"
    )
    spec = importlib.util.spec_from_file_location("supervision_node_scenario_status_test", scenario_path)
    assert spec is not None
    assert spec.loader is not None
    scenario = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scenario)

    class StopOwnerLoop(Exception):
        pass

    class FakeHandle:
        batch_id = "batch-1"

        def to_dict(self, *, include_secrets: bool = False):
            return {
                "batch_id": self.batch_id,
                "job_token": "secret-token" if include_secrets else None,
            }

    class FakeBatchRunner:
        def __init__(self, *, remote_base_dir: str) -> None:
            assert remote_base_dir == "/tmp/wirestride"

        def start(self, *args, **kwargs):
            del args, kwargs
            return FakeHandle()

        def harvest(self, *args, **kwargs):
            del args, kwargs
            return {}

    monkeypatch.setattr(scenario, "BatchRunner", FakeBatchRunner)
    monkeypatch.setattr(scenario.time, "sleep", lambda _seconds: (_ for _ in ()).throw(StopOwnerLoop()))
    status_path = tmp_path / "owner-started.json"

    with pytest.raises(StopOwnerLoop):
        scenario.owner_main(
            {
                "label": "capture",
                "route": scenario.ROUTE,
                "state_dir": str(tmp_path / "guardian"),
                "final_dir": str(tmp_path / "final"),
                "harvest_dir": str(tmp_path / "harvest"),
                "remote_base": "/tmp/wirestride",
                "status": str(status_path),
                "harvest_status": str(tmp_path / "owner-harvested.json"),
            }
        )

    payload = json.loads(status_path.read_text(encoding="utf-8"))
    assert payload == {"batch_id": "batch-1", "label": "capture"}


def test_supervision_scenario_waits_through_retryable_recovery_failures() -> None:
    scenario_path = (
        Path(__file__).parents[1]
        / "integration"
        / "assets"
        / "supervision-node"
        / "scenario.py"
    )
    spec = importlib.util.spec_from_file_location("supervision_node_scenario_recovery_test", scenario_path)
    assert spec is not None
    assert spec.loader is not None
    scenario = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scenario)

    assert not scenario._recovery_collected(
        SimpleNamespace(state=scenario.SupervisionState.RECOVERY_FAILED)
    )
    assert not scenario._recovery_collected(
        SimpleNamespace(state=scenario.SupervisionState.CLEANUP_FAILED, remote_registry={})
    )
    assert scenario._recovery_collected(SimpleNamespace(state=scenario.SupervisionState.COLLECTED))


def test_supervision_node_dockerfile_pins_paramiko_to_package_contract() -> None:
    repo_root = Path(__file__).parents[2]
    pyproject = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    paramiko_requirements = [
        dependency
        for dependency in pyproject["project"]["dependencies"]
        if dependency.startswith("paramiko")
    ]
    assert len(paramiko_requirements) == 1
    dockerfile = (
        repo_root
        / "tests"
        / "integration"
        / "assets"
        / "supervision-node"
        / "Dockerfile"
    ).read_text(encoding="utf-8")

    assert f'RUN pip install --no-cache-dir "{paramiko_requirements[0]}"' in dockerfile.splitlines()


def test_supervision_node_prepares_private_watchdog_base_before_sshd() -> None:
    repo_root = Path(__file__).parents[2]
    entrypoint = (
        repo_root
        / "tests"
        / "integration"
        / "assets"
        / "supervision-node"
        / "entrypoint.sh"
    ).read_text(encoding="utf-8")

    assert "remote_base=/tmp/wirestride" in entrypoint
    assert 'if [ -e "${remote_base}" ] || [ -L "${remote_base}" ]; then' in entrypoint
    assert 'install -d -m 0700 -o hopper -g hopper -- "${remote_base}"' in entrypoint
    assert 'test "$(stat -c %u -- "${remote_base}")" = "$(id -u hopper)"' in entrypoint
    assert 'test "$(stat -c %g -- "${remote_base}")" = "$(id -g hopper)"' in entrypoint
    assert 'test "$(stat -c %a -- "${remote_base}")" = 700' in entrypoint
    assert entrypoint.index("remote_base=/tmp/wirestride") < entrypoint.index("/usr/sbin/sshd")


def test_ssh_lab_cleans_partial_startup_on_exception(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = FakeDockerClient()
    monkeypatch.setitem(sys.modules, "docker", SimpleNamespace(from_env=lambda: client))

    container = FakeContainer("jump1")

    def fake_key(self, name: str, passphrase: str | None = None) -> LocalKeyMaterial:
        del self
        return LocalKeyMaterial(
            name=name,
            private_key_path=tmp_path / f"{name}.key",
            public_key_line=f"ssh-rsa fake {name}\n",
            passphrase=passphrase,
        )

    def fake_start_node(self, node_name: str, *, sudo_mode: str) -> NodeRuntime:
        del sudo_mode
        if node_name == "jump1":
            return NodeRuntime(name=node_name, container=container, host_public_key_line="ssh-rsa jump1")
        raise RuntimeError("boom after partial startup")

    monkeypatch.setattr(SshLab, "_create_local_key", fake_key)
    monkeypatch.setattr(SshLab, "_start_node", fake_start_node)

    lab = SshLab(tmp_path)

    with pytest.raises(RuntimeError, match="boom after partial startup"):
        lab.__enter__()

    assert container.removed is True
    assert all(network.removed for network in client.networks.created)
    assert client.images.removed == [lab.image_tag]
    assert client.closed is True
    assert lab.workspace is not None
    assert not lab.workspace.exists()


def test_ssh_lab_cleans_partially_created_networks_on_network_create_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeDockerClient()
    client.networks.fail_on_call = 2
    monkeypatch.setitem(sys.modules, "docker", SimpleNamespace(from_env=lambda: client))

    lab = SshLab(tmp_path)

    with pytest.raises(RuntimeError, match="network create boom"):
        lab.__enter__()

    assert len(client.networks.created) == 1
    assert client.networks.created[0].removed is True
    assert client.images.removed == [lab.image_tag]
    assert client.closed is True
    assert lab.workspace is not None
    assert not lab.workspace.exists()


def test_ssh_lab_initial_start_skips_optional_capture_targets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeDockerClient()
    monkeypatch.setitem(sys.modules, "docker", SimpleNamespace(from_env=lambda: client))
    started: list[str] = []

    def fake_key(self, name: str, passphrase: str | None = None) -> LocalKeyMaterial:
        del self
        return LocalKeyMaterial(
            name=name,
            private_key_path=tmp_path / f"{name}.key",
            public_key_line=f"ssh-rsa fake {name}\n",
            passphrase=passphrase,
        )

    def fake_start_node(self, node_name: str, *, sudo_mode: str) -> NodeRuntime:
        del self, sudo_mode
        started.append(node_name)
        return NodeRuntime(
            name=node_name,
            container=FakeContainer(node_name),
            host_public_key_line=f"ssh-rsa {node_name}",
        )

    monkeypatch.setattr(SshLab, "_create_local_key", fake_key)
    monkeypatch.setattr(SshLab, "_start_node", fake_start_node)
    monkeypatch.setattr(SshLab, "_wait_for_log", lambda *args, **kwargs: None)
    monkeypatch.setattr(SshLab, "_wait_for_port", lambda *args, **kwargs: None)
    monkeypatch.setattr(SshLab, "_resolve_port", lambda *args, **kwargs: 2222)
    lab = SshLab(tmp_path)

    try:
        lab.__enter__()
        assert "targethardened" not in started
        assert "targetbusybox" not in started
        assert "targethardenedbusybox" not in started
        assert {"jump1", "jump2", "jump3", "target", "targetcap", "targetpw"}.issubset(started)
    finally:
        lab.__exit__(None, None, None)


def test_ssh_lab_removes_container_when_network_attach_fails(tmp_path: Path) -> None:
    container = FakeContainer("jump1")
    client = FakeDockerClient(container=container)
    lab = SshLab(tmp_path)
    lab.client = client
    lab.workspace = tmp_path
    lab.networks = {
        "j1-j2": SimpleNamespace(name="j1-j2", connect=lambda container, aliases: None),
        "j1-target": SimpleNamespace(
            name="j1-target",
            connect=lambda container, aliases: (_ for _ in ()).throw(RuntimeError("attach boom")),
        ),
    }
    lab.keys = {
        "shared": LocalKeyMaterial("shared", tmp_path / "shared.key", "ssh-rsa shared\n"),
        "passphrase": LocalKeyMaterial("passphrase", tmp_path / "passphrase.key", "ssh-rsa passphrase\n"),
        "jump1": LocalKeyMaterial("jump1", tmp_path / "jump1.key", "ssh-rsa jump1\n"),
    }

    with pytest.raises(RuntimeError, match="attach boom"):
        lab._start_node("jump1", sudo_mode="nopasswd")

    assert container.removed is True


def test_ssh_lab_route_to_hardened_target_starts_node_lazily(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    lab = SshLab(tmp_path)
    lab.workspace = tmp_path
    lab.jump1_port = 2222
    lab.known_hosts_path = tmp_path / "known_hosts"
    lab.keys = {
        "shared": LocalKeyMaterial("shared", tmp_path / "shared.key", "ssh-rsa shared\n"),
        "passphrase": LocalKeyMaterial("passphrase", tmp_path / "passphrase.key", "ssh-rsa passphrase\n"),
        "jump1": LocalKeyMaterial("jump1", tmp_path / "jump1.key", "ssh-rsa jump1\n"),
        "targethardened": LocalKeyMaterial(
            "targethardened",
            tmp_path / "targethardened.key",
            "ssh-rsa targethardened\n",
        ),
    }
    lab.nodes = {
        "jump1": NodeRuntime("jump1", FakeContainer("jump1"), "ssh-rsa jump1"),
    }
    started: list[tuple[str, str]] = []

    def fake_start_node(node_name: str, *, sudo_mode: str) -> NodeRuntime:
        started.append((node_name, sudo_mode))
        return NodeRuntime(
            name=node_name,
            container=FakeContainer(node_name),
            host_public_key_line=f"ssh-rsa {node_name}",
        )

    monkeypatch.setattr(lab, "_start_node", fake_start_node)
    monkeypatch.setattr(lab, "_wait_for_log", lambda *args, **kwargs: None)

    route = lab.route_to_target(hardened_sudo=True, hop_count=1)

    assert started == [("targethardened", "tcpdump_only")]
    assert route.hops[-1].host == "targethardened1"
    assert "targethardened1 ssh-rsa targethardened" in lab.known_hosts_path.read_text(encoding="utf-8")


def test_ssh_lab_route_to_hardened_busybox_target_starts_combined_node_lazily(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    lab = SshLab(tmp_path)
    lab.workspace = tmp_path
    lab.jump1_port = 2222
    lab.known_hosts_path = tmp_path / "known_hosts"
    lab.keys = {
        "shared": LocalKeyMaterial("shared", tmp_path / "shared.key", "ssh-rsa shared\n"),
        "passphrase": LocalKeyMaterial("passphrase", tmp_path / "passphrase.key", "ssh-rsa passphrase\n"),
        "jump1": LocalKeyMaterial("jump1", tmp_path / "jump1.key", "ssh-rsa jump1\n"),
        "targethardenedbusybox": LocalKeyMaterial(
            "targethardenedbusybox",
            tmp_path / "targethardenedbusybox.key",
            "ssh-rsa targethardenedbusybox\n",
        ),
    }
    lab.nodes = {
        "jump1": NodeRuntime("jump1", FakeContainer("jump1"), "ssh-rsa jump1"),
    }
    started: list[tuple[str, str]] = []

    def fake_start_node(node_name: str, *, sudo_mode: str) -> NodeRuntime:
        started.append((node_name, sudo_mode))
        return NodeRuntime(
            name=node_name,
            container=FakeContainer(node_name),
            host_public_key_line=f"ssh-rsa {node_name}",
        )

    monkeypatch.setattr(lab, "_start_node", fake_start_node)
    monkeypatch.setattr(lab, "_wait_for_log", lambda *args, **kwargs: None)

    route = lab.route_to_target(hardened_sudo=True, busybox=True, hop_count=1)

    assert started == [("targethardenedbusybox", "tcpdump_only")]
    assert route.hops[-1].host == "targethardenedbusybox1"
    assert "targethardenedbusybox1 ssh-rsa targethardenedbusybox" in lab.known_hosts_path.read_text(
        encoding="utf-8"
    )


@pytest.mark.parametrize(
    "options",
    [
        {"password_sudo": True, "busybox": True},
        {"file_cap_tcpdump": True, "hardened_sudo": True},
        {"password_sudo": True, "file_cap_tcpdump": True},
    ],
)
def test_ssh_lab_route_rejects_conflicting_capture_target_options(
    options: dict[str, bool],
    tmp_path: Path,
) -> None:
    lab = SshLab(tmp_path)

    with pytest.raises(ValueError, match="mutually exclusive"):
        lab.route_to_target(**options)


def test_ssh_lab_starts_container_on_first_topology_network(tmp_path: Path) -> None:
    container = FakeContainer("jump1")
    client = FakeDockerClient(container=container)
    lab = SshLab(tmp_path)
    lab.client = client
    lab.workspace = tmp_path
    lab.networks = {
        "j1-j2": client.networks.create("lab-j1-j2", driver="bridge"),
        "j1-target": client.networks.create("lab-j1-target", driver="bridge"),
    }
    lab.keys = {
        "shared": LocalKeyMaterial("shared", tmp_path / "shared.key", "ssh-rsa shared\n"),
        "passphrase": LocalKeyMaterial("passphrase", tmp_path / "passphrase.key", "ssh-rsa passphrase\n"),
        "jump1": LocalKeyMaterial("jump1", tmp_path / "jump1.key", "ssh-rsa jump1\n"),
    }

    lab._start_node("jump1", sudo_mode="nopasswd")

    run_kwargs = client.containers.run_kwargs[0][1]
    assert run_kwargs["network"] == "lab-j1-j2"
    assert run_kwargs["networking_config"] == {"lab-j1-j2": {"aliases": ["jump1"]}}
    assert lab.networks["j1-j2"].connected == []
    assert lab.networks["j1-target"].connected == [(container, ["jump1"])]
