from __future__ import annotations

import shutil
import socket
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

import paramiko

from wirestride import AuthSpec, HopSpec, RouteSpec

DOCKER_BUILD_ATTEMPTS = 3
DOCKER_BUILD_RETRY_DELAY_SECONDS = 2.0
_sleep = time.sleep


@dataclass(frozen=True)
class LocalKeyMaterial:
    name: str
    private_key_path: Path
    public_key_line: str
    passphrase: str | None = None


def build_docker_image(
    client,
    *,
    path: Path | str,
    tag: str,
    rm: bool = True,
    attempts: int = DOCKER_BUILD_ATTEMPTS,
    retry_delay_seconds: float = DOCKER_BUILD_RETRY_DELAY_SECONDS,
):
    total_attempts = max(1, attempts)
    last_error: Exception | None = None
    for attempt in range(total_attempts):
        try:
            return client.images.build(path=str(path), tag=tag, rm=rm)
        except Exception as exc:  # noqa: BLE001 - docker build failures may be SDK or transient OS package errors
            last_error = exc
            if attempt < total_attempts - 1:
                _sleep(retry_delay_seconds)
    assert last_error is not None
    raise last_error


@dataclass
class NodeRuntime:
    name: str
    container: object
    host_public_key_line: str


class SshLab:
    def __init__(self, assets_dir: Path) -> None:
        self.assets_dir = assets_dir
        self.client = None
        self.networks: dict[str, object] = {}
        self.workspace: Path | None = None
        self.image_tag = f"wirestride-ssh-node:{uuid4().hex[:12]}"
        self.network_name = f"wirestride-net-{uuid4().hex[:10]}"
        self.nodes: dict[str, NodeRuntime] = {}
        self.keys: dict[str, LocalKeyMaterial] = {}
        self.jump1_port: int | None = None
        self.known_hosts_path: Path | None = None
        self.sudo_password = "wirestride-sudo"

    def __enter__(self) -> SshLab:
        import docker

        try:
            self.client = docker.from_env()
            self.client.ping()
            self.workspace = Path(tempfile.mkdtemp(prefix="wirestride-it-"))
            build_docker_image(self.client, path=self.assets_dir, tag=self.image_tag)
            for network_key in ("j1-j2", "j2-j3", "j1-target", "j2-target", "j3-target"):
                self.networks[network_key] = self.client.networks.create(
                    f"{self.network_name}-{network_key}",
                    driver="bridge",
                )

            self.keys = {
                "shared": self._create_local_key("shared"),
                "passphrase": self._create_local_key("passphrase", passphrase="wirestride-passphrase"),
                "jump1": self._create_local_key("jump1"),
                "jump2": self._create_local_key("jump2"),
                "jump3": self._create_local_key("jump3"),
                "target": self._create_local_key("target"),
                "targetcap": self._create_local_key("targetcap"),
                "targetpw": self._create_local_key("targetpw"),
                "targethardened": self._create_local_key("targethardened"),
                "targetbusybox": self._create_local_key("targetbusybox"),
                "targethardenedbusybox": self._create_local_key("targethardenedbusybox"),
            }

            for node_name in (
                "jump1",
                "jump2",
                "jump3",
                "target",
                "targetcap",
                "targetpw",
            ):
                runtime = self._start_node(
                    node_name,
                    sudo_mode=self._sudo_mode_for_node(node_name),
                )
                self.nodes[node_name] = runtime

            for runtime in self.nodes.values():
                self._wait_for_log(runtime.container, "Server listening on 0.0.0.0 port 22.")

            self.jump1_port = self._resolve_port(self.nodes["jump1"].container)
            self._wait_for_port("127.0.0.1", self.jump1_port)

            self.known_hosts_path = self.workspace / "known_hosts"
            self._write_known_hosts()
            return self
        except Exception:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, exc_type, exc, tb) -> None:
        for runtime in reversed(tuple(self.nodes.values())):
            try:
                runtime.container.remove(force=True)
            except Exception:
                pass
        self.nodes.clear()
        for network in reversed(tuple(self.networks.values())):
            try:
                network.remove()
            except Exception:
                pass
        self.networks.clear()
        if self.client is not None:
            try:
                self.client.images.remove(self.image_tag, force=True)
            except Exception:
                pass
            self.client.close()
        if self.workspace is not None and self.workspace.exists():
            shutil.rmtree(self.workspace, ignore_errors=True)

    def route_to_jump1(self, *, passphrase: bool = False, distinct_keys: bool = False) -> RouteSpec:
        if self.jump1_port is None or self.known_hosts_path is None:
            raise RuntimeError("lab not started")

        if distinct_keys:
            shared_auth = None
        else:
            key = self.keys["passphrase"] if passphrase else self.keys["shared"]
            shared_auth = AuthSpec(
                key_filename=key.private_key_path,
                passphrase=key.passphrase,
                known_hosts_path=self.known_hosts_path,
            )

        def auth_for(node_name: str) -> AuthSpec:
            if shared_auth is not None:
                return shared_auth
            key = self.keys[node_name]
            return AuthSpec(
                key_filename=key.private_key_path,
                known_hosts_path=self.known_hosts_path,
            )

        return RouteSpec(hops=(HopSpec(host="127.0.0.1", port=self.jump1_port, user="hopper", auth=auth_for("jump1")),))

    def route_to_target(
        self,
        *,
        passphrase: bool = False,
        distinct_keys: bool = False,
        hop_count: int = 3,
        password_sudo: bool = False,
        file_cap_tcpdump: bool = False,
        hardened_sudo: bool = False,
        busybox: bool = False,
    ) -> RouteSpec:
        if hop_count not in (1, 2, 3):
            raise ValueError("hop_count must be 1, 2, or 3")
        if sum((password_sudo, file_cap_tcpdump)) > 1 or (
            (password_sudo or file_cap_tcpdump) and (hardened_sudo or busybox)
        ):
            raise ValueError(
                "password_sudo and file_cap_tcpdump are mutually exclusive with each other "
                "and with hardened_sudo/busybox"
            )
        direct = self.route_to_jump1(passphrase=passphrase, distinct_keys=distinct_keys)
        if self.known_hosts_path is None:
            raise RuntimeError("lab not started")
        if password_sudo:
            base_target_name = "targetpw"
        elif file_cap_tcpdump:
            base_target_name = "targetcap"
        elif hardened_sudo and busybox:
            base_target_name = "targethardenedbusybox"
        elif hardened_sudo:
            base_target_name = "targethardened"
        elif busybox:
            base_target_name = "targetbusybox"
        else:
            base_target_name = "target"
        self._ensure_node_started(base_target_name)
        target_name = f"{base_target_name}{hop_count}"

        if distinct_keys:
            shared_auth = None
        else:
            key = self.keys["passphrase"] if passphrase else self.keys["shared"]
            shared_auth = AuthSpec(
                key_filename=key.private_key_path,
                passphrase=key.passphrase,
                known_hosts_path=self.known_hosts_path,
            )

        def auth_for(node_name: str) -> AuthSpec:
            if shared_auth is not None:
                return shared_auth
            key = self.keys[node_name]
            return AuthSpec(
                key_filename=key.private_key_path,
                known_hosts_path=self.known_hosts_path,
            )

        hops = [direct.hops[0]]
        if hop_count >= 2:
            hops.append(HopSpec(host="jump2", user="hopper", auth=auth_for("jump2")))
        if hop_count >= 3:
            hops.append(HopSpec(host="jump3", user="hopper", auth=auth_for("jump3")))
        hops.append(HopSpec(host=target_name, user="hopper", auth=auth_for(base_target_name)))
        return RouteSpec(hops=tuple(hops))

    def generate_loopback_traffic(self, *, password_sudo: bool = False) -> None:
        target_name = "targetpw" if password_sudo else "target"
        self.generate_loopback_traffic_on(target_name)

    def generate_loopback_traffic_on(self, node_name: str) -> None:
        self._ensure_node_started(node_name)
        node = self.nodes[node_name].container
        exit_code, output = node.exec_run(["ping", "-c", "4", "127.0.0.1"])
        if exit_code != 0:
            raise RuntimeError(output.decode("utf-8", errors="replace"))

    def _ensure_node_started(self, node_name: str) -> None:
        if node_name in self.nodes:
            return
        runtime = self._start_node(
            node_name,
            sudo_mode=self._sudo_mode_for_node(node_name),
        )
        self.nodes[node_name] = runtime
        self._wait_for_log(runtime.container, "Server listening on 0.0.0.0 port 22.")
        self._write_known_hosts()

    def _write_known_hosts(self) -> None:
        if self.known_hosts_path is None or self.jump1_port is None:
            raise RuntimeError("lab not started")
        lines: list[str] = []
        for node_name, runtime in self.nodes.items():
            if node_name == "jump1":
                lines.append(f"[127.0.0.1]:{self.jump1_port} {runtime.host_public_key_line}")
                continue
            for _, aliases in self._network_specs_for_node(node_name):
                for alias in aliases:
                    lines.append(f"{alias} {runtime.host_public_key_line}")
        self.known_hosts_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def _create_local_key(self, name: str, passphrase: str | None = None) -> LocalKeyMaterial:
        if self.workspace is None:
            raise RuntimeError("workspace not initialized")
        private_key_path = self.workspace / f"{name}_id_rsa"
        rsa_key = paramiko.RSAKey.generate(2048)
        rsa_key.write_private_key_file(str(private_key_path), password=passphrase)
        public_key_line = f"{rsa_key.get_name()} {rsa_key.get_base64()} {name}\n"
        return LocalKeyMaterial(
            name=name,
            private_key_path=private_key_path,
            public_key_line=public_key_line,
            passphrase=passphrase,
        )

    def _start_node(self, node_name: str, *, sudo_mode: str) -> NodeRuntime:
        if self.workspace is None or self.client is None or not self.networks:
            raise RuntimeError("lab not initialized")

        node_dir = self.workspace / node_name
        node_dir.mkdir(parents=True, exist_ok=True)
        host_key = paramiko.RSAKey.generate(2048)
        host_private = node_dir / "ssh_host_rsa_key"
        host_public = node_dir / "ssh_host_rsa_key.pub"
        host_key.write_private_key_file(str(host_private))
        host_public_line = f"{host_key.get_name()} {host_key.get_base64()}"
        host_public.write_text(host_public_line + "\n", encoding="utf-8")

        authorized_keys = "".join(
            [
                self.keys["shared"].public_key_line,
                self.keys["passphrase"].public_key_line,
                self.keys[node_name].public_key_line,
            ]
        )
        (node_dir / "authorized_keys").write_text(authorized_keys, encoding="utf-8")

        network_specs = self._network_specs_for_node(node_name)
        primary_network_name, primary_aliases = network_specs[0]
        primary_network = self.networks[primary_network_name]
        endpoint_config = self.client.api.create_endpoint_config(aliases=primary_aliases)
        networking_config = {primary_network.name: endpoint_config}
        container = self.client.containers.run(
            self.image_tag,
            detach=True,
            remove=True,
            name=f"{self.network_name}-{node_name}",
            hostname=node_name,
            environment={
                "SSH_USER": "hopper",
                "SUDO_MODE": sudo_mode,
                "USER_PASSWORD": self.sudo_password,
                "ENABLE_TCPDUMP_FILE_CAPS": "1" if self._tcpdump_file_caps_enabled_for_node(node_name) else "0",
                "INSTALL_BUSYBOX_STAT_SHIM": (
                    "1" if node_name in {"targetbusybox", "targethardenedbusybox"} else "0"
                ),
            },
            volumes={str(node_dir): {"bind": "/etc/wirestride", "mode": "ro"}},
            ports={"22/tcp": None} if node_name == "jump1" else None,
            cap_add=(
                ["NET_ADMIN", "NET_RAW"]
                if node_name
                in {
                    "target",
                    "targetcap",
                    "targetpw",
                    "targethardened",
                    "targetbusybox",
                    "targethardenedbusybox",
                }
                else None
            ),
            network=primary_network.name,
            networking_config=networking_config,
        )
        try:
            for network_name, aliases in network_specs[1:]:
                self.networks[network_name].connect(container, aliases=aliases)
        except Exception:
            try:
                container.remove(force=True)
            except Exception:
                pass
            raise
        return NodeRuntime(
            name=node_name,
            container=container,
            host_public_key_line=host_public_line,
        )

    @staticmethod
    def _tcpdump_file_caps_enabled_for_node(node_name: str) -> bool:
        return node_name == "targetcap"

    @staticmethod
    def _sudo_mode_for_node(node_name: str) -> str:
        if node_name == "targetpw":
            return "password"
        if node_name == "targetcap":
            return "none"
        if node_name in {"targethardened", "targethardenedbusybox"}:
            return "tcpdump_only"
        return "nopasswd"

    @staticmethod
    def _network_specs_for_node(node_name: str) -> tuple[tuple[str, list[str]], ...]:
        if node_name == "jump1":
            return (
                ("j1-j2", ["jump1"]),
                ("j1-target", ["jump1"]),
            )
        if node_name == "jump2":
            return (
                ("j1-j2", ["jump2"]),
                ("j2-j3", ["jump2"]),
                ("j2-target", ["jump2"]),
            )
        if node_name == "jump3":
            return (
                ("j2-j3", ["jump3"]),
                ("j3-target", ["jump3"]),
            )
        if node_name == "target":
            return (
                ("j1-target", ["target1"]),
                ("j2-target", ["target2"]),
                ("j3-target", ["target3"]),
            )
        if node_name == "targetcap":
            return (
                ("j1-target", ["targetcap1"]),
                ("j2-target", ["targetcap2"]),
                ("j3-target", ["targetcap3"]),
            )
        if node_name == "targetpw":
            return (
                ("j1-target", ["targetpw1"]),
                ("j2-target", ["targetpw2"]),
                ("j3-target", ["targetpw3"]),
            )
        if node_name == "targethardened":
            return (
                ("j1-target", ["targethardened1"]),
                ("j2-target", ["targethardened2"]),
                ("j3-target", ["targethardened3"]),
            )
        if node_name == "targetbusybox":
            return (
                ("j1-target", ["targetbusybox1"]),
                ("j2-target", ["targetbusybox2"]),
                ("j3-target", ["targetbusybox3"]),
            )
        if node_name == "targethardenedbusybox":
            return (
                ("j1-target", ["targethardenedbusybox1"]),
                ("j2-target", ["targethardenedbusybox2"]),
                ("j3-target", ["targethardenedbusybox3"]),
            )
        raise RuntimeError(f"unsupported lab node: {node_name}")

    def _resolve_port(self, container) -> int:
        container.reload()
        ports = container.attrs["NetworkSettings"]["Ports"]
        return int(ports["22/tcp"][0]["HostPort"])

    def _wait_for_log(self, container, phrase: str, timeout: float = 30.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            logs = container.logs().decode("utf-8", errors="replace")
            if phrase in logs:
                return
            time.sleep(0.25)
        raise RuntimeError(f"container did not emit expected log line: {phrase}")

    def _wait_for_port(self, host: str, port: int, timeout: float = 30.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                with socket.create_connection((host, port), timeout=1.0):
                    return
            except OSError:
                time.sleep(0.25)
        raise RuntimeError(f"port {host}:{port} did not become reachable")
