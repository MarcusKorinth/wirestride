from __future__ import annotations

import socket
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import Thread
from typing import Any

import paramiko  # type: ignore[import-untyped,unused-ignore]
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from wirestride import AuthSpec, HopSpec, RouteConnector, RouteSpec


class _RecordingServer(paramiko.ServerInterface):
    def __init__(self, *, public_key: paramiko.PKey, password: str) -> None:
        self.public_key = public_key
        self.password = password
        self.methods: list[str] = []

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        self.methods.append("publickey")
        if username == "alice" and key == self.public_key:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username: str, password: str) -> int:
        self.methods.append("password")
        if username == "alice" and password == self.password:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username: str) -> str:
        return "publickey,password"


@contextmanager
def _paramiko_server(
    *,
    host_key: paramiko.PKey,
    public_key: paramiko.PKey,
    password: str,
) -> Iterator[tuple[int, _RecordingServer]]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10.0)
    server = _RecordingServer(public_key=public_key, password=password)
    state: dict[str, Any] = {}

    def serve() -> None:
        try:
            connection, _ = listener.accept()
            transport = paramiko.Transport(connection)
            state["transport"] = transport
            transport.add_server_key(host_key)
            transport.start_server(server=server)
            transport.join()
        except BaseException as exc:
            state["error"] = exc

    worker = Thread(target=serve, daemon=True)
    worker.start()
    try:
        yield listener.getsockname()[1], server
    finally:
        transport = state.get("transport")
        if transport is not None:
            transport.close()
        listener.close()
        worker.join(timeout=5.0)
        assert not worker.is_alive()
        if "error" in state:
            raise state["error"]


@pytest.fixture
def paramiko_key_material(tmp_path: Path) -> tuple[paramiko.PKey, paramiko.PKey, Path]:
    host_key = paramiko.RSAKey.generate(2048)
    client_key = paramiko.RSAKey.generate(2048)
    private_key_path = tmp_path / "id_rsa"
    private_key_path.write_bytes(
        client_key.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.BestAvailableEncryption(b"key-secret"),
        )
    )
    return host_key, client_key, private_key_path


def _connect(
    *,
    host_key: paramiko.PKey,
    public_key: paramiko.PKey,
    private_key_path: Path | None,
    password: str,
    passphrase: str | None,
    look_for_keys: bool = False,
) -> list[str]:
    with _paramiko_server(
        host_key=host_key,
        public_key=public_key,
        password=password,
    ) as (port, server):
        auth = AuthSpec(
            key_filename=private_key_path,
            passphrase=passphrase,
            password=password,
            allow_agent=False,
            look_for_keys=look_for_keys,
            use_system_known_hosts=False,
            strict_host_key_checking=False,
        )
        route = RouteSpec.direct(HopSpec(host="127.0.0.1", port=port, user="alice", auth=auth))

        with RouteConnector(route).connect():
            pass

        return server.methods


def test_account_password_does_not_implicitly_unlock_private_key(
    paramiko_key_material: tuple[paramiko.PKey, paramiko.PKey, Path],
) -> None:
    host_key, public_key, private_key_path = paramiko_key_material

    methods = _connect(
        host_key=host_key,
        public_key=public_key,
        private_key_path=private_key_path,
        password="key-secret",
        passphrase=None,
    )

    assert methods == ["password"]


def test_unencrypted_private_key_still_precedes_account_password(
    paramiko_key_material: tuple[paramiko.PKey, paramiko.PKey, Path],
) -> None:
    host_key, public_key, private_key_path = paramiko_key_material
    private_key_path.write_bytes(
        public_key.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
    )

    methods = _connect(
        host_key=host_key,
        public_key=public_key,
        private_key_path=private_key_path,
        password="account-secret",
        passphrase=None,
    )

    assert methods == ["publickey"]


def test_discovered_encrypted_private_key_does_not_use_account_password_as_passphrase(
    paramiko_key_material: tuple[paramiko.PKey, paramiko.PKey, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host_key, public_key, private_key_path = paramiko_key_material
    home = private_key_path.parent / "home"
    default_key_path = home / ".ssh" / "id_rsa"
    default_key_path.parent.mkdir(parents=True)
    default_key_path.write_bytes(private_key_path.read_bytes())
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))

    methods = _connect(
        host_key=host_key,
        public_key=public_key,
        private_key_path=None,
        password="key-secret",
        passphrase=None,
        look_for_keys=True,
    )

    assert methods == ["password"]


def test_discovered_unencrypted_private_key_precedes_account_password(
    paramiko_key_material: tuple[paramiko.PKey, paramiko.PKey, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host_key, public_key, private_key_path = paramiko_key_material
    home = private_key_path.parent / "home"
    default_key_path = home / ".ssh" / "id_rsa"
    default_key_path.parent.mkdir(parents=True)
    default_key_path.write_bytes(
        public_key.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
    )
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))

    methods = _connect(
        host_key=host_key,
        public_key=public_key,
        private_key_path=None,
        password="account-secret",
        passphrase=None,
        look_for_keys=True,
    )

    assert methods == ["publickey"]


def test_account_password_without_key_still_authenticates(
    paramiko_key_material: tuple[paramiko.PKey, paramiko.PKey, Path],
) -> None:
    host_key, public_key, _ = paramiko_key_material

    methods = _connect(
        host_key=host_key,
        public_key=public_key,
        private_key_path=None,
        password="account-secret",
        passphrase=None,
    )

    assert methods == ["password"]


def test_wrong_explicit_passphrase_falls_back_to_distinct_account_password(
    paramiko_key_material: tuple[paramiko.PKey, paramiko.PKey, Path],
) -> None:
    host_key, public_key, private_key_path = paramiko_key_material

    methods = _connect(
        host_key=host_key,
        public_key=public_key,
        private_key_path=private_key_path,
        password="account-secret",
        passphrase="wrong-key-secret",
    )

    assert methods == ["password"]


@pytest.mark.parametrize("password", ("account-secret", "key-secret"))
def test_explicit_distinct_or_equal_key_passphrase_uses_public_key(
    paramiko_key_material: tuple[paramiko.PKey, paramiko.PKey, Path],
    password: str,
) -> None:
    host_key, public_key, private_key_path = paramiko_key_material

    methods = _connect(
        host_key=host_key,
        public_key=public_key,
        private_key_path=private_key_path,
        password=password,
        passphrase="key-secret",
    )

    assert methods == ["publickey"]


def test_strict_known_rsa_host_uses_sha2_and_authenticates_with_rsa(
    paramiko_key_material: tuple[paramiko.PKey, paramiko.PKey, Path],
    tmp_path: Path,
) -> None:
    host_key, public_key, private_key_path = paramiko_key_material
    with _paramiko_server(
        host_key=host_key, public_key=public_key, password="account-secret",
    ) as (port, server):
        known_hosts = tmp_path / "known_hosts"
        # The key-material identifier stays ssh-rsa even though SHA-1
        # signatures are forbidden. Strict host matching must still work.
        known_hosts.write_text(
            f"[127.0.0.1]:{port} ssh-rsa {host_key.get_base64()}\n", encoding="utf-8",
        )
        auth = AuthSpec(
            key_filename=private_key_path,
            passphrase="key-secret",
            known_hosts_path=known_hosts,
            use_system_known_hosts=False,
        )
        route = RouteSpec.direct(HopSpec(host="127.0.0.1", port=port, user="alice", auth=auth))

        with RouteConnector(route).connect() as connected:
            transport = connected.target_client.get_transport()
            assert transport is not None and transport.is_authenticated()
            assert transport.host_key_type in ("rsa-sha2-256", "rsa-sha2-512")
            assert transport.get_remote_server_key() == host_key

        assert server.methods == ["publickey"]


@pytest.mark.parametrize("algorithm", ("ssh-rsa", "ssh-rsa-cert-v01@openssh.com"))
def test_dependency_rejects_valid_legacy_rsa_sha1_signatures(
    paramiko_key_material: tuple[paramiko.PKey, paramiko.PKey, Path],
    algorithm: str,
) -> None:
    host_key, _, _ = paramiko_key_material
    data = b"wirestride SHA-1 downgrade regression"
    legacy_signature = host_key.key.sign(data, padding.PKCS1v15(), hashes.SHA1())
    message = paramiko.Message()
    message.add_string(algorithm)
    message.add_string(legacy_signature)

    assert not host_key.verify_ssh_sig(data, paramiko.Message(message.asbytes()))
    with pytest.raises(KeyError):
        host_key.sign_ssh_data(data, algorithm=algorithm)
