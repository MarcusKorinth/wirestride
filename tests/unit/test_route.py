import errno
import time
import traceback
from pathlib import Path
from threading import Event, Thread
from types import SimpleNamespace

import pytest

import wirestride.route as route_module
from wirestride import AuthSpec, ConnectedRoute, ConnectionHopError, HopSpec, RouteConnector, RouteSpec
from wirestride.route import AcceptMissingHostKeyPolicy


class FakeChannel:
    def __init__(self, kind, destination, source, timeout=None) -> None:
        self.kind = kind
        self.destination = destination
        self.source = source
        self.timeout = timeout
        self.closed = False

    def close(self) -> None:
        self.closed = True


class FakeTransport:
    fail_on_destination = None

    def __init__(self) -> None:
        self.channels = []

    def open_channel(self, kind, destination, source, timeout=None):
        if destination == self.__class__.fail_on_destination:
            raise ValueError("channel boom")
        channel = FakeChannel(kind, destination, source, timeout)
        self.channels.append(channel)
        return channel


class FakeSSHClient:
    instances = []
    fail_on_host = None
    fail_load_host_keys = False
    system_host_keys = {}

    def __init__(self) -> None:
        self.closed = False
        self.transport = FakeTransport()
        self.connect_kwargs = None
        self.loaded_system = False
        self.loaded_known_hosts = None
        self.policy = None
        self._host_keys = {}
        self.__class__.instances.append(self)

    def load_system_host_keys(self) -> None:
        self.loaded_system = True
        for host, keys in self.__class__.system_host_keys.items():
            self._host_keys[host] = dict(keys)

    def load_host_keys(self, path: str) -> None:
        if self.__class__.fail_load_host_keys:
            raise ValueError(f"cannot read {path}")
        self.loaded_known_hosts = path
        self._host_keys["jump-alias"] = {"ssh-rsa": "pubkey"}

    def set_missing_host_key_policy(self, policy) -> None:
        self.policy = policy

    def connect(self, **kwargs) -> None:
        self.connect_kwargs = kwargs
        if kwargs["hostname"] == self.fail_on_host:
            raise ValueError(
                "boom using "
                f"{kwargs.get('key_filename')} "
                f"{kwargs.get('password')} "
                f"{kwargs.get('passphrase')}"
            )

    def get_transport(self):
        return self.transport

    def get_host_keys(self):
        return self._host_keys

    def close(self) -> None:
        self.closed = True


def make_route() -> RouteSpec:
    auth = AuthSpec(
        key_filename=Path("/keys/id_rsa"),
        known_hosts_path=Path("/keys/known_hosts"),
    )
    return RouteSpec(
        hops=(
            HopSpec(host="jump-1", user="alice", auth=auth, host_key_alias="jump-alias"),
            HopSpec(host="jump-2", user="bob", auth=auth),
            HopSpec(host="target", user="carol", auth=auth),
        )
    )


@pytest.fixture(autouse=True)
def fake_paramiko(monkeypatch):
    FakeSSHClient.instances = []
    FakeSSHClient.fail_on_host = None
    FakeSSHClient.fail_load_host_keys = False
    FakeSSHClient.system_host_keys = {}
    FakeTransport.fail_on_destination = None
    monkeypatch.setattr(route_module, "_WireStrideSSHClient", FakeSSHClient)


def test_route_connector_builds_nested_socks() -> None:
    route = make_route()

    connected = RouteConnector(route).connect()

    assert len(FakeSSHClient.instances) == 3
    assert FakeSSHClient.instances[0].connect_kwargs["sock"] is None
    assert FakeSSHClient.instances[1].connect_kwargs["sock"] is FakeSSHClient.instances[0].transport.channels[0]
    assert FakeSSHClient.instances[2].connect_kwargs["sock"] is FakeSSHClient.instances[1].transport.channels[0]
    assert "jump-1" in FakeSSHClient.instances[0]._host_keys

    connected.close()
    assert all(client.closed for client in FakeSSHClient.instances)


def test_connected_route_context_manager_and_missing_host_policy() -> None:
    client = FakeSSHClient()
    channel = FakeChannel("direct-tcpip", ("target", 22), ("127.0.0.1", 0))
    connected = ConnectedRoute(
        route=RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),)),
        clients=(client,),
        jump_channels=(channel,),
    )

    assert AcceptMissingHostKeyPolicy().missing_host_key(client, "target", object()) is None
    with connected as active:
        assert active.target_client is client

    assert client.closed is True
    assert channel.closed is True


def test_route_connector_closes_prior_clients_on_failure() -> None:
    route = make_route()
    FakeSSHClient.fail_on_host = "target"

    with pytest.raises(ConnectionHopError) as exc_info:
        RouteConnector(route).connect()

    assert exc_info.value.hop_index == 2
    assert all(client.closed for client in FakeSSHClient.instances)


def test_route_connector_caps_every_guardian_connection_phase() -> None:
    connector = RouteConnector(make_route())
    connector._set_timeout_cap(1.5)
    connected = connector.connect()

    for client in FakeSSHClient.instances:
        assert client.connect_kwargs["timeout"] == pytest.approx(1.5)
        assert client.connect_kwargs["banner_timeout"] == pytest.approx(1.5)
        assert client.connect_kwargs["auth_timeout"] == pytest.approx(1.5)
        assert client.connect_kwargs["channel_timeout"] == pytest.approx(1.5)
    assert FakeSSHClient.instances[0].transport.channels[0].timeout == pytest.approx(1.5)
    assert FakeSSHClient.instances[1].transport.channels[0].timeout == pytest.approx(1.5)

    connected.close()


@pytest.mark.parametrize("timeout_cap", (0.0, -1.0, float("nan"), float("inf")))
def test_route_connector_rejects_invalid_timeout_cap(timeout_cap: float) -> None:
    connector = RouteConnector(make_route())

    with pytest.raises(ValueError, match="positive and finite"):
        connector._set_timeout_cap(timeout_cap)


def test_route_connector_reuse_releases_cancel_tracking() -> None:
    connector = RouteConnector(make_route())

    for _ in range(3):
        connected = connector.connect()
        assert len(connector._active_clients) == 3
        assert len(connector._active_channels) == 2

        connected.close()

        assert connector._active_clients == []
        assert connector._active_channels == []


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit])
def test_interrupted_route_setup_closes_only_the_partial_connection(monkeypatch, interrupt) -> None:
    connector = RouteConnector(make_route())
    with connector.connect() as existing:
        original_connect = FakeSSHClient.connect
        failure = interrupt()

        def interrupt_last_hop(client, **kwargs):
            if kwargs["hostname"] == "target":
                raise failure
            original_connect(client, **kwargs)

        monkeypatch.setattr(FakeSSHClient, "connect", interrupt_last_hop)
        with pytest.raises(interrupt) as caught:
            connector.connect()

        assert caught.value is failure
        interrupted_clients = FakeSSHClient.instances[len(existing.clients):]
        assert len(interrupted_clients) == 3
        assert all(client.closed for client in interrupted_clients)
        assert all(channel.closed for client in interrupted_clients for channel in client.transport.channels)
        assert all(not client.closed for client in existing.clients)
        assert all(not channel.closed for channel in existing.jump_channels)
        assert connector._active_clients == list(existing.clients)
        assert connector._active_channels == list(existing.jump_channels)


@pytest.mark.parametrize("phase", ["tcp", "ssh"])
def test_bounded_first_hop_closes_socket_on_interrupt(monkeypatch, phase) -> None:
    connector = RouteConnector(make_route())
    connector._set_timeout_cap(1.0)
    connector._enable_bounded_first_hop_resolution()
    address = (2, 6, ("127.0.0.1", 22))
    monkeypatch.setattr(connector, "_resolve_first_hop", lambda hop, *, timeout: (address,))
    failure = KeyboardInterrupt()

    def interrupt(*args, **kwargs):
        raise failure

    class Socket:
        closed = False

        def settimeout(self, timeout):
            pass

        def connect(self, destination):
            if phase == "tcp":
                raise failure

        def close(self):
            self.closed = True

    sock = Socket()
    monkeypatch.setattr(route_module, "socket", SimpleNamespace(SOCK_STREAM=1, socket=lambda *args: sock))
    monkeypatch.setattr(FakeSSHClient, "connect", interrupt)
    with pytest.raises(KeyboardInterrupt) as caught:
        connector.connect()

    assert caught.value is failure
    assert sock.closed
    assert connector._active_sockets == []
    assert connector._active_clients == []


@pytest.mark.parametrize(
    "connect_failure", [ConnectionRefusedError(), SystemExit()], ids=["retryable-refusal", "primary-interrupt"],
)
def test_bounded_socket_close_interrupt_never_retries_another_address(monkeypatch, connect_failure) -> None:
    connector = RouteConnector(make_route())
    connector._set_timeout_cap(1.0)
    connector._enable_bounded_first_hop_resolution()
    addresses = ((2, 6, ("127.0.0.1", 22)), (2, 6, ("127.0.0.2", 22)))
    monkeypatch.setattr(connector, "_resolve_first_hop", lambda hop, *, timeout: addresses)
    close_interrupt = KeyboardInterrupt()
    attempted = []

    class Socket:
        close_attempts = 0

        def settimeout(self, timeout):
            pass

        def connect(self, address):
            attempted.append(address)
            raise connect_failure

        def close(self):
            self.close_attempts += 1
            if self.close_attempts == 1:
                raise close_interrupt

    sock = Socket()
    monkeypatch.setattr(route_module, "socket", SimpleNamespace(SOCK_STREAM=1, socket=lambda *args: sock))
    expected = close_interrupt if isinstance(connect_failure, OSError) else connect_failure
    with pytest.raises(type(expected)) as caught:
        connector.connect()
    assert caught.value is expected
    assert attempted == [addresses[0][2]]
    assert connector._active_sockets == [sock]
    connector._cancel()
    assert sock.close_attempts == 2


def test_connected_route_close_retries_after_client_close_failure() -> None:
    connector = RouteConnector(make_route())
    connected = connector.connect()
    flaky_client = FakeSSHClient.instances[-1]
    original_close = flaky_client.close
    close_calls = 0

    def fail_once() -> None:
        nonlocal close_calls
        close_calls += 1
        if close_calls == 1:
            raise OSError("transport close failed")
        original_close()

    flaky_client.close = fail_once

    with pytest.raises(OSError, match="transport close failed"):
        connected.close()

    assert all(client.closed for client in FakeSSHClient.instances[:-1])
    assert all(channel.closed for client in FakeSSHClient.instances for channel in client.transport.channels)
    assert len(connector._active_clients) == 3
    assert len(connector._active_channels) == 2

    connected.close()

    assert flaky_client.closed is True
    assert connector._active_clients == []
    assert connector._active_channels == []


def test_connected_route_close_preserves_best_effort_channel_semantics() -> None:
    connector = RouteConnector(make_route())
    connected = connector.connect()

    def fail_channel_close() -> None:
        raise OSError("channel close failed")

    connected.jump_channels[0].close = fail_channel_close

    with pytest.raises(ValueError, match="body failed"):
        with connected:
            raise ValueError("body failed")

    assert connector._active_clients == []
    assert connector._active_channels == []


def test_route_connector_cancel_closes_in_progress_client(monkeypatch) -> None:
    connect_started = Event()
    release_connect = Event()

    class BlockingSSHClient(FakeSSHClient):
        def connect(self, **kwargs) -> None:
            self.connect_kwargs = kwargs
            connect_started.set()
            while not self.closed and not release_connect.wait(0.01):
                pass
            raise OSError("connection closed")

    monkeypatch.setattr(route_module, "_WireStrideSSHClient", BlockingSSHClient)
    connector = RouteConnector(make_route())
    failures: list[Exception] = []
    worker = Thread(target=lambda: _capture_connection_failure(connector, failures))
    worker.start()
    try:
        assert connect_started.wait(timeout=1.0)

        connector._cancel()
        worker.join(timeout=1.0)

        assert not worker.is_alive()
        assert len(failures) == 1
        assert isinstance(failures[0], ConnectionHopError)
        assert all(client.closed for client in BlockingSSHClient.instances)
    finally:
        release_connect.set()
        connector._cancel()
        worker.join(timeout=1.0)


def test_route_connector_cancel_terminates_bounded_first_hop_resolution(monkeypatch) -> None:
    resolver_started = Event()
    resolver_terminated = Event()

    class BlockingResolver:
        returncode = None

        def __init__(self, *args, **kwargs) -> None:
            del args, kwargs

        def communicate(self, timeout=None):
            resolver_started.set()
            if not resolver_terminated.wait(timeout=timeout):
                raise route_module.subprocess.TimeoutExpired("resolver", timeout)
            self.returncode = -1
            return "", ""

        def terminate(self) -> None:
            resolver_terminated.set()

        def kill(self) -> None:
            resolver_terminated.set()

    monkeypatch.setattr(
        route_module,
        "subprocess",
        SimpleNamespace(
            DEVNULL=object(),
            PIPE=object(),
            Popen=BlockingResolver,
            TimeoutExpired=route_module.subprocess.TimeoutExpired,
        ),
    )
    route = RouteSpec.direct(
        HopSpec(
            host="blocked.example",
            user="alice",
            auth=AuthSpec(use_system_known_hosts=False, strict_host_key_checking=False),
        )
    )
    connector = RouteConnector(route)
    connector._set_timeout_cap(5.0)
    connector._enable_bounded_first_hop_resolution()
    failures: list[Exception] = []
    worker = Thread(target=lambda: _capture_connection_failure(connector, failures))

    worker.start()
    try:
        assert resolver_started.wait(timeout=1.0)
        connector._cancel()
        worker.join(timeout=1.0)

        assert not worker.is_alive()
        assert resolver_terminated.is_set()
        assert len(failures) == 1
        assert isinstance(failures[0], ConnectionHopError)
        assert connector._active_resolvers == []
        assert connector._active_sockets == []
    finally:
        resolver_terminated.set()
        connector._cancel()
        worker.join(timeout=1.0)


def test_route_connector_bounded_resolver_returns_numeric_address() -> None:
    hop = HopSpec(
        host="127.0.0.1",
        user="alice",
        auth=AuthSpec(use_system_known_hosts=False, strict_host_key_checking=False),
    )
    connector = RouteConnector(RouteSpec.direct(hop))
    timeout = 10.0
    connector._set_timeout_cap(timeout)
    connector._enable_bounded_first_hop_resolution()

    candidates = connector._resolve_first_hop(hop, timeout=timeout)

    assert candidates
    assert all(candidate[2][0] == "127.0.0.1" for candidate in candidates)
    assert connector._active_resolvers == []


def test_route_connector_reaps_resolver_after_unexpected_communicate_error(monkeypatch) -> None:
    class FailingResolver:
        returncode = None

        def __init__(self, *args, **kwargs) -> None:
            del args, kwargs
            self.terminated = False
            self.reaped = False
            self.communicate_calls = 0

        def communicate(self, timeout=None):
            del timeout
            self.communicate_calls += 1
            if not self.terminated:
                raise ValueError("invalid resolver timeout")
            self.returncode = -1
            self.reaped = True
            return "", ""

        def terminate(self) -> None:
            self.terminated = True

        def kill(self) -> None:
            self.terminated = True

    resolvers: list[FailingResolver] = []

    def resolver_factory(*args, **kwargs):
        resolver = FailingResolver(*args, **kwargs)
        resolvers.append(resolver)
        return resolver

    monkeypatch.setattr(
        route_module,
        "subprocess",
        SimpleNamespace(
            DEVNULL=object(),
            PIPE=object(),
            Popen=resolver_factory,
            TimeoutExpired=route_module.subprocess.TimeoutExpired,
        ),
    )
    hop = HopSpec(
        host="blocked.example",
        user="alice",
        auth=AuthSpec(use_system_known_hosts=False, strict_host_key_checking=False),
    )
    connector = RouteConnector(RouteSpec.direct(hop))

    with pytest.raises(ValueError, match="invalid resolver timeout"):
        connector._resolve_first_hop(hop, timeout=1.0)

    assert len(resolvers) == 1
    assert resolvers[0].terminated is True
    assert resolvers[0].reaped is True
    assert resolvers[0].communicate_calls == 2
    assert connector._active_resolvers == []


def test_route_connector_reaps_resolver_after_resolution_deadline(monkeypatch) -> None:
    timeout_expired = route_module.subprocess.TimeoutExpired

    class TimingOutResolver:
        returncode = None

        def __init__(self, *args, **kwargs) -> None:
            del args, kwargs
            self.communicate_timeouts: list[float | None] = []
            self.terminated = False
            self.killed = False
            self.reaped = False

        def communicate(self, timeout=None):
            self.communicate_timeouts.append(timeout)
            if not self.terminated or not self.killed:
                raise timeout_expired("resolver", timeout)
            self.returncode = -9
            self.reaped = True
            return "", ""

        def terminate(self) -> None:
            self.terminated = True

        def kill(self) -> None:
            self.killed = True

    resolvers: list[TimingOutResolver] = []

    def resolver_factory(*args, **kwargs):
        resolver = TimingOutResolver(*args, **kwargs)
        resolvers.append(resolver)
        return resolver

    monotonic_values = iter((10.0, 10.1, 10.2, 10.3))
    monkeypatch.setattr(
        route_module,
        "time",
        SimpleNamespace(monotonic=lambda: next(monotonic_values)),
    )
    monkeypatch.setattr(
        route_module,
        "subprocess",
        SimpleNamespace(
            DEVNULL=object(),
            PIPE=object(),
            Popen=resolver_factory,
            TimeoutExpired=timeout_expired,
        ),
    )
    hop = HopSpec(
        host="blocked.example",
        user="alice",
        auth=AuthSpec(use_system_known_hosts=False, strict_host_key_checking=False),
    )
    connector = RouteConnector(RouteSpec.direct(hop))

    with pytest.raises(TimeoutError, match="first-hop name resolution timed out"):
        connector._resolve_first_hop(hop, timeout=1.0)

    assert len(resolvers) == 1
    resolver = resolvers[0]
    assert resolver.terminated is True
    assert resolver.killed is True
    assert resolver.reaped is True
    assert resolver.communicate_timeouts == pytest.approx([0.81, 0.4, 0.7])
    assert all(timeout is not None and 0.0 < timeout <= 1.0 for timeout in resolver.communicate_timeouts)
    assert connector._active_resolvers == []


def test_route_connector_kills_resolver_after_bounded_terminate_drain() -> None:
    class StickyResolver:
        def __init__(self) -> None:
            self.communicate_timeouts: list[float | None] = []
            self.terminated = False
            self.killed = False

        def communicate(self, timeout=None):
            self.communicate_timeouts.append(timeout)
            if not self.killed:
                raise route_module.subprocess.TimeoutExpired("resolver", timeout)
            return "", ""

        def terminate(self) -> None:
            self.terminated = True

        def kill(self) -> None:
            self.killed = True

    resolver = StickyResolver()
    deadline = time.monotonic() + 1.0

    RouteConnector._terminate_resolver(resolver, deadline=deadline)  # type: ignore[arg-type]

    assert resolver.terminated is True
    assert resolver.killed is True
    assert len(resolver.communicate_timeouts) == 2
    assert all(timeout is not None and 0.0 <= timeout <= 1.0 for timeout in resolver.communicate_timeouts)


def test_route_connector_final_resolver_reap_remains_within_deadline(monkeypatch) -> None:
    class UnreapableResolver:
        def __init__(self) -> None:
            self.communicate_timeouts: list[float | None] = []
            self.wait_timeouts: list[float | None] = []
            self.kill_calls = 0

        def terminate(self) -> None:
            raise RuntimeError("terminate failed")

        def communicate(self, timeout=None):
            self.communicate_timeouts.append(timeout)
            if len(self.communicate_timeouts) == 1:
                raise route_module.subprocess.TimeoutExpired("resolver", timeout)
            raise RuntimeError("drain failed")

        def kill(self) -> None:
            self.kill_calls += 1
            raise KeyboardInterrupt

        def wait(self, timeout=None) -> None:
            self.wait_timeouts.append(timeout)
            raise route_module.subprocess.TimeoutExpired("resolver", timeout)

    monotonic_values = iter((10.2, 10.6, 10.9))
    monkeypatch.setattr(
        route_module,
        "time",
        SimpleNamespace(monotonic=lambda: next(monotonic_values)),
    )
    resolver = UnreapableResolver()

    RouteConnector._terminate_resolver(resolver, deadline=11.0)  # type: ignore[arg-type]

    assert resolver.kill_calls == 1
    assert resolver.communicate_timeouts == pytest.approx([0.4, 0.4])
    assert resolver.wait_timeouts == pytest.approx([0.1])
    assert all(timeout is not None for timeout in (*resolver.communicate_timeouts, *resolver.wait_timeouts))


def test_route_connector_reserves_positive_post_kill_drain(monkeypatch) -> None:
    class StickyResolver:
        def __init__(self) -> None:
            self.communicate_timeouts: list[float | None] = []
            self.killed = False

        def terminate(self) -> None:
            return None

        def communicate(self, timeout=None):
            self.communicate_timeouts.append(timeout)
            if not self.killed:
                raise route_module.subprocess.TimeoutExpired("resolver", timeout)
            return "", ""

        def kill(self) -> None:
            self.killed = True

    monotonic_values = iter((10.0, 10.5))
    monkeypatch.setattr(
        route_module,
        "time",
        SimpleNamespace(monotonic=lambda: next(monotonic_values)),
    )
    resolver = StickyResolver()

    RouteConnector._terminate_resolver(resolver, deadline=11.0)  # type: ignore[arg-type]

    assert resolver.killed is True
    assert resolver.communicate_timeouts == pytest.approx([0.5, 0.5])
    assert all(timeout is not None and timeout > 0 for timeout in resolver.communicate_timeouts)


@pytest.mark.parametrize(
    ("resolver_payload", "expected_family", "expected_destination"),
    (
        ('[[2, 1, 6, ["192.0.2.1", 22]]]', 2, ("192.0.2.1", 22)),
        ('[[10, 1, 6, ["2001:db8::1", 22, 7, 3]]]', 10, ("2001:db8::1", 22, 7, 3)),
    ),
    ids=("ipv4", "ipv6-with-scope"),
)
def test_route_connector_uses_preconnected_socket_for_bounded_first_hop(
    monkeypatch,
    resolver_payload: str,
    expected_family: int,
    expected_destination: tuple[object, ...],
) -> None:
    class CompletedResolver:
        returncode = 0

        def __init__(self, *args, **kwargs) -> None:
            del args, kwargs

        def communicate(self, timeout=None):
            del timeout
            return resolver_payload, ""

        def terminate(self) -> None:
            raise AssertionError("completed resolver must not be terminated")

        def kill(self) -> None:
            raise AssertionError("completed resolver must not be killed")

    class FakeSocket:
        def __init__(self) -> None:
            self.timeout = None
            self.destination = None
            self.closed = False

        def settimeout(self, timeout) -> None:
            self.timeout = timeout

        def connect(self, destination) -> None:
            self.destination = destination

        def close(self) -> None:
            self.closed = True

    first_hop_socket = FakeSocket()
    socket_calls: list[tuple[int, int, int]] = []

    def socket_factory(family: int, socktype: int, proto: int) -> FakeSocket:
        socket_calls.append((family, socktype, proto))
        return first_hop_socket

    monkeypatch.setattr(
        route_module,
        "subprocess",
        SimpleNamespace(
            DEVNULL=object(),
            PIPE=object(),
            Popen=CompletedResolver,
            TimeoutExpired=route_module.subprocess.TimeoutExpired,
        ),
    )
    monkeypatch.setattr(
        route_module,
        "socket",
        SimpleNamespace(
            AF_INET=2,
            AF_INET6=10,
            SOCK_STREAM=1,
            socket=socket_factory,
        ),
    )
    connector = RouteConnector(make_route())
    connector._set_timeout_cap(1.5)
    connector._enable_bounded_first_hop_resolution()

    connected = connector.connect()

    assert socket_calls == [(expected_family, 1, 6)]
    assert first_hop_socket.destination == expected_destination
    assert 0 < first_hop_socket.timeout <= 1.5
    assert FakeSSHClient.instances[0].connect_kwargs["hostname"] == "jump-1"
    assert FakeSSHClient.instances[0].connect_kwargs["sock"] is first_hop_socket
    assert connector._active_resolvers == []
    assert connector._active_sockets == []
    connected.close()


@pytest.mark.parametrize("failure_stage", ("factory", "settimeout", "connect"))
def test_route_connector_falls_back_after_per_address_socket_error(
    monkeypatch,
    failure_stage: str,
) -> None:
    class CompletedResolver:
        returncode = 0

        def __init__(self, *args, **kwargs) -> None:
            del args, kwargs

        def communicate(self, timeout=None):
            del timeout
            return (
                '[[10, 1, 6, ["2001:db8::1", 22, 0, 0]], '
                '[2, 1, 6, ["192.0.2.1", 22]]]',
                "",
            )

        def terminate(self) -> None:
            raise AssertionError("completed resolver must not be terminated")

        def kill(self) -> None:
            raise AssertionError("completed resolver must not be killed")

    class FakeSocket:
        def __init__(self, family: int) -> None:
            self.family = family
            self.timeout = None
            self.destination = None
            self.closed = False

        def settimeout(self, timeout) -> None:
            if self.family == 10 and failure_stage == "settimeout":
                raise OSError(errno.EAFNOSUPPORT, "IPv6 timeout setup is unavailable")
            self.timeout = timeout

        def connect(self, destination) -> None:
            if self.family == 10 and failure_stage == "connect":
                raise OSError(errno.ENETUNREACH, "IPv6 route is unavailable")
            self.destination = destination

        def close(self) -> None:
            self.closed = True

    ipv4_socket = FakeSocket(2)
    ipv6_socket: FakeSocket | None = None
    socket_calls: list[tuple[int, int, int]] = []

    def socket_factory(family: int, socktype: int, proto: int) -> FakeSocket:
        nonlocal ipv6_socket
        socket_calls.append((family, socktype, proto))
        if family == 10 and failure_stage == "factory":
            raise OSError(errno.EAFNOSUPPORT, "IPv6 sockets are unavailable")
        if family == 10:
            ipv6_socket = FakeSocket(family)
            return ipv6_socket
        return ipv4_socket

    monkeypatch.setattr(
        route_module,
        "subprocess",
        SimpleNamespace(
            DEVNULL=object(),
            PIPE=object(),
            Popen=CompletedResolver,
            TimeoutExpired=route_module.subprocess.TimeoutExpired,
        ),
    )
    monkeypatch.setattr(
        route_module,
        "socket",
        SimpleNamespace(
            AF_INET=2,
            AF_INET6=10,
            SOCK_STREAM=1,
            socket=socket_factory,
        ),
    )
    connector = RouteConnector(make_route())
    connector._set_timeout_cap(1.5)
    connector._enable_bounded_first_hop_resolution()

    connected = connector.connect()

    assert socket_calls == [(10, 1, 6), (2, 1, 6)]
    assert ipv4_socket.destination == ("192.0.2.1", 22)
    assert FakeSSHClient.instances[0].connect_kwargs["hostname"] == "jump-1"
    assert FakeSSHClient.instances[0].connect_kwargs["sock"] is ipv4_socket
    if ipv6_socket is not None:
        assert ipv6_socket.closed is True
    connected.close()
    assert connector._active_sockets == []


def _capture_connection_failure(connector: RouteConnector, failures: list[Exception]) -> None:
    try:
        connector.connect()
    except Exception as exc:
        failures.append(exc)


def test_route_connector_mirrors_host_key_alias_from_system_known_hosts() -> None:
    FakeSSHClient.system_host_keys = {
        "system-alias": {"ssh-rsa": "pubkey"},
    }
    route = RouteSpec(
        hops=(
            HopSpec(
                host="target",
                user="alice",
                auth=AuthSpec(use_system_known_hosts=True, known_hosts_path=None),
                host_key_alias="system-alias",
            ),
        )
    )

    connected = RouteConnector(route).connect()

    assert "target" in FakeSSHClient.instances[0]._host_keys

    connected.close()


def test_route_connector_overrides_stale_target_host_key_with_alias_entry() -> None:
    FakeSSHClient.system_host_keys = {
        "system-alias": {"ssh-rsa": "fresh-key"},
        "target": {"ssh-rsa": "stale-key"},
    }
    route = RouteSpec(
        hops=(
            HopSpec(
                host="target",
                user="alice",
                auth=AuthSpec(use_system_known_hosts=True, known_hosts_path=None),
                host_key_alias="system-alias",
            ),
        )
    )

    connected = RouteConnector(route).connect()

    assert FakeSSHClient.instances[0]._host_keys["target"] == {"ssh-rsa": "fresh-key"}

    connected.close()


def test_route_connector_wraps_open_channel_errors_with_hop_context() -> None:
    route = make_route()
    FakeTransport.fail_on_destination = ("target", 22)

    with pytest.raises(ConnectionHopError) as exc_info:
        RouteConnector(route).connect()

    assert exc_info.value.hop_index == 2
    assert exc_info.value.host == "target"
    assert "channel boom" in str(exc_info.value)


def test_route_connector_redacts_configured_paths_from_connection_errors() -> None:
    route = make_route()
    FakeSSHClient.fail_on_host = "target"

    with pytest.raises(ConnectionHopError) as exc_info:
        RouteConnector(route).connect()

    message = str(exc_info.value)
    assert "/keys/id_rsa" not in message
    assert "/keys/known_hosts" not in message
    assert "[REDACTED_PATH]" in message


def test_route_connector_does_not_chain_unredacted_connection_exception() -> None:
    route = make_route()
    FakeSSHClient.fail_on_host = "target"

    with pytest.raises(ConnectionHopError) as exc_info:
        RouteConnector(route).connect()

    rendered = "".join(traceback.format_exception(exc_info.value))
    assert "/keys/id_rsa" not in rendered
    assert "/keys/known_hosts" not in rendered
    assert exc_info.value.__cause__ is None
    assert exc_info.value.__context__ is None


def test_route_connector_redacts_auth_secrets_from_connection_errors() -> None:
    route = RouteSpec.direct(
        HopSpec(
            host="target",
            user="alice",
            auth=AuthSpec(
                password="target-secret",
                passphrase="key-secret",
                key_filename=Path("/keys/id_rsa"),
            ),
        )
    )
    FakeSSHClient.fail_on_host = "target"

    with pytest.raises(ConnectionHopError) as exc_info:
        RouteConnector(route).connect()

    message = str(exc_info.value)
    assert "target-secret" not in message
    assert "key-secret" not in message
    assert "/keys/id_rsa" not in message
    assert "[REDACTED]" in message
    assert exc_info.value.__context__ is None


def test_route_connector_redacts_overlapping_auth_values_without_suffix_leaks() -> None:
    route = RouteSpec.direct(
        HopSpec(
            host="target",
            user="alice",
            auth=AuthSpec(
                key_filename=Path("/keys/id_rsa"),
                password="/keys/id_rsa-password",
                passphrase="/keys/id_rsa-password-passphrase",
            ),
        )
    )
    FakeSSHClient.fail_on_host = "target"

    with pytest.raises(ConnectionHopError) as exc_info:
        RouteConnector(route).connect()

    message = str(exc_info.value)
    assert "/keys/id_rsa" not in message
    assert "password" not in message
    assert "passphrase" not in message
    assert message.count("[REDACTED]") == 2
    assert message.count("[REDACTED_PATH]") == 1


def test_route_connector_redacts_configured_paths_from_host_key_errors() -> None:
    route = make_route()
    FakeSSHClient.fail_load_host_keys = True

    with pytest.raises(ConnectionHopError) as exc_info:
        RouteConnector(route).connect()

    message = str(exc_info.value)
    assert "/keys/known_hosts" not in message
    assert "[REDACTED_PATH]" in message


@pytest.mark.parametrize("stage", ["host_keys", "connect"])
@pytest.mark.parametrize(
    "filename",
    [
        r"C:\Users\sensitive-user\.ssh\private_key",
        "/sensitive-user/key'with\"quotes",
        "/sensitive-user/key\nwith\tcontrols",
    ],
)
def test_route_connector_redacts_repr_paths_in_os_errors(monkeypatch, stage, filename) -> None:
    path = Path(filename)
    auth = AuthSpec(key_filename=path, known_hosts_path=path, use_system_known_hosts=False)
    route = RouteSpec.direct(HopSpec(host="target", user="alice", auth=auth))

    def fail_with_filename(*args, **kwargs):
        raise FileNotFoundError(errno.ENOENT, "No such file or directory", str(path))

    monkeypatch.setattr(FakeSSHClient, "load_host_keys" if stage == "host_keys" else "connect", fail_with_filename)
    with pytest.raises(ConnectionHopError) as exc_info:
        RouteConnector(route).connect()

    rendered = "".join(traceback.format_exception(exc_info.value))
    assert str(path) not in rendered
    assert repr(str(path))[1:-1] not in rendered
    assert "sensitive-user" not in rendered
    assert "[REDACTED_PATH]" in rendered
    assert exc_info.value.__cause__ is None
    assert exc_info.value.__context__ is None
    assert all(client.closed for client in FakeSSHClient.instances)


def test_route_connector_redacts_real_missing_known_hosts_error(monkeypatch, tmp_path) -> None:
    path = tmp_path / "sensitive-user's-folder" / "known_hosts"
    auth = AuthSpec(known_hosts_path=path, use_system_known_hosts=False)
    route = RouteSpec.direct(HopSpec(host="target", user="alice", auth=auth))

    def read_known_hosts(self, filename):
        Path(filename).read_text(encoding="utf-8")

    monkeypatch.setattr(FakeSSHClient, "load_host_keys", read_known_hosts)
    with pytest.raises(ConnectionHopError) as exc_info:
        RouteConnector(route).connect()

    rendered = "".join(traceback.format_exception(exc_info.value))
    assert str(path) not in rendered
    assert repr(str(path))[1:-1] not in rendered
    assert "sensitive-user" not in rendered
    assert "[REDACTED_PATH]" in rendered
    assert exc_info.value.__context__ is None


def test_route_redaction_does_not_replace_new_markers_or_leak_overlapping_escaped_values() -> None:
    key = Path(r"C:\sensitive-user\key")
    auth = AuthSpec(key_filename=key, password="REDACTED", passphrase=str(key) + "-secret")
    message = f"key={str(key)!r}; passphrase={auth.passphrase!r}; password={auth.password}"

    redacted = RouteConnector._redact_auth_paths(message, auth)

    assert redacted == "key='[REDACTED_PATH]'; passphrase='[REDACTED]'; password=[REDACTED]"
    assert "sensitive-user" not in redacted
    assert "-secret" not in redacted
