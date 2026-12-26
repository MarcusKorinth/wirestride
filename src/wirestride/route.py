"""Route connection helpers built directly on top of Paramiko."""

from __future__ import annotations

import ipaddress
import json
import math
import re
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from threading import Lock
from typing import Any

import paramiko  # type: ignore[import-untyped,unused-ignore]

from wirestride.errors import ConnectionHopError
from wirestride.models import AuthSpec, HopSpec, RouteSpec

_MAX_RESOLVED_ADDRESSES = 64
_MAX_RESOLVER_REAP_RESERVE = 0.25
_RESOLVER_SCRIPT = f"""
import json
import socket
import sys

try:
    addresses = []
    for family, socktype, proto, _canonname, sockaddr in socket.getaddrinfo(
        sys.argv[1], int(sys.argv[2]), type=socket.SOCK_STREAM
    ):
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        addresses.append([int(family), int(socktype), int(proto), list(sockaddr)])
        if len(addresses) >= {_MAX_RESOLVED_ADDRESSES}:
            break
    print(json.dumps(addresses))
except Exception as exc:
    print(f"{{type(exc).__name__}}: {{exc}}", file=sys.stderr)
    raise SystemExit(1)
"""


class AcceptMissingHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    """Accept a missing host key without persisting it."""

    def missing_host_key(self, client: paramiko.SSHClient, hostname: str, key: paramiko.PKey) -> None:
        return None


class _WireStrideSSHClient(paramiko.SSHClient):
    """Keep Paramiko's account password out of private-key loading."""

    _separate_account_password = False

    def connect(self, *args: Any, **kwargs: Any) -> Any:
        previous = self._separate_account_password
        self._separate_account_password = (
            kwargs.get("password") is not None and kwargs.get("passphrase") is None
        )
        try:
            return super().connect(*args, **kwargs)
        finally:
            self._separate_account_password = previous

    def _key_from_filepath(
        self,
        filename: str,
        klass: type[paramiko.PKey],
        password: str | None,
    ) -> paramiko.PKey:
        # SSHClient._auth substitutes the account password when passphrase is
        # None. Preserve Paramiko's key/agent/discovery/password precedence,
        # but make every on-disk key loader observe the explicit AuthSpec
        # passphrase instead of that substitution.
        key_passphrase = None if self._separate_account_password else password
        return super()._key_from_filepath(  # type: ignore[misc]
            filename,
            klass,
            key_passphrase,
        )


@dataclass
class ConnectedRoute:
    """Active chain of SSH clients for a resolved route."""

    route: RouteSpec
    clients: tuple[paramiko.SSHClient, ...]
    jump_channels: tuple[paramiko.Channel, ...]
    _on_close: Callable[[], None] | None = field(default=None, repr=False, compare=False)
    _closed: bool = field(default=False, init=False, repr=False, compare=False)

    @property
    def target_client(self) -> paramiko.SSHClient:
        return self.clients[-1]

    def close(self) -> None:
        if self._closed:
            return
        first_error: Exception | None = None
        for client in reversed(self.clients):
            try:
                client.close()
            except Exception as exc:
                if first_error is None:
                    first_error = exc
        for channel in reversed(self.jump_channels):
            try:
                channel.close()
            except Exception:
                pass
        if first_error is not None:
            raise first_error
        self._closed = True
        on_close = self._on_close
        self._on_close = None
        if on_close is not None:
            on_close()

    def __enter__(self) -> ConnectedRoute:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class RouteConnector:
    """Build a Paramiko connection chain for an explicit route."""

    def __init__(self, route: RouteSpec) -> None:
        self.route = route
        self._timeout_cap: float | None = None
        self._bounded_first_hop_resolution = False
        self._state_lock = Lock()
        self._cancelled = False
        self._active_clients: list[paramiko.SSHClient] = []
        self._active_channels: list[paramiko.Channel] = []
        self._active_resolvers: list[subprocess.Popen[str]] = []
        self._active_sockets: list[socket.socket] = []

    def _cancel(self) -> None:
        with self._state_lock:
            self._cancelled = True
            clients = tuple(self._active_clients)
            channels = tuple(self._active_channels)
            resolvers = tuple(self._active_resolvers)
            sockets = tuple(self._active_sockets)
        for resolver in resolvers:
            try:
                resolver.terminate()
            except Exception:
                pass
        for active_socket in sockets:
            try:
                active_socket.close()
            except Exception:
                pass
        for client in reversed(clients):
            try:
                client.close()
            except Exception:
                pass
        for channel in reversed(channels):
            try:
                channel.close()
            except Exception:
                pass

    def _track_client(self, client: paramiko.SSHClient) -> bool:
        with self._state_lock:
            if self._cancelled:
                return False
            self._active_clients.append(client)
            return True

    def _track_channel(self, channel: paramiko.Channel) -> bool:
        with self._state_lock:
            if self._cancelled:
                return False
            self._active_channels.append(channel)
            return True

    def _track_resolver(self, resolver: subprocess.Popen[str]) -> bool:
        with self._state_lock:
            if self._cancelled:
                return False
            self._active_resolvers.append(resolver)
            return True

    def _untrack_resolver(self, resolver: subprocess.Popen[str]) -> None:
        with self._state_lock:
            self._active_resolvers = [active for active in self._active_resolvers if active is not resolver]

    def _track_socket(self, active_socket: socket.socket) -> bool:
        with self._state_lock:
            if self._cancelled:
                return False
            self._active_sockets.append(active_socket)
            return True

    def _untrack_socket(self, active_socket: socket.socket) -> None:
        with self._state_lock:
            self._active_sockets = [tracked for tracked in self._active_sockets if tracked is not active_socket]

    def _discard_failed_socket(self, active_socket: socket.socket, *, retrying_address: bool = False) -> None:
        try:
            active_socket.close()
        except BaseException as close_error:
            # Keep an unclosed socket available to connector cancellation.
            if retrying_address and not isinstance(close_error, Exception):
                raise
            return
        self._untrack_socket(active_socket)

    def _untrack(
        self,
        clients: tuple[paramiko.SSHClient, ...],
        channels: tuple[paramiko.Channel, ...],
    ) -> None:
        client_ids = {id(client) for client in clients}
        channel_ids = {id(channel) for channel in channels}
        with self._state_lock:
            self._active_clients = [client for client in self._active_clients if id(client) not in client_ids]
            self._active_channels = [channel for channel in self._active_channels if id(channel) not in channel_ids]

    def _is_cancelled(self) -> bool:
        with self._state_lock:
            return self._cancelled

    def _bounded_timeout(self, configured: float | None) -> float | None:
        if self._timeout_cap is None:
            return configured
        if configured is None:
            return self._timeout_cap
        return min(configured, self._timeout_cap)

    def _set_timeout_cap(self, timeout_cap: float) -> None:
        if not math.isfinite(timeout_cap) or timeout_cap <= 0:
            raise ValueError("route timeout cap must be positive and finite")
        self._timeout_cap = timeout_cap

    def _enable_bounded_first_hop_resolution(self) -> None:
        if self._timeout_cap is None:
            raise ValueError("bounded first-hop resolution requires a route timeout cap")
        self._bounded_first_hop_resolution = True

    @staticmethod
    def _resolver_timeout_remaining(deadline: float) -> float:
        return max(0.0, deadline - time.monotonic())

    @classmethod
    def _terminate_resolver(cls, resolver: subprocess.Popen[str], *, deadline: float) -> None:
        try:
            resolver.terminate()
        except BaseException:
            pass
        try:
            terminate_drain_timeout = cls._resolver_timeout_remaining(deadline) / 2.0
            resolver.communicate(timeout=terminate_drain_timeout)
            return
        except subprocess.TimeoutExpired:
            pass
        except BaseException:
            pass
        try:
            resolver.kill()
        except BaseException:
            pass
        try:
            resolver.communicate(timeout=cls._resolver_timeout_remaining(deadline))
        except BaseException:
            wait = getattr(resolver, "wait", None)
            if callable(wait):
                try:
                    wait(timeout=cls._resolver_timeout_remaining(deadline))
                except BaseException:
                    pass

    def _resolve_first_hop(
        self,
        hop: HopSpec,
        *,
        timeout: float,
    ) -> tuple[tuple[int, int, tuple[Any, ...]], ...]:
        deadline = time.monotonic() + timeout
        resolver = subprocess.Popen(
            [sys.executable, "-I", "-c", _RESOLVER_SCRIPT, hop.host, str(hop.port)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        if not self._track_resolver(resolver):
            self._terminate_resolver(resolver, deadline=deadline)
            raise RuntimeError("connection was cancelled")
        try:
            try:
                remaining = self._resolver_timeout_remaining(deadline)
                reap_reserve = min(_MAX_RESOLVER_REAP_RESERVE, remaining / 10.0)
                stdout, stderr = resolver.communicate(timeout=max(0.0, remaining - reap_reserve))
            except subprocess.TimeoutExpired:
                self._terminate_resolver(resolver, deadline=deadline)
                raise TimeoutError("first-hop name resolution timed out") from None
            except BaseException:
                self._terminate_resolver(resolver, deadline=deadline)
                raise
        finally:
            self._untrack_resolver(resolver)

        if self._is_cancelled():
            raise RuntimeError("connection was cancelled")
        if resolver.returncode != 0:
            detail = stderr.strip()[:512] or "resolver process failed"
            raise OSError(f"first-hop name resolution failed: {detail}")
        try:
            payload = json.loads(stdout)
        except (TypeError, ValueError) as exc:
            raise OSError("first-hop resolver returned invalid JSON") from exc
        if not isinstance(payload, list) or len(payload) > _MAX_RESOLVED_ADDRESSES:
            raise OSError("first-hop resolver returned an invalid address list")

        candidates: list[tuple[int, int, tuple[Any, ...]]] = []
        for entry in payload:
            if not isinstance(entry, list) or len(entry) != 4:
                raise OSError("first-hop resolver returned an invalid address entry")
            family, socktype, proto, sockaddr = entry
            if type(family) is not int or family not in (socket.AF_INET, socket.AF_INET6):
                raise OSError("first-hop resolver returned an invalid address family")
            if type(socktype) is not int or socktype != socket.SOCK_STREAM:
                raise OSError("first-hop resolver returned an invalid socket type")
            if type(proto) is not int:
                raise OSError("first-hop resolver returned an invalid socket protocol")
            if not isinstance(sockaddr, list) or len(sockaddr) not in (2, 4):
                raise OSError("first-hop resolver returned an invalid socket address")
            try:
                numeric_address = ipaddress.ip_address(sockaddr[0])
                resolved_port = int(sockaddr[1])
            except (TypeError, ValueError) as exc:
                raise OSError("first-hop resolver returned a non-numeric socket address") from exc
            if resolved_port != hop.port:
                raise OSError("first-hop resolver returned an unexpected port")
            if family == socket.AF_INET and (numeric_address.version != 4 or len(sockaddr) != 2):
                raise OSError("first-hop resolver returned an invalid IPv4 address")
            if family == socket.AF_INET6 and (numeric_address.version != 6 or len(sockaddr) != 4):
                raise OSError("first-hop resolver returned an invalid IPv6 address")
            candidates.append((family, proto, tuple(sockaddr)))
        if not candidates:
            raise OSError("first-hop name resolution returned no usable addresses")
        return tuple(candidates)

    def _connect_first_hop_socket(self, hop: HopSpec) -> socket.socket:
        timeout = self._bounded_timeout(hop.connect_timeout)
        if timeout is None:
            raise RuntimeError("bounded first-hop resolution requires a finite timeout")
        deadline = time.monotonic() + timeout
        candidates = self._resolve_first_hop(hop, timeout=timeout)
        last_error: OSError | None = None
        for family, proto, sockaddr in candidates:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("first-hop connection timed out")
            active_socket: socket.socket | None = None
            try:
                active_socket = socket.socket(family, socket.SOCK_STREAM, proto)
                if not self._track_socket(active_socket):
                    raise RuntimeError("connection was cancelled")
                active_socket.settimeout(remaining)
                active_socket.connect(sockaddr)
                return active_socket
            except BaseException as exc:
                if active_socket is not None:
                    self._discard_failed_socket(active_socket, retrying_address=isinstance(exc, OSError))
                if not isinstance(exc, OSError):
                    raise
                last_error = exc
        if last_error is not None:
            raise last_error
        raise OSError("first-hop connection had no usable addresses")

    def connect(self) -> ConnectedRoute:
        clients: list[paramiko.SSHClient] = []
        channels: list[paramiko.Channel] = []
        attempt_clients: list[paramiko.SSHClient] = []
        attempt_channels: list[paramiko.Channel] = []
        first_hop_socket: socket.socket | None = None

        try:
            for index, hop in enumerate(self.route.hops):
                client: paramiko.SSHClient = _WireStrideSSHClient()
                attempt_clients.append(client)
                if not self._track_client(client):
                    raise ConnectionHopError(index, hop.host, "connection was cancelled")
                host_key_error_message: str | None = None
                try:
                    self._configure_host_keys(client, hop, hop.auth)
                except Exception as exc:
                    try:
                        client.close()
                    except Exception:
                        pass
                    host_key_error_message = self._redact_auth_paths(str(exc), hop.auth)
                if host_key_error_message is not None:
                    raise ConnectionHopError(index, hop.host, host_key_error_message)
                channel = None
                if clients:
                    previous_transport = clients[-1].get_transport()
                    if previous_transport is None:
                        raise ConnectionHopError(index - 1, self.route.hops[index - 1].host, "transport is unavailable")
                    channel_error_message: str | None = None
                    try:
                        channel = previous_transport.open_channel(
                            "direct-tcpip",
                            (hop.host, hop.port),
                            ("127.0.0.1", 0),
                            timeout=self._bounded_timeout(hop.connect_timeout),
                        )
                        attempt_channels.append(channel)
                        if not self._track_channel(channel):
                            raise ConnectionHopError(index, hop.host, "connection was cancelled")
                    except Exception as exc:
                        channel_error_message = str(exc)
                    if channel_error_message is not None:
                        raise ConnectionHopError(index, hop.host, channel_error_message)

                connection_error_message: str | None = None
                try:
                    if self._is_cancelled():
                        raise ConnectionHopError(index, hop.host, "connection was cancelled")
                    if index == 0 and self._bounded_first_hop_resolution:
                        first_hop_socket = self._connect_first_hop_socket(hop)
                    if self._is_cancelled():
                        raise ConnectionHopError(index, hop.host, "connection was cancelled")
                    client.connect(
                        hostname=hop.host,
                        port=hop.port,
                        username=hop.user,
                        sock=first_hop_socket if first_hop_socket is not None else channel,
                        timeout=self._bounded_timeout(hop.connect_timeout),
                        banner_timeout=self._bounded_timeout(hop.banner_timeout),
                        auth_timeout=self._bounded_timeout(hop.auth_timeout),
                        channel_timeout=self._timeout_cap,
                        **hop.auth.as_connect_kwargs(),
                    )
                    if self._is_cancelled():
                        raise ConnectionHopError(index, hop.host, "connection was cancelled")
                except Exception as exc:
                    if channel is not None:
                        try:
                            channel.close()
                        except Exception:
                            pass
                    try:
                        client.close()
                    except Exception:
                        pass
                    connection_error_message = self._redact_auth_paths(str(exc), hop.auth)
                if connection_error_message is not None:
                    raise ConnectionHopError(index, hop.host, connection_error_message)
                if first_hop_socket is not None:
                    self._untrack_socket(first_hop_socket)
                    first_hop_socket = None

                clients.append(client)
                if channel is not None:
                    channels.append(channel)
            tracked_clients = tuple(attempt_clients)
            tracked_channels = tuple(attempt_channels)
            return ConnectedRoute(
                route=self.route,
                clients=tuple(clients),
                jump_channels=tuple(channels),
                _on_close=lambda: self._untrack(tracked_clients, tracked_channels),
            )
        except BaseException:
            if first_hop_socket is not None:
                self._discard_failed_socket(first_hop_socket)
            closed_clients: list[paramiko.SSHClient] = []
            closed_channels: list[paramiko.Channel] = []
            for client in reversed(attempt_clients):
                try:
                    client.close()
                    closed_clients.append(client)
                except BaseException:
                    pass
            for channel in reversed(attempt_channels):
                try:
                    channel.close()
                    closed_channels.append(channel)
                except BaseException:
                    pass
            self._untrack(tuple(closed_clients), tuple(closed_channels))
            raise

    def _configure_host_keys(self, client: paramiko.SSHClient, hop: HopSpec, auth: AuthSpec) -> None:
        if auth.use_system_known_hosts:
            client.load_system_host_keys()
            self._mirror_host_key_alias(client, hop)
        if auth.known_hosts_path is not None:
            client.load_host_keys(str(auth.known_hosts_path))
            self._mirror_host_key_alias(client, hop)
        if auth.strict_host_key_checking:
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        else:
            client.set_missing_host_key_policy(AcceptMissingHostKeyPolicy())

    def _mirror_host_key_alias(self, client: paramiko.SSHClient, hop: HopSpec) -> None:
        if not hop.host_key_alias:
            return

        candidates = [hop.host_key_alias]
        if hop.port != 22:
            candidates.append(f"[{hop.host_key_alias}]:{hop.port}")

        targets = [hop.host]
        if hop.port != 22:
            targets.append(f"[{hop.host}]:{hop.port}")

        host_keys = client.get_host_keys()

        for source in candidates:
            if source not in host_keys:
                continue
            for target in targets:
                host_keys[target] = dict(host_keys[source])

    @staticmethod
    def _redact_auth_paths(message: str, auth: AuthSpec) -> str:
        sensitive_values: list[tuple[str, str]] = []
        for path in (auth.key_filename, auth.known_hosts_path):
            if path is not None:
                sensitive_values.append((str(path), "[REDACTED_PATH]"))
        for secret in (auth.password, auth.passphrase):
            if secret:
                sensitive_values.append((secret, "[REDACTED]"))
        replacements: dict[str, str] = {}
        for value, replacement in sensitive_values:
            # OSError renders filenames with repr(), escaping Windows
            # backslashes, quotes, and control characters.
            for candidate in (value, repr(value)[1:-1]):
                if candidate:
                    replacements.setdefault(candidate, replacement)
        if not replacements:
            return message
        pattern = "|".join(re.escape(value) for value in sorted(replacements, key=len, reverse=True))
        # A single pass never treats an inserted marker as another credential.
        return re.sub(pattern, lambda match: replacements[match.group(0)], message)
