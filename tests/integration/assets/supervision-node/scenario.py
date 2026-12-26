"""In-container §11.3 scenario: supervised least-privilege capture survives controller death.

Runs inside a Linux container that is both the controller (guardian + owner) and the capture
sensor (sshd on 127.0.0.1, sudoers granting only `sudo tcpdump`). It starts a supervised,
command-scoped-sudo, tcpdump `-Z` rotating capture in a child "owner" process, harvests at least
one completed slice, SIGKILLs that owner (simulating controller death), and asserts that the
auto-started guardian reconnects, moves the already-harvested local slice, and collects remaining
user-owned slices. Prints `OK: collected <n> slice(s)` and exits 0 on success.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import paramiko

from wirestride import (
    BatchHandle,
    BatchRunner,
    ExecutionLifecycle,
    ExecutionRequest,
    ExecutionStrategy,
    JobRunner,
    JobState,
    PrivilegeStrategy,
    RecoveryTarget,
    RemoteSession,
    RouteConnector,
    RouteSpec,
    SupervisionPolicy,
    TcpdumpAdapter,
    TcpdumpSpec,
)
from wirestride.errors import ConnectionHopError
from wirestride.guardian import main as guardian_main
from wirestride.supervision import GuardianJournal, SupervisionState

KEY = "/home/hopper/.ssh/id_rsa"
KNOWN_HOSTS = "/home/hopper/.ssh/known_hosts"
STATE_DIR = "/tmp/guardian"
FINAL_DIR = "/tmp/final"
HARVEST_DIR = "/tmp/harvest"
REMOTE_BASE = "/tmp/wirestride"
LABEL = "crash-capture"
STATUS = "/tmp/owner-started.json"
HARVEST_STATUS = "/tmp/owner-harvested.json"

_WRONG_HOST_KEYGEN_BY_KNOWN_HOST_TYPE = {
    "ssh-rsa": ("rsa", "2048"),
    "ecdsa-sha2-nistp256": ("ecdsa", "256"),
    "ssh-ed25519": ("ed25519", None),
}

ROUTE = {
    "hops": [
        {
            "host": "127.0.0.1",
            "user": "hopper",
            "port": 22,
            "host_key_alias": None,
            "connect_timeout": 10.0,
            "banner_timeout": 10.0,
            "auth_timeout": 10.0,
            "auth": {
                "key_filename": KEY,
                "passphrase": None,
                "password": None,
                "allow_agent": False,
                "look_for_keys": False,
                "known_hosts_path": KNOWN_HOSTS,
                "use_system_known_hosts": False,
                "strict_host_key_checking": True,
            },
        }
    ]
}

def _publish_json(path: str, payload: dict) -> None:
    path = Path(path)
    tmp_path = path.with_name(f"{path.name}.tmp")
    try:
        tmp_path.unlink()
    except FileNotFoundError:
        pass
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        json.dump(payload, file)
    tmp_path.replace(path)


def owner_main(cfg: dict) -> int:
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        rotation_file_duration_seconds=1,
        output_filename="crash-%Y%m%d-%H%M%S.pcap",
        timeout=60.0,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="hopper",
    )
    request = ExecutionRequest(
        label=cfg["label"],
        route=RouteSpec.from_dict(cfg["route"]),
        adapter=TcpdumpAdapter(),
        spec=spec,
    )
    batch = BatchRunner(remote_base_dir=cfg["remote_base"])
    handle = batch.start(
        (request,),
        supervision=SupervisionPolicy(
            enabled=True,
            mode="required",
            state_dir=Path(cfg["state_dir"]),
            heartbeat_interval=0.2,
            owner_timeout=1.0,
            remote_lease=30.0,
            remote_scan_interval=0.5,
        ),
        recovery_targets={
            cfg["label"]: RecoveryTarget(label=cfg["label"], local_dir=Path(cfg["final_dir"]))
        },
    )
    _publish_json(cfg["status"], {"batch_id": handle.batch_id, "label": cfg["label"]})
    harvested_once = False
    while True:
        if not harvested_once:
            downloaded = batch.harvest(handle, local_base_dir=Path(cfg["harvest_dir"]))
            harvested = [str(path) for paths in downloaded.values() for path in paths]
            if harvested:
                _publish_json(cfg["harvest_status"], {"paths": harvested})
                harvested_once = True
        time.sleep(1.0)


def _recovery_collected(record) -> bool:
    return record.state is SupervisionState.COLLECTED


def _wait_for_capture_ready(session: RemoteSession, runner: JobRunner, handle, *, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            stdout = session.read_text(handle.stdout_path, max_bytes=4096)
            stderr = session.read_text(handle.stderr_path, max_bytes=4096)
        except OSError:
            stdout = ""
            stderr = ""
        combined = stdout + stderr
        if "listening on" in combined:
            return True
        if runner.status(handle).state != JobState.RUNNING:
            print(f"FAIL: capture exited before readiness: {combined}")
            return False
        time.sleep(0.2)
    print("FAIL: capture never reported readiness")
    return False


def _route_with_known_hosts(path: str) -> RouteSpec:
    route = json.loads(json.dumps(ROUTE))
    route["hops"][0]["auth"]["known_hosts_path"] = path
    return RouteSpec.from_dict(route)


def _is_host_key_failure(exc: BaseException) -> bool:
    return _is_missing_host_key_failure(exc) or _is_host_key_mismatch_failure(exc) or "host key" in str(exc).lower()


def _is_missing_host_key_failure(exc: BaseException) -> bool:
    message = str(exc).lower()
    return "known_hosts" in message or "server not found" in message


def _is_host_key_mismatch_failure(exc: BaseException) -> bool:
    if isinstance(exc, paramiko.BadHostKeyException):
        return True
    message = str(exc).lower()
    return (
        "bad host key" in message
        or "host key mismatch" in message
        or ("host key" in message and "does not match" in message)
    )


def _wrong_host_key_known_hosts_lines(known_hosts_path: Path, host: str) -> list[str]:
    lines: list[str] = []
    seen_key_types: set[str] = set()
    for raw_line in known_hosts_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        key_type = parts[1]
        if key_type in seen_key_types:
            continue
        keygen = _WRONG_HOST_KEYGEN_BY_KNOWN_HOST_TYPE.get(key_type)
        if keygen is None:
            continue
        key_kind, bits = keygen
        with tempfile.TemporaryDirectory(prefix="wirestride-wrong-host-key-") as temp_dir:
            key_path = Path(temp_dir) / "wrong"
            command = ["ssh-keygen", "-q", "-t", key_kind]
            if bits is not None:
                command.extend(["-b", bits])
            command.extend(["-N", "", "-f", str(key_path)])
            subprocess.run(command, check=True, capture_output=True, text=True)
            public_parts = Path(f"{key_path}.pub").read_text(encoding="utf-8").split()
        if len(public_parts) < 2 or public_parts[0] != key_type:
            found = public_parts[0] if public_parts else "<empty>"
            raise RuntimeError(f"generated wrong host key type {found} did not match {key_type}")
        lines.append(f"{host} {public_parts[0]} {public_parts[1]}")
        seen_key_types.add(key_type)
    if not lines:
        raise RuntimeError(f"known_hosts {known_hosts_path} did not contain a supported host key type")
    return lines


def _expect_connection_failure(route: RouteSpec, label: str, *, expected: str = "host-key") -> bool:
    try:
        with RemoteSession(RouteConnector(route).connect()):
            pass
    except (paramiko.BadHostKeyException, paramiko.SSHException, ConnectionHopError) as exc:
        if expected == "missing":
            matched = _is_missing_host_key_failure(exc)
        elif expected == "mismatch":
            matched = _is_host_key_mismatch_failure(exc)
        else:
            matched = _is_host_key_failure(exc)
        if matched:
            return True
        print(f"FAIL: strict host-key checking failed for unrelated SSH reason on {label}: {exc!r}")
        return False
    except Exception as exc:
        print(f"FAIL: strict host-key checking failed unexpectedly on {label}: {type(exc).__name__}: {exc}")
        return False
    print(f"FAIL: strict host-key checking accepted {label}")
    return False


def _verify_security_baseline() -> bool:
    empty_known_hosts = Path("/tmp/empty-known-hosts")
    empty_known_hosts.write_text("", encoding="utf-8")
    empty_known_hosts.chmod(0o600)
    if not _expect_connection_failure(
        _route_with_known_hosts(str(empty_known_hosts)),
        "empty known_hosts",
        expected="missing",
    ):
        return False

    wrong_known_hosts = Path("/tmp/wrong-known-hosts")
    wrong_known_hosts.write_text(
        "\n".join(_wrong_host_key_known_hosts_lines(Path(KNOWN_HOSTS), "127.0.0.1")) + "\n",
        encoding="utf-8",
    )
    wrong_known_hosts.chmod(0o600)
    if not _expect_connection_failure(
        _route_with_known_hosts(str(wrong_known_hosts)),
        "wrong host key",
        expected="mismatch",
    ):
        return False

    route = RouteSpec.from_dict(ROUTE)
    with RemoteSession(RouteConnector(route).connect()) as session:
        if session.exec("sudo -n true").exit_code == 0:
            print("FAIL: hardened sudoers allowed generic sudo")
            return False
        if session.exec("sudo -n -- tcpdump --version").exit_code != 0:
            print("FAIL: hardened sudoers rejected tcpdump")
            return False
    return True


def main() -> int:
    if not _verify_security_baseline():
        return 1

    cfg = {
        "route": ROUTE,
        "label": LABEL,
        "state_dir": STATE_DIR,
        "final_dir": FINAL_DIR,
        "harvest_dir": HARVEST_DIR,
        "remote_base": REMOTE_BASE,
        "status": STATUS,
        "harvest_status": HARVEST_STATUS,
    }
    owner = subprocess.Popen([sys.executable, __file__, "owner", json.dumps(cfg)])
    try:
        deadline = time.time() + 30.0
        while time.time() < deadline and not Path(STATUS).exists():
            if owner.poll() is not None:
                print(f"FAIL: owner exited early with {owner.returncode}")
                return 1
            time.sleep(0.2)
        if not Path(STATUS).exists():
            print("FAIL: owner never published a handle")
            return 1
        if Path(STATUS).stat().st_mode & 0o777 != 0o600:
            print("FAIL: owner status handle file is not mode 0600")
            return 1

        status = json.loads(Path(STATUS).read_text(encoding="utf-8"))
        batch_id = status["batch_id"]
        label = status["label"]
        try:
            record = GuardianJournal(STATE_DIR).get_job(batch_id, label)
        except KeyError:
            print("FAIL: guardian journal missing owner-started job")
            return 1
        if record.snapshot is None:
            print("FAIL: guardian journal missing owner-started handle snapshot")
            return 1
        entry = record.snapshot.to_execution_handle()
        handle = BatchHandle(entries=(entry,), batch_id=batch_id)
        route = RouteSpec.from_dict(ROUTE)

        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session, remote_base_dir=REMOTE_BASE)
            deadline = time.time() + 20.0
            while time.time() < deadline:
                if runner.status(entry.job_handle).state == JobState.RUNNING:
                    break
                time.sleep(0.2)
            else:
                print("FAIL: capture never reached RUNNING")
                return 1
            if not _wait_for_capture_ready(session, runner, entry.job_handle):
                return 1
            session.exec("ping -i 0.2 -c 20 127.0.0.1 >/dev/null 2>&1 &", check=True)

        deadline = time.time() + 30.0
        while time.time() < deadline and not Path(HARVEST_STATUS).exists():
            if owner.poll() is not None:
                print(f"FAIL: owner exited before harvesting with {owner.returncode}")
                return 1
            time.sleep(0.2)
        if not Path(HARVEST_STATUS).exists():
            print("FAIL: owner never harvested a completed slice")
            return 1
        harvested_paths = tuple(
            Path(path)
            for path in json.loads(Path(HARVEST_STATUS).read_text(encoding="utf-8"))["paths"]
        )
        harvested_names = {path.name for path in harvested_paths}
        if not harvested_names:
            print("FAIL: owner harvest status did not include slice paths")
            return 1
        if not all(path.is_file() for path in harvested_paths):
            print("FAIL: owner harvest status includes a missing local slice")
            return 1
        try:
            record = GuardianJournal(STATE_DIR).get_job(handle.batch_id, LABEL)
        except KeyError:
            print("FAIL: guardian journal lost the running job after harvest")
            return 1
        if not record.remote_registry.get("harvest_artifact_sources"):
            print("FAIL: harvest did not register artifact sources for recovery")
            return 1

        with RemoteSession(RouteConnector(route).connect()) as session:
            session.exec("ping -i 0.2 -c 20 127.0.0.1 >/dev/null 2>&1 &", check=True)
        time.sleep(3.0)

        # Controller dies. The auto-started guardian must reconnect and collect.
        owner.kill()
        owner.wait(timeout=10.0)

        last_record = None
        deadline = time.time() + 60.0
        while time.time() < deadline:
            try:
                last_record = GuardianJournal(STATE_DIR).get_job(handle.batch_id, LABEL)
                if _recovery_collected(last_record):
                    break
            except KeyError:
                pass
            time.sleep(0.5)
        if last_record is None or last_record.state != SupervisionState.COLLECTED:
            state = getattr(last_record, "state", None)
            error = getattr(last_record, "error", None)
            print(f"FAIL: job not collected; last state {state}; error={error}")
            return 1

        slices = sorted(Path(FINAL_DIR).glob("crash-*.pcap"))
        if not slices:
            print("FAIL: no slices collected to the recovery target")
            return 1
        if not all(path.stat().st_size > 0 for path in slices):
            print("FAIL: a collected slice was empty")
            return 1
        collected_names = {path.name for path in slices}
        if not harvested_names.issubset(collected_names):
            print("FAIL: recovered output is missing a previously harvested slice")
            return 1
        if any(path.exists() for path in harvested_paths):
            print("FAIL: recovered output copied a harvested slice instead of moving it")
            return 1
        if collected_names == harvested_names:
            print("FAIL: recovery moved harvested slices but did not collect remaining slices")
            return 1

        print(f"OK: collected {len(slices)} slice(s)")
        return 0
    finally:
        try:
            guardian_main(["stop", "--state-dir", STATE_DIR])
        except Exception:
            pass
        if owner.poll() is None:
            owner.kill()
            owner.wait(timeout=10.0)


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "owner":
        sys.exit(owner_main(json.loads(sys.argv[2])))
    sys.exit(main())
