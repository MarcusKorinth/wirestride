"""Temporary Linux probes for the concurrent watchdog start test.

Only the schedule probes modify the generated test script. The production
probe executes the installed script byte for byte, with two clients.
"""

import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Event, Thread
from unittest.mock import patch

from tests.unit import test_supervision as suite


def production(base: Path) -> None:
    root = base / "watchdog"
    root.mkdir(mode=0o700)
    original = suite.RemoteWatchdog.WATCHDOG_SCRIPT
    path = suite._write_watchdog_script(root, original)
    assert path.read_bytes() == original.encode()
    shell = shutil.which("dash")
    assert shell
    rendezvous = Barrier(2, timeout=5)

    def start() -> None:
        rendezvous.wait()
        result = subprocess.run(
            [shell, str(path), "start", str(root), "0.05"],
            capture_output=True,
            text=True,
            timeout=22,
        )
        assert (result.returncode, result.stdout, result.stderr) == (0, "", ""), result

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            clients = [pool.submit(start) for _ in range(2)]
            for client in clients:
                client.result()
        pid = int((root / "watchdog.pid").read_text())
        assert suite._live_watchdog_processes(root) == {pid}
        assert int((root / "watchdog.lock/pid").read_text()) == pid
        assert not list(root.glob("watchdog-start.*"))
        status = suite._run_watchdog_command(shell, path, "status", root)
        assert (status.returncode, status.stdout) == (0, "RUNNING\n")
        assert suite._run_watchdog_command(shell, path, "stop", root).returncode == 0
        assert suite._wait_for_watchdog_condition(lambda: not suite._live_watchdog_processes(root))
        assert not (root / "watchdog.lock").exists()
    finally:
        suite._kill_watchdog_processes(root)


def staged(script: str, mode: str) -> str:
    """Force an observed candidate to change before the final identity check."""
    def before(anchor: str, body: str) -> None:
        nonlocal script
        assert script.count(anchor) == 1, anchor
        script = script.replace(anchor, body + "\n" + anchor, 1)

    before(
        "  if ! wait_for_fresh_start_lock_publish_turn ||",
        """  high=$(sort -n "$root/fresh-candidate-overlap-ready" | tail -1)
  if [ "$$" = "$high" ]; then
    while [ ! -f "$root/probe-seen" ]; do sleep 0.01; done
  fi
  echo "attempt $$" >> "$root/probe-trace"
""".rstrip(),
    )
    if mode == "handoff":
        # A relinquishes its published lock when B retires its fresh marker.
        # B can then publish while the test holds A in quarantine.
        before(
            '  [ ! -e "$start_lock_candidate/fresh-publish" ] &&\n'
            '    [ ! -L "$start_lock_candidate/fresh-publish" ] || return 1\n'
            "  owned_start_lock_candidate_is_unchanged",
            """  if [ "$$" = "$high" ]; then
    echo ready > "$root/probe-retired"
    while [ ! -s "$root/fresh-loser-discard-paused" ]; do sleep 0.01; done
  fi""",
        )
    wait_for = "probe-retired" if mode == "handoff" else "fresh-loser-discard-paused"
    delay = "sleep 5.4" if mode == "delayed" else ":"
    before(
        "    observed_lock_identity=$foreign_start_lock_candidate_identity\n"
        "    observed_starter_pid=$foreign_start_lock_candidate_pid\n"
        "    observed_starter_start_time=$foreign_start_lock_candidate_start_time\n"
        "    observed_starter_boot_id=$foreign_start_lock_candidate_boot_id\n"
        "    if ! observed_start_lock_generation_is_unchanged",
        f"""    if [ "$candidate_publish_phase" = postpublish ] &&
       [ "$foreign_start_lock_candidate_is_fresh_publish" = 1 ] &&
       [ ! -e "$root/probe-seen" ]; then
      echo "snapshot $$" >> "$root/probe-trace"
      touch "$root/probe-seen"
      while [ ! -s "$root/{wait_for}" ]; do sleep 0.01; done
      {delay}
    fi""",
    )
    before(
        "    acquired_start_lock_identity=\n    discard_start_lock_candidate\n    start_lock_publish_retryable=1",
        """    echo "rollback $$" >> "$root/probe-trace"
""".rstrip(),
    )
    before(
        '  if mv -- "$root/hold-fresh-winner-postpublish"',
        """  echo "winner $$" >> "$root/probe-trace"
""".rstrip(),
    )
    return script


def harness(base: Path, mode: str) -> None:
    original = suite._write_watchdog_script
    root = base / "watchdog"
    done = Event()

    def write(folder: Path, script: str) -> Path:
        return original(folder, script if mode == "natural" else staged(script, mode))

    def monitor() -> None:
        started = time.monotonic()
        last = None
        while not done.wait(0.1):
            if not root.is_dir():
                continue
            entries = sorted(
                p.name for p in root.iterdir()
                if p.name.startswith(("watchdog-start.", "fresh-", "hold-", "probe-"))
            )
            state = (entries, (root / "watchdog.pid").exists())
            if state != last:
                print(round(time.monotonic() - started, 2), state)
                last = state

    watcher = Thread(target=monitor)
    watcher.start()
    try:
        with patch.object(suite, "_write_watchdog_script", write):
            suite.test_remote_watchdog_concurrent_fresh_starts_publish_one_worker(base, 2)
    finally:
        done.set()
        watcher.join()
        if (root / "probe-trace").exists():
            print((root / "probe-trace").read_text().strip())
    if mode != "natural":
        trace = (root / "probe-trace").read_text().splitlines()
        first = next(line.split()[1] for line in trace if line.startswith("snapshot "))
        starters = [int(pid) for pid in (root / "fresh-candidate-overlap-ready").read_text().splitlines()]
        assert int(first) == min(starters)
        assert f"rollback {first}" in trace
        winner = (root / "fresh-winner-postpublish-paused").read_text().splitlines()[0]
        assert (winner == first) == (mode != "handoff")
        if mode != "handoff":
            assert trace.count(f"attempt {first}") >= 2


if __name__ == "__main__":
    scenario = sys.argv[1]
    count = {"production": 32, "natural": 32, "rollback": 4, "handoff": 4, "delayed": 1}[scenario]
    failures = 0
    for i in range(count):
        with TemporaryDirectory() as d:
            start_time = time.monotonic()
            try:
                if scenario == "production":
                    production(Path(d))
                else:
                    harness(Path(d), scenario)
            except Exception:
                import traceback

                traceback.print_exc()
                failures += 1
                if failures >= 2:
                    break
            finally:
                print(scenario, i + 1, "seconds", round(time.monotonic() - start_time, 3))
    print("scenario", scenario, "failures", failures)
    sys.exit(bool(failures))
