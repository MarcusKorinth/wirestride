"""Detached remote job orchestration."""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import posixpath
import time
from collections.abc import Callable
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from threading import RLock
from typing import Any
from weakref import ReferenceType, ref

from wirestride._handle_validation import validate_job_handle_for_runner
from wirestride._identity import build_identity_probe_command, job_token_digest
from wirestride.errors import (
    JobIdentityError,
    JobStateError,
    RemoteCommandError,
    RemoteStateError,
    ResourceLimitError,
    ResumeContextError,
    RouteValidationError,
    UnsupportedSupervisionError,
    WireStrideError,
)
from wirestride.models import (
    ArtifactLimits,
    CommandResult,
    CommandSpec,
    DumpcapSpec,
    ExecutionLifecycle,
    ExecutionStrategy,
    JobHandle,
    JobResult,
    JobState,
    JobStatus,
    PrivilegeStrategy,
    StopSignal,
    SupervisionPolicy,
    TcpdumpSpec,
    TransferLimits,
)
from wirestride.session import DEFAULT_ARTIFACT_LIMITS, DEFAULT_TRANSFER_LIMITS
from wirestride.tools.base import CommandAdapter, ToolAdapter, _PreflightSkippedAdapter, _skip_adapter_preflight
from wirestride.tools.dumpcap import DumpcapAdapter
from wirestride.tools.script import ScriptAdapter
from wirestride.tools.tcpdump import TcpdumpAdapter
from wirestride.utils import (
    DEFAULT_MAX_LOG_BYTES,
    DEFAULT_OPERATION_TIMEOUT,
    DEFAULT_TRANSFER_IDLE_TIMEOUT,
    SU_PASSWORD_FILE_ENV_VAR,
    SUDO_PASSWORD_FILE_ENV_VAR,
    build_job_id,
    call_with_optional_kwargs,
    env_assignment_argv,
    env_exports,
    normalize_timeout_seconds,
    privilege_stdin,
    privileged_sh_c,
    shell_join,
    supports_explicit_keyword,
    supports_keyword,
    validate_remote_base_dir,
    validate_remote_leaf_name,
)

_CAPTURE_TOOL_SPEC_TYPES = {
    "tcpdump": TcpdumpSpec,
    "dumpcap": DumpcapSpec,
}
_CAPTURE_TOOL_ADAPTERS: dict[str, type[ToolAdapter[Any]]] = {
    "tcpdump": TcpdumpAdapter,
    "dumpcap": DumpcapAdapter,
}
_CAPTURE_TOOLS_REQUIRING_RESTORED_SPEC = frozenset(_CAPTURE_TOOL_SPEC_TYPES)


class _PlannedHandleRecoveryOwnedError(RuntimeError):
    """Signal that planned-handle recovery owns cleanup after callback failure."""

    def __init__(
        self,
        error: Exception,
        *,
        persist_never_dispatched: Callable[[], None],
    ) -> None:
        super().__init__(str(error))
        self.error = error
        self.persist_never_dispatched = persist_never_dispatched


@dataclass(repr=False)
class _PlannedHandleHandoff:
    """Keep runner rollback authority until batch publication acknowledges it."""

    callback: Callable[[JobHandle, Callable[[], None]], bool | None]
    acknowledged: bool = False

    def __call__(self, handle: JobHandle) -> bool | None:
        return self.callback(handle, self.acknowledge)

    def acknowledge(self) -> None:
        self.acknowledged = True


_RUNNER_LIFECYCLE_PROTOCOL = (
    "wirestride-runner-protocol=1;capabilities=pid-start-identity-lifecycle;"
    "argument-schema=dual"
)

RUNNER_SCRIPT = """#!/bin/sh
set -eu

subcommand=${1:?missing subcommand}

case "$subcommand" in
  lifecycle-protocol|status-protocol|stop-protocol)
    [ "$#" -eq 1 ] || exit 64
    printf '%s\\n' '__WIRESTRIDE_RUNNER_LIFECYCLE_PROTOCOL__'
    exit 0
    ;;
  lifecycle)
    lifecycle_protocol=${2-}
    lifecycle_operation=${3-}
    if [ "$lifecycle_protocol" != '__WIRESTRIDE_RUNNER_LIFECYCLE_PROTOCOL__' ]; then
      printf 'RUNNER_INCOMPATIBLE\\n'
      exit 7
    fi
    case "$lifecycle_operation" in
      stop|status|watchdog-stop|watchdog-publish-exit) ;;
      *)
        printf 'RUNNER_INCOMPATIBLE\\n'
        exit 7
        ;;
    esac
    shift 3
    set -- "$lifecycle_operation" "$@"
    subcommand=$lifecycle_operation
    ;;
esac

validate_pid() {
  pid_value=$1
  case "$pid_value" in
    ''|*[!0-9]*)
      return 1
      ;;
  esac
  case "$pid_value" in
    *[1-9]*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

read_process_start_time() {
  pid_value=$1
  stat_path="/proc/$pid_value/stat"
  [ -r "$stat_path" ] || return 1
  stat_line=$(cat "$stat_path" 2>/dev/null) || return 1
  stat_tail=${stat_line##*) }
  if [ -z "$stat_tail" ] || [ "$stat_tail" = "$stat_line" ]; then
    return 1
  fi
  set -- $stat_tail
  start_time=${20:-}
  case "$start_time" in
    ''|*[!0-9]*) return 1 ;;
  esac
  printf '%s\\n' "$start_time"
}

verify_persisted_process_start() {
  process_start_file=$1
  [ -f "$process_start_file" ] || return 1
  [ ! -L "$process_start_file" ] || return 1
  process_start_listing=$(LC_ALL=C ls -ld "$process_start_file" 2>/dev/null || true)
  process_start_permissions=${process_start_listing%% *}
  case "$process_start_permissions" in
    -rw-------|-rw-------+|-rw-------.) ;;
    *) return 1 ;;
  esac
  persisted_process_start=$(cat "$process_start_file" 2>/dev/null || true)
  case "$persisted_process_start" in
    ''|*[!0-9]*) return 1 ;;
  esac
  return 0
}

verify_process_start_identity() {
  pid_value=$1
  process_start_file=$2
  verify_persisted_process_start "$process_start_file" || return 1
  observed_process_start=$(read_process_start_time "$pid_value") || return 1
  [ "$observed_process_start" = "$persisted_process_start" ]
}

process_argv_matches_payload() {
  pid_value=$1
  payload=$2
  cmdline_path="/proc/$pid_value/cmdline"
  [ -r "$cmdline_path" ] || return 1
  [ -n "$payload" ] || return 1
  cmdline_nul_count=$(tr -cd '\\000' <"$cmdline_path" 2>/dev/null | wc -c | tr -d '[:space:]') || return 1
  [ "$cmdline_nul_count" = 2 ] || return 1
  argv0=$(tr '\\000' '\\n' <"$cmdline_path" 2>/dev/null | sed -n '1p')
  case "$argv0" in
    sh|*/sh) ;;
    *) return 1 ;;
  esac
  printf '%s\\000%s\\000' "$argv0" "$payload" | cmp -s - "$cmdline_path" 2>/dev/null
}

verify_identity() {
  pid_value=$1
  identity_file=$2
  token=$3
  payload=$4
  process_start_file=$5
  if [ -z "$token" ] || [ ! -f "$identity_file" ]; then
    return 1
  fi
  stored_token=$(cat "$identity_file" 2>/dev/null || true)
  if [ "$stored_token" != "$token" ]; then
    return 1
  fi
  verify_process_start_identity "$pid_value" "$process_start_file" || return 1
  [ -z "$payload" ] || process_argv_matches_payload "$pid_value" "$payload" || return 1
  return 0
}

verify_identity_file() {
  identity_file=$1
  token=$2
  if [ -z "$token" ] || [ ! -f "$identity_file" ]; then
    return 1
  fi
  stored_token=$(cat "$identity_file" 2>/dev/null || true)
  [ "$stored_token" = "$token" ]
}

verify_watchdog_identity() {
  verify_identity_file "$2" "$3" || return 1
  verify_process_start_identity "$1" "$5" || return 1
  [ "$6" = "1" ] || process_argv_matches_payload "$1" "$4" || return 1
  return 0
}

watchdog_exit_status() {
  case "$1" in
    INT) printf '130\\n' ;;
    TERM) printf '143\\n' ;;
    KILL) printf '137\\n' ;;
    *) return 1 ;;
  esac
}

read_portable_regular_file_metadata() {
  metadata_path=$1
  [ -f "$metadata_path" ] || return 1
  [ ! -L "$metadata_path" ] || return 1
  metadata_listing=$(LC_ALL=C ls -ldn "$metadata_path" 2>/dev/null) || return 1
  set -- $metadata_listing
  portable_file_mode=${1:-}
  portable_file_links=${2:-}
  portable_file_uid=${3:-}
  portable_file_gid=${4:-}
  case "$portable_file_mode" in
    -?????????|-?????????[.+]) ;;
    *) return 1 ;;
  esac
  case "$portable_file_links" in
    ''|*[!0-9]*) return 1 ;;
  esac
  case "$portable_file_uid" in
    ''|*[!0-9]*) return 1 ;;
  esac
  case "$portable_file_gid" in
    ''|*[!0-9]*) return 1 ;;
  esac
  return 0
}

publish_watchdog_exit() {
  terminal_status=$1
  case "$terminal_status" in
    130|137|143) ;;
    *) return 1 ;;
  esac
  read_portable_regular_file_metadata "$identity_file" || return 1
  identity_owner="$portable_file_uid:$portable_file_gid"
  publisher_owner="$(id -u 2>/dev/null || true):$(id -g 2>/dev/null || true)"
  [ "$publisher_owner" = "$identity_owner" ] || return 1
  if [ ! -e "$exit_file" ] && [ ! -L "$exit_file" ]; then
    exit_tmp="${exit_file}.tmp.$$"
    rm -f -- "$exit_tmp"
    if (
      umask 077
      set -C
      printf '%s\\n' "$terminal_status" >"$exit_tmp"
    ) 2>/dev/null; then
      read_portable_regular_file_metadata "$exit_tmp" \\
        && [ "$portable_file_uid:$portable_file_gid" = "$identity_owner" ] \\
        && [ "$portable_file_links" = "1" ] \\
        && case "$portable_file_mode" in -rw-------|-rw-------[.+]) true ;; *) false ;; esac \\
        && ln "$exit_tmp" "$exit_file" 2>/dev/null || true
    fi
    rm -f -- "$exit_tmp"
  fi
  read_portable_regular_file_metadata "$exit_file" || return 1
  [ "$portable_file_uid:$portable_file_gid" = "$identity_owner" ] || return 1
  [ "$portable_file_links" = "1" ] || return 1
  case "$portable_file_mode" in
    -rw-------|-rw-------[.+]) ;;
    *) return 1 ;;
  esac
  recorded_status=$(cat "$exit_file" 2>/dev/null || true)
  case "$recorded_status" in
    ''|*[!0-9]*) return 1 ;;
  esac
  return 0
}

complete_watchdog_stop() {
  terminal_status=$(watchdog_exit_status "$1") || return 1
  if [ "$watchdog_publish_mode" = "defer" ]; then
    printf 'WATCHDOG_STOPPED:%s\\n' "$terminal_status"
    return 0
  fi
  publish_watchdog_exit "$terminal_status" || return 1
  printf 'WATCHDOG_STOPPED\\n'
}

watchdog_stop_fail() {
  watchdog_failure_reason=$1
  printf 'WATCHDOG_STOP_FAILED:%s\\n' "$watchdog_failure_reason" >&2 || :
  exit 75
}

process_group_matches_pid() {
  pid_value=$1
  expected_group=${2:-$pid_value}
  if [ ! -r "/proc/$pid_value/stat" ]; then
    return 1
  fi
  stat_line=$(cat "/proc/$pid_value/stat" 2>/dev/null || true)
  stat_tail=${stat_line##*) }
  if [ -z "$stat_tail" ] || [ "$stat_tail" = "$stat_line" ]; then
    return 1
  fi
  pgrp=$(printf '%s\n' "$stat_tail" | cut -d ' ' -f3)
  [ -n "$pgrp" ] && [ "$pgrp" = "$expected_group" ]
}

kernel_target_state() {
  kernel_target=$1
  if kernel_probe_error=$(LC_ALL=C kill -0 "$kernel_target" 2>&1); then
    return 0
  fi
  case "$kernel_probe_error" in
    *"No such process"*) return 1 ;;
    *) return 2 ;;
  esac
}

process_is_live() {
  pid_value=$1
  if kernel_target_state "$pid_value"; then
    :
  else
    kernel_state=$?
    if [ "$kernel_state" -eq 1 ]; then
      return 1
    fi
    return 2
  fi
  if [ ! -r "/proc/$pid_value/stat" ]; then
    if kernel_target_state "$pid_value"; then
      return 2
    else
      kernel_state=$?
    fi
    if [ "$kernel_state" -eq 1 ]; then
      return 1
    fi
    return 2
  fi
  if ! stat_line=$(cat "/proc/$pid_value/stat" 2>/dev/null); then
    if kernel_target_state "$pid_value"; then
      return 2
    else
      kernel_state=$?
    fi
    if [ "$kernel_state" -eq 1 ]; then
      return 1
    fi
    return 2
  fi
  stat_tail=${stat_line##*) }
  if [ -z "$stat_tail" ] || [ "$stat_tail" = "$stat_line" ]; then
    if kernel_target_state "$pid_value"; then
      return 2
    else
      kernel_state=$?
    fi
    if [ "$kernel_state" -eq 1 ]; then
      return 1
    fi
    return 2
  fi
  observed_state=${stat_tail%% *}
  case "$observed_state" in
    Z|X|x) return 1 ;;
    ?) return 0 ;;
    *) return 2 ;;
  esac
}

process_group_is_live() {
  expected_group=$1
  for stat_path in /proc/[0-9]*/stat; do
    if [ ! -r "$stat_path" ]; then
      continue
    fi
    if ! stat_line=$(cat "$stat_path" 2>/dev/null); then
      continue
    fi
    stat_tail=${stat_line##*) }
    if [ -z "$stat_tail" ] || [ "$stat_tail" = "$stat_line" ]; then
      continue
    fi
    set -- $stat_tail
    member_state=${1:-}
    pgrp=${3:-}
    if [ -z "$member_state" ] || [ -z "$pgrp" ]; then
      continue
    fi
    [ "$pgrp" = "$expected_group" ] || continue
    case "$member_state" in
      Z|X|x) continue ;;
      ?) return 0 ;;
      *) continue ;;
    esac
  done
  if kernel_target_state "-$expected_group"; then
    return 2
  else
    kernel_state=$?
  fi
  if [ "$kernel_state" -eq 1 ]; then
    return 1
  fi
  return 2
}

capture_watchdog_group_anchors() {
  watchdog_group_anchors=''
  anchor_state_unknown=0
  for stat_path in /proc/[0-9]*/stat; do
    proc_dir=${stat_path%/stat}
    member_pid=${proc_dir##*/}
    if [ ! -r "$stat_path" ]; then
      [ ! -e "$proc_dir" ] || anchor_state_unknown=1
      continue
    fi
    if ! stat_line=$(cat "$stat_path" 2>/dev/null); then
      [ ! -e "$proc_dir" ] || anchor_state_unknown=1
      continue
    fi
    stat_tail=${stat_line##*) }
    if [ -z "$stat_tail" ] || [ "$stat_tail" = "$stat_line" ]; then
      anchor_state_unknown=1
      continue
    fi
    set -- $stat_tail
    member_state=${1:-}
    pgrp=${3:-}
    start_time=${20:-}
    case "$member_pid" in
      ''|*[!0-9]*) anchor_state_unknown=1; continue ;;
    esac
    case "$pgrp" in
      ''|*[!0-9]*) anchor_state_unknown=1; continue ;;
    esac
    case "$start_time" in
      ''|*[!0-9]*) anchor_state_unknown=1; continue ;;
    esac
    [ "$pgrp" = "$watchdog_group_pid" ] || continue
    case "$member_state" in
      Z|X|x) continue ;;
      ?) ;;
      *) anchor_state_unknown=1; continue ;;
    esac
    watchdog_group_anchors="$watchdog_group_anchors $member_pid:$start_time"
  done
  if [ -n "$watchdog_group_anchors" ]; then
    return 0
  fi
  [ "$anchor_state_unknown" != "1" ] || return 2
  return 1
}

watchdog_group_has_live_anchor() {
  anchor_state_unknown=0
  for anchor in $watchdog_group_anchors; do
    anchor_pid=${anchor%%:*}
    anchor_start_time=${anchor#*:}
    stat_path="/proc/$anchor_pid/stat"
    if [ ! -r "$stat_path" ]; then
      [ ! -e "/proc/$anchor_pid" ] || anchor_state_unknown=1
      continue
    fi
    if ! stat_line=$(cat "$stat_path" 2>/dev/null); then
      [ ! -e "/proc/$anchor_pid" ] || anchor_state_unknown=1
      continue
    fi
    stat_tail=${stat_line##*) }
    if [ -z "$stat_tail" ] || [ "$stat_tail" = "$stat_line" ]; then
      anchor_state_unknown=1
      continue
    fi
    set -- $stat_tail
    member_state=${1:-}
    pgrp=${3:-}
    start_time=${20:-}
    case "$pgrp" in
      ''|*[!0-9]*) anchor_state_unknown=1; continue ;;
    esac
    case "$start_time" in
      ''|*[!0-9]*) anchor_state_unknown=1; continue ;;
    esac
    [ "$pgrp" = "$watchdog_group_pid" ] || continue
    [ "$start_time" = "$anchor_start_time" ] || continue
    case "$member_state" in
      Z|X|x) continue ;;
      ?) return 0 ;;
      *) anchor_state_unknown=1 ;;
    esac
  done
  [ "$anchor_state_unknown" != "1" ] || return 2
  return 1
}

child_pids() {
  parent_pid=$1
  ps -eo pid=,ppid= 2>/dev/null | awk -v parent="$parent_pid" '$2 == parent { print $1 }'
}

signal_process_tree() {
  signal_name=$1
  pid_value=$2
  if process_group_matches_pid "$pid_value"; then
    kill "-$signal_name" "-$pid_value" 2>/dev/null || kill "-$signal_name" "$pid_value" 2>/dev/null || true
    return 0
  fi
  for child in $(child_pids "$pid_value"); do
    signal_process_tree "$signal_name" "$child"
  done
  kill "-$signal_name" "$pid_value" 2>/dev/null || true
}

watchdog_targets_stopped() {
  if process_is_live "$pid"; then
    if verify_watchdog_identity \
      "$pid" "$identity_file" "$token" "$payload" "$process_start_file" "$watchdog_force"; then
      return 1
    fi
    if process_is_live "$pid"; then
      return 2
    else
      target_state=$?
    fi
    [ "$target_state" -eq 1 ] || return 2
  else
    target_state=$?
  fi
  [ "$target_state" -ne 2 ] || return 2
  if [ -n "$watchdog_group_pid" ]; then
    if process_group_is_live "$watchdog_group_pid"; then
      return 1
    else
      target_state=$?
    fi
    [ "$target_state" -ne 2 ] || return 2
  fi
  if [ -n "$child_pid" ]; then
    if process_is_live "$child_pid"; then
      return 1
    else
      target_state=$?
    fi
    [ "$target_state" -ne 2 ] || return 2
  fi
  [ "$watchdog_group_unverified" != "1" ] || return 2
  return 0
}

wait_for_watchdog_targets() {
  i=0
  wait_state=1
  while [ "$i" -lt 50 ]; do
    if watchdog_targets_stopped; then
      return 0
    else
      wait_state=$?
    fi
    sleep 0.1
    i=$((i + 1))
  done
  [ "$wait_state" -ne 2 ] || return 2
  return 1
}

signal_watchdog_targets() {
  signal_name=$1
  if process_is_live "$pid"; then
    if verify_watchdog_identity \
      "$pid" "$identity_file" "$token" "$payload" "$process_start_file" "$watchdog_force"; then
      signal_process_tree "$signal_name" "$pid"
      return 0
    fi
    if process_is_live "$pid"; then
      return 2
    else
      signal_state=$?
    fi
    [ "$signal_state" -eq 1 ] || return 2
  else
    signal_state=$?
  fi
  [ "$signal_state" -ne 2 ] || return 2
  if [ -n "$watchdog_group_pid" ]; then
    if process_group_is_live "$watchdog_group_pid"; then
      if [ "$watchdog_group_signal_authorized" = "1" ]; then
        if watchdog_group_has_live_anchor; then
          kill "-$signal_name" "-$watchdog_group_pid" 2>/dev/null || true
          return 0
        else
          signal_state=$?
        fi
        [ "$signal_state" -ne 2 ] || return 2
      fi
      return 1
    else
      signal_state=$?
    fi
    [ "$signal_state" -ne 2 ] || return 2
  fi
  if [ -n "$child_pid" ]; then
    if process_is_live "$child_pid"; then
      return 1
    else
      signal_state=$?
    fi
    [ "$signal_state" -ne 2 ] || return 2
  fi
  return 0
}

case "$subcommand" in
  start)
    payload=${2:?missing payload}
    pid_file=${3:?missing pid file}
    stdout_file=${4:?missing stdout file}
    stderr_file=${5:?missing stderr file}
    identity_file=${6:?missing identity file}
    token=${7:?missing identity token}
    password_file=${8:-}
    require_isolated_group=${9:-0}
    group_file="${pid_file}.pgrp"
    process_start_file="${pid_file}.start"
    if [ -n "$password_file" ]; then
      umask 077
      cat >"$password_file"
    fi
    umask 077
    printf '%s\\n' "$token" >"$identity_file"
    rm -f -- "$group_file" "$process_start_file"
    case "$require_isolated_group" in
      0|1) ;;
      *) exit 64 ;;
    esac
    if [ "$require_isolated_group" = "1" ]; then
      command -v setsid >/dev/null 2>&1 || exit 69
      setsid "$payload" >"$stdout_file" 2>"$stderr_file" </dev/null &
      isolated_group=1
    elif command -v setsid >/dev/null 2>&1; then
      setsid "$payload" >"$stdout_file" 2>"$stderr_file" </dev/null &
      isolated_group=1
    else
      nohup "$payload" >"$stdout_file" 2>"$stderr_file" </dev/null &
      isolated_group=0
    fi
    pid=$!
    printf '%s\\n' "$pid" >"$pid_file"
    if [ "$isolated_group" = "1" ]; then
      printf '%s\\n' "$pid" >"$group_file"
    fi
    process_identity_ready=0
    i=0
    while [ "$i" -lt 50 ]; do
      if verify_persisted_process_start "$process_start_file"; then
        if observed_process_start=$(read_process_start_time "$pid"); then
          if [ "$observed_process_start" = "$persisted_process_start" ]; then
            if process_is_live "$pid"; then
              if process_argv_matches_payload "$pid" "$payload"; then
                process_identity_ready=1
                break
              fi
            else
              start_state=$?
              if [ "$start_state" -eq 1 ]; then
                process_identity_ready=1
                break
              fi
            fi
          fi
        elif [ ! -e "/proc/$pid" ]; then
          process_identity_ready=1
          break
        fi
      fi
      sleep 0.1
      i=$((i + 1))
    done
    if [ "$process_identity_ready" != "1" ]; then
      if verify_process_start_identity "$pid" "$process_start_file"; then
        signal_process_tree KILL "$pid"
      fi
      exit 75
    fi
    ;;
  stop)
    pid_file=${2:?missing pid file}
    process_start_file="${pid_file}.start"
    child_pid_file=${3:?missing child pid file}
    signal_file=${4:?missing signal file}
    stop_arg5=${5:-TERM}
    case "$stop_arg5" in
      INT|TERM|KILL)
        signal=$stop_arg5
        identity_file=${6:-}
        token=${7:-}
        payload=${8:-}
        ;;
      *)
        identity_file=${5:-}
        token=${6:-}
        payload=${7:-}
        signal=${8:-TERM}
        ;;
    esac
    force=${9:-0}
    if [ ! -f "$pid_file" ]; then
      exit 4
    fi
    pid=$(cat "$pid_file")
    if ! validate_pid "$pid"; then
      printf 'MALFORMED:pid\\n'
      exit 6
    fi
    child_pid=''
    if [ -f "$child_pid_file" ]; then
      child_pid=$(cat "$child_pid_file")
      if [ -n "$child_pid" ] && ! validate_pid "$child_pid"; then
        printf 'MALFORMED:child_pid\\n'
        exit 6
      fi
    fi
    if process_is_live "$pid"; then
      if ! verify_identity_file "$identity_file" "$token"; then
        printf 'IDENTITY_MISMATCH\\n'
        exit 5
      fi
      if ! verify_process_start_identity "$pid" "$process_start_file"; then
        printf 'IDENTITY_MISMATCH\\n'
        exit 5
      fi
      if [ "$force" != "1" ] && ! verify_identity \\
        "$pid" "$identity_file" "$token" "$payload" "$process_start_file"; then
        printf 'IDENTITY_MISMATCH\\n'
        exit 5
      fi
      if [ "$signal" = "KILL" ]; then
        if [ -n "$child_pid" ] && kill -0 "$child_pid" 2>/dev/null; then
          signal_process_tree KILL "$child_pid"
        else
          printf '%s\\n' "$signal" >"$signal_file"
        fi
      fi
      signal_process_tree "$signal" "$pid"
      exit 0
    else
      stop_state=$?
    fi
    [ "$stop_state" -ne 2 ] || exit 75
    exit 3
    ;;
  watchdog-stop)
    pid_file=${2:?missing pid file}
    process_start_file="${pid_file}.start"
    child_pid_file=${3:?missing child pid file}
    identity_file=${4:?missing identity file}
    token=${5:?missing identity token}
    payload=${6:?missing payload}
    stop_arg7=${7:-}
    case "$stop_arg7" in
      ''|INT|TERM|KILL)
        exit_file="${pid_file%/*}/job.exit"
        signal=${stop_arg7:-TERM}
        ;;
      *)
        exit_file=${7:?missing exit file}
        signal=${8:-TERM}
        ;;
    esac
    case "$signal" in
      INT|TERM|KILL) ;;
      *) exit 64 ;;
    esac
    watchdog_publish_mode=${9:-publish}
    case "$watchdog_publish_mode" in
      publish|defer) ;;
      *) exit 64 ;;
    esac
    watchdog_force=${10:-0}
    case "$watchdog_force" in
      0|1) ;;
      *) exit 64 ;;
    esac
    if [ ! -f "$pid_file" ]; then
      exit 4
    fi
    pid=$(cat "$pid_file")
    if ! validate_pid "$pid"; then
      printf 'MALFORMED:pid\\n'
      exit 6
    fi
    group_file="${pid_file}.pgrp"
    watchdog_group_pid=''
    watchdog_group_unverified=1
    watchdog_group_anchors=''
    watchdog_group_signal_authorized=0
    if [ -f "$group_file" ]; then
      watchdog_group_pid=$(cat "$group_file")
      if ! validate_pid "$watchdog_group_pid" || [ "$watchdog_group_pid" != "$pid" ]; then
        printf 'MALFORMED:pgrp\\n'
        exit 6
      fi
      watchdog_group_unverified=0
    fi
    child_pid=''
    if [ -f "$child_pid_file" ]; then
      child_pid=$(cat "$child_pid_file")
      if [ -n "$child_pid" ] && ! validate_pid "$child_pid"; then
        printf 'MALFORMED:child_pid\\n'
        exit 6
      fi
    fi
    if ! verify_identity_file "$identity_file" "$token"; then
      printf 'IDENTITY_MISMATCH\\n'
      exit 5
    fi
    if ! verify_persisted_process_start "$process_start_file"; then
      printf 'IDENTITY_MISMATCH\\n'
      exit 5
    fi
    pid_live=0
    stop_state=0
    if process_is_live "$pid"; then
      pid_live=1
      if ! verify_watchdog_identity \
        "$pid" "$identity_file" "$token" "$payload" "$process_start_file" "$watchdog_force"; then
        printf 'IDENTITY_MISMATCH\\n'
        exit 5
      fi
    else
      stop_state=$?
    fi
    [ "$stop_state" -ne 2 ] || watchdog_stop_fail PROCESS_STATE_UNKNOWN
    if [ -z "$watchdog_group_pid" ] && [ "$pid_live" = "1" ] \
      && process_group_matches_pid "$pid"; then
      watchdog_group_pid=$pid
      watchdog_group_unverified=0
    elif [ -z "$watchdog_group_pid" ] && [ -n "$child_pid" ]; then
      if process_is_live "$child_pid"; then
        if process_group_matches_pid "$child_pid" "$pid"; then
          watchdog_group_pid=$pid
          watchdog_group_unverified=0
        fi
      else
        stop_state=$?
        [ "$stop_state" -ne 2 ] || watchdog_stop_fail PROCESS_STATE_UNKNOWN
      fi
    fi
    if [ "$pid_live" = "1" ] && [ -n "$watchdog_group_pid" ]; then
      if capture_watchdog_group_anchors; then
        watchdog_group_signal_authorized=1
      else
        stop_state=$?
        [ "$stop_state" -ne 2 ] || watchdog_stop_fail GROUP_ANCHOR_STATE_UNKNOWN
      fi
    fi
    if signal_watchdog_targets "$signal"; then
      :
    else
      stop_state=$?
      [ "$stop_state" -ne 2 ] || watchdog_stop_fail TARGET_STATE_UNKNOWN
      watchdog_stop_fail SIGNAL_UNVERIFIED
    fi
    if wait_for_watchdog_targets; then
      complete_watchdog_stop "$signal" || watchdog_stop_fail EXIT_PUBLICATION_FAILED
      exit 0
    else
      stop_state=$?
    fi
    [ "$stop_state" -ne 2 ] || watchdog_stop_fail TARGET_STATE_UNKNOWN
    # Reuse this invocation's anchored group snapshot for one final KILL even
    # when KILL was requested initially. The wrapper may disappear after its
    # identity check but before the first group signal reaches descendants.
    if signal_watchdog_targets KILL; then
      :
    else
      stop_state=$?
      [ "$stop_state" -ne 2 ] || watchdog_stop_fail TARGET_STATE_UNKNOWN
      watchdog_stop_fail SIGNAL_UNVERIFIED
    fi
    if wait_for_watchdog_targets; then
      complete_watchdog_stop KILL || watchdog_stop_fail EXIT_PUBLICATION_FAILED
      exit 0
    else
      stop_state=$?
    fi
    [ "$stop_state" -ne 2 ] || watchdog_stop_fail TARGET_STATE_UNKNOWN
    watchdog_stop_fail TARGETS_REMAIN_LIVE
    ;;
  watchdog-publish-exit)
    identity_file=${2:?missing identity file}
    token=${3:?missing identity token}
    exit_file=${4:?missing exit file}
    terminal_status=${5:?missing terminal status}
    verify_identity_file "$identity_file" "$token" || exit 5
    publish_watchdog_exit "$terminal_status" || watchdog_stop_fail EXIT_PUBLICATION_FAILED
    ;;
  status)
    pid_file=${2:?missing pid file}
    process_start_file="${pid_file}.start"
    exit_file=${3:?missing exit file}
    identity_file=${4:?missing identity file}
    token=${5-}
    payload=${6:?missing payload}
    if [ ! -f "$pid_file" ]; then
      printf 'UNKNOWN\\n'
      exit 3
    fi
    pid=$(cat "$pid_file")
    if ! validate_pid "$pid"; then
      printf 'MALFORMED:pid\\n'
      exit 6
    fi
    if [ -f "$exit_file" ]; then
      if ! verify_identity_file "$identity_file" "$token"; then
        printf 'IDENTITY_MISMATCH\\n'
        exit 5
      fi
      printf 'EXIT:%s\\n' "$(cat "$exit_file")"
      exit 0
    fi
    if ! verify_identity "$pid" "$identity_file" "$token" "$payload" "$process_start_file"; then
      if [ -f "$exit_file" ]; then
        if ! verify_identity_file "$identity_file" "$token"; then
          printf 'IDENTITY_MISMATCH\\n'
          exit 5
        fi
        printf 'EXIT:%s\\n' "$(cat "$exit_file")"
        exit 0
      fi
      printf 'IDENTITY_MISMATCH\\n'
      exit 5
    fi
    if kill -0 "$pid" 2>/dev/null; then
      printf 'RUNNING\\n'
      exit 0
    fi
    if [ -f "$exit_file" ]; then
      if ! verify_identity_file "$identity_file" "$token"; then
        printf 'IDENTITY_MISMATCH\\n'
        exit 5
      fi
      printf 'EXIT:%s\\n' "$(cat "$exit_file")"
      exit 0
    fi
    printf 'UNKNOWN\\n'
    exit 3
    ;;
  *)
    printf 'unknown subcommand: %s\\n' "$subcommand" >&2
    exit 64
    ;;
esac
""".replace("__WIRESTRIDE_RUNNER_LIFECYCLE_PROTOCOL__", _RUNNER_LIFECYCLE_PROTOCOL)

@dataclass(frozen=True)
class _TrustedJobContext:
    adapter: ToolAdapter
    spec: object
    artifact_manifest: tuple
    command: CommandSpec | None = None
    artifacts_cleaned: bool = False
    requires_terminal_group_proof: bool | None = None


@dataclass(repr=False)
class _InterruptedStartCleanup:
    handle: JobHandle
    adapter: ToolAdapter
    spec: object
    artifacts_pending: bool
    reservation_confirmed: bool = True


@dataclass(frozen=True, repr=False, init=False)
class _CompletedInterruptedStartCleanup:
    """Weak completion evidence for the synchronous batch exception handoff.

    The active traceback keeps the handle alive and BatchRunner's request keeps
    the original spec alive while matching. Retaining only a weak handle and the
    spec identity releases their credentials with that traceback and request.
    """

    _handle_ref: ReferenceType[JobHandle]
    _spec_identity: int

    def __init__(self, *, handle: JobHandle, spec: object) -> None:
        object.__setattr__(self, "_handle_ref", ref(handle))
        object.__setattr__(self, "_spec_identity", id(spec))

    def matching_handle(
        self,
        *,
        spec: object,
        job_id: str,
        remote_workdir: str,
        route: object,
    ) -> JobHandle | None:
        handle = self._handle_ref()
        if (
            handle is None
            or id(spec) != self._spec_identity
            or handle.job_id != job_id
            or handle.remote_workdir != remote_workdir
            or handle.route != route
        ):
            return None
        return handle


class _StartCleanupSession:
    """Fence cooperative cleanup hooks within one finite remote-operation budget."""

    _FENCE_ABSENT = 120
    _FENCE_BUSY = 121
    _FENCE_MISMATCH = 122
    _FENCE_UNAVAILABLE = 123
    _FENCE_SCRIPT = "\n".join(
        (
            "set -u",
            "workdir=${1:?missing workdir}",
            "marker=${2:?missing reservation marker}",
            "generation=${3:?missing reservation generation}",
            "cleanup_command=${4:?missing cleanup command}",
            "[ -e \"$workdir\" ] || [ -L \"$workdir\" ] || exit 120",
            "[ ! -L \"$workdir\" ] && [ ! -L \"$workdir/.wirestride-private\" ] || exit 122",
            "[ -f \"$marker\" ] && [ ! -L \"$marker\" ] || exit 122",
            "command -v flock >/dev/null 2>&1 || exit 123",
            "exec 9<\"$marker\" || exit 122",
            "flock -n 9 || exit 121",
            # Bind the lock to the marker that is still reachable by its expected path,
            # then repeat every ownership check before starting destructive work.
            "[ -e \"$workdir\" ] && [ ! -L \"$workdir\" ] || exit 122",
            "[ -d \"$workdir/.wirestride-private\" ] "
            "&& [ ! -L \"$workdir/.wirestride-private\" ] || exit 122",
            "[ -f \"$marker\" ] && [ ! -L \"$marker\" ] || exit 122",
            "[ \"$marker\" -ef /proc/self/fd/9 ] || exit 122",
            "observed_generation=$(dd if=/proc/self/fd/9 bs=65 count=1 2>/dev/null) || exit 122",
            "[ \"$observed_generation\" = \"$generation\" ] || exit 122",
            "[ ! -e \"$workdir/.wirestride-private/job.pid\" ] "
            "&& [ ! -L \"$workdir/.wirestride-private/job.pid\" ] || exit 122",
            # Keep the flock-owning parent alive if SSH drops while a privileged child
            # closes inherited descriptors. Explicit stdin redirection preserves secret
            # transport for sudo/su cleanup commands.
            "trap '' HUP INT TERM",
            "exec 8<&0",
            "sh -c \"$cleanup_command\" <&8 &",
            "cleanup_pid=$!",
            "exec 8<&-",
            "cleanup_status=0",
            "wait \"$cleanup_pid\" || cleanup_status=$?",
            "case \"$cleanup_status\" in",
            "  120|121|122|123) exit 119 ;;",
            "  *) exit \"$cleanup_status\" ;;",
            "esac",
        )
    )

    def __init__(
        self,
        session,
        timeout: float | None,
        *,
        workdir: str,
        marker: str,
        generation: str,
    ) -> None:
        self._session = session
        self._workdir = workdir
        self._marker = marker
        self._generation = generation
        self._deadline = time.monotonic() + min(
            DEFAULT_OPERATION_TIMEOUT,
            DEFAULT_OPERATION_TIMEOUT if timeout is None else timeout,
        )

    def exec(self, command: str, **kwargs) -> CommandResult:
        check = kwargs.pop("check", False)
        wrapped_command = shell_join(
            [
                "sh",
                "-c",
                self._FENCE_SCRIPT,
                "sh",
                self._workdir,
                self._marker,
                self._generation,
                command,
            ]
        )
        result = self._bounded_call(self._session.exec, (wrapped_command,), kwargs)
        if result.exit_code == self._FENCE_BUSY:
            raise JobStateError("interrupted start cleanup is already in progress")
        if result.exit_code == self._FENCE_MISMATCH:
            raise JobIdentityError("interrupted start reservation could not be verified for cleanup")
        if result.exit_code == self._FENCE_UNAVAILABLE:
            raise JobStateError("interrupted start cleanup requires remote flock support")
        exit_code = 3 if result.exit_code == self._FENCE_ABSENT else result.exit_code
        original_result = CommandResult(command, exit_code, result.stdout, result.stderr)
        if check and exit_code != 0:
            raise RemoteCommandError(command, exit_code, result.stderr)
        return original_result

    def exec_argv(self, argv: tuple[str, ...] | list[str], **kwargs) -> CommandResult:
        return self.exec(shell_join(list(argv)), **kwargs)

    def remove_tree(self, remote_path: str, *, timeout: float | None = None) -> None:
        self.exec(shell_join(["rm", "-rf", "--", remote_path]), check=True, timeout=timeout)

    def __getattr__(self, name: str):
        member = getattr(self._session, name)
        if not callable(member):
            return member

        def bounded_call(*args, **kwargs):
            return self._bounded_call(member, args, kwargs)

        return bounded_call

    def _bounded_call(self, member, args: tuple, kwargs: dict) -> Any:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("interrupted start cleanup budget expired")
        requested_timeout = kwargs.pop("timeout", None)
        if requested_timeout is not None:
            remaining = min(remaining, requested_timeout)
        return call_with_optional_kwargs(
            member,
            *args,
            required_kwargs=kwargs,
            optional_kwargs={"timeout": remaining},
        )


class JobRunner:
    """Manage detached remote jobs in an isolated working directory."""

    _RESERVED_REMOTE_NAMES = frozenset(
        {
            "runner.sh",
            "payload.sh",
            ".wirestride-private",
            "sudo.password",
            "su.password",
            "job.pid",
            "child.pid",
            "job.identity",
            "stop.signal",
            "job.exit",
            "stdout.log",
            "stderr.log",
        }
    )

    def __init__(
        self,
        session,
        *,
        remote_base_dir: str = "/tmp/wirestride",
        operation_timeout: float | None = DEFAULT_OPERATION_TIMEOUT,
        transfer_idle_timeout: float | None = DEFAULT_TRANSFER_IDLE_TIMEOUT,
        max_log_bytes: int | None = DEFAULT_MAX_LOG_BYTES,
        artifact_limits: ArtifactLimits | None = None,
        transfer_limits: TransferLimits | None = None,
    ) -> None:
        self.session = session
        self.remote_base_dir = validate_remote_base_dir(remote_base_dir)
        self.operation_timeout = operation_timeout
        self.transfer_idle_timeout = transfer_idle_timeout
        self.max_log_bytes = max_log_bytes
        self._artifact_limits_omitted = artifact_limits is None
        self.artifact_limits: ArtifactLimits = (
            DEFAULT_ARTIFACT_LIMITS if artifact_limits is None else artifact_limits
        )
        self._transfer_limits_omitted = transfer_limits is None
        self.transfer_limits: TransferLimits = (
            DEFAULT_TRANSFER_LIMITS if transfer_limits is None else transfer_limits
        )
        self._trusted_jobs: dict[tuple[str, str], _TrustedJobContext] = {}
        self._trusted_jobs_lock = RLock()
        self._interrupted_start_cleanup: dict[tuple[str, str], _InterruptedStartCleanup] = {}
        self.last_start_recovery_handle: JobHandle | None = None
        self._last_start_completed_cleanup: _CompletedInterruptedStartCleanup | None = None

    def start_command(
        self,
        spec: CommandSpec,
        *,
        job_id: str | None = None,
        preflight: bool = True,
        supervision: SupervisionPolicy | None = None,
    ) -> JobHandle:
        self.last_start_recovery_handle = None
        self._last_start_completed_cleanup = None
        if supervision is not None and supervision.enabled:
            raise UnsupportedSupervisionError(
                "direct JobRunner supervision is not supported; use BatchRunner.start(..., supervision=...)"
            )
        adapter: ToolAdapter[CommandSpec] = CommandAdapter()

        def restore_adapter() -> None:
            return None

        if not preflight and not supports_explicit_keyword(self.start_tool, "preflight"):
            adapter, restore_adapter = _skip_adapter_preflight(adapter)
        try:
            return call_with_optional_kwargs(
                self.start_tool,
                adapter,
                spec,
                required_kwargs={"job_id": job_id},
                optional_kwargs={"preflight": preflight, "supervision": supervision},
            )
        finally:
            restore_adapter()

    def start_tool(
        self,
        adapter: ToolAdapter,
        spec,
        *,
        job_id: str | None = None,
        preflight: bool = True,
        supervision: SupervisionPolicy | None = None,
        on_planned_handle: Callable[[JobHandle], bool | None] | None = None,
        on_start_not_dispatched: Callable[[], None] | None = None,
    ) -> JobHandle:
        self.last_start_recovery_handle = None
        self._last_start_completed_cleanup = None
        if supervision is not None and supervision.enabled:
            raise UnsupportedSupervisionError(
                "direct JobRunner supervision is not supported; use BatchRunner.start(..., supervision=...)"
            )
        strategy = getattr(spec, "strategy", None)
        if strategy is not None:
            if not isinstance(strategy, ExecutionStrategy):
                strategy = ExecutionStrategy.from_dict(strategy)
            if strategy is not None and strategy.lifecycle is ExecutionLifecycle.ATTACHED_PTY:
                raise RouteValidationError("JobRunner cannot start ExecutionLifecycle.ATTACHED_PTY specs")
        if preflight:
            adapter.preflight(self.session, spec)
        adapter = self._unwrap_adapter(adapter)
        raw_job_id = job_id or build_job_id()
        try:
            resolved_job_id = validate_remote_leaf_name(raw_job_id, field_name="job_id")
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        remote_workdir = f"{self.remote_base_dir}/{resolved_job_id}"
        job_token = build_job_id()
        self._validate_reserved_remote_names(adapter, spec)
        planned_handle_published = False
        planned_handle_callback_attempted = False
        planned_handle_callback_returned = False
        never_dispatched_persisted = False
        start_dispatch_attempted = False
        handle: JobHandle | None = None
        assets_prepare_attempted = False
        workdir_reserved = False
        reservation_attempted = False
        reservation_reply_received = False
        interrupted_cleanup: _InterruptedStartCleanup | None = None
        completed_interrupted_cleanup: _CompletedInterruptedStartCleanup | None = None
        try:
            runner_path = f"{remote_workdir}/runner.sh"
            payload_path = f"{remote_workdir}/payload.sh"
            private_dir_path = f"{remote_workdir}/.wirestride-private"
            pid_path = f"{private_dir_path}/job.pid"
            child_pid_path = f"{private_dir_path}/child.pid"
            identity_path = f"{private_dir_path}/job.identity"
            stop_signal_path = f"{private_dir_path}/stop.signal"
            exit_path = f"{private_dir_path}/job.exit"
            stdout_path = f"{private_dir_path}/stdout.log"
            stderr_path = f"{private_dir_path}/stderr.log"

            command = adapter.build_command(spec, remote_workdir)
            self._validate_detached_command(command)
            artifact_manifest = self._manifest_for_handle(adapter, spec, remote_workdir, command)
            self._validate_shared_su_workspace(adapter, spec, command, remote_workdir, artifact_manifest)
            stop_signal = adapter.stop_signal(spec)
            handle = JobHandle(
                job_id=resolved_job_id,
                route=self.session.connected_route.route,
                tool=adapter.tool_name,
                remote_workdir=remote_workdir,
                pid_path=pid_path,
                child_pid_path=child_pid_path,
                identity_path=identity_path,
                job_token=job_token,
                payload_path=payload_path,
                requires_privileged_stop_context=self._needs_privileged_stop_context_for_command(spec, command),
                exit_path=exit_path,
                stdout_path=stdout_path,
                stderr_path=stderr_path,
                stop_signal=stop_signal,
                artifact_manifest=artifact_manifest,
            )
            # Allocate the local recovery records before remote state exists, so
            # their construction cannot obscure an interrupt after reservation.
            interrupted_cleanup = _InterruptedStartCleanup(
                handle=handle,
                adapter=adapter,
                spec=spec,
                artifacts_pending=False,
                reservation_confirmed=False,
            )
            completed_interrupted_cleanup = _CompletedInterruptedStartCleanup(
                handle=handle,
                spec=spec,
            )
            # Planning hooks are pure: finish the usable handle before creating
            # remote state. The reservation marker fences later rollback retries
            # from a successor that reuses the same job ID after a lost reply.
            self._mkdir(self.remote_base_dir)
            reservation_path = self._handle_state_path(handle, "start.reservation")
            publish_reservation = shell_join(["printf", "%s\n", job_token_digest(job_token)])
            reservation_command = (
                f"umask 077; {shell_join(['mkdir', '--', remote_workdir])}"
                " && { "
                f"{shell_join(['mkdir', '--', private_dir_path])}"
                f" && {publish_reservation} > {shell_join([reservation_path])}"
                " || { "
                f"{shell_join(['rm', '-f', '--', reservation_path])}; "
                f"{shell_join(['rmdir', '--', private_dir_path, remote_workdir])} 2>/dev/null || true; "
                "exit 1; }; }"
            )
            # Retain actionable local ownership before the reservation can take
            # effect. It is revoked at the callback handoff or dispatch boundary.
            self._interrupted_start_cleanup[self._trusted_job_key(handle)] = interrupted_cleanup
            self.last_start_recovery_handle = handle
            reservation_attempted = True
            reservation_result = self._exec(reservation_command)
            reservation_reply_received = True
            if reservation_result.exit_code != 0:
                raise RemoteStateError(
                    f"refusing to start job {resolved_job_id}: remote workdir already exists or cannot be reserved"
                )
            workdir_reserved = True
            interrupted_cleanup.reservation_confirmed = True
            self._exec(shell_join(["chmod", "0700", "--", remote_workdir]), check=True)
            assets_prepare_attempted = True
            interrupted_cleanup.artifacts_pending = True
            adapter.prepare_remote_assets(self.session, spec, remote_workdir)
            self._mkdir(private_dir_path)
            self._exec(shell_join(["chmod", "0700", "--", private_dir_path]), check=True)
            sudo_password_path = f"{private_dir_path}/sudo.password" if command.sudo_password is not None else None
            su_password_path = f"{private_dir_path}/su.password" if command.su_password is not None else None
            self._upload_text(runner_path, RUNNER_SCRIPT, mode=0o700)
            self._upload_text(
                payload_path,
                self._render_payload_script(
                    command,
                    child_pid_path,
                    stop_signal_path,
                    exit_path,
                    process_start_path=f"{pid_path}.start",
                    sudo_password_path=sudo_password_path,
                    su_password_path=su_password_path,
                ),
                mode=0o700,
            )
            self._upload_text(
                self._handle_state_path(handle, "stop.context.json"),
                self._render_stop_context_record(handle),
                mode=0o600,
            )
            self._prepare_shared_su_workspace(adapter, spec, command, remote_workdir, artifact_manifest)
            require_isolated_group = False
            if on_planned_handle is not None:
                if not isinstance(on_planned_handle, _PlannedHandleHandoff):
                    self._interrupted_start_cleanup.pop(self._trusted_job_key(handle), None)
                    self.last_start_recovery_handle = None
                planned_handle_callback_attempted = True
                try:
                    require_isolated_group = on_planned_handle(handle) is True
                except _PlannedHandleRecoveryOwnedError as exc:
                    planned_handle_published = True
                    exc.persist_never_dispatched()
                    never_dispatched_persisted = True
                    raise exc.error from None
                else:
                    planned_handle_published = True
                    planned_handle_callback_returned = True
                finally:
                    if isinstance(on_planned_handle, _PlannedHandleHandoff) and on_planned_handle.acknowledged:
                        planned_handle_published = True
                        self._interrupted_start_cleanup.pop(self._trusted_job_key(handle), None)
                        self.last_start_recovery_handle = None
            if require_isolated_group:
                self._upload_text(
                    self._handle_state_path(handle, "stop.context.json"),
                    self._render_stop_context_record(
                        handle,
                        requires_terminal_group_proof=True,
                    ),
                    mode=0o600,
                )

            start_argv = [
                "sh",
                runner_path,
                "start",
                payload_path,
                pid_path,
                stdout_path,
                stderr_path,
                identity_path,
                job_token,
            ]
            password_path = sudo_password_path or su_password_path
            if require_isolated_group:
                start_argv.extend([password_path or "", "1"])
            elif password_path is not None:
                start_argv.append(password_path)
            start_command = shell_join(start_argv)
            start_stdin = privilege_stdin(
                sudo_password=command.sudo_password,
                su_password=command.su_password,
            )
            # Remote dispatch can commit before its response (or an interrupt)
            # reaches us. Retain live privilege context and publish recovery
            # ownership before crossing that boundary.
            self._interrupted_start_cleanup.pop(self._trusted_job_key(handle), None)
            self._remember_trusted_job(
                handle,
                adapter=adapter,
                spec=spec,
                artifact_manifest=artifact_manifest,
                command=command,
                requires_terminal_group_proof=require_isolated_group,
            )
            self.last_start_recovery_handle = handle
            start_dispatch_attempted = True
            result = self._exec(
                start_command,
                stdin_data=start_stdin,
            )
            if result.exit_code != 0:
                raise RemoteCommandError(
                    self._redact_secret(start_command, job_token),
                    result.exit_code,
                    self._redact_secret(result.stderr, job_token),
                )

            self.last_start_recovery_handle = None
            return handle
        except Exception as exc:
            if (
                not start_dispatch_attempted
                and reservation_attempted
                and handle is not None
                and interrupted_cleanup is not None
                and completed_interrupted_cleanup is not None
                and (
                    not reservation_reply_received
                    or (
                        workdir_reserved
                        and isinstance(on_planned_handle, _PlannedHandleHandoff)
                        and not on_planned_handle.acknowledged
                    )
                )
            ):
                try:
                    self._cleanup_interrupted_start(handle, retain_context=True)
                    self._last_start_completed_cleanup = completed_interrupted_cleanup
                    self._revoke_interrupted_start_cleanup(handle, interrupted_cleanup)
                except BaseException:
                    pass
                raise
            if not start_dispatch_attempted and handle is not None:
                self._interrupted_start_cleanup.pop(self._trusted_job_key(handle), None)
                if self.last_start_recovery_handle == handle:
                    self.last_start_recovery_handle = None
            if start_dispatch_attempted:
                self.last_start_recovery_handle = handle
            if (
                planned_handle_published
                and not start_dispatch_attempted
                and not never_dispatched_persisted
                and on_start_not_dispatched is not None
            ):
                try:
                    on_start_not_dispatched()
                except Exception as persistence_error:
                    raise persistence_error from exc
            if not planned_handle_published and workdir_reserved and not start_dispatch_attempted:
                cleanup_errors: list[Exception] = []
                if handle is not None and assets_prepare_attempted:
                    cleanup_error = self._cleanup_start_failure_artifacts_best_effort(
                        adapter,
                        spec,
                        handle,
                        handle.artifact_manifest,
                    )
                    if cleanup_error is not None:
                        cleanup_errors.append(cleanup_error)
                workdir_cleanup_error = self._cleanup_best_effort(remote_workdir)
                if workdir_cleanup_error is not None:
                    cleanup_errors.append(workdir_cleanup_error)
                if cleanup_errors:
                    details = "\n".join(str(cleanup_error) for cleanup_error in cleanup_errors)
                    raise RuntimeError(
                        "remote start failed and rollback cleanup was incomplete:\n"
                        f"start error: {exc}\n"
                        f"cleanup errors:\n{details}"
                    ) from exc
            raise
        except BaseException:
            try:
                if not reservation_attempted and handle is not None:
                    self._interrupted_start_cleanup.pop(self._trusted_job_key(handle), None)
                    if self.last_start_recovery_handle == handle:
                        self.last_start_recovery_handle = None
                if start_dispatch_attempted:
                    self.last_start_recovery_handle = handle
                if (
                    planned_handle_callback_returned
                    and not start_dispatch_attempted
                    and not never_dispatched_persisted
                    and on_start_not_dispatched is not None
                ):
                    on_start_not_dispatched()
                if (
                    (
                        not planned_handle_callback_attempted
                        or (isinstance(on_planned_handle, _PlannedHandleHandoff) and not on_planned_handle.acknowledged)
                    )
                    and not start_dispatch_attempted
                    and reservation_attempted
                    and handle is not None
                    and interrupted_cleanup is not None
                    and completed_interrupted_cleanup is not None
                ):
                    # Restore the preallocated context if cleanup was interrupted
                    # while crossing an internal revocation boundary.
                    self._interrupted_start_cleanup[self._trusted_job_key(handle)] = interrupted_cleanup
                    self.last_start_recovery_handle = handle
                    self._cleanup_interrupted_start(handle, retain_context=True)
                    # Publish positive completion evidence before releasing the
                    # still-usable recovery context.
                    self._last_start_completed_cleanup = completed_interrupted_cleanup
                    self._revoke_interrupted_start_cleanup(handle, interrupted_cleanup)
            except BaseException:
                pass
            raise

    def status(self, handle: JobHandle, *, timeout: float | None = None) -> JobStatus:
        return self._status(handle, timeout=timeout)

    def _status(
        self,
        handle: JobHandle,
        *,
        timeout: float | None = None,
        reject_identity_mismatch: bool = False,
    ) -> JobStatus:
        self._validate_handle(handle)
        runner_path = f"{handle.remote_workdir}/runner.sh"
        status_command = self._build_runner_lifecycle_command(
            runner_path,
            [
                "status",
                handle.pid_path,
                handle.exit_path,
                handle.identity_path or f"{handle.remote_workdir}/job.identity",
                handle.job_token,
                handle.payload_path or f"{handle.remote_workdir}/payload.sh",
            ]
        )
        result = self._exec(status_command, timeout=timeout, max_output_bytes=4096)
        output = result.stdout.strip()
        if output == "RUNNER_INCOMPATIBLE" or result.exit_code == 7:
            if reject_identity_mismatch:
                raise JobIdentityError(
                    f"refusing to cleanup job {handle.job_id}: remote runner lacks the required "
                    "PID/start-time identity protocol"
                )
            return JobStatus(job_id=handle.job_id, state=JobState.UNKNOWN)
        if output == "RUNNING":
            return JobStatus(job_id=handle.job_id, state=JobState.RUNNING)
        if output == "IDENTITY_MISMATCH":
            if reject_identity_mismatch:
                raise JobIdentityError(
                    f"refusing to cleanup job {handle.job_id}: remote process identity could not be verified"
                )
            return JobStatus(job_id=handle.job_id, state=JobState.UNKNOWN)
        if output == "UNKNOWN":
            return JobStatus(job_id=handle.job_id, state=JobState.UNKNOWN)
        if output.startswith("MALFORMED:") or result.exit_code == 6:
            message = self._redact_handle_text(output or result.stderr, handle)
            raise RemoteStateError(f"job {handle.job_id} returned malformed remote state: {message}")
        if output.startswith("EXIT:"):
            raw_exit_code = output.split(":", 1)[1].strip()
            try:
                exit_code = int(raw_exit_code)
            except ValueError as exc:
                redacted_exit_code = self._redact_handle_text(raw_exit_code, handle)
                raise RemoteStateError(
                    f"job {handle.job_id} returned malformed exit status: {redacted_exit_code!r}"
                ) from exc
            return JobStatus(
                job_id=handle.job_id,
                state=JobState.EXITED,
                exit_code=exit_code,
            )
        if result.exit_code not in (0, 3, 5):
            raise RemoteCommandError(
                self._redact_handle_command(status_command, handle),
                result.exit_code,
                self._redact_handle_text(result.stderr, handle),
            )
        return JobStatus(job_id=handle.job_id, state=JobState.UNKNOWN)

    def wait(
        self,
        handle: JobHandle,
        *,
        timeout: float | None = 30.0,
        poll_interval: float = 0.25,
        retry_unknown: bool = False,
    ) -> JobStatus:
        return self._wait_for_status(
            handle,
            timeout=timeout,
            poll_interval=poll_interval,
            retry_unknown=retry_unknown,
        )

    def _wait_for_status(
        self,
        handle: JobHandle,
        *,
        timeout: float | None,
        poll_interval: float,
        retry_unknown: bool,
    ) -> JobStatus:
        if timeout is not None and timeout < 0:
            raise ValueError("timeout must be non-negative or None")
        if poll_interval < 0:
            raise ValueError("poll_interval must be non-negative")
        deadline = None if timeout is None else time.monotonic() + timeout
        last_status: JobStatus | None = None
        while True:
            status_timeout = self.operation_timeout
            if status_timeout is not None and status_timeout <= 0:
                status_timeout = None
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    if last_status is not None:
                        return last_status
                    # Zero-budget waits should still perform one bounded status poll so
                    # callers can observe an already-exited job without issuing a
                    # fragile timeout=0 transport request.
                    status_timeout = DEFAULT_OPERATION_TIMEOUT if status_timeout is None else status_timeout
                else:
                    status_timeout = remaining if status_timeout is None else min(status_timeout, remaining)
            current = self.status(handle, timeout=status_timeout)
            last_status = current
            should_retry_unknown = retry_unknown and current.state == JobState.UNKNOWN
            if current.state != JobState.RUNNING and not should_retry_unknown:
                return current
            if deadline is not None and time.monotonic() >= deadline:
                return current
            if poll_interval:
                sleep_for = poll_interval
                if deadline is not None:
                    sleep_for = min(sleep_for, max(0.0, deadline - time.monotonic()))
                time.sleep(sleep_for)

    def stop(
        self,
        handle: JobHandle,
        *,
        signal: StopSignal | None = None,
        force: bool = False,
        spec=None,
        adapter: ToolAdapter | None = None,
    ) -> None:
        self._validate_handle(handle)
        self._require_identity_token(handle)
        trusted_context = self._trusted_job_context(handle)
        effective_spec = trusted_context.spec if trusted_context is not None else spec
        force_skips_restored_payload = force and not self._forced_stop_requires_restored_drop_user_payload(
            effective_spec
        )
        if trusted_context is None:
            self._require_restored_capture_spec(handle, effective_spec, action="stop")
            self._require_live_context_for_external_or_lifecycle_manifest(handle)
            if force:
                self._verify_remote_identity_token(
                    handle,
                    action="stop",
                    require_payload=False,
                )
            self._require_restored_stop_context(
                handle,
                effective_spec,
                verify_capture_marker=force_skips_restored_payload,
            )
        restored_payload_verified = trusted_context is not None
        if trusted_context is None and not force_skips_restored_payload:
            self._require_restored_capture_payload_matches_remote(
                handle,
                effective_spec,
                adapter=adapter,
                action="stop",
            )
            restored_payload_verified = True
            if self._restored_capture_payload_requires_stop_context_marker(
                handle,
                effective_spec,
                adapter=adapter,
                action="stop",
            ):
                if self._verified_restored_stop_context_marker(handle):
                    raise ResumeContextError(
                        f"job {handle.job_id!r} requires live start context for privileged stop"
                    )
        self._reject_detached_command_only_privileged_stop(
            handle,
            effective_spec,
            has_trusted_context=trusted_context is not None,
            has_verified_restored_payload=restored_payload_verified,
        )
        if trusted_context is None and self._needs_privileged_stop_context(effective_spec):
            raise ResumeContextError(
                f"job {handle.job_id!r} requires live start context for privileged stop"
            )
        chosen_signal = signal or handle.stop_signal
        stop_privilege_spec = self._stop_privilege_spec_for_context(
            handle,
            effective_spec,
            trusted_context=trusted_context,
        )
        needs_privileged_stop = self._needs_privileged_stop_context(stop_privilege_spec)
        if chosen_signal is StopSignal.KILL:
            stop_command = self._build_watchdog_stop_command(
                handle,
                publish_mode="defer" if needs_privileged_stop else "publish",
                force=force,
            )
        else:
            stop_command = self._build_stop_command(handle, chosen_signal=chosen_signal, force=force)
        stdin_data = None
        if needs_privileged_stop:
            stop_command = privileged_sh_c(
                stop_command,
                sudo=getattr(stop_privilege_spec, "sudo", False),
                sudo_password=getattr(stop_privilege_spec, "sudo_password", None),
                su_user=getattr(stop_privilege_spec, "su_user", None),
            )
            stdin_data = privilege_stdin(
                sudo_password=getattr(stop_privilege_spec, "sudo_password", None),
                su_password=getattr(stop_privilege_spec, "su_password", None),
            )
        result = self._exec(stop_command, max_output_bytes=4096, stdin_data=stdin_data)
        if chosen_signal is StopSignal.KILL:
            if result.stdout.strip() == "RUNNER_INCOMPATIBLE" or result.exit_code == 7:
                raise JobIdentityError(
                    f"refusing to stop job {handle.job_id}: remote runner lacks the required "
                    "PID/start-time identity protocol"
                )
            if result.exit_code == 5:
                raise JobIdentityError(
                    f"refusing to stop job {handle.job_id}: remote process identity could not be verified"
                )
            if result.exit_code == 6:
                message = self._redact_handle_text(result.stdout or result.stderr, handle)
                raise RemoteStateError(f"job {handle.job_id} returned malformed remote state: {message}")
            if result.exit_code == 4:
                raise RemoteStateError(
                    f"refusing to stop job {handle.job_id}: remote PID marker is missing, "
                    "so verified KILL state is unavailable"
                )
            expected_output = "WATCHDOG_STOPPED:137" if needs_privileged_stop else "WATCHDOG_STOPPED"
            if result.exit_code != 0:
                raise RemoteCommandError(
                    self._redact_handle_command(stop_command, handle),
                    result.exit_code,
                    self._redact_handle_text(result.stderr, handle),
                )
            if result.stdout.strip() != expected_output:
                message = self._redact_handle_text(result.stdout or result.stderr, handle)
                raise RemoteStateError(
                    f"job {handle.job_id} returned malformed verified KILL state: {message}"
                )
            if needs_privileged_stop:
                publish_command = self._build_watchdog_publish_exit_command(handle, terminal_status=137)
                publish_result = self._exec(publish_command, max_output_bytes=4096)
                if publish_result.stdout.strip() == "RUNNER_INCOMPATIBLE" or publish_result.exit_code == 7:
                    raise JobIdentityError(
                        f"refusing to publish stop status for job {handle.job_id}: remote runner lacks the "
                        "required PID/start-time identity protocol"
                    )
                if publish_result.exit_code == 5:
                    raise JobIdentityError(
                        f"refusing to publish stop status for job {handle.job_id}: "
                        "remote process identity could not be verified"
                    )
                if publish_result.exit_code != 0:
                    raise RemoteCommandError(
                        self._redact_handle_command(publish_command, handle),
                        publish_result.exit_code,
                        self._redact_handle_text(publish_result.stderr, handle),
                    )
                if publish_result.stdout.strip():
                    message = self._redact_handle_text(publish_result.stdout, handle)
                    raise RemoteStateError(
                        f"job {handle.job_id} returned malformed KILL publication state: {message}"
                    )
            return
        if result.stdout.strip() == "RUNNER_INCOMPATIBLE" or result.exit_code == 7:
            raise JobIdentityError(
                f"refusing to stop job {handle.job_id}: remote runner lacks the required "
                "PID/start-time identity protocol"
            )
        if result.exit_code == 5:
            raise JobIdentityError(
                f"refusing to stop job {handle.job_id}: remote process identity could not be verified"
            )
        if result.exit_code == 6:
            message = self._redact_handle_text(result.stdout or result.stderr, handle)
            raise RemoteStateError(f"job {handle.job_id} returned malformed remote state: {message}")
        if result.exit_code not in (0, 3, 4):
            raise RemoteCommandError(
                self._redact_handle_command(stop_command, handle),
                result.exit_code,
                self._redact_handle_text(result.stderr, handle),
            )

    def _build_stop_command(self, handle: JobHandle, *, chosen_signal: StopSignal, force: bool) -> str:
        runner_path = f"{handle.remote_workdir}/runner.sh"
        stop_signal_path = self._handle_state_path(handle, "stop.signal")
        identity_path = handle.identity_path or f"{handle.remote_workdir}/job.identity"
        payload_path = handle.payload_path or f"{handle.remote_workdir}/payload.sh"
        force_flag = "1" if force else "0"
        return self._build_runner_lifecycle_command(
            runner_path,
            [
                "stop",
                handle.pid_path,
                handle.child_pid_path,
                stop_signal_path,
                identity_path,
                handle.job_token,
                payload_path,
                chosen_signal.value,
                force_flag,
            ]
        )

    def _build_watchdog_stop_command(
        self,
        handle: JobHandle,
        *,
        publish_mode: str,
        force: bool,
    ) -> str:
        runner_path = f"{handle.remote_workdir}/runner.sh"
        identity_path = handle.identity_path or f"{handle.remote_workdir}/job.identity"
        payload_path = handle.payload_path or f"{handle.remote_workdir}/payload.sh"
        return self._build_runner_lifecycle_command(
            runner_path,
            [
                "watchdog-stop",
                handle.pid_path,
                handle.child_pid_path,
                identity_path,
                handle.job_token,
                payload_path,
                handle.exit_path,
                StopSignal.KILL.value,
                publish_mode,
                "1" if force else "0",
            ],
        )

    def _build_watchdog_publish_exit_command(
        self,
        handle: JobHandle,
        *,
        terminal_status: int,
    ) -> str:
        runner_path = f"{handle.remote_workdir}/runner.sh"
        identity_path = handle.identity_path or f"{handle.remote_workdir}/job.identity"
        return self._build_runner_lifecycle_command(
            runner_path,
            [
                "watchdog-publish-exit",
                identity_path,
                handle.job_token,
                handle.exit_path,
                str(terminal_status),
            ],
        )

    @staticmethod
    def _build_runner_lifecycle_command(runner_path: str, lifecycle_argv: list[str]) -> str:
        lifecycle_operation = lifecycle_argv[0]
        if lifecycle_operation not in {
            "status",
            "stop",
            "watchdog-stop",
            "watchdog-publish-exit",
        }:
            raise ValueError(f"unsupported runner lifecycle operation: {lifecycle_operation!r}")
        protocol_operation = "stop" if lifecycle_operation.startswith("watchdog-") else lifecycle_operation
        protocol_command = shell_join(["sh", runner_path, f"{protocol_operation}-protocol"])
        lifecycle_command = shell_join(
            [
                "sh",
                runner_path,
                "lifecycle",
                _RUNNER_LIFECYCLE_PROTOCOL,
                *lifecycle_argv,
            ]
        )
        expected_protocol = shell_join([_RUNNER_LIFECYCLE_PROTOCOL])
        return (
            f"if runner_protocol=$({protocol_command} 2>/dev/null) "
            f"&& [ \"$runner_protocol\" = {expected_protocol} ]; "
            f"then {lifecycle_command}; lifecycle_status=$?; "
            "if [ \"$lifecycle_status\" -eq 64 ]; then "
            "printf 'RUNNER_INCOMPATIBLE\\n'; exit 7; fi; "
            "exit \"$lifecycle_status\"; "
            "else printf 'RUNNER_INCOMPATIBLE\\n'; exit 7; fi"
        )

    @staticmethod
    def _handle_state_path(handle: JobHandle, leaf_name: str) -> str:
        if handle.identity_path and "/.wirestride-private/" in handle.identity_path:
            return f"{handle.remote_workdir}/.wirestride-private/{leaf_name}"
        return f"{handle.remote_workdir}/{leaf_name}"

    @staticmethod
    def _stop_privilege_spec_for_context(
        handle: JobHandle,
        spec,
        *,
        trusted_context: _TrustedJobContext | None,
    ):
        if trusted_context is None:
            return spec
        if trusted_context.command is None:
            if handle.requires_privileged_stop_context is True:
                raise ResumeContextError(
                    f"job {handle.job_id!r} requires live start context for privileged stop"
                )
            return spec
        if JobRunner._needs_privileged_stop_context(spec):
            return spec
        if not JobRunner._needs_privileged_stop_context_for_command(spec, trusted_context.command):
            return spec
        return trusted_context.command

    @staticmethod
    def _needs_privileged_stop_context(spec) -> bool:
        if spec is None:
            return False
        strategy = getattr(spec, "strategy", None)
        if strategy is not None:
            if not isinstance(strategy, ExecutionStrategy):
                strategy = ExecutionStrategy.from_dict(strategy)
            return strategy is not None and strategy.privilege == PrivilegeStrategy.SUDO_LIFECYCLE
        # Compatibility path for pre-strategy specs: legacy sudo/su captures used privileged lifecycle operations.
        return bool(getattr(spec, "sudo", False)) or getattr(spec, "su_user", None) == "root"

    @staticmethod
    def _needs_privileged_stop_context_for_command(spec, command: CommandSpec) -> bool:
        if JobRunner._needs_privileged_stop_context(spec):
            return True
        if isinstance(spec, TcpdumpSpec) and spec.uses_privilege_drop:
            return False
        if command.sudo and not getattr(spec, "sudo", False):
            return True
        return command.su_user == "root" and getattr(spec, "su_user", None) != "root"

    @staticmethod
    def _job_token_sha256(job_token: str) -> str:
        return hashlib.sha256(job_token.encode("utf-8")).hexdigest()

    @classmethod
    def _terminal_group_proof_hmac(cls, handle: JobHandle, *, required: bool) -> str:
        payload = json.dumps(
            {
                "job_id": handle.job_id,
                "remote_workdir": handle.remote_workdir,
                "requires_terminal_group_proof": required,
                "version": 1,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hmac.new(
            handle.job_token.encode("utf-8"),
            payload.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    @classmethod
    def _render_stop_context_record(
        cls,
        handle: JobHandle,
        *,
        requires_terminal_group_proof: bool = False,
    ) -> str:
        return json.dumps(
            {
                "job_id": handle.job_id,
                "remote_workdir": handle.remote_workdir,
                "job_token_sha256": cls._job_token_sha256(handle.job_token),
                "requires_privileged_stop_context": handle.requires_privileged_stop_context,
                "requires_terminal_group_proof": requires_terminal_group_proof,
                "terminal_group_proof_hmac": cls._terminal_group_proof_hmac(
                    handle,
                    required=requires_terminal_group_proof,
                ),
            },
            sort_keys=True,
            separators=(",", ":"),
        )

    def _verified_restored_stop_context(
        self,
        handle: JobHandle,
        *,
        allow_missing: bool = False,
    ) -> dict[str, Any] | None:
        marker_path = self._handle_state_path(handle, "stop.context.json")
        try:
            marker_text = self._read_restored_capture_payload(marker_path, max_bytes=4096)
        except OSError as exc:
            if allow_missing and exc.errno == errno.ENOENT:
                return None
            raise ResumeContextError(
                f"job {handle.job_id!r} requires live start context to verify restored stop context"
            ) from exc
        except Exception as exc:
            raise ResumeContextError(
                f"job {handle.job_id!r} requires live start context to verify restored stop context"
            ) from exc
        try:
            marker = json.loads(marker_text)
        except Exception as exc:
            raise ResumeContextError(
                f"job {handle.job_id!r} restored stop context marker does not match handle"
            ) from exc
        if not isinstance(marker, dict):
            raise ResumeContextError(
                f"job {handle.job_id!r} restored stop context marker does not match handle"
            )
        requires_privileged = marker.get("requires_privileged_stop_context")
        if (
            marker.get("job_id") != handle.job_id
            or marker.get("remote_workdir") != handle.remote_workdir
            or marker.get("job_token_sha256") != self._job_token_sha256(handle.job_token)
            or not isinstance(requires_privileged, bool)
        ):
            raise ResumeContextError(
                f"job {handle.job_id!r} restored stop context marker does not match handle"
            )
        return marker

    def _verified_restored_stop_context_marker(self, handle: JobHandle) -> bool:
        marker = self._verified_restored_stop_context(handle)
        if marker is None:
            raise ResumeContextError(
                f"job {handle.job_id!r} requires live start context to verify restored stop context"
            )
        return marker["requires_privileged_stop_context"]

    def _legacy_terminal_group_proof_requirement(self, handle: JobHandle) -> bool:
        pgrp_path = f"{handle.pid_path}.pgrp"
        regular_file = shell_join(["test", "-f", pgrp_path])
        symbolic_link = shell_join(["test", "-L", pgrp_path])
        exists = shell_join(["test", "-e", pgrp_path])
        result = self._exec(
            f"if {regular_file} && ! {symbolic_link}; then "
            "printf 'TERMINAL_GROUP_REQUIRED\\n'; "
            f"elif {exists} || {symbolic_link}; then "
            "printf 'invalid process-group marker\\n' >&2; exit 2; "
            "else printf 'TERMINAL_GROUP_NOT_REQUIRED\\n'; fi",
            max_output_bytes=4096,
        )
        if result.exit_code != 0:
            raise ResumeContextError(
                f"job {handle.job_id!r} terminal group proof requirement could not be verified"
            )
        lines = result.stdout.splitlines()
        if lines == ["TERMINAL_GROUP_REQUIRED"]:
            return True
        if lines == ["TERMINAL_GROUP_NOT_REQUIRED"]:
            return False
        raise ResumeContextError(
            f"job {handle.job_id!r} terminal group proof requirement could not be verified"
        )

    def _requires_terminal_group_proof(self, handle: JobHandle) -> bool:
        trusted_context = self._trusted_job_context(handle)
        if (
            trusted_context is not None
            and trusted_context.requires_terminal_group_proof is not None
        ):
            return trusted_context.requires_terminal_group_proof

        marker = self._verified_restored_stop_context(handle, allow_missing=True)
        if marker is None:
            return self._legacy_terminal_group_proof_requirement(handle)
        required = marker.get("requires_terminal_group_proof")
        requirement_hmac = marker.get("terminal_group_proof_hmac")
        if required is None and requirement_hmac is None:
            return self._legacy_terminal_group_proof_requirement(handle)
        if not isinstance(required, bool) or not isinstance(requirement_hmac, str):
            raise ResumeContextError(
                f"job {handle.job_id!r} terminal group proof marker does not match handle"
            )
        expected_hmac = self._terminal_group_proof_hmac(handle, required=required)
        if not hmac.compare_digest(requirement_hmac, expected_hmac):
            raise ResumeContextError(
                f"job {handle.job_id!r} terminal group proof marker does not match handle"
            )
        return required

    def _verify_terminal_group_for_finalization(self, handle: JobHandle) -> None:
        if not self._requires_terminal_group_proof(handle):
            return
        from wirestride.supervision import RemoteWatchdog

        RemoteWatchdog.verify_dedicated_process_group(
            self.session,
            pid_path=handle.pid_path,
            identity_path=handle.identity_path,
            exit_path=handle.exit_path,
            identity_token_digest=self._job_token_sha256(handle.job_token),
            terminal_only=True,
        )

    def _wait_for_terminal_group_for_finalization(
        self,
        handle: JobHandle,
        *,
        deadline: float | None,
        poll_interval: float,
    ) -> None:
        """Wait only while a valid exit is shedding its final group members."""

        from wirestride.supervision import RemoteWatchdog

        while True:
            try:
                self._verify_terminal_group_for_finalization(handle)
                return
            except Exception as exc:
                if not RemoteWatchdog.terminal_group_confirmation_is_pending(exc):
                    raise
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    raise
                sleep_for = max(poll_interval, 0.05)
                if remaining is not None:
                    sleep_for = min(sleep_for, remaining)
                time.sleep(sleep_for)

    @staticmethod
    def _serialized_restored_stop_context_failure(handle: JobHandle) -> str | None:
        if handle.requires_privileged_stop_context is True:
            return f"job {handle.job_id!r} requires live start context for privileged stop"
        if handle.requires_privileged_stop_context is None and handle.tool in {"command", "script"}:
            return f"job {handle.job_id!r} requires live start context for restored stop"
        return None

    def _require_restored_stop_context(
        self,
        handle: JobHandle,
        spec,
        *,
        verify_remote_marker: bool = True,
        verify_capture_marker: bool = False,
    ) -> None:
        failure = self._serialized_restored_stop_context_failure(handle)
        if failure is not None:
            raise ResumeContextError(failure)
        if verify_remote_marker and (verify_capture_marker or handle.tool not in _CAPTURE_TOOL_SPEC_TYPES):
            if self._verified_restored_stop_context_marker(handle):
                raise ResumeContextError(
                    f"job {handle.job_id!r} requires live start context for privileged stop"
                )

    @staticmethod
    def _reject_detached_command_only_privileged_stop(
        handle: JobHandle,
        spec,
        *,
        has_trusted_context: bool,
        has_verified_restored_payload: bool,
    ) -> None:
        if spec is None or not getattr(spec, "sudo", False):
            return
        strategy = getattr(spec, "strategy", None)
        if strategy is not None and not isinstance(strategy, ExecutionStrategy):
            strategy = ExecutionStrategy.from_dict(strategy)
        if strategy is None or strategy.privilege is not PrivilegeStrategy.SUDO_COMMAND_ONLY:
            return
        if isinstance(spec, TcpdumpSpec) and spec.uses_privilege_drop:
            if not has_trusted_context and not has_verified_restored_payload:
                raise ResumeContextError(
                    f"job {handle.job_id!r} requires live start context to verify tcpdump "
                    "privilege-drop stop semantics"
                )
            target_user = getattr(handle.route.target, "user", None)
            if spec.privilege_drop_user != target_user:
                raise RouteValidationError(
                    f"tcpdump privilege_drop_user {spec.privilege_drop_user!r} must equal the SSH "
                    f"connection user {target_user!r} for detached SUDO_COMMAND_ONLY stop"
                )
            # tcpdump -Z dropped privileges to the SSH user, so the detached capture is stoppable
            # with an unprivileged signal; no AttachedRunner or SUDO_LIFECYCLE escalation needed.
            return
        raise RouteValidationError(
            f"job {handle.job_id!r} uses detached SUDO_COMMAND_ONLY with sudo=True; "
            "use AttachedRunner for Ctrl+C semantics, SUDO_LIFECYCLE for privileged detached stop, "
            "or set privilege_drop_user so tcpdump drops privileges for an unprivileged stop"
        )

    @staticmethod
    def _forced_stop_requires_restored_drop_user_payload(spec) -> bool:
        if not isinstance(spec, TcpdumpSpec) or not spec.uses_privilege_drop:
            return False
        if not getattr(spec, "sudo", False):
            return False
        strategy = getattr(spec, "strategy", None)
        if strategy is not None and not isinstance(strategy, ExecutionStrategy):
            strategy = ExecutionStrategy.from_dict(strategy)
        return strategy is not None and strategy.privilege is PrivilegeStrategy.SUDO_COMMAND_ONLY

    @staticmethod
    def _allows_privileged_collect_context(spec) -> bool:
        strategy = getattr(spec, "strategy", None)
        if strategy is not None:
            if not isinstance(strategy, ExecutionStrategy):
                strategy = ExecutionStrategy.from_dict(strategy)
            return strategy is not None and strategy.privilege == PrivilegeStrategy.SUDO_LIFECYCLE
        # Compatibility path for pre-strategy specs; explicit SUDO_COMMAND_ONLY opts out of privileged staging.
        return True

    @staticmethod
    def _needs_privileged_collect_context(spec) -> bool:
        if spec is None:
            return False
        strategy = getattr(spec, "strategy", None)
        if strategy is not None:
            if not isinstance(strategy, ExecutionStrategy):
                strategy = ExecutionStrategy.from_dict(strategy)
            return strategy is not None and strategy.privilege == PrivilegeStrategy.SUDO_LIFECYCLE
        return bool(getattr(spec, "sudo", False)) or getattr(spec, "su_user", None) is not None

    def collect(
        self,
        handle: JobHandle,
        *,
        local_dir: Path,
        adapter: ToolAdapter | None = None,
        spec=None,
        cleanup_on_success: bool = True,
        trust_caller_context: bool = True,
        harvest_state_dir: Path | None = None,
    ) -> JobResult:
        self._validate_handle(handle)
        self._require_identity_token(handle)
        trusted_context = self._trusted_job_context(handle)
        active_adapter = trusted_context.adapter if trusted_context is not None else adapter
        active_spec = trusted_context.spec if trusted_context is not None else spec
        if trusted_context is None:
            self._require_restored_capture_spec(handle, active_spec, action="artifact collection")
        caller_manifest: tuple | None = None
        if trusted_context is None and trust_caller_context:
            caller_manifest = self._trusted_manifest_from_caller_context(
                handle,
                adapter=adapter,
                spec=spec,
            )
        if trusted_context is None and self._needs_privileged_collect_context(active_spec):
            raise ResumeContextError(
                f"job {handle.job_id!r} requires live start context for privileged artifact collection"
            )
        # Gate on the same adapter the skip path will use: when no adapter is supplied for a capture
        # handle, _final_collect_skip_remote_path falls back to the default capture adapter, so the
        # trusted-context check must consider it too rather than silently skipping the gate.
        final_collect_adapter = (
            adapter if adapter is not None else self._default_capture_adapter_for_handle(handle)
        )
        if (
            trusted_context is None
            and final_collect_adapter is not None
            and final_collect_adapter.requires_trusted_final_collect_context(active_spec)
        ):
            raise ResumeContextError(
                f"job {handle.job_id!r} requires live start context for final artifact filtering"
            )
        if (
            trusted_context is None
            and adapter is not None
            and adapter.requires_trusted_cleanup_context(spec)
            and caller_manifest is None
        ):
            raise ResumeContextError(
                f"job {handle.job_id!r} requires live start context for external artifact staging or cleanup"
            )
        restored_payload_verified = False
        if trusted_context is None and handle.tool in _CAPTURE_TOOL_SPEC_TYPES:
            self._require_restored_capture_payload_matches_remote(
                handle,
                active_spec,
                adapter=active_adapter,
                action="artifact collection",
            )
            restored_payload_verified = True
        self.verify_cleanup_identity(handle)
        current = self.status(handle)
        if current.state == JobState.RUNNING:
            raise JobStateError(f"job {handle.job_id} is still running")
        if current.exit_code is None:
            raise JobStateError(f"job {handle.job_id} did not expose an exit code")
        self._verify_terminal_group_for_finalization(handle)

        stdout = self._read_text(handle.stdout_path, max_bytes=self.max_log_bytes)
        stderr = self._read_text(handle.stderr_path, max_bytes=self.max_log_bytes)
        if trusted_context is not None:
            artifact_manifest = trusted_context.artifact_manifest
            manifest_is_trusted = True
        elif caller_manifest is not None:
            artifact_manifest = caller_manifest
            manifest_is_trusted = True
        else:
            artifact_manifest = handle.artifact_manifest
            manifest_is_trusted = False
        self._require_trusted_artifact_manifest(
            handle,
            tuple(artifact_manifest),
            trusted_context=trusted_context,
            trust_manifest=manifest_is_trusted,
        )
        if (
            active_adapter is not None
            and active_adapter.requires_trusted_stage_context(active_spec)
            and not manifest_is_trusted
        ):
            raise ResumeContextError(
                f"job {handle.job_id!r} requires trusted caller context for artifact staging"
            )
        # A nonzero exit permits best-effort collection only while the parsed result still reports failure.
        failed_artifact_phase: str | None = None
        if active_adapter is not None and self._allows_privileged_collect_context(active_spec):
            try:
                staged_manifest = call_with_optional_kwargs(
                    active_adapter.stage_artifacts,
                    self.session,
                    active_spec,
                    handle,
                    optional_kwargs={"timeout": self.transfer_idle_timeout},
                )
            except (RemoteCommandError, OSError):
                if current.exit_code == 0:
                    raise
                failed_artifact_phase = "staging"
                staged_manifest = tuple(artifact_manifest) if isinstance(active_adapter, ScriptAdapter) else ()
            if staged_manifest is not None:
                artifact_manifest = tuple(staged_manifest)
                self._require_trusted_artifact_manifest(
                    handle,
                    tuple(artifact_manifest),
                    trusted_context=trusted_context,
                    trust_manifest=manifest_is_trusted,
                )
        if trusted_context is None and not restored_payload_verified:
            self._require_restored_capture_payload_matches_remote(
                handle,
                active_spec,
                adapter=active_adapter,
                action="artifact collection",
            )
        skip_remote_path = None
        try:
            if trust_caller_context or trusted_context is not None or harvest_state_dir is not None:
                skip_remote_path = self._final_collect_skip_remote_path(
                    active_adapter,
                    active_spec,
                    handle,
                    local_dir,
                    harvest_state_dir=harvest_state_dir,
                )
            downloaded_artifacts = self._download_artifacts(
                tuple(artifact_manifest),
                local_dir,
                spec=active_spec,
                handle=handle,
                protect_lifecycle_paths=trusted_context is None,
                skip_remote_path=skip_remote_path,
            )
        except (RemoteCommandError, OSError):
            if current.exit_code == 0:
                raise
            failed_artifact_phase = "download"
            # Validate skipped artifacts on both the download-failure (tolerated non-zero exit) and
            # success paths: download may have skipped a remote slice before failing, so the trusted
            # local copy still has to be re-checked. Keep both calls when editing this branch.
            self._validate_skipped_remote_artifacts(skip_remote_path, download_failed=True)
            downloaded_artifacts = {}
        else:
            self._validate_skipped_remote_artifacts(skip_remote_path)
        result = JobResult(
            job_id=handle.job_id,
            tool=handle.tool,
            route=handle.route,
            remote_workdir=handle.remote_workdir,
            exit_code=current.exit_code,
            stdout=stdout,
            stderr=stderr,
            downloaded_artifacts=downloaded_artifacts,
        )
        if active_adapter is not None:
            result = active_adapter.parse_result(active_spec, handle, result)
        if result.exit_code == 0 and failed_artifact_phase is not None:
            raise JobStateError(f"artifact {failed_artifact_phase} failed for job {handle.job_id!r}")
        if cleanup_on_success and result.exit_code == 0:
            self.verify_cleanup_identity(handle)
            if active_adapter is not None:
                cleanup_manifest = (
                    trusted_context.artifact_manifest
                    if trusted_context is not None
                    else caller_manifest
                    if caller_manifest is not None
                    else handle.artifact_manifest
                )
                if trusted_context is None and caller_manifest is None:
                    spec_manifest = tuple(active_adapter.artifact_manifest(active_spec, handle.remote_workdir))
                    if self._artifact_manifest_references_reserved_lifecycle_paths(handle, spec_manifest):
                        raise ResumeContextError(
                            f"job {handle.job_id!r} requires live start context for runner lifecycle cleanup"
                        )
                    if self._artifact_manifest_references_external_paths(handle, spec_manifest):
                        raise ResumeContextError(
                            f"job {handle.job_id!r} requires live start context for external artifact cleanup"
                        )
                active_adapter.cleanup_artifacts(
                    self.session,
                    active_spec,
                    handle,
                    tuple(cleanup_manifest),
                )
                if trusted_context is not None:
                    self._mark_trusted_artifacts_cleaned(handle)
            self._cleanup(
                handle,
                cleanup_artifacts=False,
                terminal_status_verified=True,
            )
        return result

    def stop_and_collect(
        self,
        handle: JobHandle,
        *,
        local_dir: Path,
        signal: StopSignal | None = None,
        timeout: float = 30.0,
        poll_interval: float = 0.25,
        adapter: ToolAdapter | None = None,
        spec=None,
        cleanup_on_success: bool = True,
        force: bool = False,
        trust_caller_context: bool = True,
        harvest_state_dir: Path | None = None,
    ) -> JobResult:
        self._validate_handle(handle)
        self._require_identity_token(handle)
        self._preflight_collect_context(
            handle,
            adapter=adapter,
            spec=spec,
            trust_caller_context=trust_caller_context,
            local_dir=local_dir,
            harvest_state_dir=harvest_state_dir,
        )
        call_with_optional_kwargs(
            self.stop,
            handle,
            required_kwargs={"signal": signal, "force": force, "spec": spec},
            optional_kwargs={"adapter": adapter},
        )
        deadline = None if timeout is None else time.monotonic() + max(timeout, 0.0)
        try:
            status = self._wait_for_status(
                handle,
                timeout=timeout,
                poll_interval=poll_interval,
                retry_unknown=True,
            )
        except TimeoutError as exc:
            raise JobStateError(f"job {handle.job_id} did not stop before the timeout expired") from exc
        if status.state in (JobState.RUNNING, JobState.UNKNOWN):
            raise JobStateError(f"job {handle.job_id} did not stop before the timeout expired")
        if status.state == JobState.EXITED:
            self._wait_for_terminal_group_for_finalization(
                handle,
                deadline=deadline,
                poll_interval=poll_interval,
            )
        return call_with_optional_kwargs(
            self.collect,
            handle,
            required_kwargs={
                "local_dir": local_dir,
                "adapter": adapter,
                "spec": spec,
                "cleanup_on_success": cleanup_on_success,
            },
            optional_kwargs={
                "trust_caller_context": trust_caller_context,
                "harvest_state_dir": harvest_state_dir,
            },
        )

    def _preflight_collect_context(
        self,
        handle: JobHandle,
        *,
        adapter: ToolAdapter | None,
        spec,
        trust_caller_context: bool,
        local_dir: Path | None = None,
        harvest_state_dir: Path | None = None,
    ) -> None:
        trusted_context = self._trusted_job_context(handle)
        active_adapter = trusted_context.adapter if trusted_context is not None else adapter
        active_spec = trusted_context.spec if trusted_context is not None else spec
        if trusted_context is None:
            self._require_restored_capture_spec(handle, active_spec, action="stop-and-collect")
        caller_manifest = None
        if trusted_context is None and trust_caller_context:
            caller_manifest = self._trusted_manifest_from_caller_context(
                handle,
                adapter=adapter,
                spec=spec,
            )
        if trusted_context is None and self._needs_privileged_collect_context(active_spec):
            raise ResumeContextError(
                f"job {handle.job_id!r} requires live start context for privileged artifact collection"
            )
        final_collect_adapter = (
            adapter if adapter is not None else self._default_capture_adapter_for_handle(handle)
        )
        if (
            trusted_context is None
            and final_collect_adapter is not None
            and final_collect_adapter.requires_trusted_final_collect_context(active_spec)
        ):
            raise ResumeContextError(
                f"job {handle.job_id!r} requires live start context for final artifact filtering"
            )
        if (
            trusted_context is None
            and adapter is not None
            and adapter.requires_trusted_cleanup_context(spec)
            and caller_manifest is None
        ):
            raise ResumeContextError(
                f"job {handle.job_id!r} requires live start context for external artifact staging or cleanup"
            )
        if trusted_context is not None:
            artifact_manifest = trusted_context.artifact_manifest
            manifest_is_trusted = True
        elif caller_manifest is not None:
            artifact_manifest = caller_manifest
            manifest_is_trusted = True
        else:
            artifact_manifest = handle.artifact_manifest
            manifest_is_trusted = False
        self._require_trusted_artifact_manifest(
            handle,
            tuple(artifact_manifest),
            trusted_context=trusted_context,
            trust_manifest=manifest_is_trusted,
        )
        if (
            active_adapter is not None
            and active_adapter.requires_trusted_stage_context(active_spec)
            and not manifest_is_trusted
        ):
            raise ResumeContextError(
                f"job {handle.job_id!r} requires trusted caller context for artifact staging"
            )
        if trusted_context is None:
            self._require_restored_capture_payload_matches_remote(
                handle,
                active_spec,
                adapter=active_adapter,
                action="stop-and-collect",
            )
        if local_dir is None:
            return
        skip_remote_path = None
        if trust_caller_context or trusted_context is not None or harvest_state_dir is not None:
            skip_remote_path = self._final_collect_skip_remote_path(
                active_adapter,
                active_spec,
                handle,
                local_dir,
                harvest_state_dir=harvest_state_dir,
            )
        if skip_remote_path is not None and not supports_keyword(self.session.download_artifacts, "skip_remote_path"):
            raise ResumeContextError(
                f"job {handle.job_id!r} requires a session that supports final artifact filtering"
            )
        self._validate_skipped_remote_artifacts(skip_remote_path)

    def cleanup(self, handle: JobHandle, *, cleanup_artifacts: bool = True) -> None:
        if self._interrupted_start_context(handle) is not None:
            self._cleanup_interrupted_start(handle, cleanup_artifacts=cleanup_artifacts)
            return
        self._cleanup(
            handle,
            cleanup_artifacts=cleanup_artifacts,
            terminal_status_verified=False,
        )

    def _interrupted_start_context(self, handle: JobHandle) -> _InterruptedStartCleanup | None:
        context = self._interrupted_start_cleanup.get(self._trusted_job_key(handle))
        if context is not None and context.handle != handle:
            raise ResumeContextError("interrupted start cleanup requires the unchanged original handle")
        return context

    def _adopt_interrupted_start_context(self, context: _InterruptedStartCleanup) -> None:
        """Transfer live rollback authority between a batch's route sessions."""

        self._validate_handle(context.handle)
        self._interrupted_start_cleanup[self._trusted_job_key(context.handle)] = context

    def _cleanup_interrupted_start(
        self,
        handle: JobHandle,
        *,
        cleanup_artifacts: bool = True,
        retain_context: bool = False,
    ) -> None:
        self._validate_handle(handle)
        context = self._interrupted_start_context(handle)
        if context is None:
            raise ResumeContextError("interrupted start cleanup requires the original live runner")
        marker = self._handle_state_path(handle, "start.reservation")
        generation = job_token_digest(handle.job_token)
        session = _StartCleanupSession(
            self.session,
            self.operation_timeout,
            workdir=handle.remote_workdir,
            marker=marker,
            generation=generation,
        )

        def verified_exec(command: str) -> bool:
            result = session.exec(command)
            if result.exit_code == 3 and context.reservation_confirmed and not context.artifacts_pending:
                return False
            if result.exit_code != 0:
                raise JobIdentityError("interrupted start reservation could not be verified for cleanup")
            return True

        if verified_exec(":"):
            context.reservation_confirmed = True
            if cleanup_artifacts and context.artifacts_pending:
                context.adapter.cleanup_start_failure_artifacts(
                    session, context.spec, handle, handle.artifact_manifest,
                )
                context.artifacts_pending = False
            if context.artifacts_pending:
                raise JobStateError("interrupted start artifacts require cleanup before releasing the reservation")
            # The fenced child holds the reservation lock until deletion exits,
            # including after a lost SSH acknowledgement.
            verified_exec(shell_join(["rm", "-rf", "--", handle.remote_workdir]))
        if not retain_context:
            self._revoke_interrupted_start_cleanup(handle, context)

    def _revoke_interrupted_start_cleanup(
        self,
        handle: JobHandle,
        context: _InterruptedStartCleanup,
    ) -> None:
        """Revoke completed rollback authority without publishing a dead handle."""

        recovery_handle = self.last_start_recovery_handle
        try:
            self._revoke_interrupted_start_cleanup_once(handle)
        except BaseException:
            self._interrupted_start_cleanup[self._trusted_job_key(handle)] = context
            self.last_start_recovery_handle = recovery_handle
            raise

    def _revoke_interrupted_start_cleanup_once(self, handle: JobHandle) -> None:
        self._interrupted_start_cleanup.pop(self._trusted_job_key(handle), None)
        self._forget_trusted_job(handle)

    def _cleanup(
        self,
        handle: JobHandle,
        *,
        cleanup_artifacts: bool,
        terminal_status_verified: bool,
    ) -> None:
        self._validate_handle(handle)
        trusted_context = self._trusted_job_context(handle)
        if trusted_context is None:
            self._require_live_context_for_external_or_lifecycle_manifest(handle)
        self.verify_cleanup_identity(handle)
        if not terminal_status_verified:
            self.verify_cleanup_terminal_status(handle)
        if cleanup_artifacts and trusted_context is not None and not trusted_context.artifacts_cleaned:
            trusted_context.adapter.cleanup_artifacts(
                self.session,
                trusted_context.spec,
                handle,
                trusted_context.artifact_manifest,
            )
            self._mark_trusted_artifacts_cleaned(handle)
        self._remove_tree(handle.remote_workdir)
        self._forget_trusted_job(handle)

    def verify_cleanup_terminal_status(self, handle: JobHandle) -> JobStatus:
        """Require a protocol-compatible terminal status before destructive cleanup."""

        status = self._status(handle, reject_identity_mismatch=True)
        if status.state == JobState.RUNNING:
            raise JobStateError(f"job {handle.job_id} is still running")
        if status.state != JobState.EXITED:
            raise JobStateError(
                f"job {handle.job_id} terminal state could not be verified for cleanup"
            )
        self._verify_terminal_group_for_finalization(handle)
        return status

    def cleanup_planned_start_failure(self, handle: JobHandle) -> None:
        """Clean a workdir for a handle that was planned but never confirmed started."""

        self._cleanup_planned_start_failure(handle, verify_terminal_group=True)

    def _cleanup_verified_never_dispatched_start_failure(self, handle: JobHandle) -> None:
        """Clean only after supervision durably proves dispatch was never attempted."""

        self._cleanup_planned_start_failure(handle, verify_terminal_group=False)

    def _cleanup_planned_start_failure(
        self,
        handle: JobHandle,
        *,
        verify_terminal_group: bool,
    ) -> None:
        self._validate_handle(handle)
        self._require_identity_token(handle)
        try:
            status = self.verify_planned_start_failure_cleanup(handle)
        except JobIdentityError:
            if self._remote_path_exists(handle.pid_path):
                raise
            self._remove_planned_start_failure_workdir(
                handle,
                verify_terminal_group=verify_terminal_group,
            )
            return
        if status.state == JobState.EXITED:
            self._remove_planned_start_failure_workdir(
                handle,
                verify_terminal_group=verify_terminal_group,
            )
            return
        self._remove_planned_start_failure_workdir(
            handle,
            verify_terminal_group=verify_terminal_group,
        )

    def _remove_planned_start_failure_workdir(
        self,
        handle: JobHandle,
        *,
        verify_terminal_group: bool,
    ) -> None:
        if verify_terminal_group:
            self._verify_terminal_group_for_finalization(handle)
        self._remove_tree(handle.remote_workdir)
        self._forget_trusted_job(handle)

    def verify_planned_start_failure_cleanup(self, handle: JobHandle) -> JobStatus:
        """Verify that planned-start cleanup can safely remove job-owned assets."""

        self._validate_handle(handle)
        self._require_identity_token(handle)
        try:
            self.verify_cleanup_identity(handle)
        except JobIdentityError:
            if self._remote_path_exists(handle.pid_path):
                raise
            return JobStatus(job_id=handle.job_id, state=JobState.UNKNOWN)
        status = self._status(handle, reject_identity_mismatch=True)
        if status.state == JobState.RUNNING:
            raise JobStateError(f"job {handle.job_id} is still running")
        return status

    def _remote_path_exists(self, remote_path: str) -> bool:
        result = self._exec(shell_join(["test", "-e", remote_path]), max_output_bytes=4096)
        return result.exit_code == 0

    def _require_live_context_for_external_or_lifecycle_manifest(self, handle: JobHandle) -> None:
        artifact_manifest = tuple(handle.artifact_manifest)
        if self._artifact_manifest_references_reserved_lifecycle_paths(handle, artifact_manifest):
            raise ResumeContextError(
                f"job {handle.job_id!r} requires live start context for runner lifecycle paths"
            )
        if self._artifact_manifest_references_external_paths(handle, artifact_manifest):
            raise ResumeContextError(
                f"job {handle.job_id!r} requires live start context for external artifact paths"
            )

    def verify_cleanup_identity(self, handle: JobHandle) -> None:
        """Verify a job token against the remote identity file before destructive cleanup."""

        self._verify_remote_identity_token(
            handle,
            action="cleanup",
            require_payload=True,
        )

    def _verify_remote_identity_token(
        self,
        handle: JobHandle,
        *,
        action: str,
        require_payload: bool,
    ) -> None:
        self._validate_handle(handle)
        self._require_identity_token(handle)
        identity_path = handle.identity_path or f"{handle.remote_workdir}/job.identity"
        payload_path = (handle.payload_path or f"{handle.remote_workdir}/payload.sh") if require_payload else ""
        command = build_identity_probe_command(
            identity_path=identity_path,
            job_token=handle.job_token,
            payload_path=payload_path,
        )
        result = self._exec(command, max_output_bytes=4096)
        if result.exit_code != 0:
            raise JobIdentityError(
                f"refusing to {action} job {handle.job_id}: remote process identity could not be verified"
            )

    def _exec(self, command: str, **kwargs):
        if kwargs.get("timeout") is None:
            kwargs["timeout"] = self.operation_timeout
        return self.session.exec(command, **kwargs)

    def _mkdir(self, remote_path: str) -> None:
        self._call_with_optional_timeout(self.session.mkdir, remote_path, timeout=self.operation_timeout)

    def _upload_text(self, remote_path: str, content: str, *, mode: int | None = None) -> None:
        self._call_with_optional_timeout(
            self.session.upload_text,
            remote_path,
            content,
            mode=mode,
            timeout=self.transfer_idle_timeout,
        )

    def _read_text(self, remote_path: str, *, max_bytes: int | None) -> str:
        return call_with_optional_kwargs(
            self.session.read_text,
            remote_path,
            optional_kwargs={
                "max_bytes": max_bytes,
                "timeout": self.transfer_idle_timeout,
            },
        )

    def _read_restored_capture_payload(self, remote_path: str, *, max_bytes: int) -> str:
        if not supports_explicit_keyword(self.session.read_text, "max_bytes"):
            raise ResourceLimitError(f"remote file {remote_path} requires explicit max_bytes support")
        return call_with_optional_kwargs(
            self.session.read_text,
            remote_path,
            required_kwargs={"max_bytes": max_bytes},
            optional_kwargs={"timeout": self.transfer_idle_timeout},
        )

    def _download_artifacts(
        self,
        artifacts: tuple,
        local_dir: Path,
        *,
        spec=None,
        handle: JobHandle | None = None,
        protect_lifecycle_paths: bool = False,
        skip_remote_path=None,
    ):
        forbidden_remote_path = None
        if protect_lifecycle_paths and handle is not None:
            owned_root = posixpath.normpath(handle.remote_workdir.rstrip("/"))
            owned_prefix = f"{owned_root}/"

            def forbidden_remote_path(path: str) -> bool:
                if not self._remote_reference_is_owned(
                    path,
                    owned_root=owned_root,
                    owned_prefix=owned_prefix,
                ):
                    return True
                return self._remote_reference_targets_reserved_lifecycle_path(path, owned_root=owned_root)

        if skip_remote_path is not None and not supports_keyword(self.session.download_artifacts, "skip_remote_path"):
            job_label = f"job {handle.job_id!r}" if handle is not None else "artifact collection"
            raise ResumeContextError(
                f"{job_label} requires a session that supports final artifact filtering"
            )

        optional_kwargs = {
            "artifact_limits": self._effective_artifact_limits(spec),
            "timeout": self.transfer_idle_timeout,
            "forbidden_remote_path": forbidden_remote_path,
            "skip_remote_path": skip_remote_path,
        }
        if not self._transfer_limits_omitted:
            optional_kwargs["transfer_limits"] = self.transfer_limits

        return call_with_optional_kwargs(
            self.session.download_artifacts,
            artifacts,
            local_dir,
            optional_kwargs=optional_kwargs,
        )

    @staticmethod
    def _validate_skipped_remote_artifacts(skip_remote_path, *, download_failed: bool = False) -> None:
        # Contract: an adapter's final_collect_skip_remote_path result may expose validation
        # methods that fail closed when trusted local copies disappear during final collection.
        # Callables without those methods are simple skip predicates and have no post-download
        # validation to run.
        if download_failed:
            validate_download_failure = getattr(skip_remote_path, "validate_download_failure", None)
            if callable(validate_download_failure):
                validate_download_failure()
                return
        validate_skipped_paths = getattr(skip_remote_path, "validate_skipped_paths", None)
        if callable(validate_skipped_paths):
            validate_skipped_paths()

    def _final_collect_skip_remote_path(
        self,
        adapter: ToolAdapter | None,
        spec,
        handle: JobHandle,
        local_dir: Path,
        *,
        harvest_state_dir: Path | None = None,
    ):
        if adapter is None:
            adapter = self._default_capture_adapter_for_handle(handle)
        if adapter is None or spec is None:
            return None
        prepare_skip = getattr(adapter, "final_collect_skip_remote_path", None)
        if not callable(prepare_skip):
            return None
        return call_with_optional_kwargs(
            prepare_skip,
            self.session,
            spec,
            handle,
            local_dir,
            optional_kwargs={
                "harvest_state_dir": harvest_state_dir,
                "timeout": self.transfer_idle_timeout,
            },
        )

    def _effective_artifact_limits(self, spec) -> ArtifactLimits:
        del spec
        return self.artifact_limits

    def _remove_tree(self, remote_path: str) -> None:
        self._call_with_optional_timeout(self.session.remove_tree, remote_path, timeout=self.operation_timeout)

    def _validate_handle(self, handle: JobHandle) -> None:
        validate_job_handle_for_runner(handle, remote_base_dir=self.remote_base_dir)
        if handle.route != self.session.connected_route.route:
            raise ResumeContextError(f"job handle {handle.job_id!r} belongs to a different route")

    @staticmethod
    def _default_capture_adapter_for_handle(handle: JobHandle) -> ToolAdapter[Any] | None:
        adapter_factory = _CAPTURE_TOOL_ADAPTERS.get(handle.tool)
        if adapter_factory is None:
            return None
        return adapter_factory()

    @staticmethod
    def _require_restored_capture_spec(handle: JobHandle, spec, *, action: str) -> None:
        expected_type = _CAPTURE_TOOL_SPEC_TYPES.get(handle.tool)
        if expected_type is None:
            return
        if spec is None:
            raise ResumeContextError(
                f"job {handle.job_id!r} requires live start context or restored capture spec for {action}"
            )
        if not isinstance(spec, expected_type):
            raise ResumeContextError(
                f"job {handle.job_id!r} was started with tool {handle.tool!r}; "
                f"restored {action} requires {expected_type.__name__}, got {type(spec).__name__}"
            )

    @classmethod
    def _expected_restored_capture_command(
        cls,
        handle: JobHandle,
        spec,
        *,
        adapter: ToolAdapter | None = None,
        action: str,
    ) -> CommandSpec | None:
        if adapter is None:
            if handle.tool not in _CAPTURE_TOOL_SPEC_TYPES:
                return None
            adapter = cls._default_capture_adapter_for_handle(handle)
            if adapter is None:
                return None
        if adapter.tool_name != handle.tool:
            if handle.tool not in _CAPTURE_TOOL_SPEC_TYPES:
                return None
            raise ResumeContextError(
                f"job {handle.job_id!r} was started with tool {handle.tool!r}; "
                f"restored {action} context uses {adapter.tool_name!r}"
            )
        try:
            command = adapter.build_command(spec, handle.remote_workdir)
            cls._validate_detached_command(command)
        except WireStrideError as exc:
            # Fail closed on expected validation/preflight failures (the supplied spec or adapter
            # cannot reconstruct a trusted payload). Unexpected exceptions (e.g. AttributeError from
            # a custom adapter contract drift) propagate unchanged so real bugs are not mislabeled
            # as a missing-context rejection.
            raise ResumeContextError(
                f"job {handle.job_id!r} requires live start context to verify restored "
                f"capture {action} remote payload"
            ) from exc
        return command

    @classmethod
    def _expected_restored_capture_payload(
        cls,
        handle: JobHandle,
        spec,
        *,
        adapter: ToolAdapter | None = None,
        action: str,
    ) -> str | None:
        command = cls._expected_restored_capture_command(
            handle,
            spec,
            adapter=adapter,
            action=action,
        )
        if command is None:
            return None
        # Derive every private-state path through _handle_state_path so the reconstructed payload
        # matches the handle's actual layout. New handles resolve to .wirestride-private/; legacy
        # handles (no .wirestride-private/ in identity_path) keep their workdir-root layout. Mixing
        # the two (e.g. workdir-root stop.signal with a .wirestride-private password) would falsely
        # fail the remote-payload comparison and block an otherwise valid restored operation.
        sudo_password_path = (
            cls._handle_state_path(handle, "sudo.password") if command.sudo_password is not None else None
        )
        su_password_path = (
            cls._handle_state_path(handle, "su.password") if command.su_password is not None else None
        )
        return cls._render_payload_script(
            command,
            handle.child_pid_path,
            cls._handle_state_path(handle, "stop.signal"),
            handle.exit_path,
            process_start_path=f"{handle.pid_path}.start",
            sudo_password_path=sudo_password_path,
            su_password_path=su_password_path,
        )

    @classmethod
    def _restored_capture_payload_requires_stop_context_marker(
        cls,
        handle: JobHandle,
        spec,
        *,
        adapter: ToolAdapter | None,
        action: str,
    ) -> bool:
        if handle.requires_privileged_stop_context is not False:
            return False
        if handle.tool not in _CAPTURE_TOOL_SPEC_TYPES:
            return False
        command = cls._expected_restored_capture_command(
            handle,
            spec,
            adapter=adapter,
            action=action,
        )
        if command is None:
            return False
        return cls._needs_privileged_stop_context_for_command(spec, command)

    def _require_restored_capture_payload_matches_remote(
        self,
        handle: JobHandle,
        spec,
        *,
        adapter: ToolAdapter | None = None,
        action: str,
    ) -> None:
        self._verify_restored_capture_payload_matches_remote(
            handle,
            spec,
            adapter=adapter,
            action=action,
            read_payload_text=lambda payload_path, max_bytes: self._read_restored_capture_payload(
                payload_path,
                max_bytes=max_bytes,
            ),
            context=f"job {handle.job_id!r}",
        )

    @classmethod
    def _verify_restored_capture_payload_matches_remote(
        cls,
        handle: JobHandle,
        spec,
        *,
        adapter: ToolAdapter | None = None,
        action: str,
        read_payload_text: Callable[[str, int], str],
        context: str,
    ) -> None:
        expected_payload = cls._expected_restored_capture_payload(
            handle,
            spec,
            adapter=adapter,
            action=action,
        )
        if expected_payload is None:
            return
        payload_path = handle.payload_path or f"{handle.remote_workdir}/payload.sh"
        payload_read_limit = len(expected_payload.encode("utf-8")) + 1
        try:
            remote_payload = read_payload_text(payload_path, payload_read_limit)
        except Exception as exc:
            raise ResumeContextError(
                f"{context} requires live start context to verify restored capture {action} remote payload"
            ) from exc
        if remote_payload != expected_payload:
            raise ResumeContextError(
                f"{context} restored capture {action} spec does not match remote payload"
            )

    @staticmethod
    def _require_identity_token(handle: JobHandle) -> None:
        if not handle.job_token:
            raise JobIdentityError(
                f"refusing to use redacted handle for job {handle.job_id}: identity token is required"
            )

    @staticmethod
    def _redact_secret(command: str, secret: str | None) -> str:
        if not secret:
            return command
        return command.replace(secret, "[REDACTED]")

    def _redact_handle_command(self, command: str, handle: JobHandle) -> str:
        return self._redact_secret(command, handle.job_token)

    def _redact_handle_text(self, text: str, handle: JobHandle) -> str:
        return self._redact_secret(text, handle.job_token)

    def _remember_trusted_job(
        self,
        handle: JobHandle,
        *,
        adapter: ToolAdapter,
        spec,
        artifact_manifest: tuple,
        command: CommandSpec | None = None,
        requires_terminal_group_proof: bool | None = None,
    ) -> None:
        with self._trusted_jobs_lock:
            self._trusted_jobs[self._trusted_job_key(handle)] = _TrustedJobContext(
                adapter=adapter,
                spec=spec,
                artifact_manifest=tuple(artifact_manifest),
                command=command,
                requires_terminal_group_proof=requires_terminal_group_proof,
            )

    def _mark_trusted_artifacts_cleaned(self, handle: JobHandle) -> None:
        with self._trusted_jobs_lock:
            key = self._trusted_job_key(handle)
            context = self._trusted_jobs.get(key)
            if context is not None:
                self._trusted_jobs[key] = _TrustedJobContext(
                    adapter=context.adapter,
                    spec=context.spec,
                    artifact_manifest=context.artifact_manifest,
                    command=context.command,
                    artifacts_cleaned=True,
                    requires_terminal_group_proof=context.requires_terminal_group_proof,
                )

    def _trusted_job_context(self, handle: JobHandle) -> _TrustedJobContext | None:
        with self._trusted_jobs_lock:
            return self._trusted_jobs.get(self._trusted_job_key(handle))

    def _forget_trusted_job(self, handle: JobHandle) -> None:
        with self._trusted_jobs_lock:
            self._trusted_jobs.pop(self._trusted_job_key(handle), None)
            if self.last_start_recovery_handle == handle:
                self.last_start_recovery_handle = None

    @staticmethod
    def _trusted_job_key(handle: JobHandle) -> tuple[str, str]:
        return (handle.job_id, handle.job_token)

    def _trusted_manifest_from_caller_context(
        self,
        handle: JobHandle,
        *,
        adapter: ToolAdapter | None,
        spec,
    ) -> tuple | None:
        if adapter is None or spec is None:
            return None
        if handle.tool != adapter.tool_name:
            raise ResumeContextError(
                f"job {handle.job_id!r} was started with tool {handle.tool!r}; "
                f"caller context used {adapter.tool_name!r}"
            )
        if self._needs_privileged_collect_context(spec):
            return None
        if adapter.requires_trusted_stage_context(spec):
            return None
        requires_trusted_cleanup = adapter.requires_trusted_cleanup_context(spec)
        if requires_trusted_cleanup and (
            not isinstance(spec, (TcpdumpSpec, DumpcapSpec))
            or type(adapter) not in {TcpdumpAdapter, DumpcapAdapter}
        ):
            return None
        artifact_manifest = tuple(adapter.artifact_manifest(spec, handle.remote_workdir))
        if self._artifact_manifest_references_external_paths(handle, artifact_manifest):
            raise ResumeContextError(
                f"job {handle.job_id!r} requires live start context because artifact manifest "
                "references paths outside the runner workdir"
            )
        if self._artifact_manifest_references_reserved_lifecycle_paths(handle, artifact_manifest):
            raise ResumeContextError(
                f"job {handle.job_id!r} artifact manifest references runner lifecycle paths; "
                "collect with the original live JobRunner context"
            )
        if not self._handle_manifest_matches_caller_manifest(handle, artifact_manifest):
            raise ResumeContextError(
                f"job {handle.job_id!r} caller context artifact manifest does not match the handle"
            )
        return artifact_manifest

    @staticmethod
    def _handle_manifest_matches_caller_manifest(handle: JobHandle, artifact_manifest: tuple) -> bool:
        return tuple(handle.artifact_manifest) == tuple(artifact_manifest)

    @staticmethod
    def _allows_external_caller_manifest(
        handle: JobHandle,
        adapter: ToolAdapter | None,
        spec,
    ) -> bool:
        if adapter is None or spec is None:
            return False
        if handle.tool != getattr(adapter, "tool_name", None):
            return False
        return JobRunner._allows_external_resume_manifest(adapter, spec)

    @staticmethod
    def _allows_external_resume_manifest(adapter: ToolAdapter | None, spec) -> bool:
        if not isinstance(adapter, (TcpdumpAdapter, DumpcapAdapter)):
            return False
        strategy = getattr(spec, "strategy", None)
        if strategy is not None:
            if not isinstance(strategy, ExecutionStrategy):
                strategy = ExecutionStrategy.from_dict(strategy)
            return strategy is not None and strategy.privilege in (
                PrivilegeStrategy.NONE,
                PrivilegeStrategy.SUDO_COMMAND_ONLY,
            )
        return not bool(getattr(spec, "sudo", False)) and getattr(spec, "su_user", None) is None

    def _require_trusted_artifact_manifest(
        self,
        handle: JobHandle,
        artifact_manifest: tuple,
        *,
        trusted_context: _TrustedJobContext | None,
        trust_manifest: bool = False,
    ) -> None:
        if trusted_context is not None or trust_manifest:
            if trusted_context is not None:
                return
            if not self._artifact_manifest_references_reserved_lifecycle_paths(handle, artifact_manifest):
                return
            raise ResumeContextError(
                f"job {handle.job_id!r} artifact manifest references runner lifecycle paths; "
                "collect with the original live JobRunner context"
            )
        if self._artifact_manifest_references_reserved_lifecycle_paths(handle, artifact_manifest):
            raise ResumeContextError(
                f"job {handle.job_id!r} artifact manifest references runner lifecycle paths; "
                "collect with the original live JobRunner context"
            )
        if self._artifact_manifest_references_external_paths(handle, artifact_manifest):
            raise ResumeContextError(
                f"job {handle.job_id!r} artifact manifest references paths outside the runner workdir; "
                "collect with the original live JobRunner context"
            )

    @classmethod
    def _artifact_manifest_references_reserved_lifecycle_paths(
        cls,
        handle: JobHandle,
        artifact_manifest: tuple,
    ) -> bool:
        owned_root = posixpath.normpath(handle.remote_workdir.rstrip("/"))
        for artifact in artifact_manifest:
            remote_path = getattr(artifact, "remote_path", None)
            remote_glob = getattr(artifact, "remote_glob", None)
            if remote_path is not None and cls._remote_reference_targets_reserved_lifecycle_path(
                remote_path,
                owned_root=owned_root,
            ):
                return True
            if remote_glob is not None and cls._remote_reference_targets_reserved_lifecycle_path(
                remote_glob,
                owned_root=owned_root,
            ):
                return True
        return False

    @classmethod
    def _remote_reference_targets_reserved_lifecycle_path(cls, reference: str, *, owned_root: str) -> bool:
        if not reference.startswith("/") or any(ord(char) < 32 or ord(char) == 127 for char in reference):
            return False
        normalized_reference = posixpath.normpath(reference)
        owned_prefix = f"{owned_root}/"
        if normalized_reference != owned_root and not normalized_reference.startswith(owned_prefix):
            return False
        if any(char in normalized_reference for char in "*?["):
            raw_parts = tuple(part for part in normalized_reference.split("/") if part and part != ".")
            return any(
                fnmatchcase(reserved, part)
                for part in raw_parts
                for reserved in cls._RESERVED_REMOTE_NAMES
            )
        try:
            relative = posixpath.relpath(normalized_reference, owned_root)
        except ValueError:
            return False
        if relative == "." or relative.startswith("../"):
            return False
        parts = tuple(part for part in relative.split("/") if part and part != ".")
        return any(part in cls._RESERVED_REMOTE_NAMES for part in parts)

    @staticmethod
    def _artifact_manifest_references_external_paths(handle: JobHandle, artifact_manifest: tuple) -> bool:
        owned_root = posixpath.normpath(handle.remote_workdir.rstrip("/"))
        owned_prefix = f"{owned_root}/"
        for artifact in artifact_manifest:
            remote_path = getattr(artifact, "remote_path", None)
            remote_glob = getattr(artifact, "remote_glob", None)
            if remote_path is not None and not JobRunner._remote_reference_is_owned(
                remote_path,
                owned_root=owned_root,
                owned_prefix=owned_prefix,
            ):
                return True
            if remote_glob is not None and not JobRunner._remote_reference_is_owned(
                remote_glob,
                owned_root=owned_root,
                owned_prefix=owned_prefix,
            ):
                return True
        return False

    @staticmethod
    def _remote_reference_is_owned(reference: str, *, owned_root: str, owned_prefix: str) -> bool:
        if not reference.startswith("/"):
            return False
        if any(ord(char) < 32 or ord(char) == 127 for char in reference):
            return False
        if JobRunner._remote_reference_has_parent_glob_segment(reference):
            return False
        normalized_reference = posixpath.normpath(reference)
        return normalized_reference == owned_root or normalized_reference.startswith(owned_prefix)

    @staticmethod
    def _remote_reference_has_parent_glob_segment(reference: str) -> bool:
        return any(
            # POSIX shells support character classes such as [[:punct:]] that
            # Python fnmatch does not model; reject dot-prefixed glob segments
            # conservatively before stopping a restored job.
            any(char in part for char in "*?[") and part.startswith(".")
            for part in reference.split("/")
            if part
        )

    @staticmethod
    def _call_with_optional_timeout(method, *args, timeout: float | None, **kwargs):
        if timeout is None:
            return method(*args, **kwargs)
        return call_with_optional_kwargs(
            method,
            *args,
            required_kwargs=kwargs,
            optional_kwargs={"timeout": timeout},
        )

    def _validate_reserved_remote_names(self, adapter: ToolAdapter, spec) -> None:
        if not isinstance(adapter, ScriptAdapter):
            return
        if spec.remote_name in self._RESERVED_REMOTE_NAMES:
            raise RouteValidationError(
                f"script remote_name {spec.remote_name!r} is reserved for detached runner assets"
            )

    @staticmethod
    def _validate_detached_command(command: CommandSpec) -> None:
        if command.interaction is not None:
            raise RouteValidationError(
                "detached jobs do not support interaction; use InteractiveRunner instead"
            )

    def _cleanup_best_effort(self, remote_workdir: str) -> Exception | None:
        try:
            self._remove_tree(remote_workdir)
        except Exception as exc:
            return exc
        return None

    def _cleanup_start_failure_artifacts_best_effort(
        self,
        adapter: ToolAdapter,
        spec,
        handle: JobHandle,
        artifact_manifest,
    ) -> Exception | None:
        try:
            adapter.cleanup_start_failure_artifacts(self.session, spec, handle, tuple(artifact_manifest))
        except Exception as exc:
            return exc
        return None

    def _prepare_shared_su_workspace(
        self,
        adapter: ToolAdapter,
        spec,
        command: CommandSpec,
        remote_workdir: str,
        artifact_manifest: tuple,
    ) -> None:
        if not self._needs_shared_su_workspace(command):
            return
        self._validate_shared_su_workspace(adapter, spec, command, remote_workdir, artifact_manifest)
        self._exec(shell_join(["chmod", "0755", "--", self.remote_base_dir]), check=True)
        self._exec(shell_join(["chmod", "0755", "--", remote_workdir]), check=True)

    def _validate_shared_su_workspace(
        self,
        adapter: ToolAdapter,
        spec,
        command: CommandSpec,
        remote_workdir: str,
        artifact_manifest: tuple,
    ) -> None:
        if not self._needs_shared_su_workspace(command):
            return
        if isinstance(adapter, ScriptAdapter):
            self._validate_non_root_su_script_mode(spec)
        self._prepare_shared_su_artifact_handoffs(artifact_manifest, remote_workdir)

    def _needs_shared_su_workspace(self, command: CommandSpec) -> bool:
        su_user = command.su_user
        return su_user is not None and su_user not in {self.session.target_user, "root"}

    @staticmethod
    def _validate_non_root_su_script_mode(spec) -> None:
        if getattr(spec, "mode", 0) & 0o004:
            if not getattr(spec, "mode", 0) & 0o022:
                return
            raise RouteValidationError(
                "non-root su ScriptAdapter execution requires a script mode that is not group/other writable"
            )
        raise RouteValidationError(
            "non-root su ScriptAdapter execution requires a world-readable script mode"
        )

    def _prepare_shared_su_artifact_handoffs(self, artifact_manifest: tuple, remote_workdir: str) -> None:
        owned_root = posixpath.normpath(remote_workdir.rstrip("/"))
        owned_prefix = f"{owned_root}/"
        has_artifact = False
        for artifact in artifact_manifest:
            remote_path = getattr(artifact, "remote_path", None)
            remote_glob = getattr(artifact, "remote_glob", None)
            if remote_path is not None and self._remote_reference_is_owned(
                remote_path,
                owned_root=owned_root,
                owned_prefix=owned_prefix,
            ):
                self._validate_shared_su_artifact_handoff_path(remote_path)
                has_artifact = True
                continue
            if remote_glob is not None and self._remote_reference_is_owned(
                remote_glob,
                owned_root=owned_root,
                owned_prefix=owned_prefix,
            ):
                raise RouteValidationError(
                    "non-root su artifacts inside the runner workdir must use explicit file paths; "
                    "use an external output directory for rotated/glob captures"
                )
            if remote_path is not None or remote_glob is not None:
                has_artifact = True
        if has_artifact:
            raise RouteValidationError(
                "non-root su artifact handoff requires ACL or shared-group support; "
                "use root su, the SSH target user, or an artifact-free command"
            )

    @classmethod
    def _validate_shared_su_artifact_handoff_path(cls, remote_path: str) -> None:
        raw_parts = tuple(part for part in remote_path.split("/") if part)
        if ".." in raw_parts or any(part in cls._RESERVED_REMOTE_NAMES for part in raw_parts):
            raise RouteValidationError(
                "non-root su artifacts inside the runner workdir must not target runner lifecycle files"
            )
        normalized = posixpath.normpath(remote_path)
        parts = tuple(part for part in normalized.split("/") if part)
        if any(part in cls._RESERVED_REMOTE_NAMES for part in parts):
            raise RouteValidationError(
                "non-root su artifacts inside the runner workdir must not target runner lifecycle files"
            )

    @staticmethod
    def _render_payload_script(
        spec: CommandSpec,
        child_pid_path: str,
        stop_signal_path: str,
        exit_path: str,
        *,
        process_start_path: str | None = None,
        sudo_password_path: str | None = None,
        su_password_path: str | None = None,
    ) -> str:
        privileged = spec.sudo or spec.su_user is not None
        env_lines = env_exports(spec.env) if not privileged else ""
        cwd_line = f"cd {shell_join([spec.cwd])}" if spec.cwd else ""
        command_argv = list(spec.argv)
        if privileged and spec.env:
            command_argv = ["env", *env_assignment_argv(spec.env), *command_argv]
        command_line = shell_join(command_argv)
        timeout_lines: list[str] = []
        timeout_seconds = normalize_timeout_seconds(spec.timeout)
        if timeout_seconds is not None:
            timeout_literal = shell_join([format(timeout_seconds, ".15g")])
            timeout_lines = [
                "(",
                "  trap - 0",
                "  monitor_cancelled=0",
                "  monitor_sleep_pid=''",
                "  monitor_sleep_start=''",
                "  timeout_monitor_pid=''",
                "  monitor_self_stat=''",
                "  if IFS= read -r monitor_self_stat 2>/dev/null < /proc/self/stat; then",
                "    timeout_monitor_pid=${monitor_self_stat%% *}",
                '    case "$timeout_monitor_pid" in \'\'|*[!0-9]*) timeout_monitor_pid=\'\' ;; esac',
                "  fi",
                "  monitor_process_start() {",
                "    monitor_pid=$1",
                '    monitor_stat=$(cat "/proc/$monitor_pid/stat" 2>/dev/null) || return 1',
                '    monitor_tail=${monitor_stat##*) }',
                '    [ -n "$monitor_tail" ] && [ "$monitor_tail" != "$monitor_stat" ] || return 1',
                "    set -- $monitor_tail",
                '    case "${20:-}" in \'\'|*[!0-9]*) return 1 ;; esac',
                '    printf \'%s\\n\' "${20}"',
                "  }",
                "  monitor_owned_sleep_start() {",
                "    monitor_pid=$1",
                '    [ -n "$timeout_monitor_pid" ] || return 1',
                '    monitor_stat=$(cat "/proc/$monitor_pid/stat" 2>/dev/null) || return 1',
                '    monitor_stat_pid=${monitor_stat%% *}',
                '    monitor_comm=${monitor_stat#* (}',
                '    monitor_comm=${monitor_comm%) *}',
                '    monitor_tail=${monitor_stat##*) }',
                '    [ -n "$monitor_tail" ] && [ "$monitor_tail" != "$monitor_stat" ] || return 1',
                "    set -- $monitor_tail",
                '    [ "$monitor_stat_pid" = "$monitor_pid" ] || return 1',
                '    [ "$monitor_comm" = sleep ] || return 1',
                '    [ "${2:-}" = "$timeout_monitor_pid" ] || return 1',
                '    case "${20:-}" in \'\'|*[!0-9]*) return 1 ;; esac',
                '    printf \'%s\\n\' "${20}"',
                "  }",
                "  cancel_timeout_monitor() {",
                "    monitor_cancelled=1",
                '    if [ -n "$monitor_sleep_pid" ]; then',
                '      if [ -z "$monitor_sleep_start" ]; then',
                '        monitor_sleep_start=$(monitor_owned_sleep_start "$monitor_sleep_pid" || true)',
                "      fi",
                '      [ -n "$monitor_sleep_start" ] || return 0',
                '      observed_start=$(monitor_process_start "$monitor_sleep_pid" || true)',
                '      if [ "$observed_start" = "$monitor_sleep_start" ]; then',
                '        kill -KILL "$monitor_sleep_pid" 2>/dev/null || true',
                "      fi",
                "    fi",
                "  }",
                "  trap cancel_timeout_monitor TERM INT HUP",
                "  cancellable_timeout_sleep() {",
                "    interval=$1",
                '    [ "$monitor_cancelled" -eq 0 ] || return 1',
                '    sleep "$interval" &',
                "    monitor_sleep_pid=$!",
                '    monitor_sleep_start=$(monitor_process_start "$monitor_sleep_pid" || true)',
                '    if [ -z "$monitor_sleep_start" ]; then',
                '      if [ "$monitor_cancelled" -ne 0 ]; then',
                "        trap '' TERM INT HUP",
                "        cancel_timeout_monitor",
                "      fi",
                "      sleep_status=0",
                '      wait "$monitor_sleep_pid" || sleep_status=$?',
                '      if [ "$monitor_cancelled" -ne 0 ]; then',
                "        trap '' TERM INT HUP",
                "        cancel_timeout_monitor",
                '        wait "$monitor_sleep_pid" 2>/dev/null || true',
                "        monitor_sleep_pid=''",
                "        monitor_sleep_start=''",
                "        return 1",
                "      fi",
                "      monitor_sleep_pid=''",
                "      monitor_sleep_start=''",
                '      [ "$sleep_status" -eq 0 ]',
                "      return",
                "    fi",
                '    if [ "$monitor_cancelled" -ne 0 ]; then',
                "      trap '' TERM INT HUP",
                "      cancel_timeout_monitor",
                '      wait "$monitor_sleep_pid" 2>/dev/null || true',
                "      monitor_sleep_pid=''",
                "      monitor_sleep_start=''",
                "      return 1",
                "    fi",
                "    sleep_status=0",
                '    wait "$monitor_sleep_pid" || sleep_status=$?',
                '    if [ "$monitor_cancelled" -ne 0 ]; then',
                "      trap '' TERM INT HUP",
                "      cancel_timeout_monitor",
                '      wait "$monitor_sleep_pid" 2>/dev/null || true',
                "      monitor_sleep_pid=''",
                "      monitor_sleep_start=''",
                "      return 1",
                "    fi",
                "    monitor_sleep_pid=''",
                "    monitor_sleep_start=''",
                '    [ "$sleep_status" -eq 0 ]',
                "  }",
                f"  if cancellable_timeout_sleep {timeout_literal}; then",
                '    if [ "$monitor_cancelled" -eq 0 ] '
                '&& [ -n "$child_pid" ] && kill -0 "$child_pid" 2>/dev/null; then',
                '      signal_target TERM "$child_pid"',
                "      if cancellable_timeout_sleep 5 \\",
                '        && [ "$monitor_cancelled" -eq 0 ] '
                '        && kill -0 "$child_pid" 2>/dev/null; then',
                '        signal_target KILL "$child_pid"',
                "      fi",
                "    fi",
                "  fi",
                ") &",
                "timeout_pid=$!",
            ]
        parts = [
            "#!/bin/sh",
            "set -eu",
            "",
            "child_pid=''",
            "pending_signal=''",
            "timeout_pid=''",
            "write_exit_file() {",
            "  status=$1",
            f"  exit_tmp={shell_join([exit_path])}.tmp.$$",
            "  if (",
            "    umask 077",
            "    printf '%s\\n' \"$status\" >\"$exit_tmp\" || exit 1",
            "    chmod 600 \"$exit_tmp\" || exit 1",
            f"    mv -f \"$exit_tmp\" {shell_join([exit_path])} || exit 1",
            "  ); then",
            "    :",
            "  else",
            "    rm -f -- \"$exit_tmp\" 2>/dev/null || true",
            "  fi",
            "}",
            "process_group_matches_pid() {",
            "  pid_value=$1",
            '  if [ ! -r "/proc/$pid_value/stat" ]; then',
            "    return 1",
            "  fi",
            '  stat_line=$(cat "/proc/$pid_value/stat" 2>/dev/null || true)',
            '  stat_tail=${stat_line##*) }',
            '  if [ -z "$stat_tail" ] || [ "$stat_tail" = "$stat_line" ]; then',
            "    return 1",
            "  fi",
            '  pgrp=$(printf \'%s\\n\' "$stat_tail" | cut -d \' \' -f3)',
            '  [ -n "$pgrp" ] && [ "$pgrp" = "$pid_value" ]',
            "}",
            "child_pids() {",
            "  parent_pid=$1",
            "  ps -eo pid=,ppid= 2>/dev/null | awk -v parent=\"$parent_pid\" '$2 == parent { print $1 }'",
            "}",
            "signal_target() {",
            "  signal=$1",
            "  pid_value=$2",
            '  if process_group_matches_pid "$pid_value"; then',
            '    kill "-$signal" "-$pid_value" 2>/dev/null || kill "-$signal" "$pid_value" 2>/dev/null || true',
            "    return 0",
            "  fi",
            '  for child in $(child_pids "$pid_value"); do',
            '    signal_target "$signal" "$child"',
            "  done",
            '  kill "-$signal" "$pid_value" 2>/dev/null || true',
            "}",
            "resolve_signal() {",
            "  signal=$1",
            f"  if [ -f {shell_join([stop_signal_path])} ]; then",
            f"    signal=$(cat {shell_join([stop_signal_path])})",
            f"    rm -f -- {shell_join([stop_signal_path])}",
            "  fi",
            "  printf '%s\\n' \"$signal\"",
            "}",
            "forward_signal() {",
            "  signal=$1",
            "  pending_signal=$(resolve_signal \"$signal\")",
            "  cleanup_timeout",
            "  if [ -n \"$child_pid\" ] && kill -0 \"$child_pid\" 2>/dev/null; then",
            "    signal_target \"$pending_signal\" \"$child_pid\"",
            "  fi",
            "}",
            "cleanup_timeout() {",
            "  if [ -n \"$timeout_pid\" ]; then",
            "    kill \"$timeout_pid\" 2>/dev/null || true",
            "    wait \"$timeout_pid\" 2>/dev/null || true",
            "    timeout_pid=''",
            "  fi",
            "}",
            "cleanup_secrets() {",
        ]
        if sudo_password_path is not None:
            parts.append(f"  rm -f -- {shell_join([sudo_password_path])} 2>/dev/null || true")
        if su_password_path is not None:
            parts.append(f"  rm -f -- {shell_join([su_password_path])} 2>/dev/null || true")
        parts.extend(
            [
                "  return 0",
                "}",
            ]
        )
        if process_start_path is not None:
            parts.extend(
                [
                    "publish_process_start() {",
                    '  stat_line=$(cat "/proc/$$/stat" 2>/dev/null) || return 1',
                    "  stat_tail=${stat_line##*) }",
                    '  if [ -z "$stat_tail" ] || [ "$stat_tail" = "$stat_line" ]; then',
                    "    return 1",
                    "  fi",
                    "  set -- $stat_tail",
                    "  process_start=${20:-}",
                    "  case \"$process_start\" in",
                    "    ''|*[!0-9]*) return 1 ;;",
                    "  esac",
                    f"  process_start_file={shell_join([process_start_path])}",
                    '  process_start_tmp="${process_start_file}.payload.$$"',
                    '  rm -f -- "$process_start_tmp"',
                    "  if (",
                    "    umask 077",
                    '    printf \'%s\\n\' "$process_start" >"$process_start_tmp" || exit 1',
                    '    chmod 600 "$process_start_tmp" || exit 1',
                    '    mv -f "$process_start_tmp" "$process_start_file" || exit 1',
                    "  ); then",
                    "    return 0",
                    "  fi",
                    '  rm -f -- "$process_start_tmp" 2>/dev/null || true',
                    "  return 1",
                    "}",
                ]
            )
        parts.extend(
            [
                "trap 'forward_signal TERM' TERM",
                "trap 'forward_signal INT' INT",
                "trap 'forward_signal HUP' HUP",
                "trap 'status=$?; cleanup_timeout; cleanup_secrets; write_exit_file \"$status\"' EXIT",
                "",
            ]
        )
        if process_start_path is not None:
            parts.extend(["publish_process_start", ""])
        if privileged:
            parts.extend(
                [
                    "run_command() {",
                ]
            )
            if spec.sudo:
                sudo_prefix = 'sudo -n -- "$@"'
                sudo_password_prefix = 'sudo -S -p "" -- "$@"'
                if spec.umask:
                    umask_literal = shell_join([spec.umask])
                    sudo_inner = "'umask \"$1\" && shift && exec \"$@\"'"
                    sudo_prefix = f"sudo -n -- sh -c {sudo_inner} sh {umask_literal} \"$@\""
                    sudo_password_prefix = f"sudo -S -p \"\" -- sh -c {sudo_inner} sh {umask_literal} \"$@\""
                if sudo_password_path is not None:
                    parts.extend(
                        [
                            f"  if [ -f {shell_join([sudo_password_path])} ]; then",
                            f"    exec 3< {shell_join([sudo_password_path])}",
                            f"    rm -f -- {shell_join([sudo_password_path])}",
                            f"    exec {sudo_password_prefix} <&3",
                            "  fi",
                        ]
                    )
                parts.extend(
                    [
                        f"  exec {sudo_prefix}",
                        "}",
                        "",
                    ]
                )
            else:
                assert su_password_path is not None
                assert spec.su_user is not None
                parts.extend(
                    [
                        f"  exec 3< {shell_join([su_password_path])}",
                        f"  rm -f -- {shell_join([su_password_path])}",
                        f"  exec su {shell_join([spec.su_user])} -c \"$1\" <&3",
                        "}",
                        "",
                    ]
                )
        if env_lines:
            parts.append(env_lines)
            parts.append("")
        if sudo_password_path is not None and not privileged:
            parts.append(
                f"export {SUDO_PASSWORD_FILE_ENV_VAR}={shell_join([sudo_password_path])}"
            )
            parts.append("")
        if su_password_path is not None and not privileged:
            parts.append(
                f"export {SU_PASSWORD_FILE_ENV_VAR}={shell_join([su_password_path])}"
            )
            parts.append("")
        if spec.umask and not spec.sudo:
            parts.append(f"umask {shell_join([spec.umask])}")
            parts.append("")
        if cwd_line:
            parts.append(cwd_line)
            parts.append("")
        if spec.sudo:
            command_line = f"run_command {command_line}"
        elif spec.su_user is not None:
            command_line = f"run_command {shell_join([command_line])}"
        parts.extend(
            [
                f"{command_line} &",
                "child_pid=$!",
                f"printf '%s\\n' \"$child_pid\" > {shell_join([child_pid_path])}",
                "if [ -n \"$pending_signal\" ] && kill -0 \"$child_pid\" 2>/dev/null; then",
                "  signal_target \"$pending_signal\" \"$child_pid\"",
                "fi",
            ]
        )
        if timeout_lines:
            parts.extend(timeout_lines)
        parts.extend(
            [
                "status=0",
                "while true; do",
                "  if wait \"$child_pid\"; then",
                "    status=0",
                "    break",
                "  fi",
                "  status=$?",
                "  if [ -n \"$pending_signal\" ] && kill -0 \"$child_pid\" 2>/dev/null; then",
                "    pending_signal=''",
                "    continue",
                "  fi",
                "  break",
                "done",
                "cleanup_timeout",
                "exit \"$status\"",
                "",
            ]
        )
        return "\n".join(parts)

    @staticmethod
    def _manifest_for_handle(adapter: ToolAdapter, spec, remote_workdir: str, command: CommandSpec) -> tuple:
        if command.expected_artifacts:
            return tuple(command.expected_artifacts)
        if type(adapter).artifact_manifest is ToolAdapter.artifact_manifest:
            return tuple(command.expected_artifacts)
        return tuple(adapter.artifact_manifest(spec, remote_workdir))

    @staticmethod
    def _unwrap_adapter(adapter: ToolAdapter) -> ToolAdapter:
        if isinstance(adapter, _PreflightSkippedAdapter):
            return adapter.wrapped
        return adapter
