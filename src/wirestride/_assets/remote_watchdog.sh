#!/bin/sh
set -eu
umask 077

cmd=${1:?missing command}
root=${2:?missing root}
scan_interval=${3:-2}
watchdog_process_path="$root/watchdog.sh"
watchdog_invocation_path=$0
watchdog_invocation_digest=$(sha256sum -- "$watchdog_invocation_path" 2>/dev/null | awk 'NR == 1 { print $1 }')
case "$watchdog_invocation_digest" in
  ''|*[!0-9a-f]*) exit 75 ;;
esac
[ "${#watchdog_invocation_digest}" -eq 64 ] || exit 75
watchdog_source_path_override=${WIRESTRIDE_WATCHDOG_SOURCE_PATH:-}
watchdog_source_digest_override=${WIRESTRIDE_WATCHDOG_SOURCE_DIGEST:-}
if [ -n "$watchdog_source_path_override" ] || [ -n "$watchdog_source_digest_override" ]; then
  [ -n "$watchdog_source_path_override" ] && [ -n "$watchdog_source_digest_override" ] || exit 75
  watchdog_script_path=$watchdog_source_path_override
  watchdog_script_digest=$watchdog_source_digest_override
  [ "$watchdog_invocation_path" = "$watchdog_process_path" ] || exit 75
  [ "$watchdog_invocation_digest" = "$watchdog_script_digest" ] || exit 75
else
  watchdog_script_path=$watchdog_invocation_path
  watchdog_script_digest=$watchdog_invocation_digest
  if [ "$watchdog_invocation_path" = "$watchdog_process_path" ]; then
    watchdog_immutable_candidate="$root/watchdog-$watchdog_script_digest.sh"
    if [ -f "$watchdog_immutable_candidate" ] && [ ! -L "$watchdog_immutable_candidate" ] &&        [ "$(stat -c %u -- "$watchdog_immutable_candidate" 2>/dev/null)" = "$(id -u)" ] &&        [ "$(stat -c %a -- "$watchdog_immutable_candidate" 2>/dev/null)" = 700 ] &&        [ "$(sha256sum -- "$watchdog_immutable_candidate" 2>/dev/null | awk 'NR == 1 { print $1 }')" =          "$watchdog_script_digest" ]; then
      watchdog_script_path=$watchdog_immutable_candidate
    fi
  fi
fi
case "$watchdog_script_digest" in
  ''|*[!0-9a-f]*) exit 75 ;;
esac
[ "${#watchdog_script_digest}" -eq 64 ] || exit 75
[ -f "$watchdog_script_path" ] && [ ! -L "$watchdog_script_path" ] || exit 75
watchdog_source_actual_digest=$(
  sha256sum -- "$watchdog_script_path" 2>/dev/null | awk 'NR == 1 { print $1 }'
) || exit 75
[ "$watchdog_source_actual_digest" = "$watchdog_script_digest" ] || exit 75
case "$watchdog_script_path" in
  "$root"/watchdog-*.sh)
    [ "$watchdog_script_path" = "$root/watchdog-$watchdog_script_digest.sh" ] || exit 75
    ;;
esac
jobs_dir="$root/jobs"
retired_dir="$root/retired"
retired_cleanup_stamp="$root/retired-cleanup.stamp"
registry_temp_ttl_seconds=__WIRESTRIDE_REGISTRY_TEMP_TTL_SECONDS__
registry_temp_cleanup_interval_seconds=__WIRESTRIDE_REGISTRY_TEMP_CLEANUP_INTERVAL_SECONDS__
registry_temp_cleanup_last=0
pid_file="$root/watchdog.pid"
start_time_file="$root/watchdog.start-time"
boot_id_file="$root/watchdog.boot-id"
script_digest_file="$root/watchdog.script-digest"
script_path_file="$root/watchdog.script-path"
lock_dir="$root/watchdog.lock"
watchdog_protocol_version=__WIRESTRIDE_WATCHDOG_PROTOCOL_VERSION__
protocol_file="$lock_dir/protocol-version"
start_lock_dir="$root/watchdog-start.lock"
start_reclaim_dir="$root/watchdog-start.reclaim"
start_lock_candidate="$root/watchdog-start.candidate.$$"
start_reclaimer_manifest_name=reclaimer-identity
start_reclaimer_temp_path=
start_reclaim_recovery_prefix="$root/watchdog-start.recovery."
start_reclaim_recovery_path=

protocol_file_has_exact_value() {
  exact_protocol_path=$1
  exact_protocol_value=$2
  [ -f "$exact_protocol_path" ] && [ ! -L "$exact_protocol_path" ] || return 1
  exact_protocol_size=$(stat -c %s -- "$exact_protocol_path" 2>/dev/null) || return 1
  exact_protocol_expected_size=$((${#exact_protocol_value} + 1))
  [ "$exact_protocol_size" = "$exact_protocol_expected_size" ] || return 1
  exact_protocol_serialized=$(
    cat "$exact_protocol_path" 2>/dev/null && printf x
  ) || return 1
  exact_protocol_expected=$(printf '%s
x' "$exact_protocol_value") || return 1
  [ "$exact_protocol_serialized" = "$exact_protocol_expected" ]
}

cleanup_retired_markers() {
  now=$(date +%s)
  cleanup_time=$(stat -c %Y "$retired_cleanup_stamp" 2>/dev/null || true)
  case "$cleanup_time" in
    ''|*[!0-9]*) cleanup_time=0 ;;
  esac
  [ $((now - cleanup_time)) -gt 60 ] || return 0
  cleanup_stamp_tmp="$retired_cleanup_stamp.tmp.$$"
  : >"$cleanup_stamp_tmp"
  chmod 600 "$cleanup_stamp_tmp"
  mv -f "$cleanup_stamp_tmp" "$retired_cleanup_stamp"
  for retired_candidate in "$retired_dir"/*.retired; do
    [ -f "$retired_candidate" ] || continue
    retired_time=$(stat -c %Y "$retired_candidate" 2>/dev/null || true)
    case "$retired_time" in
      ''|*[!0-9]*) continue ;;
    esac
    [ $((now - retired_time)) -gt 600 ] || continue
    rm -f -- "$retired_candidate"
  done
}

cleanup_registry_temp_files() {
  [ -d "$jobs_dir" ] && [ ! -L "$jobs_dir" ] || return 1
  [ "$(stat -c %u -- "$jobs_dir" 2>/dev/null)" = "$(id -u)" ] || return 1
  [ "$(stat -c %a -- "$jobs_dir" 2>/dev/null)" = 700 ] || return 1
  registry_temp_now=$(date +%s) || return 1
  case "$registry_temp_now" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ $((registry_temp_now - registry_temp_cleanup_last)) -gt     "$registry_temp_cleanup_interval_seconds" ] || return 0
  registry_temp_cleanup_last=$registry_temp_now
  for registry_temp_candidate in "$jobs_dir"/*.job.tmp-*; do
    [ -f "$registry_temp_candidate" ] && [ ! -L "$registry_temp_candidate" ] || continue
    registry_temp_owner=$(stat -c %u -- "$registry_temp_candidate" 2>/dev/null) || continue
    [ "$registry_temp_owner" = "$(id -u)" ] || continue
    registry_temp_time=$(stat -c %Y -- "$registry_temp_candidate" 2>/dev/null) || continue
    case "$registry_temp_time" in
      ''|*[!0-9]*) continue ;;
    esac
    [ $((registry_temp_now - registry_temp_time)) -gt "$registry_temp_ttl_seconds" ] || continue
    rm -f -- "$registry_temp_candidate" 2>/dev/null || true
  done
# WIRESTRIDE_CURRENT_REGISTRY_TEMP_CLEANUP_BEGIN
  [ -d "$retired_dir" ] && [ ! -L "$retired_dir" ] || return 1
  [ "$(stat -c %u -- "$retired_dir" 2>/dev/null)" = "$(id -u)" ] || return 1
  [ "$(stat -c %a -- "$retired_dir" 2>/dev/null)" = 700 ] || return 1
  for registry_temp_candidate in \
    "$jobs_dir"/\\v5-*-*.row-*.tmp \
    "$jobs_dir"/\\v5-*-*.wrapper-upload-*.tmp \
    "$jobs_dir"/\\v5-*-*.strict-*.tmp \
    "$jobs_dir"/\\v5-*-*.wrapper.tmp \
    "$jobs_dir"/\\v5-*-*.claim.tmp \
    "$jobs_dir"/\\v5-*-*.strict-unregister.tmp-v1 \
    "$jobs_dir"/\\v5-*-*.terminal.tmp-v5 \
    "$retired_dir"/*.retired.tmp-v5
  do
    [ -f "$registry_temp_candidate" ] && [ ! -L "$registry_temp_candidate" ] || continue
    [ "$(stat -c %u -- "$registry_temp_candidate" 2>/dev/null || true)" = "$(id -u)" ] || continue
    [ "$(stat -c %a -- "$registry_temp_candidate" 2>/dev/null || true)" = 600 ] || continue
    [ "$(stat -c %h -- "$registry_temp_candidate" 2>/dev/null || true)" = 1 ] || continue
    registry_temp_identity=$(stat -c '%d:%i' -- "$registry_temp_candidate" 2>/dev/null) || continue
    registry_temp_time=$(stat -c %Y -- "$registry_temp_candidate" 2>/dev/null) || continue
    case "$registry_temp_time" in
      ''|*[!0-9]*) continue ;;
    esac
    [ $((registry_temp_now - registry_temp_time)) -gt "$registry_temp_ttl_seconds" ] || continue
    [ "$(stat -c '%d:%i' -- "$registry_temp_candidate" 2>/dev/null || true)" = \
      "$registry_temp_identity" ] || continue
    [ "$(stat -c %Y -- "$registry_temp_candidate" 2>/dev/null || true)" = \
      "$registry_temp_time" ] || continue
    rm -f -- "$registry_temp_candidate" 2>/dev/null || true
  done
# WIRESTRIDE_CURRENT_REGISTRY_TEMP_CLEANUP_END
}

read_boot_id() {
  [ -r /proc/sys/kernel/random/boot_id ] || return 1
  current_boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) || return 1
  case "$current_boot_id" in
    ''|*[!0-9a-f-]*) return 1 ;;
  esac
  printf '%s
' "$current_boot_id"
}

job_lock_process_has_dead_state() {
  job_lock_state_pid=$1
  [ -r "/proc/$job_lock_state_pid/stat" ] || return 1
  job_lock_process_stat=$(cat "/proc/$job_lock_state_pid/stat" 2>/dev/null) || return 1
  job_lock_process_tail=${job_lock_process_stat##*) }
  [ "$job_lock_process_tail" != "$job_lock_process_stat" ] || return 1
  set -- $job_lock_process_tail
  case "${1:-}" in
    Z|X|x) return 0 ;;
  esac
  return 1
}

quote_job_lock_owner_value() {
  job_lock_owner_value=$1
  case "$job_lock_owner_value" in
    *[!A-Za-z0-9_@%+=:,./-]*)
      printf "'"
      printf '%s' "$job_lock_owner_value" |         awk 'BEGIN { ORS="" } { gsub(/\047/, "\047\"\047\"\047"); print }'
      printf "'"
      ;;
    *) printf '%s' "$job_lock_owner_value" ;;
  esac
}

job_lock_owner_command_matches() {
  job_lock_owner_pid=$1
  job_lock_owner_expected_job_file=$2
  job_lock_owner_command_state=unknown
  if ! kill -0 "$job_lock_owner_pid" 2>/dev/null; then
    job_lock_owner_command_state=mismatched
    return 1
  fi
  [ -r "/proc/$job_lock_owner_pid/cmdline" ] || return 1
  job_lock_owner_argv=$(tr '\000' '\n' <"/proc/$job_lock_owner_pid/cmdline" 2>/dev/null) ||     return 1
  [ -n "$job_lock_owner_argv" ] || return 1
  job_lock_owner_arg_count=$(printf '%s\n' "$job_lock_owner_argv" | wc -l | tr -d ' ')
  job_lock_owner_command_state=mismatched
  job_lock_owner_shell=$(printf '%s\n' "$job_lock_owner_argv" | sed -n '1p')
  case "$job_lock_owner_shell" in
    sh|*/sh|dash|*/dash|bash|*/bash|ash|*/ash|ksh|*/ksh) ;;
    *) return 1 ;;
  esac

  if [ "$job_lock_owner_arg_count" = 5 ]; then
    job_lock_owner_script=$(printf '%s\n' "$job_lock_owner_argv" | sed -n '2p')
    case "$job_lock_owner_script" in
      "$root/watchdog.sh"|"$root"/watchdog-*.sh|"$root"/watchdog.sh.*) ;;
      *) return 1 ;;
    esac
    [ "$(printf '%s\n' "$job_lock_owner_argv" | sed -n '3p')" = run ] || return 1
    [ "$(printf '%s\n' "$job_lock_owner_argv" | sed -n '4p')" = "$root" ] || return 1
    job_lock_owner_command_state=matched
    return 0
  fi

  [ "$job_lock_owner_arg_count" = 3 ] || return 1
  [ "$(printf '%s\n' "$job_lock_owner_argv" | sed -n '2p')" = -c ] || return 1
  job_lock_owner_payload=$(printf '%s\n' "$job_lock_owner_argv" | sed -n '3p')
  job_lock_owner_quoted_root=$(quote_job_lock_owner_value "$root") || return 1
  job_lock_owner_quoted_job_file=$(
    quote_job_lock_owner_value "$job_lock_owner_expected_job_file"
  ) || return 1
  case "$job_lock_owner_payload" in
    "set -eu; root=$job_lock_owner_quoted_root; "*) ;;
    *) return 1 ;;
  esac
  case "$job_lock_owner_payload" in
    *"; job_file=$job_lock_owner_quoted_job_file; "*) ;;
    *) return 1 ;;
  esac
  case "$job_lock_owner_payload" in
    *"; job_lock_owner_role=helper; "*) ;;
    *"read_job_lock_process_start_time() {"*"acquire_job_lock; "*) ;;
    *) return 1 ;;
  esac
  job_lock_owner_command_state=matched
  return 0
}

observe_stale_job_lock_path() {
  observed_job_lock_path=$1
  [ -d "$observed_job_lock_path" ] && [ ! -L "$observed_job_lock_path" ] || return 1
  observed_job_lock_identity=$(stat -c '%d:%i' "$observed_job_lock_path" 2>/dev/null) || return 1
  observed_job_lock_pid=$(cat "$observed_job_lock_path/pid" 2>/dev/null || true)
  observed_job_lock_start_time=$(cat "$observed_job_lock_path/start-time" 2>/dev/null || true)
  observed_job_lock_boot_id=$(cat "$observed_job_lock_path/boot-id" 2>/dev/null || true)
  case "$observed_job_lock_pid" in
    ''|*[!0-9]*|0*)
      now=$(date +%s)
      observed_job_lock_time=$(stat -c %Y "$observed_job_lock_path" 2>/dev/null) || return 1
      [ $((now - observed_job_lock_time)) -gt 60 ] || return 1
      ;;
    *)
      case "$observed_job_lock_start_time" in
        ''|*[!0-9]*)
          if kill -0 "$observed_job_lock_pid" 2>/dev/null; then
            if ! job_lock_process_has_dead_state "$observed_job_lock_pid"; then
              [ -r "/proc/$observed_job_lock_pid/cmdline" ] || return 1
              observed_job_lock_cmdline=$(
                tr '\000' ' ' <"/proc/$observed_job_lock_pid/cmdline" 2>/dev/null || true
              )
              printf '%s' "$observed_job_lock_cmdline" | grep -F -- "$root"                 >/dev/null 2>&1 && return 1
            fi
          fi
          ;;
        *)
          if job_lock_process_has_dead_state "$observed_job_lock_pid"; then
            observed_boot_identity_matches=0
          else
            observed_boot_identity_matches=1
            observed_job_lock_requires_command_identity=0
            case "$observed_job_lock_boot_id" in
              '') observed_job_lock_requires_command_identity=1 ;;
              *[!0-9a-f-]*)
                kill -0 "$observed_job_lock_pid" 2>/dev/null && return 1
                observed_boot_identity_matches=0
                ;;
              *)
                if observed_actual_boot_id=$(read_boot_id 2>/dev/null); then
                  [ "$observed_actual_boot_id" = "$observed_job_lock_boot_id" ] ||                     observed_boot_identity_matches=0
                elif kill -0 "$observed_job_lock_pid" 2>/dev/null; then
                  return 1
                else
                  observed_boot_identity_matches=0
                fi
                ;;
            esac
          fi
          if [ "$observed_boot_identity_matches" -eq 1 ]; then
            if observed_actual_start_time=$(
              read_process_start_time "$observed_job_lock_pid" 2>/dev/null
            ); then
              if [ "$observed_actual_start_time" = "$observed_job_lock_start_time" ]; then
                if [ "$observed_job_lock_requires_command_identity" -eq 0 ]; then
                  return 1
                fi
                job_lock_owner_command_state=unknown
                if job_lock_owner_command_matches "$observed_job_lock_pid" "$job_file"; then
                  confirmed_job_lock_start_time=$(
                    read_process_start_time "$observed_job_lock_pid" 2>/dev/null
                  ) || return 1
                  [ "$confirmed_job_lock_start_time" = "$observed_job_lock_start_time" ] &&                     return 1
                fi
                [ "$job_lock_owner_command_state" = mismatched ] || return 1
              fi
            elif kill -0 "$observed_job_lock_pid" 2>/dev/null; then
              return 1
            fi
          fi
          ;;
      esac
      ;;
  esac
  return 0
}

observed_job_lock_path_is_unchanged() {
  unchanged_job_lock_path=$1
  unchanged_job_lock_identity=$(stat -c '%d:%i' "$unchanged_job_lock_path" 2>/dev/null) || return 1
  unchanged_job_lock_pid=$(cat "$unchanged_job_lock_path/pid" 2>/dev/null || true)
  unchanged_job_lock_start_time=$(cat "$unchanged_job_lock_path/start-time" 2>/dev/null || true)
  unchanged_job_lock_boot_id=$(cat "$unchanged_job_lock_path/boot-id" 2>/dev/null || true)
  [ "$unchanged_job_lock_identity" = "$observed_job_lock_identity" ] &&     [ "$unchanged_job_lock_pid" = "$observed_job_lock_pid" ] &&     [ "$unchanged_job_lock_start_time" = "$observed_job_lock_start_time" ] &&     [ "$unchanged_job_lock_boot_id" = "$observed_job_lock_boot_id" ]
}

remove_observed_job_lock_path() {
  remove_job_lock_path=$1
  observed_job_lock_path_is_unchanged "$remove_job_lock_path" || return 1
  rm -f -- "$remove_job_lock_path/pid" "$remove_job_lock_path/start-time"     "$remove_job_lock_path/boot-id" 2>/dev/null || return 1
  rmdir "$remove_job_lock_path" 2>/dev/null
}

set_job_lock_recovery_prefix() {
  job_lock_recovery_key=$(
    printf '%s' "$job_lock_dir" | sha256sum | awk '{print $1}'
  ) || return 1
  [ "${#job_lock_recovery_key}" -eq 64 ] || return 1
  case "$job_lock_recovery_key" in
    *[!0-9a-f]*) return 1 ;;
  esac
  job_lock_recovery_prefix="${job_lock_dir%/*}/.wirestride-lock-recovery.$job_lock_recovery_key"
}

job_lock_recovery_candidate_owner_is_abandoned() {
  recovery_candidate_path=$1
  recovery_candidate_suffix=${recovery_candidate_path#"$job_lock_recovery_prefix".}
  [ "$recovery_candidate_suffix" != "$recovery_candidate_path" ] || return 1
  recovery_candidate_boot_id=${recovery_candidate_suffix%%.*}
  recovery_candidate_remainder=${recovery_candidate_suffix#*.}
  [ "$recovery_candidate_remainder" != "$recovery_candidate_suffix" ] || return 1
  recovery_candidate_pid=${recovery_candidate_remainder%%.*}
  recovery_candidate_next=${recovery_candidate_remainder#*.}
  [ "$recovery_candidate_next" != "$recovery_candidate_remainder" ] || return 1
  recovery_candidate_start_time=${recovery_candidate_next%%.*}
  recovery_candidate_sequence=${recovery_candidate_next#*.}
  [ "$recovery_candidate_sequence" != "$recovery_candidate_next" ] || return 1
  case "$recovery_candidate_sequence" in
    *.*) return 1 ;;
  esac
  case "$recovery_candidate_boot_id" in
    ''|*[!0-9a-f-]*) return 1 ;;
  esac
  case "$recovery_candidate_pid" in
    ''|*[!0-9]*|0*) return 1 ;;
  esac
  case "$recovery_candidate_start_time" in
    ''|*[!0-9]*) return 1 ;;
  esac
  case "$recovery_candidate_sequence" in
    ''|*[!0-9]*|0*) return 1 ;;
  esac
  if recovery_candidate_current_boot_id=$(read_boot_id 2>/dev/null); then
    [ "$recovery_candidate_current_boot_id" = "$recovery_candidate_boot_id" ] || return 0
  elif kill -0 "$recovery_candidate_pid" 2>/dev/null; then
    return 1
  else
    return 0
  fi
  job_lock_process_has_dead_state "$recovery_candidate_pid" && return 0
  if recovery_candidate_actual_start_time=$(
    read_process_start_time "$recovery_candidate_pid" 2>/dev/null
  ); then
    [ "$recovery_candidate_actual_start_time" = "$recovery_candidate_start_time" ] && return 1
    return 0
  elif kill -0 "$recovery_candidate_pid" 2>/dev/null; then
    return 1
  fi
  return 0
}

recover_abandoned_job_lock_candidates() {
  set_job_lock_recovery_prefix || return 1
  for abandoned_job_lock_candidate in "$job_lock_recovery_prefix".*; do
    [ -e "$abandoned_job_lock_candidate" ] || [ -L "$abandoned_job_lock_candidate" ] || continue
    job_lock_recovery_candidate_owner_is_abandoned "$abandoned_job_lock_candidate" || return 1
    rmdir "$abandoned_job_lock_candidate" 2>/dev/null && continue
    if observe_stale_job_lock_path "$abandoned_job_lock_candidate"; then
      remove_observed_job_lock_path "$abandoned_job_lock_candidate" || return 1
    else
      return 1
    fi
  done
  return 0
}

quarantine_stale_reclaimed_job_lock() {
  observe_stale_job_lock_path "$job_reclaim_dir" || return 1
  set_job_lock_recovery_prefix || return 1
  repair_start_time=$(read_process_start_time "$$") || return 1
  repair_boot_id=$(read_boot_id) || return 1
  repair_sequence=${repair_sequence:-0}
  repair_sequence=$((repair_sequence + 1))
  repair_candidate="$job_lock_recovery_prefix.$repair_boot_id.$$.$repair_start_time.$repair_sequence"
  [ ! -e "$repair_candidate" ] && [ ! -L "$repair_candidate" ] || return 1
  observed_job_lock_path_is_unchanged "$job_reclaim_dir" || return 1
  mv -n -T -- "$job_reclaim_dir" "$repair_candidate" 2>/dev/null || return 1
  if ! remove_observed_job_lock_path "$repair_candidate"; then
    if [ ! -e "$job_reclaim_dir" ] && [ ! -L "$job_reclaim_dir" ]; then
      mv -n -T -- "$repair_candidate" "$job_reclaim_dir" 2>/dev/null || true
    fi
    return 1
  fi
  return 0
}

restore_reclaimed_job_lock() {
  restore_attempt=0
  while [ -e "$job_reclaim_dir" ] || [ -L "$job_reclaim_dir" ]; do
    if [ ! -e "$job_lock_dir" ] && [ ! -L "$job_lock_dir" ]; then
      mv -n -T -- "$job_reclaim_dir" "$job_lock_dir" 2>/dev/null || true
      if [ ! -e "$job_reclaim_dir" ] && [ ! -L "$job_reclaim_dir" ]; then
        return 0
      fi
    fi
    [ "$restore_attempt" -lt 50 ] || return 1
    sleep 0.1
    restore_attempt=$((restore_attempt + 1))
  done
  return 0
}

recover_reclaimed_job_lock() {
  recover_abandoned_job_lock_candidates || return 1
  [ -e "$job_reclaim_dir" ] || [ -L "$job_reclaim_dir" ] || return 0
  rmdir "$job_reclaim_dir" 2>/dev/null && return 0
  if [ ! -e "$job_lock_dir" ] && [ ! -L "$job_lock_dir" ]; then
    restore_reclaimed_job_lock
  else
    quarantine_stale_reclaimed_job_lock
  fi
}

remove_stale_job_lock() {
  observe_stale_job_lock_path "$job_lock_dir" || return 1
  observed_lock_identity=$observed_job_lock_identity
  lock_pid=$observed_job_lock_pid
  lock_start_time=$observed_job_lock_start_time
  lock_boot_id=$observed_job_lock_boot_id
  [ ! -e "$job_reclaim_dir" ] && [ ! -L "$job_reclaim_dir" ] || return 1
  current_lock_identity=$(stat -c '%d:%i' "$job_lock_dir" 2>/dev/null) || return 1
  current_pid=$(cat "$job_lock_dir/pid" 2>/dev/null || true)
  current_lock_start_time=$(cat "$job_lock_dir/start-time" 2>/dev/null || true)
  current_lock_boot_id=$(cat "$job_lock_dir/boot-id" 2>/dev/null || true)
  [ "$current_lock_identity" = "$observed_lock_identity" ] || return 1
  [ "$current_pid" = "$lock_pid" ] || return 1
  [ "$current_lock_start_time" = "$lock_start_time" ] || return 1
  [ "$current_lock_boot_id" = "$lock_boot_id" ] || return 1
  mv -n -T -- "$job_lock_dir" "$job_reclaim_dir" 2>/dev/null || return 1
  moved_lock_identity=$(stat -c '%d:%i' "$job_reclaim_dir" 2>/dev/null) || {
    restore_reclaimed_job_lock || true
    return 1
  }
  moved_pid=$(cat "$job_reclaim_dir/pid" 2>/dev/null || true)
  moved_lock_start_time=$(cat "$job_reclaim_dir/start-time" 2>/dev/null || true)
  moved_lock_boot_id=$(cat "$job_reclaim_dir/boot-id" 2>/dev/null || true)
  if [ "$moved_lock_identity" != "$observed_lock_identity" ] || [ "$moved_pid" != "$lock_pid" ] ||      [ "$moved_lock_start_time" != "$lock_start_time" ] ||      [ "$moved_lock_boot_id" != "$lock_boot_id" ]; then
    restore_reclaimed_job_lock || true
    return 1
  fi
  if ! rm -f -- "$job_reclaim_dir/pid" "$job_reclaim_dir/start-time"      "$job_reclaim_dir/boot-id" 2>/dev/null ||      ! rmdir "$job_reclaim_dir" 2>/dev/null; then
    restore_reclaimed_job_lock || true
    return 1
  fi
  return 0
}

process_job_file() {
  [ -f "$job_file" ] || return 0
# WIRESTRIDE_CURRENT_ROW_PROTOCOL_BEGIN
  row_protocol=$(sed -n "s/^ROW_PROTOCOL=//p" "$job_file" | tail -n 1)
  [ "$row_protocol" = "claim-before-stop-v1" ] || return 0
  [ "$(grep -c "^ROW_PROTOCOL=" "$job_file" 2>/dev/null || true)" = 1 ] || return 0
# WIRESTRIDE_CURRENT_ROW_PROTOCOL_END
  status=$(sed -n "s/^STATUS=//p" "$job_file" | tail -n 1)
  if [ "$status" = "remote_stopped" ]; then
    job_name=${job_file##*/}
    retired_job_id=${job_name%.job}
    retired_registration_id=$(sed -n "s/^REGISTRATION_ID=//p" "$job_file" | tail -n 1)
    case "$retired_registration_id" in
      ''|*[!0-9a-f]*) retired_registration_id="$retired_job_id" ;;
    esac
    retired_key=$(
      printf '%s
%s' "$retired_job_id" "$retired_registration_id" | sha256sum | awk '{print $1}'
    )
    retired_file="$retired_dir/$retired_key.retired"
    retired_tmp="$retired_file.tmp.$$"
    : >"$retired_tmp" || return 0
    chmod 600 "$retired_tmp" || { rm -f "$retired_tmp"; return 0; }
    retired_at=$(date +%s)
    printf 'JOB_ID=%s
REGISTRATION_ID=%s
STATUS=remote_stopped
RETIRED_AT=%s
'       "$retired_job_id" "$retired_registration_id" "$retired_at" >"$retired_tmp" || {
        rm -f "$retired_tmp"
        return 0
      }
    mv -f "$retired_tmp" "$retired_file" || { rm -f "$retired_tmp"; return 0; }
    rm -f -- "$job_file"
    return 0
  fi
  [ "$status" = "running" ] || return 0
  lease_until=$(sed -n "s/^LEASE_UNTIL=//p" "$job_file" | tail -n 1)
# WIRESTRIDE_CURRENT_REGISTRY_STOP_BEGIN
  stop_command_protocol=$(sed -n "s/^STOP_COMMAND_PROTOCOL=//p" "$job_file" | tail -n 1)
  [ "$stop_command_protocol" = "identity-bound-v1" ] || return 0
# WIRESTRIDE_CURRENT_REGISTRY_STOP_END
  stop_command=$(sed -n "s/^STOP_COMMAND=//p" "$job_file" | tail -n 1)
  [ -n "$lease_until" ] || return 0
  [ -n "$stop_command" ] || return 0
  [ "$now" -lt "$lease_until" ] && return 0
  stop_output=$(sh -c "$stop_command" 2>/dev/null) || return 0
  [ "$stop_output" = "WATCHDOG_STOPPED" ] || return 0
  [ -f "$job_file" ] || return 0
  tmp="$job_file.tmp.$$"
  : >"$tmp"
  chmod 600 "$tmp"
  sed "s/^STATUS=.*/STATUS=remote_stopped/" "$job_file" >"$tmp" || { rm -f "$tmp"; return 0; }
  printf 'STOPPED_AT=%s\n' "$now" >>"$tmp"
  [ -f "$job_file" ] || { rm -f "$tmp"; return 0; }
  mv "$tmp" "$job_file"
}

owned_job_lock_at() {
  owned_lock_path=$1
  owned_lock_identity=$(stat -c '%d:%i' "$owned_lock_path" 2>/dev/null) || return 1
  [ "$owned_lock_identity" = "$acquired_lock_identity" ] || return 1
  owned_lock_pid=$(cat "$owned_lock_path/pid" 2>/dev/null || true)
  owned_lock_start_time=$(cat "$owned_lock_path/start-time" 2>/dev/null || true)
  owned_lock_boot_id=$(cat "$owned_lock_path/boot-id" 2>/dev/null || true)
  [ "$owned_lock_pid" = "$$" ] && [ "$owned_lock_start_time" = "$acquired_lock_start_time" ] &&     [ "$owned_lock_boot_id" = "$acquired_lock_boot_id" ]
}

release_job_lock() {
  [ -n "${active_job_lock_dir:-}" ] || return 0
  release_lock_dir="$active_job_lock_dir"
  release_reclaim_dir="$release_lock_dir.reclaim"
  release_attempt=0
  while [ "$release_attempt" -le 50 ]; do
    if owned_job_lock_at "$release_lock_dir"; then
      if rm -- "$release_lock_dir/pid" "$release_lock_dir/start-time"          "$release_lock_dir/boot-id" 2>/dev/null &&          rmdir "$release_lock_dir" 2>/dev/null; then
        active_job_lock_dir=
        return 0
      fi
    elif owned_job_lock_at "$release_reclaim_dir"; then
      if [ ! -e "$release_lock_dir" ] && [ ! -L "$release_lock_dir" ]; then
        mv -n -T -- "$release_reclaim_dir" "$release_lock_dir" 2>/dev/null || true
      fi
    elif owned_job_lock_at "$release_lock_dir" || owned_job_lock_at "$release_reclaim_dir"; then
      continue
    else
      active_job_lock_dir=
      return 0
    fi
    [ "$release_attempt" -lt 50 ] || break
    sleep 0.1
    release_attempt=$((release_attempt + 1))
  done
  return 1
}

discard_unpublished_job_lock() {
  discard_lock_dir=$1
  discard_attempt=0
  while [ "$discard_attempt" -le 50 ]; do
    current_lock_identity=$(stat -c '%d:%i' "$discard_lock_dir" 2>/dev/null) || return 0
    [ "$current_lock_identity" = "$acquired_lock_identity" ] || return 1
    rm -f -- "$discard_lock_dir/pid" "$discard_lock_dir/start-time"       "$discard_lock_dir/boot-id" 2>/dev/null || true
    rmdir "$discard_lock_dir" 2>/dev/null && return 0
    current_lock_identity=$(stat -c '%d:%i' "$discard_lock_dir" 2>/dev/null) || return 0
    [ "$current_lock_identity" = "$acquired_lock_identity" ] || return 1
    [ "$discard_attempt" -lt 50 ] || return 1
    sleep 0.1
    discard_attempt=$((discard_attempt + 1))
  done
  return 1
}

try_acquire_job_lock() {
  recover_abandoned_job_lock_candidates || return 1
  if [ -e "$job_reclaim_dir" ] || [ -L "$job_reclaim_dir" ]; then
    recover_reclaimed_job_lock || return 1
  fi
  acquired_lock_start_time=$(read_process_start_time "$$") || return 1
  acquired_lock_boot_id=$(read_boot_id) || return 1
  set_job_lock_recovery_prefix || return 1
  job_lock_publish_sequence=${job_lock_publish_sequence:-0}
  job_lock_publish_sequence=$((job_lock_publish_sequence + 1))
  job_lock_publish_dir="$job_lock_recovery_prefix.$acquired_lock_boot_id.$$.$acquired_lock_start_time.$job_lock_publish_sequence"
  [ ! -e "$job_lock_publish_dir" ] && [ ! -L "$job_lock_publish_dir" ] || return 1
  mkdir "$job_lock_publish_dir" 2>/dev/null || return 1
  acquired_lock_identity=$(stat -c '%d:%i' "$job_lock_publish_dir" 2>/dev/null) || {
    rmdir "$job_lock_publish_dir" 2>/dev/null || exit 70
    return 1
  }
  if ! chmod 700 "$job_lock_publish_dir" ||      ! printf '%s\n' "$$" >"$job_lock_publish_dir/pid" ||      ! printf '%s\n' "$acquired_lock_start_time" >"$job_lock_publish_dir/start-time" ||      ! printf '%s\n' "$acquired_lock_boot_id" >"$job_lock_publish_dir/boot-id" ||      ! chmod 600 "$job_lock_publish_dir/pid" "$job_lock_publish_dir/start-time"        "$job_lock_publish_dir/boot-id"; then
    discard_unpublished_job_lock "$job_lock_publish_dir" || exit 70
    return 1
  fi
  active_job_lock_dir="$job_lock_dir"
  mv -n -T -- "$job_lock_publish_dir" "$job_lock_dir" 2>/dev/null || true
  if [ -e "$job_lock_publish_dir" ] || [ -L "$job_lock_publish_dir" ]; then
    active_job_lock_dir=
    discard_unpublished_job_lock "$job_lock_publish_dir" || exit 70
    return 1
  fi
  if [ -e "$job_reclaim_dir" ] || [ -L "$job_reclaim_dir" ]; then
    release_job_lock
    return 1
  fi
  current_lock_identity=$(stat -c '%d:%i' "$job_lock_dir" 2>/dev/null) || {
    release_job_lock
    return 1
  }
  current_pid=$(cat "$job_lock_dir/pid" 2>/dev/null || true)
  current_lock_start_time=$(cat "$job_lock_dir/start-time" 2>/dev/null || true)
  current_lock_boot_id=$(cat "$job_lock_dir/boot-id" 2>/dev/null || true)
  if [ "$current_lock_identity" != "$acquired_lock_identity" ] || [ "$current_pid" != "$$" ] ||      [ "$current_lock_start_time" != "$acquired_lock_start_time" ] ||      [ "$current_lock_boot_id" != "$acquired_lock_boot_id" ]; then
    release_job_lock
    return 1
  fi
  return 0
}

# WIRESTRIDE_CURRENT_WORKER_LOCK_PUBLICATION_HELPERS_BEGIN
discard_unpublished_worker_lock() {
  discard_attempt=0
  while [ "$discard_attempt" -le 50 ]; do
    current_lock_identity=$(stat -c '%d:%i' "$worker_lock_publish_dir" 2>/dev/null) || return 0
    [ "$current_lock_identity" = "$worker_lock_identity" ] || return 1
    rm -f -- "$worker_lock_publish_dir/pid" "$worker_lock_publish_dir/start-time" \
      "$worker_lock_publish_dir/boot-id" "$worker_lock_publish_dir/script-digest" \
      "$worker_lock_publish_dir/script-path" \
      "$worker_lock_publish_dir/protocol-version" 2>/dev/null || true
    rmdir "$worker_lock_publish_dir" 2>/dev/null && return 0
    current_lock_identity=$(stat -c '%d:%i' "$worker_lock_publish_dir" 2>/dev/null) || return 0
    [ "$current_lock_identity" = "$worker_lock_identity" ] || return 1
    [ "$discard_attempt" -lt 50 ] || return 1
    sleep 0.1
    discard_attempt=$((discard_attempt + 1))
  done
  return 1
}

worker_owns_lock_generation() {
  [ -d "$lock_dir" ] && [ ! -L "$lock_dir" ] || return 1
  [ "$(stat -c '%d:%i' "$lock_dir" 2>/dev/null)" = "$worker_lock_identity" ] || return 1
  for worker_lock_identity_file in \
    "$lock_dir/pid" "$lock_dir/start-time" "$lock_dir/boot-id" \
    "$lock_dir/script-digest" "$lock_dir/script-path" "$protocol_file"; do
    [ -f "$worker_lock_identity_file" ] && [ ! -L "$worker_lock_identity_file" ] ||
      return 1
  done
  [ "$(cat "$lock_dir/pid" 2>/dev/null)" = "$$" ] || return 1
  [ "$(cat "$lock_dir/start-time" 2>/dev/null)" = "$worker_start_time" ] || return 1
  [ "$(cat "$lock_dir/boot-id" 2>/dev/null)" = "$worker_boot_id" ] || return 1
  [ "$(cat "$lock_dir/script-digest" 2>/dev/null)" = "$watchdog_script_digest" ] || return 1
  [ "$(cat "$lock_dir/script-path" 2>/dev/null)" = "$watchdog_script_path" ] || return 1
  protocol_file_has_exact_value "$protocol_file" "$watchdog_protocol_version" || return 1
  [ "$(stat -c '%d:%i' "$lock_dir" 2>/dev/null)" = "$worker_lock_identity" ]
}

publish_worker_identity_file() {
  worker_identity_path=$1
  worker_identity_value=$2
  worker_owns_lock_generation || return 1
  if ! (set -C; printf '%s\n' "$worker_identity_value" >"$worker_identity_path") \
    2>/dev/null; then
    return 1
  fi
  identity_file_has_exact_value "$worker_identity_path" "$worker_identity_value" || return 1
  worker_owns_lock_generation
}
# WIRESTRIDE_CURRENT_WORKER_LOCK_PUBLICATION_HELPERS_END

worker_owns_published_generation() {
  [ -d "$lock_dir" ] && [ ! -L "$lock_dir" ] || return 1
  [ "$(stat -c '%d:%i' "$lock_dir" 2>/dev/null)" = "$worker_lock_identity" ] || return 1
  for worker_identity_file in "$pid_file" "$start_time_file" "$boot_id_file"     "$script_digest_file" "$script_path_file" "$lock_dir/pid"     "$lock_dir/start-time" "$lock_dir/boot-id" "$lock_dir/script-digest"     "$lock_dir/script-path" "$protocol_file"; do
    [ -f "$worker_identity_file" ] && [ ! -L "$worker_identity_file" ] || return 1
  done
  [ "$(cat "$pid_file" 2>/dev/null)" = "$$" ] || return 1
  [ "$(cat "$lock_dir/pid" 2>/dev/null)" = "$$" ] || return 1
  [ "$(cat "$start_time_file" 2>/dev/null)" = "$worker_start_time" ] || return 1
  [ "$(cat "$lock_dir/start-time" 2>/dev/null)" = "$worker_start_time" ] || return 1
  [ "$(cat "$boot_id_file" 2>/dev/null)" = "$worker_boot_id" ] || return 1
  [ "$(cat "$lock_dir/boot-id" 2>/dev/null)" = "$worker_boot_id" ] || return 1
  [ "$(cat "$script_digest_file" 2>/dev/null)" = "$watchdog_script_digest" ] || return 1
  [ "$(cat "$lock_dir/script-digest" 2>/dev/null)" = "$watchdog_script_digest" ] || return 1
  [ "$(cat "$script_path_file" 2>/dev/null)" = "$watchdog_script_path" ] || return 1
  [ "$(cat "$lock_dir/script-path" 2>/dev/null)" = "$watchdog_script_path" ] || return 1
  protocol_file_has_exact_value "$protocol_file" "$watchdog_protocol_version" || return 1
  return 0
}

run_loop() {
# WIRESTRIDE_CURRENT_START_CHILD_GATE_RUN_BEGIN
  await_start_child_gate || exit 75
# WIRESTRIDE_CURRENT_START_CHILD_GATE_RUN_END
# WIRESTRIDE_CURRENT_WORKER_LOCK_PUBLICATION_BEGIN
  worker_start_time=$(read_process_start_time "$$") || exit 70
  worker_boot_id=$(read_boot_id) || exit 70
  worker_lock_publish_dir="$root/watchdog.lock.candidate.$worker_boot_id.$$.$worker_start_time"
  [ ! -e "$worker_lock_publish_dir" ] && [ ! -L "$worker_lock_publish_dir" ] || exit 70
  mkdir "$worker_lock_publish_dir" 2>/dev/null || exit 70
  worker_lock_identity=$(stat -c '%d:%i' "$worker_lock_publish_dir" 2>/dev/null) || {
    rmdir "$worker_lock_publish_dir" 2>/dev/null || true
    exit 70
  }
  if ! chmod 700 "$worker_lock_publish_dir" ||
     ! printf '%s\n' "$$" >"$worker_lock_publish_dir/pid" ||
     ! printf '%s\n' "$worker_start_time" >"$worker_lock_publish_dir/start-time" ||
     ! printf '%s\n' "$worker_boot_id" >"$worker_lock_publish_dir/boot-id" ||
     ! printf '%s\n' "$watchdog_script_digest" >"$worker_lock_publish_dir/script-digest" ||
     ! printf '%s\n' "$watchdog_script_path" >"$worker_lock_publish_dir/script-path" ||
     ! printf '%s\n' "$watchdog_protocol_version" >"$worker_lock_publish_dir/protocol-version" ||
     ! chmod 600 "$worker_lock_publish_dir/pid" \
       "$worker_lock_publish_dir/start-time" "$worker_lock_publish_dir/boot-id" \
       "$worker_lock_publish_dir/script-digest" "$worker_lock_publish_dir/script-path" \
       "$worker_lock_publish_dir/protocol-version"; then
    discard_unpublished_worker_lock || exit 70
    exit 70
  fi
  mv -n -T -- "$worker_lock_publish_dir" "$lock_dir" 2>/dev/null || true
  if [ -e "$worker_lock_publish_dir" ] || [ -L "$worker_lock_publish_dir" ]; then
    discard_unpublished_worker_lock || exit 70
    exit 0
  fi
  worker_owns_lock_generation || exit 70
# WIRESTRIDE_CURRENT_WORKER_LOCK_PUBLICATION_END
  active_job_lock_dir=
  scan_sleep_pid=
  scan_sleep_start_time=
  scan_sleep_starting=0
  scan_stop_requested=0
# WIRESTRIDE_CURRENT_SCAN_SLEEP_IDENTITY_HELPERS_BEGIN
  observe_scan_sleep_process() {
    observed_scan_sleep_state=
    observed_scan_sleep_parent_pid=
    observed_scan_sleep_start_time=
    [ -n "${scan_sleep_pid:-}" ] || return 1
    [ -r "/proc/$scan_sleep_pid/stat" ] || return 1
    IFS= read -r observed_scan_sleep_stat <"/proc/$scan_sleep_pid/stat" || return 1
    observed_scan_sleep_tail=${observed_scan_sleep_stat##*) }
    [ "$observed_scan_sleep_tail" != "$observed_scan_sleep_stat" ] || return 1
    set -- $observed_scan_sleep_tail
    [ "$#" -ge 20 ] || return 1
    observed_scan_sleep_state=$1
    observed_scan_sleep_parent_pid=$2
    shift 19
    observed_scan_sleep_start_time=$1
    case "$observed_scan_sleep_parent_pid:$observed_scan_sleep_start_time" in
      :*|*:|*[!0-9:]*) return 1 ;;
    esac
    return 0
  }
  capture_scan_sleep_identity() {
    scan_sleep_start_time=
    observe_scan_sleep_process || return 1
    [ "$observed_scan_sleep_parent_pid" = "$$" ] || return 1
    scan_sleep_start_time=$observed_scan_sleep_start_time
    return 0
  }
  scan_sleep_identity_is_current() {
    [ -n "${scan_sleep_start_time:-}" ] || return 1
    observe_scan_sleep_process || return 1
    [ "$observed_scan_sleep_parent_pid" = "$$" ] || return 1
    [ "$observed_scan_sleep_start_time" = "$scan_sleep_start_time" ] || return 1
    case "$observed_scan_sleep_state" in
      Z|X|x) return 1 ;;
    esac
    return 0
  }
  force_reap_scan_sleep() {
    [ -n "${scan_sleep_pid:-}" ] || return 0
    if scan_sleep_identity_is_current && scan_sleep_identity_is_current; then
      # The scan timer has no cleanup contract; force-stop its pinned process.
      kill -KILL "$scan_sleep_pid" 2>/dev/null || true
    fi
    wait "$scan_sleep_pid" 2>/dev/null || true
    scan_sleep_pid=
    scan_sleep_start_time=
  }
# WIRESTRIDE_CURRENT_SCAN_SLEEP_IDENTITY_HELPERS_END
  cleanup_run_loop() {
# WIRESTRIDE_CURRENT_SCAN_SLEEP_CLEANUP_SIGNAL_GUARD_BEGIN
    trap '' INT TERM
# WIRESTRIDE_CURRENT_SCAN_SLEEP_CLEANUP_SIGNAL_GUARD_END
    cleanup_status=$1
    force_reap_scan_sleep
    release_job_lock || true
# WIRESTRIDE_CURRENT_LOCK_GENERATION_BEGIN
    if [ -d "$lock_dir" ] && [ ! -L "$lock_dir" ] && \
       [ "$(stat -c '%d:%i' "$lock_dir" 2>/dev/null)" = "$worker_lock_identity" ]; then
# WIRESTRIDE_CURRENT_LOCK_GENERATION_END
# WIRESTRIDE_CURRENT_LOCK_GENERATION_BEGIN
    worker_lock_cleanup_allowed=0
    if [ ! -e "$pid_file" ] && [ ! -L "$pid_file" ] && \
       [ ! -e "$start_time_file" ] && [ ! -L "$start_time_file" ] && \
       [ ! -e "$boot_id_file" ] && [ ! -L "$boot_id_file" ] && \
       [ ! -e "$script_digest_file" ] && [ ! -L "$script_digest_file" ] && \
       [ ! -e "$script_path_file" ] && [ ! -L "$script_path_file" ]; then
      worker_lock_cleanup_allowed=1
    else
# WIRESTRIDE_CURRENT_LOCK_GENERATION_END
    published_pid=$(cat "$pid_file" 2>/dev/null || true)
    published_start_time=$(cat "$start_time_file" 2>/dev/null || true)
    published_boot_id=$(cat "$boot_id_file" 2>/dev/null || true)
    published_script_digest=$(cat "$script_digest_file" 2>/dev/null || true)
    published_script_path=$(cat "$script_path_file" 2>/dev/null || true)
    if [ "$published_pid" = "$$" ] && [ "$published_start_time" = "$worker_start_time" ] &&        [ "$published_boot_id" = "$worker_boot_id" ] &&        [ "$published_script_digest" = "$watchdog_script_digest" ] &&        [ "$published_script_path" = "$watchdog_script_path" ]; then
# WIRESTRIDE_CURRENT_LOCK_GENERATION_BEGIN
      if [ "$(stat -c '%d:%i' "$lock_dir" 2>/dev/null)" = "$worker_lock_identity" ]; then
# WIRESTRIDE_CURRENT_LOCK_GENERATION_END
      rm -f -- "$pid_file" "$start_time_file" "$boot_id_file"         "$script_digest_file" "$script_path_file"
# WIRESTRIDE_CURRENT_LOCK_GENERATION_BEGIN
      fi
      if [ ! -e "$pid_file" ] && [ ! -L "$pid_file" ] && \
         [ ! -e "$start_time_file" ] && [ ! -L "$start_time_file" ] && \
         [ ! -e "$boot_id_file" ] && [ ! -L "$boot_id_file" ] && \
         [ ! -e "$script_digest_file" ] && [ ! -L "$script_digest_file" ] && \
         [ ! -e "$script_path_file" ] && [ ! -L "$script_path_file" ]; then
        worker_lock_cleanup_allowed=1
      fi
# WIRESTRIDE_CURRENT_LOCK_GENERATION_END
    fi
# WIRESTRIDE_CURRENT_LOCK_GENERATION_BEGIN
    fi
    if [ "$worker_lock_cleanup_allowed" -eq 1 ]; then
# WIRESTRIDE_CURRENT_LOCK_GENERATION_END
    lock_owner_pid=$(cat "$lock_dir/pid" 2>/dev/null || true)
    lock_owner_start_time=$(cat "$lock_dir/start-time" 2>/dev/null || true)
    lock_owner_boot_id=$(cat "$lock_dir/boot-id" 2>/dev/null || true)
    lock_owner_script_digest=$(cat "$lock_dir/script-digest" 2>/dev/null || true)
    lock_owner_script_path=$(cat "$lock_dir/script-path" 2>/dev/null || true)
    if [ "$lock_owner_pid" = "$$" ] && [ "$lock_owner_start_time" = "$worker_start_time" ] &&        [ "$lock_owner_boot_id" = "$worker_boot_id" ] &&        [ "$lock_owner_script_digest" = "$watchdog_script_digest" ] &&        [ "$lock_owner_script_path" = "$watchdog_script_path" ] &&        protocol_file_has_exact_value "$protocol_file" "$watchdog_protocol_version"; then
# WIRESTRIDE_CURRENT_LOCK_GENERATION_BEGIN
      if [ "$(stat -c '%d:%i' "$lock_dir" 2>/dev/null)" = "$worker_lock_identity" ]; then
# WIRESTRIDE_CURRENT_LOCK_GENERATION_END
      rm -f -- "$lock_dir/pid" "$lock_dir/start-time" "$lock_dir/boot-id"         "$lock_dir/script-digest" "$lock_dir/script-path" "$protocol_file"
      rmdir "$lock_dir" 2>/dev/null || true
# WIRESTRIDE_CURRENT_LOCK_GENERATION_BEGIN
      fi
# WIRESTRIDE_CURRENT_LOCK_GENERATION_END
    fi
# WIRESTRIDE_CURRENT_LOCK_GENERATION_BEGIN
    fi
    fi
# WIRESTRIDE_CURRENT_LOCK_GENERATION_END
    trap - EXIT
    exit "$cleanup_status"
  }
  stop_run_loop() {
# WIRESTRIDE_CURRENT_SCAN_SLEEP_STOP_SIGNAL_GUARD_BEGIN
    trap '' INT TERM
# WIRESTRIDE_CURRENT_SCAN_SLEEP_STOP_SIGNAL_GUARD_END
    if [ "$scan_sleep_starting" -eq 1 ]; then
      scan_stop_requested=1
      return 0
    fi
    if [ -n "${scan_sleep_pid:-}" ]; then
      force_reap_scan_sleep
      exit 0
    fi
    exit 0
  }
  trap 'cleanup_run_loop "$?"' EXIT
  trap stop_run_loop INT TERM
# WIRESTRIDE_CURRENT_GLOBAL_IDENTITY_PUBLICATION_BEGIN
  publish_worker_identity_file "$boot_id_file" "$worker_boot_id" || exit 70
  publish_worker_identity_file \
    "$script_digest_file" "$watchdog_script_digest" || exit 70
  publish_worker_identity_file "$script_path_file" "$watchdog_script_path" || exit 70
  publish_worker_identity_file "$start_time_file" "$worker_start_time" || exit 70
  publish_worker_identity_file "$pid_file" "$$" || exit 70
# WIRESTRIDE_CURRENT_GLOBAL_IDENTITY_PUBLICATION_END
  mkdir -p "$jobs_dir" "$retired_dir"
  chmod 700 "$root" "$jobs_dir" "$retired_dir"
  while :; do
    worker_owns_published_generation || exit 70
    now=$(date +%s)
    cleanup_registry_temp_files || true
    cleanup_retired_markers || true
    for job_file in "$jobs_dir"/*.job; do
      [ -f "$job_file" ] || continue
      job_lock_dir="$job_file.lock"
      job_reclaim_dir="$job_lock_dir.reclaim"
      if ! try_acquire_job_lock &&          { ! remove_stale_job_lock || ! try_acquire_job_lock; }; then
        continue
      fi
      worker_owns_published_generation || exit 70
      process_job_file || true
      release_job_lock || exit 70
    done
    scan_sleep_starting=1
    sleep "$scan_interval" &
    scan_sleep_pid=$!
    if ! capture_scan_sleep_identity; then
      scan_sleep_starting=0
      wait "$scan_sleep_pid" 2>/dev/null || true
      scan_sleep_pid=
      if [ "$scan_stop_requested" -eq 1 ]; then
        exit 0
      fi
      exit 70
    fi
    scan_sleep_starting=0
    if [ "$scan_stop_requested" -eq 1 ]; then
      stop_run_loop
    fi
    if wait "$scan_sleep_pid" 2>/dev/null; then
      scan_sleep_pid=
      scan_sleep_start_time=
    else
      scan_sleep_pid=
      scan_sleep_start_time=
      exit 70
    fi
  done
}

read_process_start_time() {
  process_pid=$1
  [ -r "/proc/$process_pid/stat" ] || return 1
  process_stat=$(cat "/proc/$process_pid/stat" 2>/dev/null) || return 1
  process_stat_tail=${process_stat##*) }
  [ "$process_stat_tail" != "$process_stat" ] || return 1
  set -- $process_stat_tail
  [ "$#" -ge 20 ] || return 1
  shift 19
  case "$1" in
    ''|*[!0-9]*) return 1 ;;
  esac
  printf '%s\n' "$1"
}

read_monotonic_deciseconds() {
  [ -r /proc/uptime ] || return 1
  monotonic_uptime=
  IFS=' ' read -r monotonic_uptime _ </proc/uptime || return 1
  case "$monotonic_uptime" in
    *.*) ;;
    *) return 1 ;;
  esac
  monotonic_seconds=${monotonic_uptime%%.*}
  monotonic_fraction=${monotonic_uptime#*.}
  case "$monotonic_seconds" in
    ''|*[!0-9]*) return 1 ;;
  esac
  case "$monotonic_fraction" in
    ''|*[!0-9]*) return 1 ;;
  esac
  monotonic_decisecond=${monotonic_fraction%"${monotonic_fraction#?}"}
  printf '%s\n' $((monotonic_seconds * 10 + monotonic_decisecond))
}

start_budget_has_time_for() {
  required_start_budget_ticks=$1
  current_start_budget_tick=$(read_monotonic_deciseconds) || return 1
  [ $((start_budget_deadline - current_start_budget_tick)) -gt     "$required_start_budget_ticks" ]
}

observe_start_child_process() {
  observed_start_child_state=
  observed_start_child_parent_pid=
  observed_start_child_start_time=
  [ -r "/proc/$child_pid/stat" ] || return 1
  IFS= read -r observed_start_child_stat <"/proc/$child_pid/stat" || return 1
  observed_start_child_tail=${observed_start_child_stat##*) }
  [ "$observed_start_child_tail" != "$observed_start_child_stat" ] || return 1
  set -- $observed_start_child_tail
  [ "$#" -ge 20 ] || return 1
  observed_start_child_state=$1
  observed_start_child_parent_pid=$2
  shift 19
  observed_start_child_start_time=$1
  case "$observed_start_child_parent_pid:$observed_start_child_start_time" in
    :*|*:|*[!0-9:]*) return 1 ;;
  esac
  return 0
}

capture_start_child_identity() {
  child_parent_pid=
  child_start_time=
  child_boot_id=
  observe_start_child_process || return 1
# WIRESTRIDE_CURRENT_START_CHILD_ZOMBIE_CAPTURE_BEGIN
  # A zombie still exposes the direct child's stable procfs identity.
# WIRESTRIDE_CURRENT_START_CHILD_ZOMBIE_CAPTURE_END
  [ "$observed_start_child_parent_pid" = "$$" ] || return 1
  [ -r /proc/sys/kernel/random/boot_id ] || return 1
  IFS= read -r child_boot_id </proc/sys/kernel/random/boot_id || return 1
  case "$child_boot_id" in
    ''|*[!0-9a-f-]*) return 1 ;;
  esac
  child_parent_pid=$observed_start_child_parent_pid
  child_start_time=$observed_start_child_start_time
  return 0
}

revalidate_start_child_identity() {
  start_child_revalidation=unknown
  if [ "$child_identity_captured" -ne 1 ]; then
    if ! kill -0 "$child_pid" 2>/dev/null; then
      start_child_revalidation=finished
    fi
    return 1
  fi
  if ! observe_start_child_process; then
    if ! kill -0 "$child_pid" 2>/dev/null; then
      start_child_revalidation=finished
    fi
    return 1
  fi
  if [ "$observed_start_child_parent_pid" != "$child_parent_pid" ] ||      [ "$observed_start_child_parent_pid" != "$$" ] ||      [ "$observed_start_child_start_time" != "$child_start_time" ]; then
    start_child_revalidation=replaced
    return 1
  fi
  case "$observed_start_child_state" in
    Z|X|x)
      start_child_revalidation=finished
      return 1
      ;;
  esac
  is_exact_watchdog_process_for_path "$child_pid" "$watchdog_process_path" || return 1
  [ -r /proc/sys/kernel/random/boot_id ] || return 1
  IFS= read -r current_child_boot_id </proc/sys/kernel/random/boot_id || return 1
  [ "$current_child_boot_id" = "$child_boot_id" ] || {
    start_child_revalidation=replaced
    return 1
  }
  if ! observe_start_child_process; then
    if ! kill -0 "$child_pid" 2>/dev/null; then
      start_child_revalidation=finished
    fi
    return 1
  fi
  if [ "$observed_start_child_parent_pid" != "$child_parent_pid" ] ||      [ "$observed_start_child_parent_pid" != "$$" ] ||      [ "$observed_start_child_start_time" != "$child_start_time" ]; then
    start_child_revalidation=replaced
    return 1
  fi
  case "$observed_start_child_state" in
    Z|X|x)
      start_child_revalidation=finished
      return 1
      ;;
  esac
  start_child_revalidation=matched
  return 0
}

# WIRESTRIDE_CURRENT_START_CHILD_GATE_HELPERS_BEGIN
discard_start_child_gate() {
  gate_discard_status=0
  if [ -n "${start_child_gate_path:-}" ] &&
     { [ -e "$start_child_gate_path" ] || [ -L "$start_child_gate_path" ]; }; then
    start_child_gate_fd_path="/proc/$$/fd/8"
    if [ "${start_child_gate_writer_open:-0}" -eq 1 ] &&
       [ -n "${start_child_gate_identity:-}" ] &&
       [ "$(stat -Lc '%d:%i' -- "$start_child_gate_fd_path" 2>/dev/null)" = \
         "$start_child_gate_identity" ] &&
       upgrade_secure_identity_file "$start_child_gate_path" &&
       [ "$(stat -c '%d:%i' -- "$start_child_gate_path" 2>/dev/null)" = \
         "$start_child_gate_identity" ]; then
      rm -f -- "$start_child_gate_path" 2>/dev/null || gate_discard_status=1
    else
      gate_discard_status=1
    fi
  fi
  if [ "${start_child_gate_reader_open:-0}" -eq 1 ]; then
    command exec 7<&- || gate_discard_status=1
    start_child_gate_reader_open=0
  fi
  if [ "${start_child_gate_writer_open:-0}" -eq 1 ]; then
    command exec 8>&- || gate_discard_status=1
    start_child_gate_writer_open=0
  fi
  if [ -n "${start_child_gate_path:-}" ] &&
     { [ -e "$start_child_gate_path" ] || [ -L "$start_child_gate_path" ]; }; then
    gate_discard_status=1
  else
    start_child_gate_path=
  fi
  [ "$gate_discard_status" -eq 0 ]
}

prepare_start_child_gate() {
  start_child_gate_path="$start_lock_dir/watchdog.run-gate"
  start_child_gate_identity=
  start_child_gate_reader_open=0
  start_child_gate_writer_open=0
  starter_owns_start_lock_for_child_cleanup || return 1
  [ ! -e "$start_child_gate_path" ] && [ ! -L "$start_child_gate_path" ] || return 1
  set -C
  if ! command exec 8>"$start_child_gate_path"; then
    set +C
    return 1
  fi 2>/dev/null
  set +C
  start_child_gate_writer_open=1
  start_child_gate_fd_path="/proc/$$/fd/8"
  start_child_gate_identity=$(stat -Lc '%d:%i' -- "$start_child_gate_fd_path" 2>/dev/null) || {
    discard_start_child_gate || true
    return 1
  }
  if ! chmod 600 "$start_child_gate_fd_path" ||
     ! upgrade_secure_identity_file "$start_child_gate_path" ||
     [ "$(stat -c '%d:%i' -- "$start_child_gate_path" 2>/dev/null)" != \
       "$start_child_gate_identity" ] ||
     ! flock -x 8 ||
     ! command exec 7<"$start_child_gate_path"; then
    discard_start_child_gate || true
    return 1
  fi
  start_child_gate_reader_open=1
  if [ "$(stat -Lc '%d:%i' -- "/proc/$$/fd/7" 2>/dev/null)" != \
       "$start_child_gate_identity" ] ||
     ! rm -f -- "$start_child_gate_path" ||
     [ -e "$start_child_gate_path" ] || [ -L "$start_child_gate_path" ]; then
    discard_start_child_gate || true
    return 1
  fi
  start_child_gate_path=
  return 0
}

authorize_start_child_gate() {
  [ "${start_child_gate_writer_open:-0}" -eq 1 ] || return 1
  [ "$child_identity_captured" -eq 1 ] || return 1
  revalidate_start_child_identity || return 1
  start_child_gate_fd_path="/proc/$$/fd/8"
  [ "$(stat -Lc '%d:%i' -- "$start_child_gate_fd_path" 2>/dev/null)" = \
    "$start_child_gate_identity" ] || return 1
  printf '%s:%s:%s\n' "$child_pid" "$child_start_time" "$child_boot_id" >&8 || return 1
  command exec 8>&- || return 1
  start_child_gate_writer_open=0
}

await_start_child_gate() {
  expected_start_child_gate_identity=${WIRESTRIDE_WATCHDOG_START_GATE_IDENTITY:-}
  [ -n "$expected_start_child_gate_identity" ] || return 0
  inherited_start_child_gate_fd="/proc/$$/fd/7"
  inherited_start_child_gate_serialized=
  inherited_start_child_gate_expected=
  case "$expected_start_child_gate_identity" in
    ''|*[!0-9:]*|:*|*:|*:*:*) ;;
    *)
      if [ -f "$inherited_start_child_gate_fd" ] &&
         [ "$(stat -Lc '%d:%i' -- "$inherited_start_child_gate_fd" 2>/dev/null)" = \
           "$expected_start_child_gate_identity" ] &&
         [ "$(stat -Lc %u -- "$inherited_start_child_gate_fd" 2>/dev/null)" = "$(id -u)" ] &&
         [ "$(stat -Lc %a -- "$inherited_start_child_gate_fd" 2>/dev/null)" = 600 ] &&
         flock -s 7; then
        inherited_start_child_gate_start_time=$(read_process_start_time "$$" 2>/dev/null || true)
        inherited_start_child_gate_boot_id=$(read_boot_id 2>/dev/null || true)
        inherited_start_child_gate_serialized=$(
          cat <&7 2>/dev/null && printf x
        ) || inherited_start_child_gate_serialized=
        inherited_start_child_gate_expected=$(printf '%s:%s:%s\nx' \
          "$$" "$inherited_start_child_gate_start_time" \
          "$inherited_start_child_gate_boot_id")
      fi
      ;;
  esac
  command exec 7<&- || true
  [ -n "${inherited_start_child_gate_expected:-}" ] &&
    [ "$inherited_start_child_gate_serialized" = \
      "$inherited_start_child_gate_expected" ]
}
# WIRESTRIDE_CURRENT_START_CHILD_GATE_HELPERS_END

# WIRESTRIDE_CURRENT_FAILED_START_PUBLICATION_HELPERS_BEGIN
identity_file_has_exact_value() {
  exact_identity_path=$1
  exact_identity_value=$2
  upgrade_secure_identity_file "$exact_identity_path" || return 1
  exact_identity_serialized=$(
    cat "$exact_identity_path" 2>/dev/null && printf x
  ) || return 1
  exact_identity_expected=$(printf '%s\nx' "$exact_identity_value") || return 1
  [ "$exact_identity_serialized" = "$exact_identity_expected" ]
}

global_watchdog_identity_is_absent() {
  for absent_identity_path in \
    "$pid_file" "$start_time_file" "$boot_id_file" \
    "$script_digest_file" "$script_path_file"; do
    [ ! -e "$absent_identity_path" ] && [ ! -L "$absent_identity_path" ] ||
      return 1
  done
}

global_watchdog_publication_prefix_is_exact() {
  exact_global_prefix_length=$1
  case "$exact_global_prefix_length" in
    1|2|3|4) ;;
    *) return 1 ;;
  esac
  exact_global_prefix_identity=
  exact_global_prefix_index=1
  while [ "$exact_global_prefix_index" -le 4 ]; do
    case "$exact_global_prefix_index" in
      1)
        exact_global_prefix_path=$boot_id_file
        exact_global_prefix_value=$observed_prelaunch_boot_id
        ;;
      2)
        exact_global_prefix_path=$script_digest_file
        exact_global_prefix_value=$watchdog_script_digest
        ;;
      3)
        exact_global_prefix_path=$script_path_file
        exact_global_prefix_value=$watchdog_script_path
        ;;
      4)
        exact_global_prefix_path=$start_time_file
        exact_global_prefix_value=$observed_prelaunch_start_time
        ;;
    esac
    if [ "$exact_global_prefix_index" -le "$exact_global_prefix_length" ]; then
      identity_file_has_exact_value \
        "$exact_global_prefix_path" "$exact_global_prefix_value" || return 1
      exact_global_prefix_file_identity=$(
        stat -c '%d:%i' "$exact_global_prefix_path" 2>/dev/null
      ) || return 1
      exact_global_prefix_identity="${exact_global_prefix_identity}:$exact_global_prefix_file_identity"
    else
      [ ! -e "$exact_global_prefix_path" ] && \
        [ ! -L "$exact_global_prefix_path" ] || return 1
    fi
    exact_global_prefix_index=$((exact_global_prefix_index + 1))
  done
  [ ! -e "$pid_file" ] && [ ! -L "$pid_file" ]
}

global_watchdog_publication_prefix_is_unchanged() {
  global_watchdog_publication_prefix_is_exact \
    "$observed_global_publication_prefix_length" || return 1
  [ "$exact_global_prefix_identity" = "$observed_global_publication_prefix_identity" ]
}

watchdog_lock_publication_is_exact_at() {
  publication_path=$1
  publication_identity=$2
  publication_prefix_length=$3
  publication_pid=$4
  publication_start_time=$5
  publication_boot_id=$6
  publication_script_digest=$7
  publication_script_path=$8
  case "$publication_prefix_length" in
    0|1|2|3|4|5|6) ;;
    *) return 1 ;;
  esac
  upgrade_secure_directory "$publication_path" || return 1
  [ "$(stat -c '%d:%i' "$publication_path" 2>/dev/null)" = \
    "$publication_identity" ] || return 1
  publication_entry_count=0
  for publication_entry in \
    "$publication_path"/* "$publication_path"/.[!.]* "$publication_path"/..?*; do
    [ -e "$publication_entry" ] || [ -L "$publication_entry" ] || continue
    case "${publication_entry##*/}" in
      pid|start-time|boot-id|script-digest|script-path|protocol-version) ;;
      *) return 1 ;;
    esac
    publication_entry_count=$((publication_entry_count + 1))
  done
  [ "$publication_entry_count" -eq "$publication_prefix_length" ] || return 1
  if [ "$publication_prefix_length" -ge 1 ]; then
    identity_file_has_exact_value "$publication_path/pid" "$publication_pid" ||
      return 1
  else
    [ ! -e "$publication_path/pid" ] &&
      [ ! -L "$publication_path/pid" ] || return 1
  fi
  if [ "$publication_prefix_length" -ge 2 ]; then
    identity_file_has_exact_value \
      "$publication_path/start-time" "$publication_start_time" || return 1
  else
    [ ! -e "$publication_path/start-time" ] &&
      [ ! -L "$publication_path/start-time" ] || return 1
  fi
  if [ "$publication_prefix_length" -ge 3 ]; then
    identity_file_has_exact_value \
      "$publication_path/boot-id" "$publication_boot_id" || return 1
  else
    [ ! -e "$publication_path/boot-id" ] &&
      [ ! -L "$publication_path/boot-id" ] || return 1
  fi
  if [ "$publication_prefix_length" -ge 4 ]; then
    identity_file_has_exact_value \
      "$publication_path/script-digest" "$publication_script_digest" || return 1
  else
    [ ! -e "$publication_path/script-digest" ] &&
      [ ! -L "$publication_path/script-digest" ] || return 1
  fi
  if [ "$publication_prefix_length" -ge 5 ]; then
    identity_file_has_exact_value \
      "$publication_path/script-path" "$publication_script_path" || return 1
  else
    [ ! -e "$publication_path/script-path" ] &&
      [ ! -L "$publication_path/script-path" ] || return 1
  fi
  if [ "$publication_prefix_length" -eq 6 ]; then
    identity_file_has_exact_value \
      "$publication_path/protocol-version" "$watchdog_protocol_version" || return 1
  else
    [ ! -e "$publication_path/protocol-version" ] &&
      [ ! -L "$publication_path/protocol-version" ] || return 1
  fi
  [ "$(stat -c '%d:%i' "$publication_path" 2>/dev/null)" = \
    "$publication_identity" ]
}

starter_owns_start_lock_for_child_cleanup() {
  [ -n "${acquired_start_lock_identity:-}" ] || return 1
  upgrade_secure_directory "$start_lock_dir" || return 1
  [ "$(stat -c '%d:%i' "$start_lock_dir" 2>/dev/null)" = \
    "$acquired_start_lock_identity" ] || return 1
  identity_file_has_exact_value "$start_lock_dir/pid" "$$" || return 1
  identity_file_has_exact_value \
    "$start_lock_dir/start-time" "$starter_process_start_time" || return 1
  identity_file_has_exact_value \
    "$start_lock_dir/boot-id" "$starter_boot_id" || return 1
  current_starter_start_time=$(read_process_start_time "$$") || return 1
  [ "$current_starter_start_time" = "$starter_process_start_time" ] || return 1
  current_starter_boot_id=$(read_boot_id) || return 1
  [ "$current_starter_boot_id" = "$starter_boot_id" ] || return 1
  [ "$(stat -c '%d:%i' "$start_lock_dir" 2>/dev/null)" = \
    "$acquired_start_lock_identity" ]
}

cleanup_finished_start_child_candidate() {
  failed_start_candidate_path="$root/watchdog.lock.candidate.$child_boot_id.$child_pid.$child_start_time"
  if [ ! -e "$failed_start_candidate_path" ] && \
     [ ! -L "$failed_start_candidate_path" ]; then
    return 0
  fi
  failed_start_candidate_identity=$(
    stat -c '%d:%i' "$failed_start_candidate_path" 2>/dev/null
  ) || return 1
  failed_start_candidate_prefix_length=
  for publication_prefix_length in 0 1 2 3 4 5 6; do
    if watchdog_lock_publication_is_exact_at \
      "$failed_start_candidate_path" "$failed_start_candidate_identity" \
      "$publication_prefix_length" "$child_pid" "$child_start_time" \
      "$child_boot_id" "$watchdog_script_digest" "$watchdog_script_path"; then
      failed_start_candidate_prefix_length=$publication_prefix_length
      break
    fi
  done
  [ -n "$failed_start_candidate_prefix_length" ] || return 1
  failed_start_candidate_cleanup_path="$root/failed-start-cleanup.$starter_boot_id.$$.$starter_process_start_time.$child_boot_id.$child_pid.$child_start_time.candidate"
  [ ! -e "$failed_start_candidate_cleanup_path" ] && \
    [ ! -L "$failed_start_candidate_cleanup_path" ] || return 1
  starter_owns_start_lock_for_child_cleanup || return 1
  watchdog_lock_publication_is_exact_at \
    "$failed_start_candidate_path" "$failed_start_candidate_identity" \
    "$failed_start_candidate_prefix_length" "$child_pid" "$child_start_time" \
    "$child_boot_id" "$watchdog_script_digest" "$watchdog_script_path" || return 1
  mv -n -T -- "$failed_start_candidate_path" \
    "$failed_start_candidate_cleanup_path" 2>/dev/null || return 1
  [ ! -e "$failed_start_candidate_path" ] && \
    [ ! -L "$failed_start_candidate_path" ] || return 1
  failed_start_candidate_moved_identity=$(
    stat -c '%d:%i' "$failed_start_candidate_cleanup_path" 2>/dev/null
  ) || return 1
  if [ "$failed_start_candidate_moved_identity" != \
       "$failed_start_candidate_identity" ] ||
     ! watchdog_lock_publication_is_exact_at \
       "$failed_start_candidate_cleanup_path" \
       "$failed_start_candidate_identity" \
       "$failed_start_candidate_prefix_length" "$child_pid" "$child_start_time" \
       "$child_boot_id" "$watchdog_script_digest" "$watchdog_script_path"; then
    return 1
  fi
  rm -f -- \
    "$failed_start_candidate_cleanup_path/pid" \
    "$failed_start_candidate_cleanup_path/start-time" \
    "$failed_start_candidate_cleanup_path/boot-id" \
    "$failed_start_candidate_cleanup_path/script-digest" \
    "$failed_start_candidate_cleanup_path/script-path" \
    "$failed_start_candidate_cleanup_path/protocol-version" || return 1
  rmdir "$failed_start_candidate_cleanup_path" 2>/dev/null || return 1
  [ ! -e "$failed_start_candidate_cleanup_path" ] && \
    [ ! -L "$failed_start_candidate_cleanup_path" ]
}

cleanup_finished_start_child_publication() {
  [ "$child_identity_captured" -eq 1 ] || return 1
  [ "$start_child_revalidation" = finished ] || return 1
  starter_owns_start_lock_for_child_cleanup || return 1
  cleanup_finished_start_child_candidate || return 1
  global_watchdog_identity_is_absent || return 1
  if [ ! -e "$lock_dir" ] && [ ! -L "$lock_dir" ]; then
    return 0
  fi
  failed_start_publication_lock_identity=$(
    stat -c '%d:%i' "$lock_dir" 2>/dev/null
  ) || return 1
  failed_start_publication_prefix_length=
  for publication_prefix_length in 0 1 2 3 4 5 6; do
    if watchdog_lock_publication_is_exact_at \
      "$lock_dir" "$failed_start_publication_lock_identity" \
      "$publication_prefix_length" "$child_pid" "$child_start_time" \
      "$child_boot_id" "$watchdog_script_digest" "$watchdog_script_path"; then
      failed_start_publication_prefix_length=$publication_prefix_length
      break
    fi
  done
  [ -n "$failed_start_publication_prefix_length" ] || return 1
  failed_start_publication_cleanup_path="$root/failed-start-cleanup.$starter_boot_id.$$.$starter_process_start_time.$child_boot_id.$child_pid.$child_start_time"
  [ ! -e "$failed_start_publication_cleanup_path" ] &&
    [ ! -L "$failed_start_publication_cleanup_path" ] || return 1
  starter_owns_start_lock_for_child_cleanup || return 1
  global_watchdog_identity_is_absent || return 1
  watchdog_lock_publication_is_exact_at \
    "$lock_dir" "$failed_start_publication_lock_identity" \
    "$failed_start_publication_prefix_length" "$child_pid" "$child_start_time" \
    "$child_boot_id" "$watchdog_script_digest" "$watchdog_script_path" || return 1
  mv -n -T -- "$lock_dir" "$failed_start_publication_cleanup_path" \
    2>/dev/null || return 1
  [ ! -e "$lock_dir" ] && [ ! -L "$lock_dir" ] || return 1
  failed_start_publication_moved_identity=$(
    stat -c '%d:%i' "$failed_start_publication_cleanup_path" 2>/dev/null
  ) || return 1
  if [ "$failed_start_publication_moved_identity" != \
       "$failed_start_publication_lock_identity" ] ||
     ! watchdog_lock_publication_is_exact_at \
       "$failed_start_publication_cleanup_path" \
       "$failed_start_publication_lock_identity" \
       "$failed_start_publication_prefix_length" "$child_pid" "$child_start_time" \
       "$child_boot_id" "$watchdog_script_digest" "$watchdog_script_path"; then
    return 1
  fi
  rm -f -- \
    "$failed_start_publication_cleanup_path/pid" \
    "$failed_start_publication_cleanup_path/start-time" \
    "$failed_start_publication_cleanup_path/boot-id" \
    "$failed_start_publication_cleanup_path/script-digest" \
    "$failed_start_publication_cleanup_path/script-path" \
    "$failed_start_publication_cleanup_path/protocol-version" || return 1
  rmdir "$failed_start_publication_cleanup_path" 2>/dev/null || return 1
  [ ! -e "$failed_start_publication_cleanup_path" ] &&
    [ ! -L "$failed_start_publication_cleanup_path" ]
}
# WIRESTRIDE_CURRENT_FAILED_START_PUBLICATION_HELPERS_END

reap_finished_start_child() {
  [ "$start_child_revalidation" = finished ] || return 1
# WIRESTRIDE_CURRENT_FAILED_START_PUBLICATION_REAP_BEGIN
  if [ "$child_identity_captured" -eq 1 ]; then
    cleanup_finished_start_child_publication || true
  fi
# WIRESTRIDE_CURRENT_FAILED_START_PUBLICATION_REAP_END
  # Revalidation reports finished only after the direct child disappeared or
  # became a zombie, so this wait cannot block on a running process.
  wait "$child_pid" 2>/dev/null || true
  start_child_cleanup_result=reaped
  return 0
}

poll_start_child_exit() {
  start_child_exit_wait_limit=$1
  start_child_exit_wait_attempt=0
  while [ "$start_child_exit_wait_attempt" -le "$start_child_exit_wait_limit" ]; do
    start_child_revalidation=unknown
    if ! revalidate_start_child_identity; then
      if reap_finished_start_child; then
        return 0
      fi
      start_child_cleanup_result=$start_child_revalidation
      return 1
    fi
    [ "$start_child_exit_wait_attempt" -lt "$start_child_exit_wait_limit" ] || break
    sleep 0.1
    start_child_exit_wait_attempt=$((start_child_exit_wait_attempt + 1))
  done
  start_child_cleanup_result=matched
  return 1
}

cleanup_failed_start_child() {
  start_child_cleanup_result=unknown
  start_child_revalidation=unknown
  if ! revalidate_start_child_identity; then
    reap_finished_start_child && return 0
    start_child_cleanup_result=$start_child_revalidation
    return 1
  fi
  if ! kill "$child_pid" 2>/dev/null; then
    start_child_revalidation=unknown
    revalidate_start_child_identity || reap_finished_start_child || true
    start_child_cleanup_result=$start_child_revalidation
    return 1
  fi
  if poll_start_child_exit "$start_child_term_wait_limit"; then
    return 0
  fi
  [ "$start_child_cleanup_result" = matched ] || return 1

  # Bind escalation to the same PID, parent, start token, boot, and argv again.
  start_child_revalidation=unknown
  if ! revalidate_start_child_identity; then
    reap_finished_start_child && return 0
    start_child_cleanup_result=$start_child_revalidation
    return 1
  fi
  if ! kill -KILL "$child_pid" 2>/dev/null; then
    start_child_revalidation=unknown
    revalidate_start_child_identity || reap_finished_start_child || true
    start_child_cleanup_result=$start_child_revalidation
    return 1
  fi
  poll_start_child_exit "$start_child_kill_wait_limit"
}

# WIRESTRIDE_CURRENT_START_SIGNAL_HELPERS_BEGIN
defer_start_signal() {
  start_signal_pending=1
}

cleanup_interrupted_start_child() {
  if [ "${start_signal_cleanup_active:-0}" -eq 1 ]; then
    return
  fi
  start_signal_cleanup_active=1
  trap '' INT TERM
  cleanup_failed_start_child || true
  exit 75
}
# WIRESTRIDE_CURRENT_START_SIGNAL_HELPERS_END

process_is_zombie() {
  zombie_pid=$1
  [ -r "/proc/$zombie_pid/stat" ] || return 1
  zombie_stat=$(cat "/proc/$zombie_pid/stat" 2>/dev/null) || return 1
  zombie_stat_tail=${zombie_stat##*) }
  [ "$zombie_stat_tail" != "$zombie_stat" ] || return 1
  set -- $zombie_stat_tail
  [ "${1:-}" = Z ]
}

read_script_digest() {
  digest_script_path=$1
  [ -f "$digest_script_path" ] && [ ! -L "$digest_script_path" ] || return 1
  digest_value=$(sha256sum -- "$digest_script_path" 2>/dev/null | awk 'NR == 1 { print $1 }')
  case "$digest_value" in
    ''|*[!0-9a-f]*) return 1 ;;
  esac
  [ "${#digest_value}" -eq 64 ] || return 1
  printf '%s\n' "$digest_value"
}

# WIRESTRIDE_CURRENT_COMPATIBILITY_PUBLICATION_BEGIN
defer_compatibility_publish_signal() {
  compatibility_publish_signal_pending=1
}

exit_interrupted_compatibility_publish() {
  trap '' INT TERM
  exit 75
}

protect_compatibility_candidate_from_signals() {
  trap exit_interrupted_compatibility_publish INT TERM
  if [ "${compatibility_publish_signal_pending:-0}" -eq 1 ]; then
    exit_interrupted_compatibility_publish
  fi
}

restore_start_signal_trap() {
  if [ "${compatibility_publish_signal_pending:-0}" -eq 1 ]; then
    exit_interrupted_compatibility_publish
  fi
  trap 'exit 75' INT TERM
}

close_compatibility_candidate_fd() {
  if [ -n "${compatibility_candidate_fd_path:-}" ]; then
    command exec 9>&-
    compatibility_candidate_fd_path=
  fi
}

finish_compatibility_candidate_cleanup() {
  close_compatibility_candidate_fd
  if [ -n "${compatibility_candidate:-}" ] || \
     [ -n "${compatibility_candidate_stage:-}" ]; then
    trap '' INT TERM
  else
    restore_start_signal_trap
  fi
}

compatibility_candidate_is_unchanged() {
  compatibility_checked_path=${compatibility_candidate:-}
  compatibility_checked_identity=${compatibility_candidate_identity:-}
  [ "$compatibility_checked_path" = \
    "$start_lock_dir/watchdog.sh.tmp-compat.$$" ] || return 1
  [ -n "$compatibility_checked_identity" ] || return 1
  [ -f "$compatibility_checked_path" ] && [ ! -L "$compatibility_checked_path" ] || return 1
  compatibility_checked_current_identity=$(stat -c '%d:%i' -- \
    "$compatibility_checked_path" 2>/dev/null) || return 1
  [ "$compatibility_checked_current_identity" = "$compatibility_checked_identity" ]
}

compatibility_candidate_stage_is_unchanged() {
  compatibility_checked_stage=${compatibility_candidate_stage:-}
  compatibility_checked_identity=${compatibility_candidate_identity:-}
  [ "$compatibility_checked_stage" = \
    "$start_lock_dir/watchdog.sh.tmp-compat-stage.$$.${compatibility_source_digest:-}" ] || return 1
  [ -n "$compatibility_checked_identity" ] || return 1
  [ -f "$compatibility_checked_stage" ] && [ ! -L "$compatibility_checked_stage" ] || return 1
  compatibility_checked_current_identity=$(stat -c '%d:%i' -- \
    "$compatibility_checked_stage" 2>/dev/null) || return 1
  [ "$compatibility_checked_current_identity" = "$compatibility_checked_identity" ]
}

discard_compatibility_candidate_stage() {
  compatibility_cleanup_stage=${compatibility_candidate_stage:-}
  [ -n "$compatibility_cleanup_stage" ] || return 0
  if [ ! -e "$compatibility_cleanup_stage" ] && [ ! -L "$compatibility_cleanup_stage" ]; then
    compatibility_candidate_stage=
    if [ -z "${compatibility_candidate:-}" ]; then
      compatibility_candidate_identity=
    fi
    return 0
  fi
  compatibility_candidate_stage_is_unchanged || return 1
  rm -f -- "$compatibility_cleanup_stage" 2>/dev/null || return 1
  [ ! -e "$compatibility_cleanup_stage" ] && [ ! -L "$compatibility_cleanup_stage" ] || return 1
  compatibility_candidate_stage=
  if [ -z "${compatibility_candidate:-}" ]; then
    compatibility_candidate_identity=
  fi
}

discard_compatibility_candidate() {
  compatibility_cleanup_path=${compatibility_candidate:-}
  [ -n "$compatibility_cleanup_path" ] || return 0
  if [ ! -e "$compatibility_cleanup_path" ] && [ ! -L "$compatibility_cleanup_path" ]; then
    compatibility_candidate=
    if [ -z "${compatibility_candidate_stage:-}" ]; then
      compatibility_candidate_identity=
    fi
    return 0
  fi
  compatibility_candidate_is_unchanged || return 1
  rm -f -- "$compatibility_cleanup_path" 2>/dev/null || return 1
  [ ! -e "$compatibility_cleanup_path" ] && [ ! -L "$compatibility_cleanup_path" ] || return 1
  compatibility_candidate=
  if [ -z "${compatibility_candidate_stage:-}" ]; then
    compatibility_candidate_identity=
  fi
}

publish_compatibility_script() {
  [ -f "$watchdog_script_path" ] && [ ! -L "$watchdog_script_path" ] || return 1
  [ "$(stat -c %u -- "$watchdog_script_path" 2>/dev/null)" = "$(id -u)" ] || return 1
  [ "$(stat -c %a -- "$watchdog_script_path" 2>/dev/null)" = 700 ] || return 1
  compatibility_source_digest=$(read_script_digest "$watchdog_script_path") || return 1
  [ "$compatibility_source_digest" = "$watchdog_script_digest" ] || return 1
  if [ "$watchdog_script_path" = "$watchdog_process_path" ]; then
    return 0
  fi
  compatibility_candidate="$start_lock_dir/watchdog.sh.tmp-compat.$$"
  compatibility_candidate_stage="$start_lock_dir/watchdog.sh.tmp-compat-stage.$$.${compatibility_source_digest}"
  compatibility_candidate_identity=
  compatibility_candidate_fd_path=
  compatibility_publish_signal_pending=0
  trap defer_compatibility_publish_signal INT TERM
  if [ -e "$compatibility_candidate" ] || [ -L "$compatibility_candidate" ]; then
    compatibility_candidate=
    compatibility_candidate_stage=
    restore_start_signal_trap
    return 1
  fi
  set -C
  if ! command exec 9>"$compatibility_candidate_stage"; then
    set +C
    finish_compatibility_candidate_cleanup
    return 1
  fi 2>/dev/null
  set +C
  compatibility_candidate_fd_path="/proc/$$/fd/9"
  compatibility_candidate_identity=$(stat -Lc '%d:%i' -- \
    "$compatibility_candidate_fd_path" 2>/dev/null) || {
    finish_compatibility_candidate_cleanup
    return 1
  }
  if ! cp -- "$watchdog_script_path" "$compatibility_candidate_fd_path" 2>/dev/null ||
     ! compatibility_candidate_stage_is_unchanged ||
     ! chmod 700 "$compatibility_candidate_fd_path" ||
     ! compatibility_candidate_stage_is_unchanged ||
     [ "$(stat -Lc %u -- "$compatibility_candidate_fd_path" 2>/dev/null)" != "$(id -u)" ] ||
     [ "$(stat -Lc %a -- "$compatibility_candidate_fd_path" 2>/dev/null)" != 700 ] ||
     [ "$(sha256sum <"$compatibility_candidate_fd_path" 2>/dev/null | \
       awk 'NR == 1 { print $1 }')" != \
       "$watchdog_script_digest" ] ||
     ! compatibility_candidate_stage_is_unchanged ||
     ! mv -n -T -- "$compatibility_candidate_stage" "$compatibility_candidate" \
       2>/dev/null ||
     [ -e "$compatibility_candidate_stage" ] || [ -L "$compatibility_candidate_stage" ] ||
     ! compatibility_candidate_is_unchanged; then
    discard_compatibility_candidate || true
    discard_compatibility_candidate_stage || true
    finish_compatibility_candidate_cleanup
    return 1
  fi
  compatibility_candidate_stage=
  protect_compatibility_candidate_from_signals
  if ! compatibility_candidate_is_unchanged; then
    finish_compatibility_candidate_cleanup
    return 1
  fi
  if ! mv -f -T -- "$compatibility_candidate" "$watchdog_process_path" 2>/dev/null; then
    discard_compatibility_candidate || true
    finish_compatibility_candidate_cleanup
    return 1
  fi
  compatibility_process_identity=$(stat -c '%d:%i' -- \
    "$watchdog_process_path" 2>/dev/null) || {
    discard_compatibility_candidate || true
    finish_compatibility_candidate_cleanup
    return 1
  }
  if [ "$compatibility_process_identity" != "$compatibility_candidate_identity" ]; then
    discard_compatibility_candidate || true
    finish_compatibility_candidate_cleanup
    return 1
  fi
  compatibility_candidate=
  compatibility_candidate_stage=
  compatibility_candidate_identity=
  close_compatibility_candidate_fd
  restore_start_signal_trap
  [ -f "$watchdog_process_path" ] && [ ! -L "$watchdog_process_path" ] || return 1
  [ "$(stat -c %u -- "$watchdog_process_path" 2>/dev/null)" = "$(id -u)" ] || return 1
  [ "$(stat -c %a -- "$watchdog_process_path" 2>/dev/null)" = 700 ] || return 1
  compatibility_process_digest=$(read_script_digest "$watchdog_process_path") || return 1
  [ "$compatibility_process_digest" = "$watchdog_script_digest" ]
}
# WIRESTRIDE_CURRENT_COMPATIBILITY_PUBLICATION_END

is_exact_watchdog_process_for_path() {
  process_pid=$1
  expected_script_path=$2
  kill -0 "$process_pid" 2>/dev/null || return 1
  [ -r "/proc/$process_pid/cmdline" ] || return 1
# WIRESTRIDE_EXACT_ARGV_CURRENT_BEGIN
  watchdog_cmdline_path="/proc/$process_pid/cmdline"
  watchdog_nul_count=$(tr -cd '\000' 2>/dev/null <"$watchdog_cmdline_path" | wc -c | tr -d '[:space:]') || return 1
  [ "$watchdog_nul_count" = 5 ] || return 1
  watchdog_argv=$(tr '\000' '\n' 2>/dev/null <"$watchdog_cmdline_path") || return 1
  [ -n "$watchdog_argv" ] || return 1
  [ "$(printf '%s\n' "$watchdog_argv" | sed -n '1p')" = sh ] || return 1
  [ "$(printf '%s\n' "$watchdog_argv" | sed -n '2p')" = "$expected_script_path" ] || return 1
  [ "$(printf '%s\n' "$watchdog_argv" | sed -n '3p')" = run ] || return 1
  [ "$(printf '%s\n' "$watchdog_argv" | sed -n '4p')" = "$root" ] || return 1
  watchdog_scan_interval=$(printf '%s\n' "$watchdog_argv" | sed -n '5p')
  case "$watchdog_scan_interval" in
    ''|*[!0-9.]*|.*|*.|*.*.*) return 1 ;;
  esac
  printf '%s\000%s\000%s\000%s\000%s\000' \
    sh "$expected_script_path" run "$root" "$watchdog_scan_interval" | \
    cmp -s - "$watchdog_cmdline_path" 2>/dev/null || return 1
# WIRESTRIDE_EXACT_ARGV_CURRENT_END
  return 0
}

is_watchdog_process_for_root() {
  candidate_process_pid=$1
  kill -0 "$candidate_process_pid" 2>/dev/null || return 1
  [ -r "/proc/$candidate_process_pid/cmdline" ] || return 1
  candidate_watchdog_argv=$(
    tr '\000' '\n' <"/proc/$candidate_process_pid/cmdline" 2>/dev/null
  ) || return 1
  candidate_script_path=$(printf '%s\n' "$candidate_watchdog_argv" | sed -n '2p')
  case "$candidate_script_path" in
    "$root/watchdog.sh"|"$root"/watchdog-*.sh|"$root"/watchdog.sh.*) ;;
    *) return 1 ;;
  esac
  is_exact_watchdog_process_for_path "$candidate_process_pid" "$candidate_script_path"
}

is_live_watchdog() {
# WIRESTRIDE_CURRENT_LOCK_GENERATION_BEGIN
  [ -d "$lock_dir" ] && [ ! -L "$lock_dir" ] || return 1
  live_watchdog_lock_identity=$(stat -c '%d:%i' "$lock_dir" 2>/dev/null) || return 1
# WIRESTRIDE_CURRENT_LOCK_GENERATION_END
  [ -f "$pid_file" ] || return 1
  old_pid=$(cat "$pid_file" 2>/dev/null || true)
  case "$old_pid" in
    ''|*[!0-9]*|0*) return 1 ;;
  esac
  lock_owner_pid=$(cat "$lock_dir/pid" 2>/dev/null || true)
  [ "$lock_owner_pid" = "$old_pid" ] || return 1
  old_start_time=$(cat "$start_time_file" 2>/dev/null || true)
  lock_start_time=$(cat "$lock_dir/start-time" 2>/dev/null || true)
  old_boot_id=
  lock_boot_id=
  global_boot_id_present=0
  lock_boot_id_present=0
  if [ -e "$boot_id_file" ] || [ -L "$boot_id_file" ]; then
    [ -f "$boot_id_file" ] && [ ! -L "$boot_id_file" ] || return 1
    old_boot_id=$(cat "$boot_id_file" 2>/dev/null || true)
    global_boot_id_present=1
  fi
  if [ -e "$lock_dir/boot-id" ] || [ -L "$lock_dir/boot-id" ]; then
    [ -f "$lock_dir/boot-id" ] && [ ! -L "$lock_dir/boot-id" ] || return 1
    lock_boot_id=$(cat "$lock_dir/boot-id" 2>/dev/null || true)
    lock_boot_id_present=1
  fi
  protocol_file_has_exact_value "$protocol_file" "$watchdog_protocol_version" || return 1
  for worker_script_file in "$script_digest_file" "$script_path_file"     "$lock_dir/script-digest" "$lock_dir/script-path"; do
    [ -f "$worker_script_file" ] && [ ! -L "$worker_script_file" ] || return 1
  done
  old_script_digest=$(cat "$script_digest_file" 2>/dev/null || true)
  lock_script_digest=$(cat "$lock_dir/script-digest" 2>/dev/null || true)
  old_script_path=$(cat "$script_path_file" 2>/dev/null || true)
  lock_script_path=$(cat "$lock_dir/script-path" 2>/dev/null || true)
  case "$old_script_digest" in
    ''|*[!0-9a-f]*) return 1 ;;
  esac
  [ "${#old_script_digest}" -eq 64 ] || return 1
  [ "$lock_script_digest" = "$old_script_digest" ] || return 1
  [ "$lock_script_path" = "$old_script_path" ] || return 1
  case "$old_script_path" in
    "$root/watchdog.sh"|"$root"/watchdog-*.sh|"$root"/watchdog.sh.*) ;;
    *) return 1 ;;
  esac
  case "$old_script_path" in
    "$root"/watchdog-*.sh)
      [ "$old_script_path" = "$root/watchdog-$old_script_digest.sh" ] || return 1
      ;;
  esac
  [ -f "$old_script_path" ] && [ ! -L "$old_script_path" ] || return 1
  [ "$(stat -c %u -- "$old_script_path" 2>/dev/null)" = "$(id -u)" ] || return 1
  [ "$(stat -c %a -- "$old_script_path" 2>/dev/null)" = 700 ] || return 1
  actual_script_digest=$(read_script_digest "$old_script_path") || return 1
  [ "$actual_script_digest" = "$old_script_digest" ] || return 1
  [ "$old_script_path" = "$watchdog_script_path" ] || return 1
  [ "$old_script_digest" = "$watchdog_script_digest" ] || return 1
  case "$old_start_time" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "$lock_start_time" = "$old_start_time" ] || return 1
  [ "$global_boot_id_present" -eq 1 ] && [ "$lock_boot_id_present" -eq 1 ] || return 1
  case "$old_boot_id" in
    ''|*[!0-9a-f-]*) return 1 ;;
  esac
  [ "$lock_boot_id" = "$old_boot_id" ] || return 1
  case "$lock_boot_id" in
    ''|*[!0-9a-f-]*) return 1 ;;
  esac
  actual_boot_id=$(read_boot_id) || return 1
  [ "$actual_boot_id" = "$old_boot_id" ] || return 1
  actual_start_time=$(read_process_start_time "$old_pid") || return 1
  [ "$actual_start_time" = "$old_start_time" ] || return 1
  if ! is_exact_watchdog_process_for_path "$old_pid" "$watchdog_process_path"; then
    is_exact_watchdog_process_for_path "$old_pid" "$old_script_path" || return 1
  fi
  confirmed_start_time=$(read_process_start_time "$old_pid") || return 1
  [ "$confirmed_start_time" = "$old_start_time" ] || return 1
  confirmed_boot_id=$(read_boot_id) || return 1
  [ "$confirmed_boot_id" = "$old_boot_id" ] || return 1
# WIRESTRIDE_CURRENT_LOCK_GENERATION_BEGIN
  [ "$(stat -c '%d:%i' "$lock_dir" 2>/dev/null)" = "$live_watchdog_lock_identity" ] || return 1
# WIRESTRIDE_CURRENT_LOCK_GENERATION_END
  return 0
}

capture_live_watchdog_snapshot() {
  is_live_watchdog || return 1
  stable_watchdog_pid=$old_pid
  stable_watchdog_start_time=$old_start_time
  stable_watchdog_boot_id=$old_boot_id
  stable_watchdog_script_digest=$old_script_digest
  stable_watchdog_script_path=$old_script_path
# WIRESTRIDE_CURRENT_LOCK_GENERATION_BEGIN
  stable_watchdog_lock_identity=$live_watchdog_lock_identity
# WIRESTRIDE_CURRENT_LOCK_GENERATION_END
}

revalidate_live_watchdog_snapshot() {
  stable_revalidation_budget_reserve=$1
  start_budget_has_time_for $((stable_revalidation_budget_reserve + 1)) || return 1
  sleep 0.1 || return 1
  is_live_watchdog || return 1
  [ "$old_pid" = "$stable_watchdog_pid" ] || return 1
  [ "$old_start_time" = "$stable_watchdog_start_time" ] || return 1
  [ "$old_boot_id" = "$stable_watchdog_boot_id" ] || return 1
  [ "$old_script_digest" = "$stable_watchdog_script_digest" ] || return 1
  [ "$old_script_path" = "$stable_watchdog_script_path" ] || return 1
# WIRESTRIDE_CURRENT_LOCK_GENERATION_BEGIN
  [ "$live_watchdog_lock_identity" = "$stable_watchdog_lock_identity" ] || return 1
# WIRESTRIDE_CURRENT_LOCK_GENERATION_END
  start_budget_has_time_for "$stable_revalidation_budget_reserve"
}

stable_live_watchdog() {
  capture_live_watchdog_snapshot || return 1
  revalidate_live_watchdog_snapshot "$1"
}

started_worker_is_stably_ready() {
  [ "$child_identity_captured" -eq 1 ] || return 1
  stable_live_watchdog "$start_child_cleanup_reserve" || return 1
  [ "$old_pid" = "$child_pid" ] || return 1
  [ "$old_start_time" = "$child_start_time" ] || return 1
  [ "$old_boot_id" = "$child_boot_id" ] || return 1
  revalidate_start_child_identity || return 1
  is_live_watchdog || return 1
  [ "$old_pid" = "$stable_watchdog_pid" ] || return 1
  [ "$old_start_time" = "$stable_watchdog_start_time" ] || return 1
  [ "$old_boot_id" = "$stable_watchdog_boot_id" ] || return 1
  [ "$old_script_digest" = "$stable_watchdog_script_digest" ] || return 1
  [ "$old_script_path" = "$stable_watchdog_script_path" ] || return 1
  [ "$live_watchdog_lock_identity" = "$stable_watchdog_lock_identity" ] || return 1
  start_budget_has_time_for "$start_child_cleanup_reserve" || return 1
  final_start_candidate_gate || return 1
  revalidate_live_watchdog_snapshot "$start_child_cleanup_reserve" || return 1
  [ "$old_pid" = "$child_pid" ] || return 1
  [ "$old_start_time" = "$child_start_time" ] || return 1
  [ "$old_boot_id" = "$child_boot_id" ] || return 1
  revalidate_start_child_identity || return 1
  start_budget_has_time_for "$start_child_cleanup_reserve"
}

# WIRESTRIDE_KNOWN_PREDECESSOR_UPGRADE_BEGIN
is_known_predecessor_script_digest() {
  case "$1" in
    __WIRESTRIDE_WATCHDOG_KNOWN_PREDECESSOR_DIGESTS__) return 0 ;;
    *) return 1 ;;
  esac
}

upgrade_secure_directory() {
  upgrade_secure_directory_path=$1
  [ -d "$upgrade_secure_directory_path" ] && [ ! -L "$upgrade_secure_directory_path" ] ||
    return 1
  [ "$(stat -c %u -- "$upgrade_secure_directory_path" 2>/dev/null)" = "$(id -u)" ] ||
    return 1
  [ "$(stat -c %a -- "$upgrade_secure_directory_path" 2>/dev/null)" = 700 ]
}

upgrade_secure_identity_file() {
  upgrade_secure_file_path=$1
  [ -f "$upgrade_secure_file_path" ] && [ ! -L "$upgrade_secure_file_path" ] ||
    return 1
  [ "$(stat -c %u -- "$upgrade_secure_file_path" 2>/dev/null)" = "$(id -u)" ] ||
    return 1
  [ "$(stat -c %a -- "$upgrade_secure_file_path" 2>/dev/null)" = 600 ]
}

upgrade_secure_script_file() {
  upgrade_secure_script_path=$1
  [ -f "$upgrade_secure_script_path" ] && [ ! -L "$upgrade_secure_script_path" ] ||
    return 1
  [ "$(stat -c %u -- "$upgrade_secure_script_path" 2>/dev/null)" = "$(id -u)" ] ||
    return 1
  [ "$(stat -c %a -- "$upgrade_secure_script_path" 2>/dev/null)" = 700 ]
}

upgrade_file_identity() {
  stat -c '%d:%i' -- "$1" 2>/dev/null
}

upgrade_watchdog_argv_matches() {
  upgrade_argv_pid=$1
  is_exact_watchdog_process_for_path "$upgrade_argv_pid" "$watchdog_process_path" ||
    return 1
  upgrade_argv=$watchdog_argv
  upgrade_scan_interval=$(printf '%s\n' "$upgrade_argv" | sed -n '5p')
  case "$upgrade_scan_interval" in
    ''|*[!0-9.]*|.*|*.|*.*.*) return 1 ;;
  esac
  return 0
}

upgrade_identity_file_matches_snapshot() {
  upgrade_match_path=$1
  upgrade_match_value=$2
  upgrade_match_identity=$3
  upgrade_secure_identity_file "$upgrade_match_path" || return 1
  protocol_file_has_exact_value "$upgrade_match_path" "$upgrade_match_value" || return 1
  [ "$(upgrade_file_identity "$upgrade_match_path")" = "$upgrade_match_identity" ]
}

upgrade_script_file_matches_snapshot() {
  upgrade_match_path=$1
  upgrade_match_digest=$2
  upgrade_match_identity=$3
  upgrade_secure_script_file "$upgrade_match_path" || return 1
  [ "$(read_script_digest "$upgrade_match_path" 2>/dev/null)" = \
    "$upgrade_match_digest" ] || return 1
  [ "$(upgrade_file_identity "$upgrade_match_path")" = "$upgrade_match_identity" ]
}

identified_known_predecessor_generation_is_unchanged() {
  upgrade_secure_directory "$lock_dir" || return 1
  [ "$(upgrade_file_identity "$lock_dir")" = "$upgrade_lock_identity" ] || return 1
  upgrade_identity_file_matches_snapshot \
    "$pid_file" "$upgrade_pid" "$upgrade_pid_file_identity" || return 1
  upgrade_identity_file_matches_snapshot \
    "$start_time_file" "$upgrade_start_time" "$upgrade_start_time_file_identity" || return 1
  upgrade_identity_file_matches_snapshot \
    "$boot_id_file" "$upgrade_boot_id" "$upgrade_boot_id_file_identity" || return 1
  upgrade_identity_file_matches_snapshot \
    "$script_digest_file" "$upgrade_script_digest" \
    "$upgrade_script_digest_file_identity" || return 1
  upgrade_identity_file_matches_snapshot \
    "$script_path_file" "$upgrade_script_path" "$upgrade_script_path_file_identity" ||
    return 1
  upgrade_identity_file_matches_snapshot \
    "$lock_dir/pid" "$upgrade_pid" "$upgrade_lock_pid_file_identity" || return 1
  upgrade_identity_file_matches_snapshot \
    "$lock_dir/start-time" "$upgrade_start_time" \
    "$upgrade_lock_start_time_file_identity" || return 1
  upgrade_identity_file_matches_snapshot \
    "$lock_dir/boot-id" "$upgrade_boot_id" "$upgrade_lock_boot_id_file_identity" || return 1
  upgrade_identity_file_matches_snapshot \
    "$lock_dir/script-digest" "$upgrade_script_digest" \
    "$upgrade_lock_script_digest_file_identity" || return 1
  upgrade_identity_file_matches_snapshot \
    "$lock_dir/script-path" "$upgrade_script_path" \
    "$upgrade_lock_script_path_file_identity" || return 1
  upgrade_identity_file_matches_snapshot \
    "$protocol_file" 4 "$upgrade_protocol_file_identity" || return 1
  upgrade_script_file_matches_snapshot \
    "$upgrade_script_path" "$upgrade_script_digest" "$upgrade_script_identity" || return 1
  upgrade_script_file_matches_snapshot \
    "$watchdog_process_path" "$upgrade_script_digest" \
    "$upgrade_process_script_identity" || return 1
  [ "$(upgrade_file_identity "$lock_dir")" = "$upgrade_lock_identity" ]
}

identify_known_predecessor_watchdog() {
  upgrade_secure_directory "$lock_dir" || return 1
  upgrade_lock_identity=$(upgrade_file_identity "$lock_dir") || return 1
  for upgrade_identity_path in \
    "$pid_file" "$start_time_file" "$boot_id_file" "$script_digest_file" \
    "$script_path_file" "$lock_dir/pid" "$lock_dir/start-time" \
    "$lock_dir/boot-id" "$lock_dir/script-digest" "$lock_dir/script-path" \
    "$protocol_file"; do
    upgrade_secure_identity_file "$upgrade_identity_path" || return 1
  done

  upgrade_pid=$(cat "$pid_file" 2>/dev/null) || return 1
  upgrade_start_time=$(cat "$start_time_file" 2>/dev/null) || return 1
  upgrade_boot_id=$(cat "$boot_id_file" 2>/dev/null) || return 1
  upgrade_script_digest=$(cat "$script_digest_file" 2>/dev/null) || return 1
  upgrade_script_path=$(cat "$script_path_file" 2>/dev/null) || return 1
  case "$upgrade_pid" in
    ''|*[!0-9]*|0*) return 1 ;;
  esac
  case "$upgrade_start_time" in
    ''|*[!0-9]*) return 1 ;;
  esac
  case "$upgrade_boot_id" in
    ''|*[!0-9a-f-]*) return 1 ;;
  esac
  case "$upgrade_script_digest" in
    ''|*[!0-9a-f]*) return 1 ;;
  esac
  [ "${#upgrade_script_digest}" -eq 64 ] || return 1
  is_known_predecessor_script_digest "$upgrade_script_digest" || return 1
  [ "$upgrade_script_path" = "$root/watchdog-$upgrade_script_digest.sh" ] || return 1

  protocol_file_has_exact_value "$pid_file" "$upgrade_pid" || return 1
  protocol_file_has_exact_value "$lock_dir/pid" "$upgrade_pid" || return 1
  protocol_file_has_exact_value "$start_time_file" "$upgrade_start_time" || return 1
  protocol_file_has_exact_value "$lock_dir/start-time" "$upgrade_start_time" || return 1
  protocol_file_has_exact_value "$boot_id_file" "$upgrade_boot_id" || return 1
  protocol_file_has_exact_value "$lock_dir/boot-id" "$upgrade_boot_id" || return 1
  protocol_file_has_exact_value "$script_digest_file" "$upgrade_script_digest" || return 1
  protocol_file_has_exact_value "$lock_dir/script-digest" "$upgrade_script_digest" || return 1
  protocol_file_has_exact_value "$script_path_file" "$upgrade_script_path" || return 1
  protocol_file_has_exact_value "$lock_dir/script-path" "$upgrade_script_path" || return 1
  protocol_file_has_exact_value "$protocol_file" 4 || return 1

  upgrade_secure_script_file "$upgrade_script_path" || return 1
  upgrade_script_identity=$(upgrade_file_identity "$upgrade_script_path") || return 1
  [ "$(read_script_digest "$upgrade_script_path" 2>/dev/null)" = \
    "$upgrade_script_digest" ] || return 1
  upgrade_secure_script_file "$watchdog_process_path" || return 1
  upgrade_process_script_identity=$(upgrade_file_identity "$watchdog_process_path") ||
    return 1
  [ "$(read_script_digest "$watchdog_process_path" 2>/dev/null)" = \
    "$upgrade_script_digest" ] || return 1
  upgrade_pid_file_identity=$(upgrade_file_identity "$pid_file") || return 1
  upgrade_start_time_file_identity=$(upgrade_file_identity "$start_time_file") || return 1
  upgrade_boot_id_file_identity=$(upgrade_file_identity "$boot_id_file") || return 1
  upgrade_script_digest_file_identity=$(upgrade_file_identity "$script_digest_file") || return 1
  upgrade_script_path_file_identity=$(upgrade_file_identity "$script_path_file") || return 1
  upgrade_lock_pid_file_identity=$(upgrade_file_identity "$lock_dir/pid") || return 1
  upgrade_lock_start_time_file_identity=$(upgrade_file_identity "$lock_dir/start-time") || return 1
  upgrade_lock_boot_id_file_identity=$(upgrade_file_identity "$lock_dir/boot-id") || return 1
  upgrade_lock_script_digest_file_identity=$(
    upgrade_file_identity "$lock_dir/script-digest"
  ) || return 1
  upgrade_lock_script_path_file_identity=$(upgrade_file_identity "$lock_dir/script-path") ||
    return 1
  upgrade_protocol_file_identity=$(upgrade_file_identity "$protocol_file") || return 1

  [ "$(read_boot_id 2>/dev/null)" = "$upgrade_boot_id" ] || return 1
  [ "$(read_process_start_time "$upgrade_pid" 2>/dev/null)" = "$upgrade_start_time" ] ||
    return 1
  process_is_zombie "$upgrade_pid" && return 1
  upgrade_watchdog_argv_matches "$upgrade_pid" || return 1
  [ "$(read_process_start_time "$upgrade_pid" 2>/dev/null)" = "$upgrade_start_time" ] ||
    return 1
  process_is_zombie "$upgrade_pid" && return 1
  identified_known_predecessor_generation_is_unchanged || return 1
  return 0
}

capture_identified_known_predecessor_snapshot() {
  stable_upgrade_lock_identity=$upgrade_lock_identity
  stable_upgrade_pid=$upgrade_pid
  stable_upgrade_start_time=$upgrade_start_time
  stable_upgrade_boot_id=$upgrade_boot_id
  stable_upgrade_script_digest=$upgrade_script_digest
  stable_upgrade_script_path=$upgrade_script_path
  stable_upgrade_script_identity=$upgrade_script_identity
  stable_upgrade_process_script_identity=$upgrade_process_script_identity
  stable_upgrade_pid_file_identity=$upgrade_pid_file_identity
  stable_upgrade_start_time_file_identity=$upgrade_start_time_file_identity
  stable_upgrade_boot_id_file_identity=$upgrade_boot_id_file_identity
  stable_upgrade_script_digest_file_identity=$upgrade_script_digest_file_identity
  stable_upgrade_script_path_file_identity=$upgrade_script_path_file_identity
  stable_upgrade_lock_pid_file_identity=$upgrade_lock_pid_file_identity
  stable_upgrade_lock_start_time_file_identity=$upgrade_lock_start_time_file_identity
  stable_upgrade_lock_boot_id_file_identity=$upgrade_lock_boot_id_file_identity
  stable_upgrade_lock_script_digest_file_identity=$upgrade_lock_script_digest_file_identity
  stable_upgrade_lock_script_path_file_identity=$upgrade_lock_script_path_file_identity
  stable_upgrade_protocol_file_identity=$upgrade_protocol_file_identity
  stable_upgrade_argv=$upgrade_argv
  stable_upgrade_scan_interval=$upgrade_scan_interval
}

revalidate_identified_known_predecessor_snapshot() {
  start_budget_has_time_for 1 || return 1
  sleep 0.1 || return 1
  identify_known_predecessor_watchdog || return 1
  [ "$upgrade_lock_identity" = "$stable_upgrade_lock_identity" ] || return 1
  [ "$upgrade_pid" = "$stable_upgrade_pid" ] || return 1
  [ "$upgrade_start_time" = "$stable_upgrade_start_time" ] || return 1
  [ "$upgrade_boot_id" = "$stable_upgrade_boot_id" ] || return 1
  [ "$upgrade_script_digest" = "$stable_upgrade_script_digest" ] || return 1
  [ "$upgrade_script_path" = "$stable_upgrade_script_path" ] || return 1
  [ "$upgrade_script_identity" = "$stable_upgrade_script_identity" ] || return 1
  [ "$upgrade_process_script_identity" = \
    "$stable_upgrade_process_script_identity" ] || return 1
  [ "$upgrade_pid_file_identity" = "$stable_upgrade_pid_file_identity" ] || return 1
  [ "$upgrade_start_time_file_identity" = \
    "$stable_upgrade_start_time_file_identity" ] || return 1
  [ "$upgrade_boot_id_file_identity" = \
    "$stable_upgrade_boot_id_file_identity" ] || return 1
  [ "$upgrade_script_digest_file_identity" = \
    "$stable_upgrade_script_digest_file_identity" ] || return 1
  [ "$upgrade_script_path_file_identity" = \
    "$stable_upgrade_script_path_file_identity" ] || return 1
  [ "$upgrade_lock_pid_file_identity" = \
    "$stable_upgrade_lock_pid_file_identity" ] || return 1
  [ "$upgrade_lock_start_time_file_identity" = \
    "$stable_upgrade_lock_start_time_file_identity" ] || return 1
  [ "$upgrade_lock_boot_id_file_identity" = \
    "$stable_upgrade_lock_boot_id_file_identity" ] || return 1
  [ "$upgrade_lock_script_digest_file_identity" = \
    "$stable_upgrade_lock_script_digest_file_identity" ] || return 1
  [ "$upgrade_lock_script_path_file_identity" = \
    "$stable_upgrade_lock_script_path_file_identity" ] || return 1
  [ "$upgrade_protocol_file_identity" = "$stable_upgrade_protocol_file_identity" ] ||
    return 1
  [ "$upgrade_argv" = "$stable_upgrade_argv" ] || return 1
  [ "$upgrade_scan_interval" = "$stable_upgrade_scan_interval" ] || return 1
  start_budget_has_time_for 0
}
# WIRESTRIDE_KNOWN_PREDECESSOR_UPGRADE_END

has_coherent_live_watchdog_generation() {
  [ -d "$lock_dir" ] && [ ! -L "$lock_dir" ] || return 1
  for coherent_identity_file in "$pid_file" "$start_time_file" "$boot_id_file"     "$lock_dir/pid" "$lock_dir/start-time" "$lock_dir/boot-id"; do
    [ -f "$coherent_identity_file" ] && [ ! -L "$coherent_identity_file" ] || return 1
  done
  coherent_pid=$(cat "$pid_file" 2>/dev/null || true)
  coherent_lock_pid=$(cat "$lock_dir/pid" 2>/dev/null || true)
  case "$coherent_pid" in
    ''|*[!0-9]*|0*) return 1 ;;
  esac
  [ "$coherent_lock_pid" = "$coherent_pid" ] || return 1
  coherent_start_time=$(cat "$start_time_file" 2>/dev/null || true)
  coherent_lock_start_time=$(cat "$lock_dir/start-time" 2>/dev/null || true)
  case "$coherent_start_time" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "$coherent_lock_start_time" = "$coherent_start_time" ] || return 1
  coherent_boot_id=$(cat "$boot_id_file" 2>/dev/null || true)
  coherent_lock_boot_id=$(cat "$lock_dir/boot-id" 2>/dev/null || true)
  case "$coherent_boot_id" in
    ''|*[!0-9a-f-]*) return 1 ;;
  esac
  [ "$coherent_lock_boot_id" = "$coherent_boot_id" ] || return 1
  process_is_zombie "$coherent_pid" && return 1
  if coherent_actual_boot_id=$(read_boot_id 2>/dev/null); then
    [ "$coherent_actual_boot_id" = "$coherent_boot_id" ] || return 1
  elif kill -0 "$coherent_pid" 2>/dev/null; then
    return 0
  else
    return 1
  fi
  if coherent_actual_start_time=$(read_process_start_time "$coherent_pid" 2>/dev/null); then
    [ "$coherent_actual_start_time" = "$coherent_start_time" ] || return 1
  elif kill -0 "$coherent_pid" 2>/dev/null; then
    return 0
  else
    return 1
  fi
  return 0
}

# WIRESTRIDE_CURRENT_PROCESS_LIVENESS_PROBE_BEGIN
probe_process_liveness_once() {
  process_liveness_probe_pid=$1
  process_liveness_once_state=unknown
  process_liveness_diagnostic=
  if process_liveness_diagnostic=$(
    LC_ALL=C kill -0 "$process_liveness_probe_pid" 2>&1
  ); then
    process_liveness_once_state=live
    return 0
  fi
  case "$process_liveness_diagnostic" in
    *'
'*) return 0 ;;
    *': kill: No such process'|*": can't kill pid $process_liveness_probe_pid: No such process"|*": kill: ($process_liveness_probe_pid) - No such process")
      process_liveness_once_state=absent
      ;;
  esac
}

probe_process_liveness() {
  process_liveness_probe_pid=$1
  process_liveness_state=unknown
  probe_process_liveness_once "$process_liveness_probe_pid"
  process_liveness_first_state=$process_liveness_once_state
  probe_process_liveness_once "$process_liveness_probe_pid"
  process_liveness_second_state=$process_liveness_once_state
  if [ "$process_liveness_first_state" = live ] &&
     [ "$process_liveness_second_state" = live ]; then
    process_liveness_state=live
  elif [ "$process_liveness_first_state" = absent ] &&
       [ "$process_liveness_second_state" = absent ]; then
    process_liveness_state=absent
  fi
}
# WIRESTRIDE_CURRENT_PROCESS_LIVENESS_PROBE_END

# WIRESTRIDE_CURRENT_UNTRUSTED_PID_OBJECT_BEGIN
observe_untrusted_watchdog_pid_object() {
  untrusted_pid_object_path=$1
  untrusted_pid_object_present=0
  untrusted_pid_object_value=
  untrusted_pid_object_identity=
  if [ ! -e "$untrusted_pid_object_path" ] && [ ! -L "$untrusted_pid_object_path" ]; then
    return 0
  fi
  [ -f "$untrusted_pid_object_path" ] && [ ! -L "$untrusted_pid_object_path" ] ||
    return 1
  untrusted_pid_object_identity=$(
    stat -c '%d:%i:%f:%s' -- "$untrusted_pid_object_path" 2>/dev/null
  ) || return 1
  untrusted_pid_object_value=$(cat "$untrusted_pid_object_path" 2>/dev/null) ||
    return 1
  case "$untrusted_pid_object_value" in
    ''|*[!0-9]*|0*) return 1 ;;
  esac
  protocol_file_has_exact_value \
    "$untrusted_pid_object_path" "$untrusted_pid_object_value" || return 1
  [ "$(stat -c '%d:%i:%f:%s' -- "$untrusted_pid_object_path" 2>/dev/null)" = \
    "$untrusted_pid_object_identity" ] || return 1
  untrusted_pid_object_present=1
}

untrusted_pid_is_safely_replaceable() {
  replaceable_pid=$1
  process_is_zombie "$replaceable_pid" && return 0
  probe_process_liveness "$replaceable_pid"
  [ "$process_liveness_state" = absent ] && return 0
  [ "$process_liveness_state" = live ] || return 1
  replaceable_start_time=$(
    read_process_start_time "$replaceable_pid" 2>/dev/null
  ) || return 1
  replaceable_cmdline_digest=$(
    sha256sum -- "/proc/$replaceable_pid/cmdline" 2>/dev/null |
      awk 'NR == 1 { print $1 }'
  ) || return 1
  case "$replaceable_cmdline_digest" in
    ''|*[!0-9a-f]*) return 1 ;;
  esac
  [ "${#replaceable_cmdline_digest}" -eq 64 ] || return 1
  is_watchdog_process_for_root "$replaceable_pid" && return 1
  replaceable_rechecked_cmdline_digest=$(
    sha256sum -- "/proc/$replaceable_pid/cmdline" 2>/dev/null |
      awk 'NR == 1 { print $1 }'
  ) || return 1
  [ "$replaceable_rechecked_cmdline_digest" = "$replaceable_cmdline_digest" ] ||
    return 1
  replaceable_rechecked_start_time=$(
    read_process_start_time "$replaceable_pid" 2>/dev/null
  ) || return 1
  [ "$replaceable_rechecked_start_time" = "$replaceable_start_time" ] || return 1
  process_is_zombie "$replaceable_pid" && return 0
  probe_process_liveness "$replaceable_pid"
  [ "$process_liveness_state" != unknown ]
}

has_untrusted_live_watchdog_process() {
  observed_global_non_pid_publication_state=unknown
  has_coherent_live_watchdog_generation && return 0
  observed_global_pid_object_state=absent
  observed_global_pid_object_value=
  observed_global_pid_object_identity=
  observe_untrusted_watchdog_pid_object "$pid_file" || return 0
  if [ "$untrusted_pid_object_present" -eq 1 ]; then
    observed_global_pid_object_state=present
    observed_global_pid_object_value=$untrusted_pid_object_value
    observed_global_pid_object_identity=$untrusted_pid_object_identity
    untrusted_pid_is_safely_replaceable "$untrusted_pid_object_value" || return 0
  fi
  observe_untrusted_watchdog_pid_object "$lock_dir/pid" || return 0
  if [ "$untrusted_pid_object_present" -eq 1 ]; then
    untrusted_pid_is_safely_replaceable "$untrusted_pid_object_value" || return 0
  fi
  if [ "$untrusted_pid_object_present" -eq 0 ]; then
    global_watchdog_non_pid_publication_is_absent || return 0
    observed_global_non_pid_publication_state=absent
  else
    observed_global_non_pid_publication_state=not-required
  fi
  return 1
}

global_watchdog_non_pid_publication_is_absent() {
  for global_non_pid_publication_path in \
    "$start_time_file" "$boot_id_file" \
    "$script_digest_file" "$script_path_file"
  do
    [ ! -e "$global_non_pid_publication_path" ] &&
      [ ! -L "$global_non_pid_publication_path" ] || return 1
  done
}

global_watchdog_pid_observation_is_unchanged() {
  expected_global_pid_object_state=$observed_global_pid_object_state
  expected_global_pid_object_value=$observed_global_pid_object_value
  expected_global_pid_object_identity=$observed_global_pid_object_identity
  observe_untrusted_watchdog_pid_object "$pid_file" || return 1
  case "$expected_global_pid_object_state" in
    absent)
      [ "$untrusted_pid_object_present" -eq 0 ]
      ;;
    present)
      [ "$untrusted_pid_object_present" -eq 1 ] &&
        [ "$untrusted_pid_object_value" = "$expected_global_pid_object_value" ] &&
        [ "$untrusted_pid_object_identity" = "$expected_global_pid_object_identity" ] &&
        untrusted_pid_is_safely_replaceable "$untrusted_pid_object_value"
      ;;
    *) return 1 ;;
  esac
}

global_watchdog_non_pid_publication_observation_is_unchanged() {
  case "$observed_global_non_pid_publication_state" in
    absent) global_watchdog_non_pid_publication_is_absent ;;
    not-required) return 0 ;;
    *) return 1 ;;
  esac
}
# WIRESTRIDE_CURRENT_UNTRUSTED_PID_OBJECT_END

# WIRESTRIDE_CURRENT_PRELAUNCH_HELPERS_BEGIN
read_prelaunch_guard_generation_at() {
  prelaunch_guard_read_path=$1
  [ -d "$prelaunch_guard_read_path" ] && \
    [ ! -L "$prelaunch_guard_read_path" ] || return 1
  prelaunch_guard_read_identity=$(
    stat -c '%d:%i' "$prelaunch_guard_read_path" 2>/dev/null
  ) || return 1
  for prelaunch_guard_identity_file in \
    "$prelaunch_guard_read_path/prelaunch-guard" \
    "$prelaunch_guard_read_path/pid" \
    "$prelaunch_guard_read_path/start-time" \
    "$prelaunch_guard_read_path/boot-id"
  do
    [ -f "$prelaunch_guard_identity_file" ] && \
      [ ! -L "$prelaunch_guard_identity_file" ] || return 1
  done
  protocol_file_has_exact_value \
    "$prelaunch_guard_read_path/prelaunch-guard" \
    wirestride-prelaunch-guard-v1 || return 1
  prelaunch_guard_read_pid=$(cat "$prelaunch_guard_read_path/pid" 2>/dev/null) ||
    return 1
  prelaunch_guard_read_start_time=$(
    cat "$prelaunch_guard_read_path/start-time" 2>/dev/null
  ) || return 1
  prelaunch_guard_read_boot_id=$(
    cat "$prelaunch_guard_read_path/boot-id" 2>/dev/null
  ) || return 1
  case "$prelaunch_guard_read_pid:$prelaunch_guard_read_start_time" in
    *[!0-9:]*|:*|*:|0*:*) return 1 ;;
  esac
  case "$prelaunch_guard_read_boot_id" in
    ''|*[!0-9a-f-]*) return 1 ;;
  esac
}

prelaunch_guard_generation_is_unchanged_at() {
  unchanged_prelaunch_guard_path=$1
  expected_prelaunch_guard_identity=$observed_prelaunch_guard_identity
  expected_prelaunch_guard_pid=$observed_prelaunch_guard_pid
  expected_prelaunch_guard_start_time=$observed_prelaunch_guard_start_time
  expected_prelaunch_guard_boot_id=$observed_prelaunch_guard_boot_id
  read_prelaunch_guard_generation_at "$unchanged_prelaunch_guard_path" || return 1
  [ "$prelaunch_guard_read_identity" = "$expected_prelaunch_guard_identity" ] &&
    [ "$prelaunch_guard_read_pid" = "$expected_prelaunch_guard_pid" ] &&
    [ "$prelaunch_guard_read_start_time" = \
      "$expected_prelaunch_guard_start_time" ] &&
    [ "$prelaunch_guard_read_boot_id" = "$expected_prelaunch_guard_boot_id" ]
}

observe_abandoned_prelaunch_guard_generation() {
  read_prelaunch_guard_generation_at "$lock_dir" || return 1
  observed_prelaunch_guard_identity=$prelaunch_guard_read_identity
  observed_prelaunch_guard_pid=$prelaunch_guard_read_pid
  observed_prelaunch_guard_start_time=$prelaunch_guard_read_start_time
  observed_prelaunch_guard_boot_id=$prelaunch_guard_read_boot_id
  current_prelaunch_guard_boot_id=$(read_boot_id) || return 1
  if [ "$current_prelaunch_guard_boot_id" = "$observed_prelaunch_guard_boot_id" ]; then
    if process_is_zombie "$observed_prelaunch_guard_pid"; then
      :
    elif current_prelaunch_guard_start_time=$(
      read_process_start_time "$observed_prelaunch_guard_pid" 2>/dev/null
    ); then
      [ "$current_prelaunch_guard_start_time" != \
        "$observed_prelaunch_guard_start_time" ] || return 1
    elif kill -0 "$observed_prelaunch_guard_pid" 2>/dev/null; then
      return 1
    fi
  fi
  prelaunch_guard_generation_is_unchanged_at "$lock_dir"
}

lock_only_watchdog_owner_is_dead() {
  lock_only_current_boot_id=$(read_boot_id) || return 1
  [ "$lock_only_current_boot_id" = "$observed_prelaunch_boot_id" ] || return 0
  if lock_only_current_start_time=$(
    read_process_start_time "$observed_prelaunch_pid" 2>/dev/null
  ); then
    [ "$lock_only_current_start_time" = "$observed_prelaunch_start_time" ] ||
      return 0
    process_is_zombie "$observed_prelaunch_pid"
    return
  fi
  probe_process_liveness "$observed_prelaunch_pid"
  [ "$process_liveness_state" = absent ]
}

lock_only_stale_watchdog_generation_is_unchanged_at() {
  unchanged_lock_only_path=$1
  case "$observed_global_publication_kind" in
    absent) global_watchdog_identity_is_absent || return 1 ;;
    prefix) global_watchdog_publication_prefix_is_unchanged || return 1 ;;
    *) return 1 ;;
  esac
  watchdog_lock_publication_is_exact_at \
    "$unchanged_lock_only_path" "$observed_prelaunch_lock_identity" 6 \
    "$observed_prelaunch_pid" "$observed_prelaunch_start_time" \
    "$observed_prelaunch_boot_id" "$watchdog_script_digest" \
    "$watchdog_script_path" || return 1
  lock_only_watchdog_owner_is_dead || return 1
  case "$observed_global_publication_kind" in
    absent) global_watchdog_identity_is_absent || return 1 ;;
    prefix) global_watchdog_publication_prefix_is_unchanged || return 1 ;;
    *) return 1 ;;
  esac
  watchdog_lock_publication_is_exact_at \
    "$unchanged_lock_only_path" "$observed_prelaunch_lock_identity" 6 \
    "$observed_prelaunch_pid" "$observed_prelaunch_start_time" \
    "$observed_prelaunch_boot_id" "$watchdog_script_digest" \
    "$watchdog_script_path"
}

observe_dead_lock_only_watchdog_generation() {
  upgrade_secure_directory "$lock_dir" || return 1
  observed_prelaunch_lock_identity=$(stat -c '%d:%i' "$lock_dir" 2>/dev/null) ||
    return 1
  observed_prelaunch_pid=$(cat "$lock_dir/pid" 2>/dev/null || true)
  observed_prelaunch_start_time=$(cat "$lock_dir/start-time" 2>/dev/null || true)
  observed_prelaunch_boot_id=$(cat "$lock_dir/boot-id" 2>/dev/null || true)
  case "$observed_prelaunch_pid:$observed_prelaunch_start_time" in
    *[!0-9:]*|:*|*:|0*:*) return 1 ;;
  esac
  case "$observed_prelaunch_boot_id" in
    ''|*[!0-9a-f-]*) return 1 ;;
  esac
  watchdog_lock_publication_is_exact_at \
    "$lock_dir" "$observed_prelaunch_lock_identity" 6 \
    "$observed_prelaunch_pid" "$observed_prelaunch_start_time" \
    "$observed_prelaunch_boot_id" "$watchdog_script_digest" \
    "$watchdog_script_path" || return 1
  observed_global_publication_kind=
  if global_watchdog_identity_is_absent; then
    observed_global_publication_kind=absent
  else
    observed_global_publication_prefix_length=
    observed_global_publication_prefix_identity=
    for global_publication_prefix_length in 1 2 3 4; do
      if global_watchdog_publication_prefix_is_exact \
        "$global_publication_prefix_length"; then
        observed_global_publication_prefix_length=$global_publication_prefix_length
        observed_global_publication_prefix_identity=$exact_global_prefix_identity
        observed_global_publication_kind=prefix
        break
      fi
    done
  fi
  [ -n "$observed_global_publication_kind" ] || return 1
  lock_only_watchdog_owner_is_dead || return 1
  observed_stale_watchdog_generation_kind=lock-only
  lock_only_stale_watchdog_generation_is_unchanged_at "$lock_dir"
}

observe_dead_stale_watchdog_generation() {
  observed_stale_watchdog_generation_kind=
  [ -d "$lock_dir" ] && [ ! -L "$lock_dir" ] || return 1
  observed_prelaunch_lock_identity=$(stat -c '%d:%i' "$lock_dir" 2>/dev/null) ||
    return 1
  for stale_identity_file in \
    "$pid_file" "$start_time_file" "$boot_id_file" \
    "$lock_dir/pid" "$lock_dir/start-time" "$lock_dir/boot-id"; do
    [ -f "$stale_identity_file" ] && [ ! -L "$stale_identity_file" ] || {
      observe_dead_lock_only_watchdog_generation
      return
    }
  done
  observed_prelaunch_pid=$(cat "$pid_file" 2>/dev/null || true)
  observed_prelaunch_lock_pid=$(cat "$lock_dir/pid" 2>/dev/null || true)
  observed_prelaunch_start_time=$(cat "$start_time_file" 2>/dev/null || true)
  observed_prelaunch_lock_start_time=$(cat "$lock_dir/start-time" 2>/dev/null || true)
  observed_prelaunch_boot_id=$(cat "$boot_id_file" 2>/dev/null || true)
  observed_prelaunch_lock_boot_id=$(cat "$lock_dir/boot-id" 2>/dev/null || true)
  case "$observed_prelaunch_pid:$observed_prelaunch_start_time" in
    *[!0-9:]*|:*|*:|0*:* ) return 1 ;;
  esac
  case "$observed_prelaunch_boot_id" in
    ''|*[!0-9a-f-]*) return 1 ;;
  esac
  [ "$observed_prelaunch_lock_pid" = "$observed_prelaunch_pid" ] || return 1
  [ "$observed_prelaunch_lock_start_time" = "$observed_prelaunch_start_time" ] ||
    return 1
  [ "$observed_prelaunch_lock_boot_id" = "$observed_prelaunch_boot_id" ] || return 1
  current_prelaunch_boot_id=$(read_boot_id) || return 1
  if [ "$current_prelaunch_boot_id" = "$observed_prelaunch_boot_id" ]; then
    if process_is_zombie "$observed_prelaunch_pid"; then
      :
    elif current_prelaunch_start_time=$(
      read_process_start_time "$observed_prelaunch_pid" 2>/dev/null
    ); then
      [ "$current_prelaunch_start_time" != "$observed_prelaunch_start_time" ] ||
        return 1
    elif kill -0 "$observed_prelaunch_pid" 2>/dev/null; then
      return 1
    fi
  fi
  observed_stale_watchdog_generation_kind=mirrored
  stale_watchdog_generation_is_unchanged_at "$lock_dir"
}

stale_watchdog_generation_is_unchanged_at() {
  unchanged_prelaunch_lock_path=$1
  if [ "${observed_stale_watchdog_generation_kind:-}" = lock-only ]; then
    lock_only_stale_watchdog_generation_is_unchanged_at \
      "$unchanged_prelaunch_lock_path"
    return
  fi
  [ -d "$unchanged_prelaunch_lock_path" ] && \
    [ ! -L "$unchanged_prelaunch_lock_path" ] || return 1
  unchanged_prelaunch_lock_identity=$(
    stat -c '%d:%i' "$unchanged_prelaunch_lock_path" 2>/dev/null
  ) || return 1
  [ "$unchanged_prelaunch_lock_identity" = "$observed_prelaunch_lock_identity" ] ||
    return 1
  [ "$(cat "$unchanged_prelaunch_lock_path/pid" 2>/dev/null || true)" = \
    "$observed_prelaunch_pid" ] || return 1
  [ "$(cat "$unchanged_prelaunch_lock_path/start-time" 2>/dev/null || true)" = \
    "$observed_prelaunch_start_time" ] || return 1
  [ "$(cat "$unchanged_prelaunch_lock_path/boot-id" 2>/dev/null || true)" = \
    "$observed_prelaunch_boot_id" ]
}

owned_prelaunch_guard_is_unchanged_at() {
  owned_prelaunch_guard_path=$1
  owned_prelaunch_guard_identity=$2
  [ -n "$owned_prelaunch_guard_identity" ] || return 1
  read_prelaunch_guard_generation_at "$owned_prelaunch_guard_path" || return 1
  [ "$prelaunch_guard_read_identity" = "$owned_prelaunch_guard_identity" ] &&
    [ "$prelaunch_guard_read_pid" = "$$" ] &&
    [ "$prelaunch_guard_read_start_time" = "$starter_process_start_time" ] &&
    [ "$prelaunch_guard_read_boot_id" = "$starter_boot_id" ]
}

discard_prelaunch_guard_candidate() {
  candidate_path=${prelaunch_guard_candidate_path:-}
  [ -n "$candidate_path" ] || return 0
  if [ -d "$candidate_path" ] && [ ! -L "$candidate_path" ]; then
    candidate_identity=$(stat -c '%d:%i' "$candidate_path" 2>/dev/null) || return 1
    if [ -n "${prelaunch_guard_candidate_identity:-}" ] &&
       [ "$candidate_identity" != "$prelaunch_guard_candidate_identity" ]; then
      return 1
    fi
    if [ -e "$candidate_path/prelaunch-guard" ] ||
       [ -L "$candidate_path/prelaunch-guard" ]; then
      protocol_file_has_exact_value \
        "$candidate_path/prelaunch-guard" wirestride-prelaunch-guard-v1 || return 1
    fi
    for candidate_identity_name in pid start-time boot-id; do
      candidate_identity_path="$candidate_path/$candidate_identity_name"
      if [ -e "$candidate_identity_path" ] || [ -L "$candidate_identity_path" ]; then
        [ -f "$candidate_identity_path" ] && \
          [ ! -L "$candidate_identity_path" ] || return 1
      fi
    done
    [ ! -e "$candidate_path/pid" ] || \
      [ "$(cat "$candidate_path/pid" 2>/dev/null)" = "$$" ] || return 1
    [ ! -e "$candidate_path/start-time" ] || \
      [ "$(cat "$candidate_path/start-time" 2>/dev/null)" = \
        "$starter_process_start_time" ] || return 1
    [ ! -e "$candidate_path/boot-id" ] || \
      [ "$(cat "$candidate_path/boot-id" 2>/dev/null)" = "$starter_boot_id" ] ||
      return 1
    rm -f -- "$candidate_path/prelaunch-guard" "$candidate_path/pid" \
      "$candidate_path/start-time" "$candidate_path/boot-id" 2>/dev/null || return 1
    rmdir "$candidate_path" 2>/dev/null || return 1
  elif [ -e "$candidate_path" ] || [ -L "$candidate_path" ]; then
    return 1
  fi
  prelaunch_guard_candidate_identity=
}

create_prelaunch_guard_candidate() {
  [ ! -e "$prelaunch_guard_candidate_path" ] && \
    [ ! -L "$prelaunch_guard_candidate_path" ] || return 1
  mkdir "$prelaunch_guard_candidate_path" 2>/dev/null || return 1
  if ! printf '%s\n' wirestride-prelaunch-guard-v1 \
       >"$prelaunch_guard_candidate_path/prelaunch-guard" ||
     ! printf '%s\n' "$$" >"$prelaunch_guard_candidate_path/pid" ||
     ! printf '%s\n' "$starter_process_start_time" \
       >"$prelaunch_guard_candidate_path/start-time" ||
     ! printf '%s\n' "$starter_boot_id" \
       >"$prelaunch_guard_candidate_path/boot-id" ||
     ! chmod 600 "$prelaunch_guard_candidate_path/prelaunch-guard" \
       "$prelaunch_guard_candidate_path/pid" \
       "$prelaunch_guard_candidate_path/start-time" \
       "$prelaunch_guard_candidate_path/boot-id"; then
    discard_prelaunch_guard_candidate || true
    return 1
  fi
  prelaunch_guard_candidate_identity=$(
    stat -c '%d:%i' "$prelaunch_guard_candidate_path" 2>/dev/null
  ) || {
    discard_prelaunch_guard_candidate || true
    return 1
  }
  owned_prelaunch_guard_is_unchanged_at \
    "$prelaunch_guard_candidate_path" "$prelaunch_guard_candidate_identity"
}

prelaunch_generation_guard_is_unchanged() {
  [ -n "${prelaunch_guard_identity:-}" ] || return 1
  owned_prelaunch_guard_is_unchanged_at "$lock_dir" "$prelaunch_guard_identity"
}

release_prelaunch_generation_guard() {
  [ "${prelaunch_generation_release_incomplete:-0}" = 0 ] || return 1
  prelaunch_generation_release_incomplete=1
  release_result=0
  discard_prelaunch_guard_candidate || release_result=1
  guard_release_path=${prelaunch_guard_release_path:-}
  if [ -z "${prelaunch_guard_identity:-}" ] &&
     read_prelaunch_guard_generation_at "$lock_dir" 2>/dev/null &&
     [ "$prelaunch_guard_read_pid" = "$$" ] &&
     [ "$prelaunch_guard_read_start_time" = \
       "${starter_process_start_time:-}" ] &&
     [ "$prelaunch_guard_read_boot_id" = "${starter_boot_id:-}" ]; then
    prelaunch_guard_identity=$prelaunch_guard_read_identity
  fi
  if [ -n "${prelaunch_guard_identity:-}" ] &&
     [ -n "$guard_release_path" ] &&
     owned_prelaunch_guard_is_unchanged_at \
       "$lock_dir" "$prelaunch_guard_identity"; then
    if [ ! -e "$guard_release_path" ] && [ ! -L "$guard_release_path" ] &&
       mv -n -T -- "$lock_dir" "$guard_release_path" 2>/dev/null &&
       [ ! -e "$lock_dir" ] && [ ! -L "$lock_dir" ]; then
      :
    else
      release_result=1
    fi
  fi
  if [ -n "${prelaunch_guard_identity:-}" ] && [ -n "$guard_release_path" ] &&
     owned_prelaunch_guard_is_unchanged_at \
       "$guard_release_path" "$prelaunch_guard_identity"; then
    rm -f -- "$guard_release_path/prelaunch-guard" "$guard_release_path/pid" \
      "$guard_release_path/start-time" "$guard_release_path/boot-id" \
      2>/dev/null || release_result=1
    rmdir "$guard_release_path" 2>/dev/null || release_result=1
  fi
  if [ -n "${prelaunch_guard_identity:-}" ]; then
    if [ ! -e "$lock_dir" ] && [ ! -L "$lock_dir" ] &&
       [ -n "$guard_release_path" ] &&
       [ ! -e "$guard_release_path" ] && [ ! -L "$guard_release_path" ]; then
      prelaunch_guard_identity=
    else
      release_result=1
    fi
  fi
  restore_prelaunch_quarantine || release_result=1
  [ "$release_result" -eq 0 ] || return 1
  prelaunch_generation_release_incomplete=0
}

prelaunch_quarantined_generation_is_unchanged() {
  case "${prelaunch_quarantine_kind:-}" in
    guard)
      prelaunch_guard_generation_is_unchanged_at "$prelaunch_quarantine_path"
      ;;
    worker)
      stale_watchdog_generation_is_unchanged_at "$prelaunch_quarantine_path"
      ;;
    lock-only-worker)
      lock_only_stale_watchdog_generation_is_unchanged_at \
        "$prelaunch_quarantine_path"
      ;;
    *) return 1 ;;
  esac
}

restore_prelaunch_quarantine() {
  [ -n "${prelaunch_quarantine_identity:-}" ] || return 0
  prelaunch_quarantined_generation_is_unchanged || return 1
  if [ ! -e "$lock_dir" ] && [ ! -L "$lock_dir" ]; then
    mv -n -T -- "$prelaunch_quarantine_path" "$lock_dir" 2>/dev/null || return 1
    [ ! -e "$prelaunch_quarantine_path" ] && \
      [ ! -L "$prelaunch_quarantine_path" ] || return 1
    case "$prelaunch_quarantine_kind" in
      guard) prelaunch_guard_generation_is_unchanged_at "$lock_dir" || return 1 ;;
      worker) stale_watchdog_generation_is_unchanged_at "$lock_dir" || return 1 ;;
      lock-only-worker)
        lock_only_stale_watchdog_generation_is_unchanged_at "$lock_dir" || return 1
        ;;
    esac
  else
    isolate_owned_prelaunch_quarantine_for_cleanup || return 1
    discard_isolated_prelaunch_cleanup
  fi
  prelaunch_quarantine_identity=
  prelaunch_quarantine_kind=
}

prepare_watchdog_generation_for_launch() {
  prelaunch_quarantine_path="$start_lock_dir/watchdog.lock.prelaunch.quarantine"
  prelaunch_guard_candidate_path="$start_lock_dir/watchdog.lock.guard.candidate"
  prelaunch_guard_release_path="$start_lock_dir/watchdog.lock.guard.release"
  prelaunch_quarantine_identity=
  prelaunch_quarantine_kind=
  prelaunch_guard_candidate_identity=
  prelaunch_guard_identity=
  prelaunch_generation_release_incomplete=0
  [ ! -e "$prelaunch_quarantine_path" ] && [ ! -L "$prelaunch_quarantine_path" ] ||
    return 1
  [ ! -e "$prelaunch_guard_candidate_path" ] && \
    [ ! -L "$prelaunch_guard_candidate_path" ] || return 1
  [ ! -e "$prelaunch_guard_release_path" ] && \
    [ ! -L "$prelaunch_guard_release_path" ] || return 1

  has_untrusted_live_watchdog_process && return 1
  if [ -e "$lock_dir" ] || [ -L "$lock_dir" ]; then
    if observe_abandoned_prelaunch_guard_generation; then
      prelaunch_quarantine_kind=guard
      observed_prelaunch_lock_identity=$observed_prelaunch_guard_identity
    elif observe_dead_stale_watchdog_generation; then
      if [ "$observed_stale_watchdog_generation_kind" = lock-only ]; then
        prelaunch_quarantine_kind=lock-only-worker
      else
        prelaunch_quarantine_kind=worker
      fi
    else
      return 1
    fi
    has_untrusted_live_watchdog_process && return 1
    case "$prelaunch_quarantine_kind" in
      guard) prelaunch_guard_generation_is_unchanged_at "$lock_dir" || return 1 ;;
      worker) stale_watchdog_generation_is_unchanged_at "$lock_dir" || return 1 ;;
      lock-only-worker)
        lock_only_stale_watchdog_generation_is_unchanged_at "$lock_dir" || return 1
        ;;
    esac
    prelaunch_quarantine_identity=$observed_prelaunch_lock_identity
    mv -n -T -- "$lock_dir" "$prelaunch_quarantine_path" 2>/dev/null || return 1
    [ ! -e "$lock_dir" ] && [ ! -L "$lock_dir" ] || return 1
    moved_prelaunch_quarantine_identity=$(
      stat -c '%d:%i' "$prelaunch_quarantine_path" 2>/dev/null
    ) || return 1
    [ "$moved_prelaunch_quarantine_identity" = "$prelaunch_quarantine_identity" ] ||
      return 1
    prelaunch_quarantined_generation_is_unchanged || return 1
  else
    has_untrusted_live_watchdog_process && return 1
  fi

  create_prelaunch_guard_candidate || return 1
  if ! mv -n -T -- "$prelaunch_guard_candidate_path" "$lock_dir" 2>/dev/null ||
     [ -e "$prelaunch_guard_candidate_path" ] ||
     [ -L "$prelaunch_guard_candidate_path" ]; then
    discard_prelaunch_guard_candidate || true
    return 1
  fi
  published_prelaunch_guard_identity=$(stat -c '%d:%i' "$lock_dir" 2>/dev/null) ||
    return 1
  [ "$published_prelaunch_guard_identity" = "$prelaunch_guard_candidate_identity" ] ||
    return 1
  prelaunch_guard_identity=$published_prelaunch_guard_identity
  prelaunch_guard_candidate_identity=
  prelaunch_generation_guard_is_unchanged || return 1
  if [ -n "$prelaunch_quarantine_identity" ]; then
    prelaunch_quarantined_generation_is_unchanged || {
      release_prelaunch_generation_guard || true
      return 1
    }
    if [ "${observed_global_publication_kind:-}" != prefix ]; then
      isolate_owned_prelaunch_quarantine_for_cleanup || {
        release_prelaunch_generation_guard || true
        return 1
      }
      discard_isolated_prelaunch_cleanup
    fi
  fi
  prelaunch_generation_guard_is_unchanged || {
    release_prelaunch_generation_guard || true
    return 1
  }
  global_watchdog_pid_observation_is_unchanged || {
    release_prelaunch_generation_guard || true
    return 1
  }
  prelaunch_generation_guard_is_unchanged || {
    release_prelaunch_generation_guard || true
    return 1
  }
  if [ "${observed_global_publication_kind:-}" = prefix ]; then
    prelaunch_quarantined_generation_is_unchanged || {
      release_prelaunch_generation_guard || true
      return 1
    }
    isolate_owned_prelaunch_quarantine_for_cleanup || {
      release_prelaunch_generation_guard || true
      return 1
    }
    discard_isolated_prelaunch_cleanup
    prelaunch_generation_guard_is_unchanged || {
      release_prelaunch_generation_guard || true
      return 1
    }
  fi
  global_watchdog_non_pid_publication_observation_is_unchanged || {
    release_prelaunch_generation_guard || true
    return 1
  }
  rm -f -- "$pid_file" "$start_time_file" "$boot_id_file" \
    "$script_digest_file" "$script_path_file" || {
    release_prelaunch_generation_guard || true
    return 1
  }
  prelaunch_generation_guard_is_unchanged || {
    release_prelaunch_generation_guard || true
    return 1
  }
  return 0
}
# WIRESTRIDE_CURRENT_PRELAUNCH_HELPERS_END

start_owner_command_matches() {
  start_owner_pid=$1
  start_owner_command_state=unknown
  if ! kill -0 "$start_owner_pid" 2>/dev/null; then
    start_owner_command_state=mismatched
    return 1
  fi
  [ -r "/proc/$start_owner_pid/cmdline" ] || return 1
  start_owner_argv=$(tr '\000' '\n' <"/proc/$start_owner_pid/cmdline" 2>/dev/null) ||     return 1
  [ -n "$start_owner_argv" ] || return 1
  start_owner_arg_count=$(printf '%s\n' "$start_owner_argv" | wc -l | tr -d ' ')
  start_owner_command_state=mismatched
  case "$start_owner_arg_count" in
    5|6) ;;
    *) return 1 ;;
  esac
  start_owner_shell=$(printf '%s\n' "$start_owner_argv" | sed -n '1p')
  case "$start_owner_shell" in
    sh|*/sh|dash|*/dash|bash|*/bash|ash|*/ash|ksh|*/ksh) ;;
    *) return 1 ;;
  esac
  start_owner_script=$(printf '%s\n' "$start_owner_argv" | sed -n '2p')
  case "$start_owner_script" in
    "$root/watchdog.sh"|"$root"/watchdog-*.sh|"$root"/watchdog.sh.*) ;;
    *) return 1 ;;
  esac
  [ "$(printf '%s\n' "$start_owner_argv" | sed -n '3p')" = start ] || return 1
  [ "$(printf '%s\n' "$start_owner_argv" | sed -n '4p')" = "$root" ] || return 1
  if [ "$start_owner_arg_count" = 6 ]; then
    [ "$(printf '%s\n' "$start_owner_argv" | sed -n '6p')" = "$root/watchdog.sh" ] ||       return 1
  fi
  start_owner_command_state=matched
  return 0
}

read_start_reclaimer_manifest() {
  start_reclaimer_manifest_path=$1
  [ -f "$start_reclaimer_manifest_path" ] && [ ! -L "$start_reclaimer_manifest_path" ] ||     return 1
  start_reclaimer_manifest_serialized=$(
    cat "$start_reclaimer_manifest_path" 2>/dev/null && printf x
  ) || return 1
  case "$start_reclaimer_manifest_serialized" in
    *x) ;;
    *) return 1 ;;
  esac
  start_reclaimer_manifest_content=${start_reclaimer_manifest_serialized%x}
  start_reclaimer_pid=$(
    printf '%s\n' "$start_reclaimer_manifest_content" | sed -n 's/^PID=//p'
  )
  start_reclaimer_start_time=$(
    printf '%s\n' "$start_reclaimer_manifest_content" | sed -n 's/^START_TIME=//p'
  )
  start_reclaimer_boot_id=$(
    printf '%s\n' "$start_reclaimer_manifest_content" | sed -n 's/^BOOT_ID=//p'
  )
  case "$start_reclaimer_pid" in
    ''|*[!0-9]*|0*) return 1 ;;
  esac
  case "$start_reclaimer_start_time" in
    ''|*[!0-9]*) return 1 ;;
  esac
  case "$start_reclaimer_boot_id" in
    ''|*[!0-9a-f-]*) return 1 ;;
  esac
  expected_start_reclaimer_manifest_serialized=$(
    printf 'PID=%s\nSTART_TIME=%s\nBOOT_ID=%s\nx'       "$start_reclaimer_pid" "$start_reclaimer_start_time" "$start_reclaimer_boot_id"
  )
  [ "$start_reclaimer_manifest_serialized" =     "$expected_start_reclaimer_manifest_serialized" ]
}

start_reclaimer_owner_is_abandoned() {
  reclaimer_owner_pid=$1
  reclaimer_owner_start_time=$2
  reclaimer_owner_boot_id=$3
  if reclaimer_current_boot_id=$(read_boot_id 2>/dev/null); then
    [ "$reclaimer_current_boot_id" = "$reclaimer_owner_boot_id" ] || return 0
  elif kill -0 "$reclaimer_owner_pid" 2>/dev/null; then
    return 1
  else
    return 0
  fi
  process_is_zombie "$reclaimer_owner_pid" && return 0
  if reclaimer_actual_start_time=$(
    read_process_start_time "$reclaimer_owner_pid" 2>/dev/null
  ); then
    [ "$reclaimer_actual_start_time" = "$reclaimer_owner_start_time" ] && return 1
    return 0
  elif kill -0 "$reclaimer_owner_pid" 2>/dev/null; then
    return 1
  fi
  return 0
}

# WIRESTRIDE_CURRENT_START_GUARD_RELEASE_HELPER_BEGIN
start_guard_release_is_absent_at() {
  guard_release_parent=$1
  [ ! -e "$guard_release_parent/watchdog.lock.guard.release" ] &&
    [ ! -L "$guard_release_parent/watchdog.lock.guard.release" ]
}
# WIRESTRIDE_CURRENT_START_GUARD_RELEASE_HELPER_END

observed_start_lock_generation_is_unchanged() {
  unchanged_start_lock_path=$1
  [ -d "$unchanged_start_lock_path" ] && [ ! -L "$unchanged_start_lock_path" ] ||     return 1
# WIRESTRIDE_CURRENT_MOVED_START_LOCK_QUARANTINE_BARRIER_BEGIN
  if [ -e "$unchanged_start_lock_path/watchdog.lock.prelaunch.quarantine" ] ||
     [ -L "$unchanged_start_lock_path/watchdog.lock.prelaunch.quarantine" ] ||
     [ -e "$unchanged_start_lock_path/watchdog.lock.guard.release" ] ||
     [ -L "$unchanged_start_lock_path/watchdog.lock.guard.release" ] ||
     [ -e "$unchanged_start_lock_path/watchdog.lock.failed-start.quarantine" ] ||
     [ -L "$unchanged_start_lock_path/watchdog.lock.failed-start.quarantine" ]; then
    return 1
  fi
# WIRESTRIDE_CURRENT_MOVED_START_LOCK_QUARANTINE_BARRIER_END
  unchanged_start_lock_identity=$(
    stat -c '%d:%i' "$unchanged_start_lock_path" 2>/dev/null
  ) || return 1
  unchanged_starter_pid=$(cat "$unchanged_start_lock_path/pid" 2>/dev/null || true)
  unchanged_starter_start_time=$(
    cat "$unchanged_start_lock_path/start-time" 2>/dev/null || true
  )
  unchanged_starter_boot_id=$(
    cat "$unchanged_start_lock_path/boot-id" 2>/dev/null || true
  )
  [ "$unchanged_start_lock_identity" = "$observed_lock_identity" ] &&     [ "$unchanged_starter_pid" = "$observed_starter_pid" ] &&     [ "$unchanged_starter_start_time" = "$observed_starter_start_time" ] &&     [ "$unchanged_starter_boot_id" = "$observed_starter_boot_id" ]
}

start_identity_suffix_owner_is_abandoned() {
  start_identity_suffix=$1
  start_identity_boot_id=${start_identity_suffix%%.*}
  start_identity_remainder=${start_identity_suffix#*.}
  [ "$start_identity_remainder" != "$start_identity_suffix" ] || return 1
  start_identity_pid=${start_identity_remainder%%.*}
  start_identity_start_time=${start_identity_remainder#*.}
  [ "$start_identity_start_time" != "$start_identity_remainder" ] || return 1
  case "$start_identity_start_time" in
    *.*) return 1 ;;
  esac
  case "$start_identity_boot_id" in
    ''|*[!0-9a-f-]*) return 1 ;;
  esac
  case "$start_identity_pid" in
    ''|*[!0-9]*|0*) return 1 ;;
  esac
  case "$start_identity_start_time" in
    ''|*[!0-9]*) return 1 ;;
  esac
  start_reclaimer_owner_is_abandoned     "$start_identity_pid" "$start_identity_start_time" "$start_identity_boot_id"
}

start_reclaimer_temp_owner_is_abandoned() {
  reclaimer_temp_path=$1
  reclaimer_temp_prefix="$start_lock_dir/$start_reclaimer_manifest_name.tmp."
  reclaimer_temp_suffix=${reclaimer_temp_path#"$reclaimer_temp_prefix"}
  [ "$reclaimer_temp_suffix" != "$reclaimer_temp_path" ] || return 1
  start_identity_suffix_owner_is_abandoned "$reclaimer_temp_suffix"
}

remove_abandoned_start_reclaimer_temps() {
  reclaimer_temp_prefix="$start_lock_dir/$start_reclaimer_manifest_name.tmp."
  for abandoned_reclaimer_temp in "$reclaimer_temp_prefix"*; do
    [ -e "$abandoned_reclaimer_temp" ] || [ -L "$abandoned_reclaimer_temp" ] || continue
    [ -f "$abandoned_reclaimer_temp" ] && [ ! -L "$abandoned_reclaimer_temp" ] || return 1
    abandoned_reclaimer_temp_identity=$(
      stat -c '%d:%i' "$abandoned_reclaimer_temp" 2>/dev/null
    ) || return 1
    start_reclaimer_temp_owner_is_abandoned "$abandoned_reclaimer_temp" || return 1
    observed_start_lock_generation_is_unchanged "$start_lock_dir" || return 1
    current_reclaimer_temp_identity=$(
      stat -c '%d:%i' "$abandoned_reclaimer_temp" 2>/dev/null
    ) || return 1
    [ "$current_reclaimer_temp_identity" = "$abandoned_reclaimer_temp_identity" ] || return 1
    start_reclaimer_temp_owner_is_abandoned "$abandoned_reclaimer_temp" || return 1
    rm -f -- "$abandoned_reclaimer_temp" || return 1
  done
  return 0
}

start_reclaim_recovery_owner_is_abandoned() {
  recovery_path=$1
  recovery_suffix=${recovery_path#"$start_reclaim_recovery_prefix"}
  [ "$recovery_suffix" != "$recovery_path" ] || return 1
  start_identity_suffix_owner_is_abandoned "$recovery_suffix"
}

# WIRESTRIDE_CURRENT_EXACT_START_RECOVERY_CLEANUP_HELPERS_BEGIN
start_lock_recovery_has_only_protocol_entries() {
  protocol_recovery_path=$1
  protocol_recovery_allows_reclaimer_manifest=$2
  for protocol_recovery_entry in \
    "$protocol_recovery_path"/* \
    "$protocol_recovery_path"/.[!.]* \
    "$protocol_recovery_path"/..?*
  do
    [ -e "$protocol_recovery_entry" ] || [ -L "$protocol_recovery_entry" ] ||
      continue
    protocol_recovery_entry_name=${protocol_recovery_entry##*/}
    case "$protocol_recovery_entry_name" in
      pid|start-time|boot-id)
        [ -f "$protocol_recovery_entry" ] &&
          [ ! -L "$protocol_recovery_entry" ] || return 1
        ;;
      "$start_reclaimer_manifest_name")
        [ "$protocol_recovery_allows_reclaimer_manifest" -eq 1 ] &&
          [ -f "$protocol_recovery_entry" ] &&
          [ ! -L "$protocol_recovery_entry" ] || return 1
        ;;
      *) return 1 ;;
    esac
  done
  return 0
}

abandoned_guard_candidate_fingerprint_at() {
  abandoned_guard_candidate_path=$1
  upgrade_secure_directory "$abandoned_guard_candidate_path" || return 1
  abandoned_guard_candidate_entry_count=0
  for abandoned_guard_candidate_entry in \
    "$abandoned_guard_candidate_path"/* \
    "$abandoned_guard_candidate_path"/.[!.]* \
    "$abandoned_guard_candidate_path"/..?*
  do
    [ -e "$abandoned_guard_candidate_entry" ] || \
      [ -L "$abandoned_guard_candidate_entry" ] || continue
    case "${abandoned_guard_candidate_entry##*/}" in
      prelaunch-guard|pid|start-time|boot-id) ;;
      *) return 1 ;;
    esac
    upgrade_secure_identity_file "$abandoned_guard_candidate_entry" || return 1
    abandoned_guard_candidate_entry_count=$((
      abandoned_guard_candidate_entry_count + 1
    ))
  done
  abandoned_guard_marker_present=0
  abandoned_guard_pid_present=0
  abandoned_guard_start_time_present=0
  abandoned_guard_boot_id_present=0
  if [ -e "$abandoned_guard_candidate_path/prelaunch-guard" ] ||
     [ -L "$abandoned_guard_candidate_path/prelaunch-guard" ]; then
    protocol_file_has_exact_value \
      "$abandoned_guard_candidate_path/prelaunch-guard" \
      wirestride-prelaunch-guard-v1 || return 1
    abandoned_guard_marker_present=1
  fi
  if [ -e "$abandoned_guard_candidate_path/pid" ] ||
     [ -L "$abandoned_guard_candidate_path/pid" ]; then
    identity_file_has_exact_value \
      "$abandoned_guard_candidate_path/pid" \
      "$observed_starter_pid" || return 1
    abandoned_guard_pid_present=1
  fi
  if [ -e "$abandoned_guard_candidate_path/start-time" ] ||
     [ -L "$abandoned_guard_candidate_path/start-time" ]; then
    identity_file_has_exact_value \
      "$abandoned_guard_candidate_path/start-time" \
      "$observed_starter_start_time" || return 1
    abandoned_guard_start_time_present=1
  fi
  if [ -e "$abandoned_guard_candidate_path/boot-id" ] ||
     [ -L "$abandoned_guard_candidate_path/boot-id" ]; then
    identity_file_has_exact_value \
      "$abandoned_guard_candidate_path/boot-id" \
      "$observed_starter_boot_id" || return 1
    abandoned_guard_boot_id_present=1
  fi
  case "$abandoned_guard_marker_present:$abandoned_guard_pid_present:$abandoned_guard_start_time_present:$abandoned_guard_boot_id_present" in
    0:0:0:0|1:0:0:0|1:1:0:0|1:1:1:0|1:1:1:1) ;;
    *) return 1 ;;
  esac
  [ "$abandoned_guard_candidate_entry_count" -eq $((
    abandoned_guard_marker_present + abandoned_guard_pid_present +
    abandoned_guard_start_time_present + abandoned_guard_boot_id_present
  )) ] || return 1
  stat -c '%d:%i' -- "$abandoned_guard_candidate_path" || return 1
  for abandoned_guard_candidate_entry in prelaunch-guard pid start-time boot-id; do
    abandoned_guard_candidate_entry_path="$abandoned_guard_candidate_path/$abandoned_guard_candidate_entry"
    if [ -e "$abandoned_guard_candidate_entry_path" ] ||
       [ -L "$abandoned_guard_candidate_entry_path" ]; then
      stat -c '%d:%i' -- "$abandoned_guard_candidate_entry_path" || return 1
    fi
  done
}

abandoned_compatibility_script_is_known_at() {
  abandoned_compatibility_script_path=$1
  abandoned_compatibility_script_digest=$(
    read_script_digest "$abandoned_compatibility_script_path"
  ) || return 1
  abandoned_compatibility_source="$root/watchdog-$abandoned_compatibility_script_digest.sh"
  upgrade_secure_script_file "$abandoned_compatibility_source" || return 1
  [ "$(read_script_digest "$abandoned_compatibility_source")" = \
    "$abandoned_compatibility_script_digest" ]
}

abandoned_compatibility_source_is_known_for_digest() {
  abandoned_compatibility_source_digest=$1
  case "$abandoned_compatibility_source_digest" in
    ''|*[!0-9a-f]*) return 1 ;;
  esac
  [ "${#abandoned_compatibility_source_digest}" -eq 64 ] || return 1
  abandoned_compatibility_source="$root/watchdog-$abandoned_compatibility_source_digest.sh"
  upgrade_secure_script_file "$abandoned_compatibility_source" || return 1
  [ "$(read_script_digest "$abandoned_compatibility_source")" = \
    "$abandoned_compatibility_source_digest" ]
}

abandoned_compatibility_fingerprint_at() {
  abandoned_compatibility_path=$1
  abandoned_compatibility_kind=$2
  abandoned_compatibility_bound_digest=${3:-}
  [ -f "$abandoned_compatibility_path" ] && \
    [ ! -L "$abandoned_compatibility_path" ] || return 1
  [ "$(stat -c %u -- "$abandoned_compatibility_path" 2>/dev/null)" = \
    "$(id -u)" ] || return 1
  abandoned_compatibility_mode=$(stat -c %a -- \
    "$abandoned_compatibility_path" 2>/dev/null) || return 1
  abandoned_compatibility_size=$(stat -c %s -- \
    "$abandoned_compatibility_path" 2>/dev/null) || return 1
  case "$abandoned_compatibility_kind" in
    stage)
      abandoned_compatibility_source_is_known_for_digest \
        "$abandoned_compatibility_bound_digest" || return 1
      abandoned_compatibility_source_size=$(stat -c %s -- \
        "$abandoned_compatibility_source" 2>/dev/null) || return 1
      [ "$abandoned_compatibility_size" -le \
        "$abandoned_compatibility_source_size" ] || return 1
      case "$abandoned_compatibility_mode" in
        600)
          if [ "$abandoned_compatibility_size" -gt 0 ]; then
            dd if="$abandoned_compatibility_source" \
              bs="$abandoned_compatibility_size" count=1 2>/dev/null | \
              cmp -s - "$abandoned_compatibility_path" 2>/dev/null || return 1
          fi
          ;;
        700)
          [ "$abandoned_compatibility_size" -gt 0 ] || return 1
          [ "$abandoned_compatibility_size" -eq \
            "$abandoned_compatibility_source_size" ] || return 1
          [ "$(read_script_digest "$abandoned_compatibility_path")" = \
            "$abandoned_compatibility_bound_digest" ] || return 1
          ;;
        *) return 1 ;;
      esac
      ;;
    candidate)
      [ "$abandoned_compatibility_mode" = 700 ] || return 1
      [ "$abandoned_compatibility_size" -gt 0 ] || return 1
      abandoned_compatibility_script_is_known_at \
        "$abandoned_compatibility_path" || return 1
      ;;
    *) return 1 ;;
  esac
  abandoned_compatibility_digest=$(
    read_script_digest "$abandoned_compatibility_path"
  ) || return 1
  stat -c '%d:%i:%u:%a:%s' -- "$abandoned_compatibility_path" 2>/dev/null
  printf '%s\n' "$abandoned_compatibility_digest"
}

abandoned_start_child_gate_fingerprint_at() {
  abandoned_start_child_gate_path=$1
  [ -f "$abandoned_start_child_gate_path" ] &&
    [ ! -L "$abandoned_start_child_gate_path" ] || return 1
  [ "$(stat -c %u -- "$abandoned_start_child_gate_path" 2>/dev/null)" = \
    "$(id -u)" ] || return 1
  [ "$(stat -c %a -- "$abandoned_start_child_gate_path" 2>/dev/null)" = \
    600 ] || return 1
  [ "$(stat -c %s -- "$abandoned_start_child_gate_path" 2>/dev/null)" -eq \
    0 ] || return 1
  stat -c '%d:%i:%u:%a:%s' -- "$abandoned_start_child_gate_path" 2>/dev/null
}

abandoned_private_start_lock_state_is_unchanged() {
  observed_start_lock_generation_is_unchanged "$start_lock_dir" || return 1
  start_reclaimer_owner_is_abandoned \
    "$observed_starter_pid" "$observed_starter_start_time" \
    "$observed_starter_boot_id" || return 1
  owned_start_reclaimer_manifest_is_unchanged_at "$start_lock_dir" || return 1
  abandoned_private_entry_count=0
  for abandoned_private_entry in \
    "$start_lock_dir"/* "$start_lock_dir"/.[!.]* "$start_lock_dir"/..?*
  do
    [ -e "$abandoned_private_entry" ] || [ -L "$abandoned_private_entry" ] ||
      continue
    case "${abandoned_private_entry##*/}" in
      pid|start-time|boot-id)
        upgrade_secure_identity_file "$abandoned_private_entry" || return 1
        ;;
      "$start_reclaimer_manifest_name")
        owned_start_reclaimer_manifest_is_unchanged_at "$start_lock_dir" || return 1
        ;;
      watchdog.lock.guard.candidate)
        [ "$observed_private_guard_candidate_present" -eq 1 ] || return 1
        [ "$(abandoned_guard_candidate_fingerprint_at \
          "$abandoned_private_entry")" = \
          "$observed_private_guard_candidate_fingerprint" ] || return 1
        ;;
      "watchdog.sh.tmp-compat.$observed_starter_pid")
        [ "$observed_private_compatibility_candidate_present" -eq 1 ] || return 1
        [ "$(abandoned_compatibility_fingerprint_at \
          "$abandoned_private_entry" candidate)" = \
          "$observed_private_compatibility_candidate_fingerprint" ] || return 1
        ;;
      "${abandoned_private_compatibility_stage##*/}")
        [ -n "$abandoned_private_compatibility_stage" ] || return 1
        [ "$observed_private_compatibility_stage_present" -eq 1 ] || return 1
        [ "$(abandoned_compatibility_fingerprint_at \
          "$abandoned_private_entry" stage \
          "$observed_private_compatibility_stage_digest")" = \
          "$observed_private_compatibility_stage_fingerprint" ] || return 1
        ;;
      watchdog.run-gate)
        [ "$observed_private_start_child_gate_present" -eq 1 ] || return 1
        [ "$(abandoned_start_child_gate_fingerprint_at \
          "$abandoned_private_entry")" = \
          "$observed_private_start_child_gate_fingerprint" ] || return 1
        ;;
      *) return 1 ;;
    esac
    abandoned_private_entry_count=$((abandoned_private_entry_count + 1))
  done
  [ "$abandoned_private_entry_count" -eq $((
    4 + observed_private_guard_candidate_present +
    observed_private_compatibility_candidate_present +
    observed_private_compatibility_stage_present +
    observed_private_start_child_gate_present
  )) ]
}

remove_abandoned_private_start_lock_intermediate() {
  observed_private_guard_candidate_present=0
  observed_private_compatibility_candidate_present=0
  observed_private_compatibility_stage_present=0
  observed_private_start_child_gate_present=0
  abandoned_private_guard_candidate="$start_lock_dir/watchdog.lock.guard.candidate"
  abandoned_private_compatibility_candidate="$start_lock_dir/watchdog.sh.tmp-compat.$observed_starter_pid"
  abandoned_private_compatibility_stage=
  abandoned_private_compatibility_stage_prefix="$start_lock_dir/watchdog.sh.tmp-compat-stage.$observed_starter_pid."
  abandoned_private_start_child_gate="$start_lock_dir/watchdog.run-gate"
  if [ -e "$abandoned_private_guard_candidate" ] ||
     [ -L "$abandoned_private_guard_candidate" ]; then
    observed_private_guard_candidate_fingerprint=$(
      abandoned_guard_candidate_fingerprint_at \
        "$abandoned_private_guard_candidate"
    ) || return 1
    observed_private_guard_candidate_present=1
  fi
  if [ -e "$abandoned_private_compatibility_candidate" ] ||
     [ -L "$abandoned_private_compatibility_candidate" ]; then
    observed_private_compatibility_candidate_fingerprint=$(
      abandoned_compatibility_fingerprint_at \
        "$abandoned_private_compatibility_candidate" candidate
    ) || return 1
    observed_private_compatibility_candidate_present=1
  fi
  for abandoned_private_compatibility_stage_candidate in \
    "$abandoned_private_compatibility_stage_prefix"*
  do
    [ -e "$abandoned_private_compatibility_stage_candidate" ] ||
      [ -L "$abandoned_private_compatibility_stage_candidate" ] || continue
    [ "$observed_private_compatibility_stage_present" -eq 0 ] || return 1
    observed_private_compatibility_stage_digest=${abandoned_private_compatibility_stage_candidate#"$abandoned_private_compatibility_stage_prefix"}
    [ "$observed_private_compatibility_stage_digest" != \
      "$abandoned_private_compatibility_stage_candidate" ] || return 1
    case "$observed_private_compatibility_stage_digest" in
      ''|*[!0-9a-f]*) return 1 ;;
    esac
    [ "${#observed_private_compatibility_stage_digest}" -eq 64 ] || return 1
    abandoned_private_compatibility_stage=$abandoned_private_compatibility_stage_candidate
    observed_private_compatibility_stage_fingerprint=$(
      abandoned_compatibility_fingerprint_at \
        "$abandoned_private_compatibility_stage" stage \
        "$observed_private_compatibility_stage_digest"
    ) || return 1
    observed_private_compatibility_stage_present=1
  done
  if [ -e "$abandoned_private_start_child_gate" ] ||
     [ -L "$abandoned_private_start_child_gate" ]; then
    case "$observed_starter_pid" in
      ''|*[!0-9]*|0*) return 1 ;;
    esac
    case "$observed_starter_start_time" in
      ''|*[!0-9]*) return 1 ;;
    esac
    case "$observed_starter_boot_id" in
      ''|*[!0-9a-f-]*) return 1 ;;
    esac
    observed_private_start_child_gate_fingerprint=$(
      abandoned_start_child_gate_fingerprint_at \
        "$abandoned_private_start_child_gate"
    ) || return 1
    observed_private_start_child_gate_present=1
  fi
  abandoned_private_intermediate_count=$((
    observed_private_guard_candidate_present +
    observed_private_compatibility_candidate_present +
    observed_private_compatibility_stage_present +
    observed_private_start_child_gate_present
  ))
  [ "$abandoned_private_intermediate_count" -le 1 ] || return 1
  [ "$abandoned_private_intermediate_count" -eq 1 ] || return 0
  abandoned_private_start_lock_state_is_unchanged || return 1
  abandoned_private_start_lock_state_is_unchanged || return 1
  if [ "$observed_private_guard_candidate_present" -eq 1 ]; then
    rm -f -- "$abandoned_private_guard_candidate/boot-id" || return 1
    rm -f -- "$abandoned_private_guard_candidate/start-time" || return 1
    rm -f -- "$abandoned_private_guard_candidate/pid" || return 1
    rm -f -- "$abandoned_private_guard_candidate/prelaunch-guard" || return 1
    rmdir "$abandoned_private_guard_candidate" || return 1
  elif [ "$observed_private_compatibility_candidate_present" -eq 1 ]; then
    rm -f -- "$abandoned_private_compatibility_candidate" || return 1
  elif [ "$observed_private_compatibility_stage_present" -eq 1 ]; then
    rm -f -- "$abandoned_private_compatibility_stage" || return 1
  else
    rm -f -- "$abandoned_private_start_child_gate" || return 1
  fi
}

observed_recovery_reclaimer_manifest_is_unchanged_at() {
  unchanged_recovery_manifest_parent=$1
  current_recovery_reclaimer_manifest="$unchanged_recovery_manifest_parent/$start_reclaimer_manifest_name"
  if [ "${observed_recovery_reclaimer_manifest_present:-0}" -eq 0 ]; then
    [ ! -e "$current_recovery_reclaimer_manifest" ] &&
      [ ! -L "$current_recovery_reclaimer_manifest" ]
    return
  fi
  [ -f "$current_recovery_reclaimer_manifest" ] &&
    [ ! -L "$current_recovery_reclaimer_manifest" ] || return 1
  current_recovery_reclaimer_manifest_identity=$(
    stat -c '%d:%i' "$current_recovery_reclaimer_manifest" 2>/dev/null
  ) || return 1
  [ "$current_recovery_reclaimer_manifest_identity" = \
    "$observed_recovery_reclaimer_manifest_identity" ] || return 1
  read_start_reclaimer_manifest "$current_recovery_reclaimer_manifest" || return 1
  [ "$start_reclaimer_pid" = "$observed_recovery_reclaimer_pid" ] &&
    [ "$start_reclaimer_start_time" = \
      "$observed_recovery_reclaimer_start_time" ] &&
    [ "$start_reclaimer_boot_id" = "$observed_recovery_reclaimer_boot_id" ]
}

remove_observed_start_lock_recovery() {
  observed_recovery_path=$1
  observed_start_lock_generation_is_unchanged "$observed_recovery_path" ||
    return 1
  start_lock_recovery_has_only_protocol_entries \
    "$observed_recovery_path" \
    "${observed_recovery_reclaimer_manifest_present:-0}" || return 1
  observed_recovery_reclaimer_manifest_is_unchanged_at \
    "$observed_recovery_path" || return 1
  observed_start_lock_generation_is_unchanged "$observed_recovery_path" ||
    return 1
  start_lock_recovery_has_only_protocol_entries \
    "$observed_recovery_path" \
    "${observed_recovery_reclaimer_manifest_present:-0}" || return 1
  observed_recovery_reclaimer_manifest_is_unchanged_at \
    "$observed_recovery_path" || return 1
  rm -f -- "$observed_recovery_path/pid" \
    "$observed_recovery_path/start-time" \
    "$observed_recovery_path/boot-id" || return 1
  if [ "${observed_recovery_reclaimer_manifest_present:-0}" -eq 1 ]; then
    observed_recovery_reclaimer_manifest_is_unchanged_at \
      "$observed_recovery_path" || return 1
    rm -f -- \
      "$observed_recovery_path/$start_reclaimer_manifest_name" || return 1
  fi
  rmdir "$observed_recovery_path"
}
# WIRESTRIDE_CURRENT_EXACT_START_RECOVERY_CLEANUP_HELPERS_END

remove_abandoned_start_reclaim_recoveries() {
  for abandoned_recovery in "$start_reclaim_recovery_prefix"*; do
    [ -e "$abandoned_recovery" ] || [ -L "$abandoned_recovery" ] || continue
    start_budget_has_time_for 0 || return 1
    [ -d "$abandoned_recovery" ] && [ ! -L "$abandoned_recovery" ] || return 1
    abandoned_recovery_identity=$(
      stat -c '%d:%i' "$abandoned_recovery" 2>/dev/null
    ) || return 1
    start_reclaim_recovery_owner_is_abandoned "$abandoned_recovery" || return 1
    current_recovery_identity=$(
      stat -c '%d:%i' "$abandoned_recovery" 2>/dev/null
    ) || return 1
    [ "$current_recovery_identity" = "$abandoned_recovery_identity" ] || return 1
    start_reclaim_recovery_owner_is_abandoned "$abandoned_recovery" || return 1
# WIRESTRIDE_CURRENT_EXACT_ABANDONED_START_RECOVERY_CLEANUP_BEGIN
    observed_lock_identity=$abandoned_recovery_identity
    observed_starter_pid=$(cat "$abandoned_recovery/pid" 2>/dev/null || true)
    observed_starter_start_time=$(
      cat "$abandoned_recovery/start-time" 2>/dev/null || true
    )
    observed_starter_boot_id=$(
      cat "$abandoned_recovery/boot-id" 2>/dev/null || true
    )
    observed_recovery_reclaimer_manifest_present=0
    abandoned_recovery_manifest="$abandoned_recovery/$start_reclaimer_manifest_name"
    if [ -e "$abandoned_recovery_manifest" ] ||
       [ -L "$abandoned_recovery_manifest" ]; then
      [ -f "$abandoned_recovery_manifest" ] &&
        [ ! -L "$abandoned_recovery_manifest" ] || return 1
      observed_recovery_reclaimer_manifest_identity=$(
        stat -c '%d:%i' "$abandoned_recovery_manifest" 2>/dev/null
      ) || return 1
      read_start_reclaimer_manifest "$abandoned_recovery_manifest" || return 1
      observed_recovery_reclaimer_pid=$start_reclaimer_pid
      observed_recovery_reclaimer_start_time=$start_reclaimer_start_time
      observed_recovery_reclaimer_boot_id=$start_reclaimer_boot_id
      recovery_owner_suffix=${abandoned_recovery#"$start_reclaim_recovery_prefix"}
      expected_recovery_owner_suffix="$observed_recovery_reclaimer_boot_id.$observed_recovery_reclaimer_pid.$observed_recovery_reclaimer_start_time"
      [ "$recovery_owner_suffix" = "$expected_recovery_owner_suffix" ] || return 1
      observed_recovery_reclaimer_manifest_present=1
    fi
    remove_observed_start_lock_recovery "$abandoned_recovery" || return 1
# WIRESTRIDE_CURRENT_EXACT_ABANDONED_START_RECOVERY_CLEANUP_END
  done
  return 0
}

start_reclaim_recovery_exists() {
  for existing_recovery in "$start_reclaim_recovery_prefix"*; do
    [ -e "$existing_recovery" ] || [ -L "$existing_recovery" ] || continue
    return 0
  done
  return 1
}

# WIRESTRIDE_CURRENT_EXACT_START_RECLAIM_QUARANTINE_BEGIN
quarantine_start_reclaim_for_removal() {
  quarantined_reclaim_allows_reclaimer_manifest=$1
  if start_reclaim_recovery_exists; then
    return 1
  fi
  recovery_owner_start_time=$(read_process_start_time "$$") || return 1
  recovery_owner_boot_id=$(read_boot_id) || return 1
  start_reclaim_recovery_path="$start_reclaim_recovery_prefix$recovery_owner_boot_id.$$.$recovery_owner_start_time"
  [ ! -e "$start_reclaim_recovery_path" ] &&     [ ! -L "$start_reclaim_recovery_path" ] || return 1
  [ -d "$start_reclaim_dir" ] && [ ! -L "$start_reclaim_dir" ] || return 1
  start_lock_recovery_has_only_protocol_entries \
    "$start_reclaim_dir" \
    "$quarantined_reclaim_allows_reclaimer_manifest" || return 1
  mv -n -T -- "$start_reclaim_dir" "$start_reclaim_recovery_path" 2>/dev/null ||     return 1
  if [ -e "$start_reclaim_dir" ] || [ -L "$start_reclaim_dir" ] ||
     [ ! -d "$start_reclaim_recovery_path" ] ||
     [ -L "$start_reclaim_recovery_path" ] ||
     ! start_lock_recovery_has_only_protocol_entries \
       "$start_reclaim_recovery_path" \
       "$quarantined_reclaim_allows_reclaimer_manifest"; then
    restore_start_reclaim_recovery || true
    return 1
  fi
}
# WIRESTRIDE_CURRENT_EXACT_START_RECLAIM_QUARANTINE_END

restore_start_reclaim_recovery() {
  [ -n "${start_reclaim_recovery_path:-}" ] || return 1
  if [ ! -e "$start_reclaim_dir" ] && [ ! -L "$start_reclaim_dir" ]; then
    mv -n -T -- "$start_reclaim_recovery_path" "$start_reclaim_dir" 2>/dev/null ||       true
  fi
}

remove_abandoned_start_reclaimer_manifest() {
  abandoned_reclaimer_manifest="$start_lock_dir/$start_reclaimer_manifest_name"
  if [ ! -e "$abandoned_reclaimer_manifest" ] && [ ! -L "$abandoned_reclaimer_manifest" ]; then
    return 0
  fi
  abandoned_reclaimer_manifest_identity=$(
    stat -c '%d:%i' "$abandoned_reclaimer_manifest" 2>/dev/null
  ) || return 1
  read_start_reclaimer_manifest "$abandoned_reclaimer_manifest" || return 1
  abandoned_reclaimer_pid=$start_reclaimer_pid
  abandoned_reclaimer_start_time=$start_reclaimer_start_time
  abandoned_reclaimer_boot_id=$start_reclaimer_boot_id
  start_reclaimer_owner_is_abandoned     "$abandoned_reclaimer_pid" "$abandoned_reclaimer_start_time"     "$abandoned_reclaimer_boot_id" || return 1
  observed_start_lock_generation_is_unchanged "$start_lock_dir" || return 1
  current_reclaimer_manifest_identity=$(
    stat -c '%d:%i' "$abandoned_reclaimer_manifest" 2>/dev/null
  ) || return 1
  [ "$current_reclaimer_manifest_identity" = "$abandoned_reclaimer_manifest_identity" ] ||     return 1
  read_start_reclaimer_manifest "$abandoned_reclaimer_manifest" || return 1
  [ "$start_reclaimer_pid" = "$abandoned_reclaimer_pid" ] &&     [ "$start_reclaimer_start_time" = "$abandoned_reclaimer_start_time" ] &&     [ "$start_reclaimer_boot_id" = "$abandoned_reclaimer_boot_id" ] || return 1
  start_reclaimer_owner_is_abandoned     "$abandoned_reclaimer_pid" "$abandoned_reclaimer_start_time"     "$abandoned_reclaimer_boot_id" || return 1
  rm -f -- "$abandoned_reclaimer_manifest"
}

discard_start_reclaimer_temp() {
  [ -n "${start_reclaimer_temp_path:-}" ] || return 0
  rm -f -- "$start_reclaimer_temp_path" 2>/dev/null || true
  start_reclaimer_temp_path=
}

publish_start_reclaimer_manifest() {
  observed_start_lock_generation_is_unchanged "$start_lock_dir" || return 1
  remove_abandoned_start_reclaimer_temps || return 1
  remove_abandoned_start_reclaimer_manifest || return 1
  observed_start_lock_generation_is_unchanged "$start_lock_dir" || return 1
  owned_start_reclaimer_pid=$$
  owned_start_reclaimer_start_time=$(read_process_start_time "$$") || return 1
  owned_start_reclaimer_boot_id=$(read_boot_id) || return 1
  start_reclaimer_temp_path="$start_lock_dir/$start_reclaimer_manifest_name.tmp.$owned_start_reclaimer_boot_id.$$.$owned_start_reclaimer_start_time"
  [ ! -e "$start_reclaimer_temp_path" ] && [ ! -L "$start_reclaimer_temp_path" ] || return 1
  if ! printf 'PID=%s\nSTART_TIME=%s\nBOOT_ID=%s\n'     "$owned_start_reclaimer_pid" "$owned_start_reclaimer_start_time"     "$owned_start_reclaimer_boot_id" >"$start_reclaimer_temp_path"; then
    discard_start_reclaimer_temp
    return 1
  fi
  if ! chmod 600 "$start_reclaimer_temp_path"; then
    discard_start_reclaimer_temp
    return 1
  fi
  read_start_reclaimer_manifest "$start_reclaimer_temp_path" || {
    discard_start_reclaimer_temp
    return 1
  }
  if [ "$start_reclaimer_pid" != "$owned_start_reclaimer_pid" ] ||      [ "$start_reclaimer_start_time" != "$owned_start_reclaimer_start_time" ] ||      [ "$start_reclaimer_boot_id" != "$owned_start_reclaimer_boot_id" ]; then
    discard_start_reclaimer_temp
    return 1
  fi
  observed_start_lock_generation_is_unchanged "$start_lock_dir" || {
    discard_start_reclaimer_temp
    return 1
  }
  owned_start_reclaimer_manifest="$start_lock_dir/$start_reclaimer_manifest_name"
  if [ -e "$owned_start_reclaimer_manifest" ] || [ -L "$owned_start_reclaimer_manifest" ] ||      ! mv -n -T -- "$start_reclaimer_temp_path" "$owned_start_reclaimer_manifest"        2>/dev/null ||      [ -e "$start_reclaimer_temp_path" ] || [ -L "$start_reclaimer_temp_path" ]; then
    discard_start_reclaimer_temp
    return 1
  fi
  start_reclaimer_temp_path=
  owned_start_reclaimer_manifest_identity=$(
    stat -c '%d:%i' "$owned_start_reclaimer_manifest" 2>/dev/null
  ) || return 1
  read_start_reclaimer_manifest "$owned_start_reclaimer_manifest" || return 1
  [ "$start_reclaimer_pid" = "$owned_start_reclaimer_pid" ] &&     [ "$start_reclaimer_start_time" = "$owned_start_reclaimer_start_time" ] &&     [ "$start_reclaimer_boot_id" = "$owned_start_reclaimer_boot_id" ] &&     observed_start_lock_generation_is_unchanged "$start_lock_dir"
}

owned_start_reclaimer_manifest_is_unchanged_at() {
  owned_reclaimer_parent=$1
  current_owned_reclaimer_manifest="$owned_reclaimer_parent/$start_reclaimer_manifest_name"
  current_owned_reclaimer_manifest_identity=$(
    stat -c '%d:%i' "$current_owned_reclaimer_manifest" 2>/dev/null
  ) || return 1
  [ "$current_owned_reclaimer_manifest_identity" =     "$owned_start_reclaimer_manifest_identity" ] || return 1
  read_start_reclaimer_manifest "$current_owned_reclaimer_manifest" || return 1
  [ "$start_reclaimer_pid" = "$owned_start_reclaimer_pid" ] &&     [ "$start_reclaimer_start_time" = "$owned_start_reclaimer_start_time" ] &&     [ "$start_reclaimer_boot_id" = "$owned_start_reclaimer_boot_id" ]
}

discard_owned_start_reclaimer_manifest_at() {
  discard_reclaimer_parent=$1
  [ -n "${owned_start_reclaimer_manifest_identity:-}" ] || return 0
  if owned_start_reclaimer_manifest_is_unchanged_at "$discard_reclaimer_parent"; then
    rm -f -- "$discard_reclaimer_parent/$start_reclaimer_manifest_name" 2>/dev/null || true
  fi
  owned_start_reclaimer_manifest_identity=
}

# WIRESTRIDE_CURRENT_PRELAUNCH_QUARANTINE_RECOVERY_HELPERS_BEGIN
recoverable_prelaunch_file_fingerprint() {
  recoverable_prelaunch_file_path=$1
  [ -f "$recoverable_prelaunch_file_path" ] && \
    [ ! -L "$recoverable_prelaunch_file_path" ] || return 1
  recoverable_prelaunch_file_size=$(stat -c %s -- \
    "$recoverable_prelaunch_file_path" 2>/dev/null) || return 1
  case "$recoverable_prelaunch_file_size" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ -f "$recoverable_prelaunch_file_path" ] && \
    [ ! -L "$recoverable_prelaunch_file_path" ] || return 1
  recoverable_prelaunch_file_digest=$(
    sha256sum -- "$recoverable_prelaunch_file_path" 2>/dev/null |
      awk 'NR == 1 { print $1 }'
  ) || return 1
  case "$recoverable_prelaunch_file_digest" in
    *[!0-9a-f]*|'') return 1 ;;
  esac
  [ "${#recoverable_prelaunch_file_digest}" -eq 64 ] || return 1
  printf '%s:%s\n' "$recoverable_prelaunch_file_size" \
    "$recoverable_prelaunch_file_digest"
}

recoverable_prelaunch_worker_content_snapshot_at() {
  recoverable_prelaunch_worker_path=$1
  recoverable_worker_pid_fingerprint=$(recoverable_prelaunch_file_fingerprint \
    "$recoverable_prelaunch_worker_path/pid") || return 1
  recoverable_worker_start_time_fingerprint=$( \
    recoverable_prelaunch_file_fingerprint \
      "$recoverable_prelaunch_worker_path/start-time") || return 1
  recoverable_worker_boot_id_fingerprint=$(recoverable_prelaunch_file_fingerprint \
    "$recoverable_prelaunch_worker_path/boot-id") || return 1
  recoverable_worker_script_digest_fingerprint=$( \
    recoverable_prelaunch_file_fingerprint \
      "$recoverable_prelaunch_worker_path/script-digest") || return 1
  recoverable_worker_script_path_fingerprint=$( \
    recoverable_prelaunch_file_fingerprint \
      "$recoverable_prelaunch_worker_path/script-path") || return 1
  recoverable_worker_protocol_fingerprint=$(recoverable_prelaunch_file_fingerprint \
    "$recoverable_prelaunch_worker_path/protocol-version") || return 1
  recoverable_global_script_digest_fingerprint=$( \
    recoverable_prelaunch_file_fingerprint "$script_digest_file") || return 1
  recoverable_global_script_path_fingerprint=$( \
    recoverable_prelaunch_file_fingerprint "$script_path_file") || return 1
  printf '%s\n' \
    "$recoverable_worker_pid_fingerprint" \
    "$recoverable_worker_start_time_fingerprint" \
    "$recoverable_worker_boot_id_fingerprint" \
    "$recoverable_worker_script_digest_fingerprint" \
    "$recoverable_worker_script_path_fingerprint" \
    "$recoverable_worker_protocol_fingerprint" \
    "$recoverable_global_script_digest_fingerprint" \
    "$recoverable_global_script_path_fingerprint"
}

recoverable_prelaunch_start_lock_is_unchanged() {
  upgrade_secure_directory "$start_lock_dir" || return 1
  [ "$(stat -c '%d:%i' "$start_lock_dir" 2>/dev/null)" = \
    "$observed_lock_identity" ] || return 1
  recoverable_start_expected_entries=3
  if [ -e "$start_lock_dir/watchdog.lock.prelaunch.quarantine" ] ||
     [ -L "$start_lock_dir/watchdog.lock.prelaunch.quarantine" ]; then
    [ -d "$start_lock_dir/watchdog.lock.prelaunch.quarantine" ] &&
      [ ! -L "$start_lock_dir/watchdog.lock.prelaunch.quarantine" ] || return 1
    recoverable_start_expected_entries=4
  fi
  recoverable_start_entry_count=0
  for recoverable_start_entry in \
    "$start_lock_dir"/* "$start_lock_dir"/.[!.]* "$start_lock_dir"/..?*
  do
    [ -e "$recoverable_start_entry" ] || [ -L "$recoverable_start_entry" ] ||
      continue
    case "${recoverable_start_entry##*/}" in
      pid|start-time|boot-id|watchdog.lock.prelaunch.quarantine) ;;
      *) return 1 ;;
    esac
    recoverable_start_entry_count=$((recoverable_start_entry_count + 1))
  done
  [ "$recoverable_start_entry_count" -eq \
    "$recoverable_start_expected_entries" ] || return 1
  identity_file_has_exact_value "$start_lock_dir/pid" "$starter_pid" || return 1
  identity_file_has_exact_value \
    "$start_lock_dir/start-time" "$starter_lock_start_time" || return 1
  identity_file_has_exact_value \
    "$start_lock_dir/boot-id" "$starter_lock_boot_id" || return 1
  [ "$(stat -c '%d:%i' "$start_lock_dir/pid" \
       "$start_lock_dir/start-time" "$start_lock_dir/boot-id" 2>/dev/null)" = \
    "$recoverable_prelaunch_start_file_identities" ]
}

recoverable_prelaunch_quarantine_is_unchanged_at() {
  recoverable_prelaunch_check_path=$1
  case "$recoverable_prelaunch_kind" in
    guard)
      prelaunch_guard_generation_is_unchanged_at \
        "$recoverable_prelaunch_check_path" || return 1
      recoverable_prelaunch_expected_entries=4
      ;;
    worker)
      stale_watchdog_generation_is_unchanged_at \
        "$recoverable_prelaunch_check_path" || return 1
      recoverable_prelaunch_worker_content_current=$( \
        recoverable_prelaunch_worker_content_snapshot_at \
          "$recoverable_prelaunch_check_path") || return 1
      [ "$recoverable_prelaunch_worker_content_current" = \
        "$recoverable_prelaunch_worker_content_snapshot" ] || return 1
      recoverable_prelaunch_expected_entries=6
      ;;
    lock-only-worker)
      lock_only_stale_watchdog_generation_is_unchanged_at \
        "$recoverable_prelaunch_check_path" || return 1
      recoverable_prelaunch_expected_entries=6
      ;;
    *) return 1 ;;
  esac
  start_reclaimer_owner_is_abandoned \
    "$recoverable_prelaunch_owner_pid" \
    "$recoverable_prelaunch_owner_start_time" \
    "$recoverable_prelaunch_owner_boot_id" || return 1
  recoverable_prelaunch_entry_count=0
  for recoverable_prelaunch_entry in \
    "$recoverable_prelaunch_check_path"/* \
    "$recoverable_prelaunch_check_path"/.[!.]* \
    "$recoverable_prelaunch_check_path"/..?*
  do
    [ -e "$recoverable_prelaunch_entry" ] || \
      [ -L "$recoverable_prelaunch_entry" ] || continue
    case "$recoverable_prelaunch_kind:${recoverable_prelaunch_entry##*/}" in
      guard:prelaunch-guard|guard:pid|guard:start-time|guard:boot-id|\
worker:pid|worker:start-time|worker:boot-id|worker:script-digest|\
worker:script-path|worker:protocol-version|lock-only-worker:pid|\
lock-only-worker:start-time|lock-only-worker:boot-id|\
lock-only-worker:script-digest|lock-only-worker:script-path|\
lock-only-worker:protocol-version) ;;
      *) return 1 ;;
    esac
    if [ "$recoverable_prelaunch_kind" = worker ]; then
      [ -f "$recoverable_prelaunch_entry" ] && \
        [ ! -L "$recoverable_prelaunch_entry" ] || return 1
    else
      upgrade_secure_identity_file "$recoverable_prelaunch_entry" || return 1
    fi
    recoverable_prelaunch_entry_count=$((recoverable_prelaunch_entry_count + 1))
  done
  [ "$recoverable_prelaunch_entry_count" -eq \
    "$recoverable_prelaunch_expected_entries" ] || return 1
  [ "$(stat -c '%d:%i' "$recoverable_prelaunch_check_path" \
       "$recoverable_prelaunch_check_path"/* 2>/dev/null)" = \
    "$recoverable_prelaunch_identities" ]
}

capture_prelaunch_quarantine_cleanup_snapshot() {
  recoverable_prelaunch_kind=$prelaunch_quarantine_kind
  case "$recoverable_prelaunch_kind" in
    guard)
      recoverable_prelaunch_owner_pid=$observed_prelaunch_guard_pid
      recoverable_prelaunch_owner_start_time=$observed_prelaunch_guard_start_time
      recoverable_prelaunch_owner_boot_id=$observed_prelaunch_guard_boot_id
      ;;
    worker)
      recoverable_prelaunch_owner_pid=$observed_prelaunch_pid
      recoverable_prelaunch_owner_start_time=$observed_prelaunch_start_time
      recoverable_prelaunch_owner_boot_id=$observed_prelaunch_boot_id
      recoverable_prelaunch_worker_content_snapshot=$( \
        recoverable_prelaunch_worker_content_snapshot_at \
          "$prelaunch_quarantine_path") || return 1
      ;;
    lock-only-worker)
      recoverable_prelaunch_owner_pid=$observed_prelaunch_pid
      recoverable_prelaunch_owner_start_time=$observed_prelaunch_start_time
      recoverable_prelaunch_owner_boot_id=$observed_prelaunch_boot_id
      ;;
    *) return 1 ;;
  esac
  recoverable_prelaunch_identities=$(stat -c '%d:%i' \
    "$prelaunch_quarantine_path" "$prelaunch_quarantine_path"/* 2>/dev/null) ||
    return 1
  recoverable_prelaunch_quarantine_is_unchanged_at \
    "$prelaunch_quarantine_path"
}

restore_isolated_prelaunch_cleanup() {
  [ -n "${prelaunch_cleanup_path:-}" ] || return 1
  [ ! -e "$prelaunch_quarantine_path" ] && \
    [ ! -L "$prelaunch_quarantine_path" ] || return 1
  [ -d "$prelaunch_cleanup_path" ] && [ ! -L "$prelaunch_cleanup_path" ] ||
    return 1
  mv -n -T -- "$prelaunch_cleanup_path" "$prelaunch_quarantine_path" \
    2>/dev/null || return 1
  [ ! -e "$prelaunch_cleanup_path" ] && \
    [ ! -L "$prelaunch_cleanup_path" ]
}

isolate_prelaunch_quarantine_for_cleanup() {
  capture_prelaunch_quarantine_cleanup_snapshot || return 1
  prelaunch_cleanup_identity=$(stat -c '%d:%i' \
    "$prelaunch_quarantine_path" 2>/dev/null) || return 1
  prelaunch_cleanup_name="prelaunch-cleanup.$prelaunch_cleanup_outer_boot_id.$prelaunch_cleanup_outer_pid.$prelaunch_cleanup_outer_start_time.$recoverable_prelaunch_owner_boot_id.$recoverable_prelaunch_owner_pid.$recoverable_prelaunch_owner_start_time"
  [ "${#prelaunch_cleanup_name}" -lt 255 ] || return 1
  prelaunch_cleanup_path="$root/$prelaunch_cleanup_name"
  [ ! -e "$prelaunch_cleanup_path" ] && [ ! -L "$prelaunch_cleanup_path" ] ||
    return 1
  recoverable_prelaunch_quarantine_is_unchanged_at \
    "$prelaunch_quarantine_path" || return 1
  mv -n -T -- "$prelaunch_quarantine_path" "$prelaunch_cleanup_path" \
    2>/dev/null || return 1
  if [ ! -e "$prelaunch_quarantine_path" ] && \
     [ ! -L "$prelaunch_quarantine_path" ] && \
     [ "$(stat -c '%d:%i' "$prelaunch_cleanup_path" 2>/dev/null || true)" = \
       "$prelaunch_cleanup_identity" ] && \
     recoverable_prelaunch_quarantine_is_unchanged_at \
       "$prelaunch_cleanup_path"; then
    return 0
  fi
  restore_isolated_prelaunch_cleanup || true
  return 1
}

discard_isolated_prelaunch_cleanup() {
  [ -n "${prelaunch_cleanup_path:-}" ] || return 0
  if recoverable_prelaunch_quarantine_is_unchanged_at \
       "$prelaunch_cleanup_path"; then
    rm -f -- "$prelaunch_cleanup_path/prelaunch-guard" \
      "$prelaunch_cleanup_path/pid" "$prelaunch_cleanup_path/start-time" \
      "$prelaunch_cleanup_path/boot-id" \
      "$prelaunch_cleanup_path/script-digest" \
      "$prelaunch_cleanup_path/script-path" \
      "$prelaunch_cleanup_path/protocol-version" 2>/dev/null || true
    rmdir "$prelaunch_cleanup_path" 2>/dev/null || true
  fi
  prelaunch_cleanup_path=
  prelaunch_quarantine_identity=
  prelaunch_quarantine_kind=
  return 0
}

isolate_owned_prelaunch_quarantine_for_cleanup() {
  starter_owns_start_lock_for_child_cleanup || return 1
  if [ -n "${prelaunch_guard_identity:-}" ]; then
    prelaunch_generation_guard_is_unchanged || return 1
  fi
  prelaunch_cleanup_outer_pid=$$
  prelaunch_cleanup_outer_start_time=$starter_process_start_time
  prelaunch_cleanup_outer_boot_id=$starter_boot_id
  isolate_prelaunch_quarantine_for_cleanup || return 1
  if starter_owns_start_lock_for_child_cleanup && \
     { [ -z "${prelaunch_guard_identity:-}" ] || \
       prelaunch_generation_guard_is_unchanged; }; then
    return 0
  fi
  restore_isolated_prelaunch_cleanup || true
  return 1
}

recoverable_outer_prelaunch_guard_is_unchanged() {
  upgrade_secure_directory "$lock_dir" || return 1
  read_prelaunch_guard_generation_at "$lock_dir" || return 1
  [ "$prelaunch_guard_read_identity" = "$recoverable_outer_guard_identity" ] &&
    [ "$prelaunch_guard_read_pid" = "$starter_pid" ] &&
    [ "$prelaunch_guard_read_start_time" = "$starter_lock_start_time" ] &&
    [ "$prelaunch_guard_read_boot_id" = "$starter_lock_boot_id" ] || return 1
  recoverable_outer_guard_entry_count=0
  for recoverable_outer_guard_entry in \
    "$lock_dir"/* "$lock_dir"/.[!.]* "$lock_dir"/..?*
  do
    [ -e "$recoverable_outer_guard_entry" ] || \
      [ -L "$recoverable_outer_guard_entry" ] || continue
    case "${recoverable_outer_guard_entry##*/}" in
      prelaunch-guard|pid|start-time|boot-id) ;;
      *) return 1 ;;
    esac
    upgrade_secure_identity_file "$recoverable_outer_guard_entry" || return 1
    recoverable_outer_guard_entry_count=$((recoverable_outer_guard_entry_count + 1))
  done
  [ "$recoverable_outer_guard_entry_count" -eq 4 ] || return 1
  [ "$(stat -c '%d:%i' "$lock_dir" "$lock_dir"/* 2>/dev/null)" = \
    "$recoverable_outer_guard_identities" ] || return 1
  start_reclaimer_owner_is_abandoned \
    "$starter_pid" "$starter_lock_start_time" "$starter_lock_boot_id"
}

recover_abandoned_prelaunch_quarantine() {
  recoverable_prelaunch_path="$start_lock_dir/watchdog.lock.prelaunch.quarantine"
  if [ ! -e "$recoverable_prelaunch_path" ] &&
     [ ! -L "$recoverable_prelaunch_path" ]; then
    return 0
  fi
  case "$starter_pid:$starter_lock_start_time" in
    *[!0-9:]*|:*|*:|0*:*) return 1 ;;
  esac
  case "$starter_lock_boot_id" in
    ''|*[!0-9a-f-]*) return 1 ;;
  esac
  recoverable_prelaunch_start_file_identities=$(stat -c '%d:%i' \
    "$start_lock_dir/pid" "$start_lock_dir/start-time" \
    "$start_lock_dir/boot-id" 2>/dev/null) || return 1
  recoverable_prelaunch_start_lock_is_unchanged || return 1
  recoverable_outer_guard_present=0
  if [ -e "$lock_dir" ] || [ -L "$lock_dir" ]; then
    read_prelaunch_guard_generation_at "$lock_dir" || return 1
    recoverable_outer_guard_identity=$prelaunch_guard_read_identity
    recoverable_outer_guard_identities=$(stat -c '%d:%i' \
      "$lock_dir" "$lock_dir"/* 2>/dev/null) || return 1
    recoverable_outer_prelaunch_guard_is_unchanged || return 1
    recoverable_outer_guard_present=1
  fi
  canonical_lock_dir=$lock_dir
  lock_dir=$recoverable_prelaunch_path
  recoverable_prelaunch_kind=
  if observe_abandoned_prelaunch_guard_generation; then
    recoverable_prelaunch_kind=guard
    recoverable_prelaunch_owner_pid=$observed_prelaunch_guard_pid
    recoverable_prelaunch_owner_start_time=$observed_prelaunch_guard_start_time
    recoverable_prelaunch_owner_boot_id=$observed_prelaunch_guard_boot_id
  elif observe_dead_stale_watchdog_generation; then
    recoverable_prelaunch_owner_pid=$observed_prelaunch_pid
    recoverable_prelaunch_owner_start_time=$observed_prelaunch_start_time
    recoverable_prelaunch_owner_boot_id=$observed_prelaunch_boot_id
    if [ "$observed_stale_watchdog_generation_kind" = lock-only ]; then
      recoverable_prelaunch_kind=lock-only-worker
    else
      recoverable_prelaunch_kind=worker
      recoverable_prelaunch_worker_content_snapshot=$( \
        recoverable_prelaunch_worker_content_snapshot_at \
          "$recoverable_prelaunch_path") || {
        lock_dir=$canonical_lock_dir
        return 1
      }
    fi
  fi
  lock_dir=$canonical_lock_dir
  [ -n "$recoverable_prelaunch_kind" ] || return 1
  recoverable_prelaunch_identities=$(stat -c '%d:%i' \
    "$recoverable_prelaunch_path" "$recoverable_prelaunch_path"/* 2>/dev/null) ||
    return 1
  recoverable_prelaunch_quarantine_is_unchanged_at \
    "$recoverable_prelaunch_path" || return 1
  start_lock_is_stale || return 1
  recoverable_prelaunch_start_lock_is_unchanged || return 1
  if [ "$recoverable_outer_guard_present" -eq 1 ]; then
    recoverable_outer_prelaunch_guard_is_unchanged || return 1
    prelaunch_quarantine_path=$recoverable_prelaunch_path
    prelaunch_quarantine_kind=$recoverable_prelaunch_kind
    prelaunch_quarantine_identity=$(stat -c '%d:%i' \
      "$prelaunch_quarantine_path" 2>/dev/null) || return 1
    prelaunch_cleanup_outer_pid=$starter_pid
    prelaunch_cleanup_outer_start_time=$starter_lock_start_time
    prelaunch_cleanup_outer_boot_id=$starter_lock_boot_id
    isolate_prelaunch_quarantine_for_cleanup || return 1
    if ! recoverable_prelaunch_start_lock_is_unchanged || \
       ! recoverable_outer_prelaunch_guard_is_unchanged || \
       ! start_lock_is_stale; then
      restore_isolated_prelaunch_cleanup || true
      return 1
    fi
    discard_isolated_prelaunch_cleanup
    return 0
  fi
  [ ! -e "$lock_dir" ] && [ ! -L "$lock_dir" ] || return 1
  mv -n -T -- "$recoverable_prelaunch_path" "$lock_dir" 2>/dev/null || return 1
  if [ ! -e "$recoverable_prelaunch_path" ] &&
     [ ! -L "$recoverable_prelaunch_path" ] &&
     recoverable_prelaunch_start_lock_is_unchanged &&
     recoverable_prelaunch_quarantine_is_unchanged_at "$lock_dir" &&
     start_lock_is_stale; then
    return 0
  fi
  if [ ! -e "$recoverable_prelaunch_path" ] &&
     [ ! -L "$recoverable_prelaunch_path" ] &&
     [ "$(stat -c '%d:%i' "$lock_dir" 2>/dev/null || true)" = \
       "$observed_prelaunch_lock_identity" ] &&
     recoverable_prelaunch_start_lock_is_unchanged; then
    mv -n -T -- "$lock_dir" "$recoverable_prelaunch_path" 2>/dev/null || true
  fi
  return 1
}
# WIRESTRIDE_CURRENT_PRELAUNCH_QUARANTINE_RECOVERY_HELPERS_END

# WIRESTRIDE_CURRENT_START_GUARD_RELEASE_RECOVERY_HELPERS_BEGIN
recoverable_start_guard_release_parent_is_unchanged() {
  recoverable_guard_release_expected=$1
  upgrade_secure_directory "$start_lock_dir" || return 1
  [ "$(stat -c '%d:%i' "$start_lock_dir" 2>/dev/null)" = \
    "$observed_lock_identity" ] || return 1
  if [ "$recoverable_guard_release_expected" -eq 1 ]; then
    [ -d "$recoverable_start_guard_release_path" ] &&
      [ ! -L "$recoverable_start_guard_release_path" ] || return 1
    [ "$(stat -c '%d:%i' "$recoverable_start_guard_release_path" \
         2>/dev/null)" = "$observed_prelaunch_guard_identity" ] || return 1
  else
    [ ! -e "$recoverable_start_guard_release_path" ] &&
      [ ! -L "$recoverable_start_guard_release_path" ] || return 1
  fi
  identity_file_has_exact_value "$start_lock_dir/pid" "$starter_pid" || return 1
  identity_file_has_exact_value \
    "$start_lock_dir/start-time" "$starter_lock_start_time" || return 1
  identity_file_has_exact_value \
    "$start_lock_dir/boot-id" "$starter_lock_boot_id" || return 1
  [ "$(stat -c '%d:%i' "$start_lock_dir/pid" \
       "$start_lock_dir/start-time" "$start_lock_dir/boot-id" 2>/dev/null)" = \
    "$recoverable_guard_release_start_file_identities" ] || return 1
  start_reclaimer_owner_is_abandoned \
    "$starter_pid" "$starter_lock_start_time" "$starter_lock_boot_id"
}

recover_abandoned_start_guard_release() {
  recoverable_start_guard_release_path="$start_lock_dir/watchdog.lock.guard.release"
  if [ ! -e "$recoverable_start_guard_release_path" ] &&
     [ ! -L "$recoverable_start_guard_release_path" ]; then
    return 0
  fi
  recoverable_guard_release_start_file_identities=$(stat -c '%d:%i' \
    "$start_lock_dir/pid" "$start_lock_dir/start-time" \
    "$start_lock_dir/boot-id" 2>/dev/null) || return 1
  read_prelaunch_guard_generation_at \
    "$recoverable_start_guard_release_path" || return 1
  [ "$prelaunch_guard_read_pid" = "$starter_pid" ] &&
    [ "$prelaunch_guard_read_start_time" = "$starter_lock_start_time" ] &&
    [ "$prelaunch_guard_read_boot_id" = "$starter_lock_boot_id" ] || return 1
  observed_prelaunch_guard_identity=$prelaunch_guard_read_identity
  observed_prelaunch_guard_pid=$prelaunch_guard_read_pid
  observed_prelaunch_guard_start_time=$prelaunch_guard_read_start_time
  observed_prelaunch_guard_boot_id=$prelaunch_guard_read_boot_id
  prelaunch_quarantine_path=$recoverable_start_guard_release_path
  prelaunch_quarantine_kind=guard
  prelaunch_quarantine_identity=$observed_prelaunch_guard_identity
  prelaunch_cleanup_outer_pid=$starter_pid
  prelaunch_cleanup_outer_start_time=$starter_lock_start_time
  prelaunch_cleanup_outer_boot_id=$starter_lock_boot_id
  recoverable_start_guard_release_parent_is_unchanged 1 || return 1
  isolate_prelaunch_quarantine_for_cleanup || return 1
  if ! recoverable_start_guard_release_parent_is_unchanged 0; then
    restore_isolated_prelaunch_cleanup || true
    return 1
  fi
  discard_isolated_prelaunch_cleanup
}
# WIRESTRIDE_CURRENT_START_GUARD_RELEASE_RECOVERY_HELPERS_END

start_lock_is_stale() {
  [ -d "$start_lock_dir" ] || return 1
  [ ! -L "$start_lock_dir" ] || return 1
# WIRESTRIDE_CURRENT_FAILED_START_PUBLICATION_START_LOCK_STALE_BARRIER_BEGIN
  [ ! -e "$start_lock_dir/watchdog.lock.failed-start.quarantine" ] &&
    [ ! -L "$start_lock_dir/watchdog.lock.failed-start.quarantine" ] || return 1
# WIRESTRIDE_CURRENT_FAILED_START_PUBLICATION_START_LOCK_STALE_BARRIER_END
  starter_pid=$(cat "$start_lock_dir/pid" 2>/dev/null || true)
  starter_lock_start_time=$(cat "$start_lock_dir/start-time" 2>/dev/null || true)
  starter_lock_boot_id=$(cat "$start_lock_dir/boot-id" 2>/dev/null || true)
  case "$starter_pid" in
    ''|*[!0-9]*|0*)
      now=$(date +%s)
      lock_time=$(stat -c %Y "$start_lock_dir" 2>/dev/null) || return 1
      [ $((now - lock_time)) -gt 60 ] && return 0
      return 1
      ;;
  esac
  case "$starter_lock_start_time" in
    ''|*[!0-9]*)
      kill -0 "$starter_pid" 2>/dev/null || return 0
      process_is_zombie "$starter_pid" && return 0
      [ -r "/proc/$starter_pid/cmdline" ] || return 1
      starter_cmdline=$(tr '\000' ' ' <"/proc/$starter_pid/cmdline" 2>/dev/null || true)
      if ! printf '%s' "$starter_cmdline" | grep -F -- "$root/watchdog.sh"         >/dev/null 2>&1 &&          ! printf '%s' "$starter_cmdline" | grep -F -- "$root/watchdog-"         >/dev/null 2>&1; then
        return 0
      fi
      printf '%s' "$starter_cmdline" | grep -F -- "$root" >/dev/null 2>&1 || return 0
      return 1
      ;;
  esac
  process_is_zombie "$starter_pid" && return 0
  starter_boot_identity_matches=1
  starter_requires_command_identity=0
  case "$starter_lock_boot_id" in
    '') starter_requires_command_identity=1 ;;
    *[!0-9a-f-]*)
      kill -0 "$starter_pid" 2>/dev/null && return 1
      starter_boot_identity_matches=0
      ;;
    *)
      if actual_starter_boot_id=$(read_boot_id 2>/dev/null); then
        [ "$actual_starter_boot_id" = "$starter_lock_boot_id" ] ||           starter_boot_identity_matches=0
      elif kill -0 "$starter_pid" 2>/dev/null; then
        return 1
      else
        starter_boot_identity_matches=0
      fi
      ;;
  esac
  [ "$starter_boot_identity_matches" -eq 1 ] || return 0
  if actual_starter_start_time=$(read_process_start_time "$starter_pid" 2>/dev/null); then
    if [ "$actual_starter_start_time" = "$starter_lock_start_time" ]; then
      if [ "$starter_requires_command_identity" -eq 0 ]; then
        return 1
      fi
      start_owner_command_state=unknown
      if start_owner_command_matches "$starter_pid"; then
        confirmed_starter_start_time=$(read_process_start_time "$starter_pid" 2>/dev/null) ||           return 1
        [ "$confirmed_starter_start_time" = "$starter_lock_start_time" ] && return 1
      fi
      [ "$start_owner_command_state" = mismatched ] || return 1
    fi
  elif kill -0 "$starter_pid" 2>/dev/null; then
    return 1
  fi
  return 0
}

discard_start_lock_candidate() {
# WIRESTRIDE_CURRENT_START_LOCK_CANDIDATE_PRESERVATION_BEGIN
  [ "${preserve_start_lock_candidate:-0}" -eq 0 ] || return 0
  [ -n "${owned_start_lock_candidate_identity:-}" ] || return 0
  [ -d "$start_lock_candidate" ] && [ ! -L "$start_lock_candidate" ] || return 0
  discarded_start_lock_candidate_identity=$(
    stat -c '%d:%i' "$start_lock_candidate" 2>/dev/null
  ) || return 0
  [ "$discarded_start_lock_candidate_identity" = \
    "$owned_start_lock_candidate_identity" ] || return 0
  [ "$(stat -c %u -- "$start_lock_candidate" 2>/dev/null)" = "$(id -u)" ] ||
    return 0
  [ "$(stat -c %a -- "$start_lock_candidate" 2>/dev/null)" = 700 ] ||
    return 0
  start_lock_candidate_cleanup_sequence=${start_lock_candidate_cleanup_sequence:-0}
  start_lock_candidate_cleanup_sequence=$((start_lock_candidate_cleanup_sequence + 1))
  start_lock_candidate_cleanup_path="$root/watchdog-start.candidate.cleanup.$$.$starter_process_start_time.$start_lock_candidate_cleanup_sequence"
  [ ! -e "$start_lock_candidate_cleanup_path" ] &&
    [ ! -L "$start_lock_candidate_cleanup_path" ] || return 0
  mv -n -T -- "$start_lock_candidate" "$start_lock_candidate_cleanup_path" \
    2>/dev/null || return 0
  quarantined_start_lock_candidate_identity=$(
    stat -c '%d:%i' "$start_lock_candidate_cleanup_path" 2>/dev/null
  ) || {
    if [ ! -e "$start_lock_candidate" ] && [ ! -L "$start_lock_candidate" ]; then
      mv -n -T -- "$start_lock_candidate_cleanup_path" "$start_lock_candidate" \
        2>/dev/null || true
    fi
    return 0
  }
  if [ ! -d "$start_lock_candidate_cleanup_path" ] ||
     [ -L "$start_lock_candidate_cleanup_path" ] ||
     [ "$quarantined_start_lock_candidate_identity" != \
       "$owned_start_lock_candidate_identity" ] ||
     [ "$(stat -c %u -- "$start_lock_candidate_cleanup_path" 2>/dev/null)" != \
       "$(id -u)" ] ||
     [ "$(stat -c %a -- "$start_lock_candidate_cleanup_path" 2>/dev/null)" != 700 ]; then
    if [ ! -e "$start_lock_candidate" ] && [ ! -L "$start_lock_candidate" ]; then
      mv -n -T -- "$start_lock_candidate_cleanup_path" "$start_lock_candidate" \
        2>/dev/null || true
    fi
    return 0
  fi
  owned_start_lock_candidate_identity=
  rm -f -- \
    "$start_lock_candidate_cleanup_path/fresh-publish" \
    "$start_lock_candidate_cleanup_path/fresh-publish.pending" \
    "$start_lock_candidate_cleanup_path/pid" \
    "$start_lock_candidate_cleanup_path/start-time" \
    "$start_lock_candidate_cleanup_path/boot-id" 2>/dev/null || true
  rmdir "$start_lock_candidate_cleanup_path" 2>/dev/null || true
  return 0
# WIRESTRIDE_CURRENT_START_LOCK_CANDIDATE_PRESERVATION_END
  rm -f -- "$start_lock_candidate/pid" "$start_lock_candidate/start-time"     "$start_lock_candidate/boot-id" 2>/dev/null || true
  rmdir "$start_lock_candidate" 2>/dev/null || true
}

release_start_lock() {
# WIRESTRIDE_CURRENT_START_LOCK_EXIT_STATUS_BEGIN
  start_lock_exit_status=$?
# WIRESTRIDE_CURRENT_START_LOCK_EXIT_STATUS_END
# WIRESTRIDE_CURRENT_FAILED_START_PUBLICATION_START_LOCK_RELEASE_BARRIER_BEGIN
  if [ -e "$start_lock_dir/watchdog.lock.failed-start.quarantine" ] ||
     [ -L "$start_lock_dir/watchdog.lock.failed-start.quarantine" ]; then
    return 0
  fi
# WIRESTRIDE_CURRENT_FAILED_START_PUBLICATION_START_LOCK_RELEASE_BARRIER_END
# WIRESTRIDE_CURRENT_PRELAUNCH_RELEASE_BEGIN
  discard_start_child_gate || return 0
  discard_compatibility_candidate || true
  discard_compatibility_candidate_stage || true
  close_compatibility_candidate_fd
  release_prelaunch_generation_guard || return 0
  if [ -e "$start_lock_dir/watchdog.lock.prelaunch.quarantine" ] ||
     [ -L "$start_lock_dir/watchdog.lock.prelaunch.quarantine" ]; then
    return 0
  fi
  [ -z "${compatibility_candidate:-}" ] && \
    [ -z "${compatibility_candidate_stage:-}" ] || return 0
# WIRESTRIDE_CURRENT_PRELAUNCH_RELEASE_END
  discard_start_lock_candidate
  discard_start_reclaimer_temp
  [ -n "${acquired_start_lock_identity:-}" ] || return 0
  current_start_lock_identity=$(stat -c '%d:%i' "$start_lock_dir" 2>/dev/null) || {
    acquired_start_lock_identity=
    return 0
  }
  current_starter_pid=$(cat "$start_lock_dir/pid" 2>/dev/null || true)
  current_starter_start_time=$(cat "$start_lock_dir/start-time" 2>/dev/null || true)
  current_starter_boot_id=$(cat "$start_lock_dir/boot-id" 2>/dev/null || true)
  if [ "$current_start_lock_identity" != "$acquired_start_lock_identity" ] ||      [ "$current_starter_pid" != "$$" ] ||      [ "$current_starter_start_time" != "$starter_process_start_time" ] ||      [ "$current_starter_boot_id" != "$starter_boot_id" ]; then
    acquired_start_lock_identity=
    return 0
  fi
# WIRESTRIDE_CURRENT_START_LOCK_RELEASE_BEGIN
  observed_lock_identity=$acquired_start_lock_identity
  observed_starter_pid=$$
  observed_starter_start_time=$starter_process_start_time
  observed_starter_boot_id=$starter_boot_id
  start_lock_release_path="$start_reclaim_recovery_prefix$starter_boot_id.$$.$starter_process_start_time"
  if [ -e "$start_lock_candidate" ] || [ -L "$start_lock_candidate" ] ||
     ! mv -n -T -- "$start_lock_dir" "$start_lock_candidate" 2>/dev/null ||
     [ -e "$start_lock_dir" ] || [ -L "$start_lock_dir" ]; then
    acquired_start_lock_identity=
    return 0
  fi
  if ! observed_start_lock_generation_is_unchanged "$start_lock_candidate"; then
    if [ ! -e "$start_lock_dir" ] && [ ! -L "$start_lock_dir" ]; then
      mv -n -T -- "$start_lock_candidate" "$start_lock_dir" 2>/dev/null || true
    fi
    if [ -e "$start_lock_candidate" ] || [ -L "$start_lock_candidate" ]; then
      preserve_start_lock_candidate=1
    fi
    acquired_start_lock_identity=
    return 0
  fi
  if [ -e "$start_lock_release_path" ] || [ -L "$start_lock_release_path" ] ||
     ! mv -n -T -- "$start_lock_candidate" "$start_lock_release_path" 2>/dev/null ||
     [ -e "$start_lock_candidate" ] || [ -L "$start_lock_candidate" ]; then
    if [ ! -e "$start_lock_dir" ] && [ ! -L "$start_lock_dir" ]; then
      mv -n -T -- "$start_lock_candidate" "$start_lock_dir" 2>/dev/null || true
    fi
    acquired_start_lock_identity=
    return 0
  fi
  if ! observed_start_lock_generation_is_unchanged "$start_lock_release_path"; then
    if [ ! -e "$start_lock_candidate" ] && [ ! -L "$start_lock_candidate" ]; then
      mv -n -T -- "$start_lock_release_path" "$start_lock_candidate" 2>/dev/null || true
    fi
    if [ ! -e "$start_lock_dir" ] && [ ! -L "$start_lock_dir" ]; then
      mv -n -T -- "$start_lock_candidate" "$start_lock_dir" 2>/dev/null || true
    fi
    if [ -e "$start_lock_candidate" ] || [ -L "$start_lock_candidate" ]; then
      preserve_start_lock_candidate=1
    fi
    acquired_start_lock_identity=
    return 0
  fi
  acquired_start_lock_identity=
# WIRESTRIDE_CURRENT_START_LOCK_CHILD_AUTHORITY_BEGIN
  if [ "$start_lock_exit_status" -eq 0 ] &&
     [ "${child_identity_captured:-0}" -eq 1 ]; then
    trap 'exit 75' INT TERM
    child_identity_captured=0
  fi
# WIRESTRIDE_CURRENT_START_LOCK_CHILD_AUTHORITY_END
  observed_recovery_reclaimer_manifest_present=0
  remove_observed_start_lock_recovery "$start_lock_release_path" 2>/dev/null || true
# WIRESTRIDE_CURRENT_START_LOCK_RELEASE_END
}

# WIRESTRIDE_CURRENT_START_LOCK_CANDIDATE_BARRIER_BEGIN
fresh_start_lock_candidate_marker_is_unchanged() {
  fresh_candidate_path=$1
  fresh_candidate_marker_identity=$2
  fresh_candidate_marker="$fresh_candidate_path/fresh-publish"
  current_fresh_candidate_marker_identity=$(
    stat -c '%d:%i' "$fresh_candidate_marker" 2>/dev/null
  ) || return 1
  [ "$current_fresh_candidate_marker_identity" = \
    "$fresh_candidate_marker_identity" ] || return 1
  protocol_file_has_exact_value \
    "$fresh_candidate_marker" "wirestride-start-candidate-fresh-v1" || return 1
  [ "$(stat -c '%d:%i' "$fresh_candidate_marker" 2>/dev/null)" = \
    "$fresh_candidate_marker_identity" ]
}

foreign_start_lock_candidate_publish_layout_is_safe() {
  candidate_publish_path=$1
  candidate_publish_layout_phase=$2
  [ -d "$candidate_publish_path" ] && [ ! -L "$candidate_publish_path" ] ||
    return 1
  [ "$(stat -c %u -- "$candidate_publish_path" 2>/dev/null)" = "$(id -u)" ] ||
    return 1
  [ "$(stat -c %a -- "$candidate_publish_path" 2>/dev/null)" = 700 ] ||
    return 1
  case "$candidate_publish_layout_phase" in
    publishing)
      [ ! -e "$candidate_publish_path/fresh-publish" ] &&
        [ ! -L "$candidate_publish_path/fresh-publish" ] || return 1
      ;;
    committing)
      [ ! -e "$candidate_publish_path/fresh-publish.pending" ] &&
        [ ! -L "$candidate_publish_path/fresh-publish.pending" ] || return 1
      ;;
    complete) ;;
    *) return 1 ;;
  esac
  for candidate_publish_entry in \
    "$candidate_publish_path"/* \
    "$candidate_publish_path"/.[!.]* \
    "$candidate_publish_path"/..?*; do
    [ -e "$candidate_publish_entry" ] || [ -L "$candidate_publish_entry" ] ||
      continue
    case "$candidate_publish_entry" in
      "$candidate_publish_path/pid"|"$candidate_publish_path/start-time"|"$candidate_publish_path/boot-id") ;;
      "$candidate_publish_path/fresh-publish")
        case "$candidate_publish_layout_phase" in
          committing|complete) ;;
          *) return 1 ;;
        esac
        ;;
      "$candidate_publish_path/fresh-publish.pending")
        [ "$candidate_publish_layout_phase" = publishing ] || return 1
        ;;
      *) return 1 ;;
    esac
    [ -f "$candidate_publish_entry" ] && [ ! -L "$candidate_publish_entry" ] ||
      return 1
    [ "$(stat -c %u -- "$candidate_publish_entry" 2>/dev/null)" = "$(id -u)" ] ||
      return 1
    [ "$(stat -c %h -- "$candidate_publish_entry" 2>/dev/null)" = 1 ] ||
      return 1
    [ "$(stat -c %a -- "$candidate_publish_entry" 2>/dev/null)" = 600 ] ||
      return 1
  done
  if [ "$candidate_publish_layout_phase" = publishing ]; then
    [ ! -e "$candidate_publish_path/fresh-publish" ] &&
      [ ! -L "$candidate_publish_path/fresh-publish" ]
    return
  fi
  [ -f "$candidate_publish_path/fresh-publish" ] &&
    [ ! -L "$candidate_publish_path/fresh-publish" ] &&
    [ "$(stat -c %u -- "$candidate_publish_path/fresh-publish" 2>/dev/null)" = \
      "$(id -u)" ] &&
    [ "$(stat -c %h -- "$candidate_publish_path/fresh-publish" 2>/dev/null)" = 1 ] &&
    [ "$(stat -c %a -- "$candidate_publish_path/fresh-publish" 2>/dev/null)" = 600 ] &&
    [ ! -e "$candidate_publish_path/fresh-publish.pending" ] &&
    [ ! -L "$candidate_publish_path/fresh-publish.pending" ] || return 1
  if [ "$candidate_publish_layout_phase" = committing ]; then
    return 0
  fi
  protocol_file_has_exact_value \
    "$candidate_publish_path/fresh-publish" \
    "wirestride-start-candidate-fresh-v1"
}

observe_publishing_foreign_start_lock_candidate_generation() {
  publishing_candidate_path=$1
  publishing_candidate_identity=$(
    stat -c '%d:%i' "$publishing_candidate_path" 2>/dev/null
  ) || return 1
  foreign_start_lock_candidate_publish_layout_is_safe \
    "$publishing_candidate_path" publishing || return 1
  [ "$(stat -c '%d:%i' "$publishing_candidate_path" 2>/dev/null)" = \
    "$publishing_candidate_identity" ] || return 1
  foreign_start_lock_candidate_publish_layout_is_safe \
    "$publishing_candidate_path" publishing || return 1
  [ "$(stat -c '%d:%i' "$publishing_candidate_path" 2>/dev/null)" = \
    "$publishing_candidate_identity" ]
}

owned_start_lock_candidate_is_unchanged() {
  [ -d "$start_lock_candidate" ] && [ ! -L "$start_lock_candidate" ] || return 1
  [ "$(stat -c '%d:%i' "$start_lock_candidate" 2>/dev/null)" = \
    "$candidate_lock_identity" ] || return 1
  [ "$(cat "$start_lock_candidate/pid" 2>/dev/null || true)" = "$$" ] &&
    [ "$(cat "$start_lock_candidate/start-time" 2>/dev/null || true)" = \
      "$starter_process_start_time" ] &&
    [ "$(cat "$start_lock_candidate/boot-id" 2>/dev/null || true)" = \
      "$starter_boot_id" ]
}

retire_owned_fresh_start_lock_candidate_marker() {
  owned_start_lock_candidate_is_unchanged || return 1
  fresh_start_lock_candidate_marker_is_unchanged \
    "$start_lock_candidate" "$owned_fresh_start_lock_candidate_marker_identity" ||
    return 1
  rm -f -- "$start_lock_candidate/fresh-publish" || return 1
  [ ! -e "$start_lock_candidate/fresh-publish" ] &&
    [ ! -L "$start_lock_candidate/fresh-publish" ] || return 1
  owned_start_lock_candidate_is_unchanged
}

unresolved_foreign_start_lock_candidate_is_barrier() {
  unresolved_candidate_path=$1
  unresolved_candidate_owner_pid=$2
  unresolved_candidate_publishing_identity=$3
  unresolved_candidate_prior_state=$4
  unresolved_candidate_prior_identity=$5
  process_is_zombie "$unresolved_candidate_owner_pid" && return 1
  kill -0 "$unresolved_candidate_owner_pid" 2>/dev/null || return 1
  observed_foreign_start_lock_candidate=$unresolved_candidate_path
  observed_foreign_start_lock_candidate_identity=
  observed_foreign_start_lock_candidate_state=unknown
  observed_foreign_start_lock_candidate_was_fresh=0
  if [ -d "$unresolved_candidate_path" ] &&
     [ ! -L "$unresolved_candidate_path" ]; then
    unresolved_candidate_identity=$(
      stat -c '%d:%i' "$unresolved_candidate_path" 2>/dev/null
    ) || unresolved_candidate_identity=
    if [ -n "$unresolved_candidate_identity" ] &&
       [ -d "$unresolved_candidate_path" ] &&
       [ ! -L "$unresolved_candidate_path" ] &&
       [ "$(stat -c '%d:%i' "$unresolved_candidate_path" 2>/dev/null)" = \
         "$unresolved_candidate_identity" ]; then
      observed_foreign_start_lock_candidate_identity=$unresolved_candidate_identity
    fi
  fi
  unresolved_candidate_was_unknown=0
  unresolved_candidate_was_resolved=0
  if [ "$unresolved_candidate_prior_state" = unknown ] &&
     { [ -z "$unresolved_candidate_prior_identity" ] ||
       [ -z "$observed_foreign_start_lock_candidate_identity" ] ||
       [ "$observed_foreign_start_lock_candidate_identity" = \
         "$unresolved_candidate_prior_identity" ]; }; then
    unresolved_candidate_was_unknown=1
  elif [ "$unresolved_candidate_prior_state" = resolved ] &&
       [ -n "$unresolved_candidate_prior_identity" ] &&
       { [ -z "$observed_foreign_start_lock_candidate_identity" ] ||
         [ "$observed_foreign_start_lock_candidate_identity" = \
           "$unresolved_candidate_prior_identity" ]; }; then
    unresolved_candidate_was_resolved=1
  fi
  unresolved_candidate_promotion_identity=$unresolved_candidate_publishing_identity
  if [ -z "$unresolved_candidate_promotion_identity" ] &&
     [ "$unresolved_candidate_prior_state" = publishing ] &&
     [ -n "$unresolved_candidate_prior_identity" ] &&
     [ "$observed_foreign_start_lock_candidate_identity" = \
       "$unresolved_candidate_prior_identity" ]; then
    unresolved_candidate_promotion_identity=$unresolved_candidate_prior_identity
  fi
  if [ "$unresolved_candidate_was_unknown" -eq 0 ] &&
     [ "$unresolved_candidate_was_resolved" -eq 0 ] &&
     [ -n "$unresolved_candidate_promotion_identity" ] &&
     [ "$(stat -c '%d:%i' "$unresolved_candidate_path" 2>/dev/null)" = \
       "$unresolved_candidate_promotion_identity" ] &&
     { foreign_start_lock_candidate_publish_layout_is_safe \
         "$unresolved_candidate_path" publishing ||
       foreign_start_lock_candidate_publish_layout_is_safe \
         "$unresolved_candidate_path" committing ||
       foreign_start_lock_candidate_publish_layout_is_safe \
         "$unresolved_candidate_path" complete; } &&
     [ "$(stat -c '%d:%i' "$unresolved_candidate_path" 2>/dev/null)" = \
       "$unresolved_candidate_promotion_identity" ] &&
     ! process_is_zombie "$unresolved_candidate_owner_pid" &&
     kill -0 "$unresolved_candidate_owner_pid" 2>/dev/null; then
    observed_foreign_start_lock_candidate_identity=$unresolved_candidate_promotion_identity
    observed_foreign_start_lock_candidate_state=publishing
    observed_foreign_start_lock_candidate_was_fresh=0
  fi
  return 0
}

read_foreign_start_lock_candidate() {
  foreign_start_lock_candidate=$1
  foreign_start_lock_candidate_suffix=$2
  [ -d "$foreign_start_lock_candidate" ] &&
    [ ! -L "$foreign_start_lock_candidate" ] || return 1
  foreign_start_lock_candidate_identity=$(
    stat -c '%d:%i' "$foreign_start_lock_candidate" 2>/dev/null
  ) || return 1
  foreign_start_lock_candidate_pid=$(cat \
    "$foreign_start_lock_candidate/pid" 2>/dev/null) || return 1
  foreign_start_lock_candidate_start_time=$(cat \
    "$foreign_start_lock_candidate/start-time" 2>/dev/null) || return 1
  foreign_start_lock_candidate_boot_id=$(cat \
    "$foreign_start_lock_candidate/boot-id" 2>/dev/null) || return 1
  foreign_start_lock_candidate_is_fresh_publish=0
  if [ -e "$foreign_start_lock_candidate/fresh-publish.pending" ] ||
     [ -L "$foreign_start_lock_candidate/fresh-publish.pending" ]; then
    return 1
  fi
  foreign_start_lock_candidate_marker="$foreign_start_lock_candidate/fresh-publish"
  if [ -e "$foreign_start_lock_candidate_marker" ] ||
     [ -L "$foreign_start_lock_candidate_marker" ]; then
    foreign_start_lock_candidate_marker_identity=$(
      stat -c '%d:%i' "$foreign_start_lock_candidate_marker" 2>/dev/null
    ) || return 1
    fresh_start_lock_candidate_marker_is_unchanged \
      "$foreign_start_lock_candidate" \
      "$foreign_start_lock_candidate_marker_identity" || return 1
    foreign_start_lock_candidate_is_fresh_publish=1
  fi
  case "$foreign_start_lock_candidate_pid" in
    ''|*[!0-9]*|0*) return 1 ;;
  esac
  [ "$foreign_start_lock_candidate_suffix" = \
    "$foreign_start_lock_candidate_pid" ] || return 1
  case "$foreign_start_lock_candidate_start_time" in
    ''|*[!0-9]*) return 1 ;;
  esac
  case "$foreign_start_lock_candidate_boot_id" in
    ''|*[!0-9a-f-]*) return 1 ;;
  esac
}

fresh_foreign_start_lock_candidate_is_barrier() {
  fresh_candidate_publish_phase=$1
  case "$fresh_candidate_publish_phase" in
    prepublish)
      [ "$foreign_start_lock_candidate_pid" -lt "$$" ]
      ;;
    postpublish)
      return 1
      ;;
    *)
      return 0
      ;;
  esac
}

observe_fresh_start_reclaimer_owner_identity() {
  fresh_owner_pid=$1
  fresh_owner_start_time=$2
  fresh_owner_boot_id=$3
  fresh_start_reclaimer_owner_identity_state=unknown
  if fresh_current_boot_id=$(read_boot_id 2>/dev/null); then
    if [ "$fresh_current_boot_id" != "$fresh_owner_boot_id" ]; then
      fresh_start_reclaimer_owner_identity_state=abandoned
      return 0
    fi
  elif kill -0 "$fresh_owner_pid" 2>/dev/null; then
    return 0
  else
    fresh_start_reclaimer_owner_identity_state=abandoned
    return 0
  fi
  if process_is_zombie "$fresh_owner_pid"; then
    fresh_start_reclaimer_owner_identity_state=abandoned
    return 0
  fi
  if fresh_actual_start_time=$(
    read_process_start_time "$fresh_owner_pid" 2>/dev/null
  ); then
    if [ "$fresh_actual_start_time" = "$fresh_owner_start_time" ]; then
      fresh_start_reclaimer_owner_identity_state=current
    else
      fresh_start_reclaimer_owner_identity_state=abandoned
    fi
  elif ! kill -0 "$fresh_owner_pid" 2>/dev/null; then
    fresh_start_reclaimer_owner_identity_state=abandoned
  fi
  return 0
}

prove_safe_retiring_start_lock_candidate_generation() {
  retiring_candidate_path=$1
  retiring_candidate_suffix=$2
  retiring_candidate_expected_identity=$3
  [ -n "$retiring_candidate_expected_identity" ] || return 1
  read_foreign_start_lock_candidate \
    "$retiring_candidate_path" "$retiring_candidate_suffix" || return 1
  [ "$foreign_start_lock_candidate_identity" = \
    "$retiring_candidate_expected_identity" ] || return 1
  [ "$foreign_start_lock_candidate_is_fresh_publish" -eq 0 ] || return 1
  foreign_start_lock_candidate_publish_layout_is_safe \
    "$retiring_candidate_path" publishing || return 1
  observed_lock_identity=$foreign_start_lock_candidate_identity
  observed_starter_pid=$foreign_start_lock_candidate_pid
  observed_starter_start_time=$foreign_start_lock_candidate_start_time
  observed_starter_boot_id=$foreign_start_lock_candidate_boot_id
  observed_start_lock_generation_is_unchanged \
    "$retiring_candidate_path" || return 1
  observe_fresh_start_reclaimer_owner_identity \
    "$foreign_start_lock_candidate_pid" \
    "$foreign_start_lock_candidate_start_time" \
    "$foreign_start_lock_candidate_boot_id"
  [ "$fresh_start_reclaimer_owner_identity_state" = current ] || return 1
  foreign_start_lock_candidate_publish_layout_is_safe \
    "$retiring_candidate_path" publishing || return 1
  observed_start_lock_generation_is_unchanged \
    "$retiring_candidate_path" || return 1
  observe_fresh_start_reclaimer_owner_identity \
    "$foreign_start_lock_candidate_pid" \
    "$foreign_start_lock_candidate_start_time" \
    "$foreign_start_lock_candidate_boot_id"
  [ "$fresh_start_reclaimer_owner_identity_state" = current ] || return 1
  foreign_start_lock_candidate_publish_layout_is_safe \
    "$retiring_candidate_path" publishing || return 1
  observed_start_lock_generation_is_unchanged \
    "$retiring_candidate_path" || return 1
  safe_retiring_start_lock_candidate=$retiring_candidate_path
  safe_retiring_start_lock_candidate_suffix=$retiring_candidate_suffix
  safe_retiring_start_lock_candidate_identity=$foreign_start_lock_candidate_identity
  safe_retiring_start_lock_candidate_pid=$foreign_start_lock_candidate_pid
  safe_retiring_start_lock_candidate_start_time=$foreign_start_lock_candidate_start_time
  safe_retiring_start_lock_candidate_boot_id=$foreign_start_lock_candidate_boot_id
}

safe_retiring_start_lock_candidate_generation_is_unchanged() {
  read_foreign_start_lock_candidate \
    "$safe_retiring_start_lock_candidate" \
    "$safe_retiring_start_lock_candidate_suffix" || return 1
  [ "$foreign_start_lock_candidate_identity" = \
    "$safe_retiring_start_lock_candidate_identity" ] || return 1
  [ "$foreign_start_lock_candidate_pid" = \
    "$safe_retiring_start_lock_candidate_pid" ] || return 1
  [ "$foreign_start_lock_candidate_start_time" = \
    "$safe_retiring_start_lock_candidate_start_time" ] || return 1
  [ "$foreign_start_lock_candidate_boot_id" = \
    "$safe_retiring_start_lock_candidate_boot_id" ] || return 1
  [ "$foreign_start_lock_candidate_is_fresh_publish" -eq 0 ] || return 1
  foreign_start_lock_candidate_publish_layout_is_safe \
    "$safe_retiring_start_lock_candidate" publishing || return 1
  observed_lock_identity=$foreign_start_lock_candidate_identity
  observed_starter_pid=$foreign_start_lock_candidate_pid
  observed_starter_start_time=$foreign_start_lock_candidate_start_time
  observed_starter_boot_id=$foreign_start_lock_candidate_boot_id
  observed_start_lock_generation_is_unchanged \
    "$safe_retiring_start_lock_candidate" || return 1
  observe_fresh_start_reclaimer_owner_identity \
    "$foreign_start_lock_candidate_pid" \
    "$foreign_start_lock_candidate_start_time" \
    "$foreign_start_lock_candidate_boot_id"
  [ "$fresh_start_reclaimer_owner_identity_state" = current ] || return 1
  foreign_start_lock_candidate_publish_layout_is_safe \
    "$safe_retiring_start_lock_candidate" publishing || return 1
  observed_start_lock_generation_is_unchanged \
    "$safe_retiring_start_lock_candidate"
}

wait_for_safe_retiring_start_lock_candidate_resolution() {
  while [ -e "$safe_retiring_start_lock_candidate" ] ||
        [ -L "$safe_retiring_start_lock_candidate" ]; do
    start_budget_has_time_for 1 || return 1
    if ! safe_retiring_start_lock_candidate_generation_is_unchanged; then
      [ ! -e "$safe_retiring_start_lock_candidate" ] &&
        [ ! -L "$safe_retiring_start_lock_candidate" ] && return 0
      return 1
    fi
    sleep 0.1 || return 1
  done
  [ ! -e "$safe_retiring_start_lock_candidate" ] &&
    [ ! -L "$safe_retiring_start_lock_candidate" ]
}

foreign_start_lock_candidate_owner_is_abandoned() {
  if [ "$foreign_start_lock_candidate_is_fresh_publish" -eq 1 ]; then
    observe_fresh_start_reclaimer_owner_identity \
      "$foreign_start_lock_candidate_pid" \
      "$foreign_start_lock_candidate_start_time" \
      "$foreign_start_lock_candidate_boot_id"
    [ "$fresh_start_reclaimer_owner_identity_state" = abandoned ]
    return
  fi
  start_reclaimer_owner_is_abandoned \
    "$foreign_start_lock_candidate_pid" \
    "$foreign_start_lock_candidate_start_time" \
    "$foreign_start_lock_candidate_boot_id"
}

foreign_start_lock_candidate_generation_is_unchanged() {
  observed_start_lock_generation_is_unchanged \
    "$tracked_foreign_start_lock_candidate" || return 1
  [ "$foreign_start_lock_candidate_is_fresh_publish" -eq 0 ] ||
    fresh_start_lock_candidate_marker_is_unchanged \
      "$tracked_foreign_start_lock_candidate" \
      "$foreign_start_lock_candidate_marker_identity"
}

different_observed_foreign_start_candidate_is_current_fresh_generation() {
  [ -n "${observed_foreign_start_lock_candidate_identity:-}" ] || return 1
  [ "$foreign_start_lock_candidate_identity" != \
    "$observed_foreign_start_lock_candidate_identity" ] || return 1
  [ "$foreign_start_lock_candidate_is_fresh_publish" -eq 1 ] || return 1
  if abandoned_start_candidate_generation_is_preserved \
       "$tracked_foreign_start_lock_candidate"; then
    return 1
  fi
  observed_lock_identity=$foreign_start_lock_candidate_identity
  observed_starter_pid=$foreign_start_lock_candidate_pid
  observed_starter_start_time=$foreign_start_lock_candidate_start_time
  observed_starter_boot_id=$foreign_start_lock_candidate_boot_id
  foreign_start_lock_candidate_publish_layout_is_safe \
    "$tracked_foreign_start_lock_candidate" complete || return 1
  foreign_start_lock_candidate_generation_is_unchanged || return 1
  observe_fresh_start_reclaimer_owner_identity \
    "$foreign_start_lock_candidate_pid" \
    "$foreign_start_lock_candidate_start_time" \
    "$foreign_start_lock_candidate_boot_id"
  [ "$fresh_start_reclaimer_owner_identity_state" = current ] || return 1
  foreign_start_lock_candidate_publish_layout_is_safe \
    "$tracked_foreign_start_lock_candidate" complete || return 1
  foreign_start_lock_candidate_generation_is_unchanged || return 1
  observe_fresh_start_reclaimer_owner_identity \
    "$foreign_start_lock_candidate_pid" \
    "$foreign_start_lock_candidate_start_time" \
    "$foreign_start_lock_candidate_boot_id"
  [ "$fresh_start_reclaimer_owner_identity_state" = current ] || return 1
  foreign_start_lock_candidate_publish_layout_is_safe \
    "$tracked_foreign_start_lock_candidate" complete || return 1
  foreign_start_lock_candidate_generation_is_unchanged
}

final_start_candidate_retired_safely() (
  while [ -e "$tracked_foreign_start_lock_candidate" ] ||
        [ -L "$tracked_foreign_start_lock_candidate" ]; do
    abandoned_start_candidate_generation_is_preserved \
      "$tracked_foreign_start_lock_candidate" && return 1
    start_budget_has_time_for 1 || return 1
    if [ -z "$final_candidate_read_identity" ] ||
       [ ! -d "$tracked_foreign_start_lock_candidate" ] ||
       [ -L "$tracked_foreign_start_lock_candidate" ] ||
       [ "$(stat -c '%d:%i' "$tracked_foreign_start_lock_candidate" \
         2>/dev/null || true)" != "$final_candidate_read_identity" ]; then
      [ ! -e "$tracked_foreign_start_lock_candidate" ] &&
        [ ! -L "$tracked_foreign_start_lock_candidate" ]
      return
    fi
    sleep 0.1 || return 1
  done
  [ ! -e "$tracked_foreign_start_lock_candidate" ] &&
    [ ! -L "$tracked_foreign_start_lock_candidate" ]
)

observed_start_candidate_completed_as_current_fresh_generation() {
  case "${observed_foreign_start_lock_candidate_state:-}" in
    publishing) ;;
    resolved)
      [ "${observed_foreign_start_lock_candidate_was_fresh:-0}" -eq 1 ] || return 1
      ;;
    *) return 1 ;;
  esac
  [ -n "${observed_foreign_start_lock_candidate_identity:-}" ] || return 1
  [ "$foreign_start_lock_candidate_identity" = \
    "$observed_foreign_start_lock_candidate_identity" ] || return 1
  [ "$foreign_start_lock_candidate_is_fresh_publish" -eq 1 ] || return 1
  if abandoned_start_candidate_generation_is_preserved \
       "$tracked_foreign_start_lock_candidate"; then
    return 1
  fi
  observed_lock_identity=$foreign_start_lock_candidate_identity
  observed_starter_pid=$foreign_start_lock_candidate_pid
  observed_starter_start_time=$foreign_start_lock_candidate_start_time
  observed_starter_boot_id=$foreign_start_lock_candidate_boot_id
  foreign_start_lock_candidate_publish_layout_is_safe \
    "$tracked_foreign_start_lock_candidate" complete || return 1
  foreign_start_lock_candidate_generation_is_unchanged || return 1
  observe_fresh_start_reclaimer_owner_identity \
    "$foreign_start_lock_candidate_pid" \
    "$foreign_start_lock_candidate_start_time" \
    "$foreign_start_lock_candidate_boot_id"
  [ "$fresh_start_reclaimer_owner_identity_state" = current ] || return 1
  foreign_start_lock_candidate_publish_layout_is_safe \
    "$tracked_foreign_start_lock_candidate" complete || return 1
  foreign_start_lock_candidate_generation_is_unchanged || return 1
  observe_fresh_start_reclaimer_owner_identity \
    "$foreign_start_lock_candidate_pid" \
    "$foreign_start_lock_candidate_start_time" \
    "$foreign_start_lock_candidate_boot_id"
  [ "$fresh_start_reclaimer_owner_identity_state" = current ] || return 1
  foreign_start_lock_candidate_publish_layout_is_safe \
    "$tracked_foreign_start_lock_candidate" complete || return 1
  foreign_start_lock_candidate_generation_is_unchanged
}

revalidate_preserved_abandoned_start_candidates() {
  [ -n "${preserved_abandoned_start_candidate_generations:-}" ] || return 0
  while IFS= read -r tracked_foreign_start_lock_candidate; do
    [ -n "$tracked_foreign_start_lock_candidate" ] || continue
    IFS= read -r tracked_foreign_start_lock_candidate_identity || return 1
    if [ ! -e "$tracked_foreign_start_lock_candidate" ] &&
       [ ! -L "$tracked_foreign_start_lock_candidate" ]; then
      return 1
    fi
    [ -d "$tracked_foreign_start_lock_candidate" ] &&
      [ ! -L "$tracked_foreign_start_lock_candidate" ] || return 1
    [ "$(stat -c '%d:%i' "$tracked_foreign_start_lock_candidate" 2>/dev/null)" = \
      "$tracked_foreign_start_lock_candidate_identity" ] || return 1
    tracked_foreign_start_lock_candidate_suffix=${tracked_foreign_start_lock_candidate#"$root/watchdog-start.candidate."}
    read_foreign_start_lock_candidate \
      "$tracked_foreign_start_lock_candidate" \
      "$tracked_foreign_start_lock_candidate_suffix" || return 1
    [ "$foreign_start_lock_candidate_identity" = \
      "$tracked_foreign_start_lock_candidate_identity" ] || return 1
    foreign_start_lock_candidate_owner_is_abandoned || return 1
    observed_lock_identity=$foreign_start_lock_candidate_identity
    observed_starter_pid=$foreign_start_lock_candidate_pid
    observed_starter_start_time=$foreign_start_lock_candidate_start_time
    observed_starter_boot_id=$foreign_start_lock_candidate_boot_id
    foreign_start_lock_candidate_generation_is_unchanged || return 1
    foreign_start_lock_candidate_owner_is_abandoned || return 1
    foreign_start_lock_candidate_generation_is_unchanged || return 1
  done <<EOF
${preserved_abandoned_start_candidate_generations:-}
EOF
  return 0
}

final_start_candidate_gate() {
  start_candidate_final_revalidation_failed=0
  if revalidate_preserved_abandoned_start_candidates; then
    return 0
  fi
  start_candidate_final_revalidation_failed=1
  return 1
}

live_foreign_start_lock_candidate_exists() {
  candidate_publish_phase=$1
  for foreign_start_lock_candidate in "$root"/watchdog-start.candidate.*; do
    [ "$foreign_start_lock_candidate" = "$start_lock_candidate" ] && continue
    foreign_start_lock_candidate_suffix=${foreign_start_lock_candidate#"$root/watchdog-start.candidate."}
    case "$foreign_start_lock_candidate_suffix" in
      ''|*[!0-9]*|0*) continue ;;
    esac
    foreign_start_lock_candidate_prior_state=
    foreign_start_lock_candidate_prior_identity=
    foreign_start_lock_candidate_prior_was_fresh=0
    if [ "${observed_foreign_start_lock_candidate:-}" = \
         "$foreign_start_lock_candidate" ]; then
      case "${observed_foreign_start_lock_candidate_state:-}" in
        unknown|resolved|publishing)
          foreign_start_lock_candidate_prior_state=$observed_foreign_start_lock_candidate_state
          foreign_start_lock_candidate_prior_identity=$observed_foreign_start_lock_candidate_identity
          foreign_start_lock_candidate_prior_was_fresh=${observed_foreign_start_lock_candidate_was_fresh:-0}
          ;;
      esac
    fi
    foreign_start_lock_candidate_publishing_identity=
    if observe_publishing_foreign_start_lock_candidate_generation \
         "$foreign_start_lock_candidate"; then
      foreign_start_lock_candidate_publishing_identity=$publishing_candidate_identity
    fi
    if ! read_foreign_start_lock_candidate \
      "$foreign_start_lock_candidate" \
      "$foreign_start_lock_candidate_suffix"; then
      if [ ! -e "$foreign_start_lock_candidate" ] &&
         [ ! -L "$foreign_start_lock_candidate" ]; then
        continue
      fi
      if unresolved_foreign_start_lock_candidate_is_barrier \
        "$foreign_start_lock_candidate" \
        "$foreign_start_lock_candidate_suffix" \
        "$foreign_start_lock_candidate_publishing_identity" \
        "$foreign_start_lock_candidate_prior_state" \
        "$foreign_start_lock_candidate_prior_identity"; then
        case "$foreign_start_lock_candidate_prior_state" in
          resolved|publishing)
            if [ -n "$foreign_start_lock_candidate_prior_identity" ] &&
               prove_safe_retiring_start_lock_candidate_generation \
                 "$foreign_start_lock_candidate" \
                 "$foreign_start_lock_candidate_suffix" \
                 "$foreign_start_lock_candidate_prior_identity"; then
              observed_foreign_start_lock_candidate=$foreign_start_lock_candidate
              observed_foreign_start_lock_candidate_identity=$safe_retiring_start_lock_candidate_identity
              observed_foreign_start_lock_candidate_state=unknown
              observed_foreign_start_lock_candidate_was_fresh=0
              safe_retiring_start_lock_candidate_barrier=1
            fi
            ;;
        esac
        if [ ! -e "$foreign_start_lock_candidate" ] &&
           [ ! -L "$foreign_start_lock_candidate" ]; then
          continue
        fi
        if [ "$safe_retiring_start_lock_candidate_barrier" -eq 0 ] &&
           [ "$observed_foreign_start_lock_candidate_state" = publishing ] &&
           [ -n "$observed_foreign_start_lock_candidate_identity" ] &&
           [ "$(stat -c '%d:%i' "$foreign_start_lock_candidate" 2>/dev/null)" = \
             "$observed_foreign_start_lock_candidate_identity" ] &&
           ! process_is_zombie "$foreign_start_lock_candidate_suffix" &&
           kill -0 "$foreign_start_lock_candidate_suffix" 2>/dev/null; then
          fresh_start_lock_order_barrier=1
        fi
        return 0
      fi
      continue
    fi
    foreign_start_lock_candidate_was_unknown=0
    foreign_start_lock_candidate_was_resolved=0
    foreign_start_lock_candidate_was_publishing=0
    if [ "$foreign_start_lock_candidate_prior_state" = unknown ] &&
       { [ -z "$foreign_start_lock_candidate_prior_identity" ] ||
         [ "$foreign_start_lock_candidate_identity" = \
           "$foreign_start_lock_candidate_prior_identity" ]; }; then
      foreign_start_lock_candidate_was_unknown=1
    elif [ "$foreign_start_lock_candidate_prior_state" = resolved ] &&
         [ -n "$foreign_start_lock_candidate_prior_identity" ] &&
         [ "$foreign_start_lock_candidate_identity" = \
           "$foreign_start_lock_candidate_prior_identity" ]; then
      foreign_start_lock_candidate_was_resolved=1
    elif [ "$foreign_start_lock_candidate_prior_state" = publishing ] &&
         [ -n "$foreign_start_lock_candidate_prior_identity" ] &&
         [ "$foreign_start_lock_candidate_identity" = \
           "$foreign_start_lock_candidate_prior_identity" ]; then
      foreign_start_lock_candidate_was_publishing=1
    fi
    foreign_start_lock_candidate_observation_state=resolved
    if [ "$foreign_start_lock_candidate_was_unknown" -eq 1 ]; then
      foreign_start_lock_candidate_observation_state=unknown
    elif [ "$foreign_start_lock_candidate_was_publishing" -eq 1 ]; then
      foreign_start_lock_candidate_observation_state=unknown
    fi
    foreign_start_lock_candidate_publish_evidence_identity=$foreign_start_lock_candidate_publishing_identity
    if [ "$foreign_start_lock_candidate_was_publishing" -eq 1 ]; then
      foreign_start_lock_candidate_publish_evidence_identity=$foreign_start_lock_candidate_prior_identity
    fi
    if [ "$foreign_start_lock_candidate_was_unknown" -eq 0 ] &&
       [ "$foreign_start_lock_candidate_was_resolved" -eq 0 ] &&
       [ -n "$foreign_start_lock_candidate_publish_evidence_identity" ] &&
       [ "$foreign_start_lock_candidate_identity" = \
         "$foreign_start_lock_candidate_publish_evidence_identity" ]; then
      candidate_publish_layout_is_safe=0
      if [ "$foreign_start_lock_candidate_is_fresh_publish" -eq 1 ]; then
        if foreign_start_lock_candidate_publish_layout_is_safe \
             "$foreign_start_lock_candidate" complete; then
          candidate_publish_layout_is_safe=1
        fi
      else
        if foreign_start_lock_candidate_publish_layout_is_safe \
             "$foreign_start_lock_candidate" publishing ||
           foreign_start_lock_candidate_publish_layout_is_safe \
             "$foreign_start_lock_candidate" committing ||
           foreign_start_lock_candidate_publish_layout_is_safe \
             "$foreign_start_lock_candidate" complete; then
          candidate_publish_layout_is_safe=1
        fi
      fi
      if [ "$candidate_publish_layout_is_safe" -eq 1 ] &&
         [ "$(stat -c '%d:%i' "$foreign_start_lock_candidate" 2>/dev/null)" = \
           "$foreign_start_lock_candidate_publish_evidence_identity" ]; then
        foreign_start_lock_candidate_observation_state=publishing
      fi
    elif [ "$foreign_start_lock_candidate_was_unknown" -eq 0 ] &&
         [ "$foreign_start_lock_candidate_was_resolved" -eq 0 ] &&
         [ "$foreign_start_lock_candidate_is_fresh_publish" -eq 1 ] &&
         foreign_start_lock_candidate_publish_layout_is_safe \
           "$foreign_start_lock_candidate" complete &&
         [ "$(stat -c '%d:%i' "$foreign_start_lock_candidate" 2>/dev/null)" = \
           "$foreign_start_lock_candidate_identity" ]; then
      foreign_start_lock_candidate_observation_state=resolved
    fi
    if [ "$foreign_start_lock_candidate_is_fresh_publish" -eq 1 ]; then
      observe_fresh_start_reclaimer_owner_identity \
        "$foreign_start_lock_candidate_pid" \
        "$foreign_start_lock_candidate_start_time" \
        "$foreign_start_lock_candidate_boot_id"
      case "$fresh_start_reclaimer_owner_identity_state" in
        abandoned)
          abandoned_start_candidate_generation_is_preserved \
            "$foreign_start_lock_candidate" && continue
          observed_foreign_start_lock_candidate=$foreign_start_lock_candidate
          observed_foreign_start_lock_candidate_identity=$foreign_start_lock_candidate_identity
          observed_foreign_start_lock_candidate_state=$foreign_start_lock_candidate_observation_state
          observed_foreign_start_lock_candidate_was_fresh=0
          return 0
          ;;
        current) ;;
        *)
          observed_foreign_start_lock_candidate=$foreign_start_lock_candidate
          observed_foreign_start_lock_candidate_identity=$foreign_start_lock_candidate_identity
          observed_foreign_start_lock_candidate_state=$foreign_start_lock_candidate_observation_state
          observed_foreign_start_lock_candidate_was_fresh=0
          return 0
          ;;
      esac
    else
      observed_foreign_start_lock_candidate=$foreign_start_lock_candidate
      observed_foreign_start_lock_candidate_identity=$foreign_start_lock_candidate_identity
      observed_foreign_start_lock_candidate_state=$foreign_start_lock_candidate_observation_state
      observed_foreign_start_lock_candidate_was_fresh=0
      if start_reclaimer_owner_is_abandoned \
           "$foreign_start_lock_candidate_pid" \
           "$foreign_start_lock_candidate_start_time" \
           "$foreign_start_lock_candidate_boot_id"; then
        abandoned_start_candidate_generation_is_preserved \
          "$foreign_start_lock_candidate" && continue
        return 0
      fi
      observed_foreign_start_lock_candidate=
      observed_foreign_start_lock_candidate_identity=
      observed_foreign_start_lock_candidate_state=
      observed_foreign_start_lock_candidate_was_fresh=
    fi
    observed_lock_identity=$foreign_start_lock_candidate_identity
    observed_starter_pid=$foreign_start_lock_candidate_pid
    observed_starter_start_time=$foreign_start_lock_candidate_start_time
    observed_starter_boot_id=$foreign_start_lock_candidate_boot_id
    if ! observed_start_lock_generation_is_unchanged \
      "$foreign_start_lock_candidate"; then
      observed_foreign_start_lock_candidate=$foreign_start_lock_candidate
      observed_foreign_start_lock_candidate_identity=$foreign_start_lock_candidate_identity
      observed_foreign_start_lock_candidate_state=$foreign_start_lock_candidate_observation_state
      observed_foreign_start_lock_candidate_was_fresh=0
      return 0
    fi
    if [ "$foreign_start_lock_candidate_is_fresh_publish" -eq 1 ]; then
      if ! fresh_start_lock_candidate_marker_is_unchanged \
        "$foreign_start_lock_candidate" \
        "$foreign_start_lock_candidate_marker_identity" ||
         ! observed_start_lock_generation_is_unchanged \
           "$foreign_start_lock_candidate"; then
        observed_foreign_start_lock_candidate=$foreign_start_lock_candidate
        observed_foreign_start_lock_candidate_identity=$foreign_start_lock_candidate_identity
        observed_foreign_start_lock_candidate_state=$foreign_start_lock_candidate_observation_state
        observed_foreign_start_lock_candidate_was_fresh=0
        return 0
      fi
    fi
    if [ "$foreign_start_lock_candidate_is_fresh_publish" -eq 1 ]; then
      observe_fresh_start_reclaimer_owner_identity \
        "$foreign_start_lock_candidate_pid" \
        "$foreign_start_lock_candidate_start_time" \
        "$foreign_start_lock_candidate_boot_id"
      case "$fresh_start_reclaimer_owner_identity_state" in
        abandoned)
          abandoned_start_candidate_generation_is_preserved \
            "$foreign_start_lock_candidate" && continue
          observed_foreign_start_lock_candidate=$foreign_start_lock_candidate
          observed_foreign_start_lock_candidate_identity=$foreign_start_lock_candidate_identity
          observed_foreign_start_lock_candidate_state=$foreign_start_lock_candidate_observation_state
          observed_foreign_start_lock_candidate_was_fresh=0
          return 0
          ;;
        current) ;;
        *)
          observed_foreign_start_lock_candidate=$foreign_start_lock_candidate
          observed_foreign_start_lock_candidate_identity=$foreign_start_lock_candidate_identity
          observed_foreign_start_lock_candidate_state=$foreign_start_lock_candidate_observation_state
          observed_foreign_start_lock_candidate_was_fresh=0
          return 0
          ;;
      esac
      if fresh_foreign_start_lock_candidate_is_barrier \
        "$candidate_publish_phase"; then
        fresh_start_lock_order_barrier=1
        observed_foreign_start_lock_candidate=$foreign_start_lock_candidate
        observed_foreign_start_lock_candidate_identity=$foreign_start_lock_candidate_identity
        observed_foreign_start_lock_candidate_state=$foreign_start_lock_candidate_observation_state
        observed_foreign_start_lock_candidate_was_fresh=0
        if [ "$foreign_start_lock_candidate_observation_state" = resolved ] &&
           { [ "$foreign_start_lock_candidate_was_resolved" -eq 0 ] ||
             [ "$foreign_start_lock_candidate_prior_was_fresh" -eq 1 ]; } &&
           foreign_start_lock_candidate_publish_layout_is_safe \
             "$foreign_start_lock_candidate" complete &&
           observed_start_lock_generation_is_unchanged \
             "$foreign_start_lock_candidate" &&
           fresh_start_lock_candidate_marker_is_unchanged \
             "$foreign_start_lock_candidate" \
             "$foreign_start_lock_candidate_marker_identity" &&
           observed_start_lock_generation_is_unchanged \
             "$foreign_start_lock_candidate"; then
          observe_fresh_start_reclaimer_owner_identity \
            "$foreign_start_lock_candidate_pid" \
            "$foreign_start_lock_candidate_start_time" \
            "$foreign_start_lock_candidate_boot_id"
          if [ "$fresh_start_reclaimer_owner_identity_state" = current ]; then
            observed_foreign_start_lock_candidate_was_fresh=1
          fi
        fi
        return 0
      fi
      continue
    fi
    observed_foreign_start_lock_candidate=$foreign_start_lock_candidate
    observed_foreign_start_lock_candidate_identity=$foreign_start_lock_candidate_identity
    observed_foreign_start_lock_candidate_state=$foreign_start_lock_candidate_observation_state
    observed_foreign_start_lock_candidate_was_fresh=0
    case "$foreign_start_lock_candidate_prior_state" in
      resolved|publishing)
        if [ -n "$foreign_start_lock_candidate_prior_identity" ] &&
           [ "$foreign_start_lock_candidate_identity" = \
             "$foreign_start_lock_candidate_prior_identity" ] &&
           prove_safe_retiring_start_lock_candidate_generation \
             "$foreign_start_lock_candidate" \
             "$foreign_start_lock_candidate_suffix" \
             "$foreign_start_lock_candidate_prior_identity"; then
          observed_foreign_start_lock_candidate=$foreign_start_lock_candidate
          observed_foreign_start_lock_candidate_identity=$safe_retiring_start_lock_candidate_identity
          observed_foreign_start_lock_candidate_state=unknown
          observed_foreign_start_lock_candidate_was_fresh=0
          safe_retiring_start_lock_candidate_barrier=1
          return 0
        fi
        ;;
    esac
    if start_reclaimer_owner_is_abandoned \
         "$foreign_start_lock_candidate_pid" \
         "$foreign_start_lock_candidate_start_time" \
         "$foreign_start_lock_candidate_boot_id"; then
      abandoned_start_candidate_generation_is_preserved \
        "$foreign_start_lock_candidate" && continue
      return 0
    fi
    if [ "$foreign_start_lock_candidate_observation_state" = publishing ] &&
       observed_start_lock_generation_is_unchanged \
         "$foreign_start_lock_candidate" &&
       ! process_is_zombie "$foreign_start_lock_candidate_pid" &&
       kill -0 "$foreign_start_lock_candidate_pid" 2>/dev/null; then
      fresh_start_lock_order_barrier=1
    fi
    observed_foreign_start_lock_candidate=
    observed_foreign_start_lock_candidate_identity=
    observed_foreign_start_lock_candidate_state=
    observed_foreign_start_lock_candidate_was_fresh=
    observed_foreign_start_lock_candidate=$foreign_start_lock_candidate
    observed_foreign_start_lock_candidate_identity=$foreign_start_lock_candidate_identity
    observed_foreign_start_lock_candidate_state=$foreign_start_lock_candidate_observation_state
    observed_foreign_start_lock_candidate_was_fresh=0
    return 0
  done
  return 1
}

start_lock_publish_barrier_exists() {
  candidate_publish_phase=$1
  fresh_start_lock_order_barrier=0
  safe_retiring_start_lock_candidate_barrier=0
  live_foreign_start_lock_candidate_exists "$candidate_publish_phase" && return 0
  start_reclaim_recovery_exists && return 0
  [ ! -e "$start_reclaim_dir" ] && [ ! -L "$start_reclaim_dir" ] || return 0
  return 1
}

wait_for_fresh_start_lock_publish_turn() {
  while start_lock_publish_barrier_exists prepublish; do
    if [ "$safe_retiring_start_lock_candidate_barrier" -eq 1 ]; then
      wait_for_safe_retiring_start_lock_candidate_resolution || return 1
    else
      [ "$fresh_start_lock_order_barrier" -eq 1 ] || return 1
      start_budget_has_time_for 1 || return 1
      sleep 0.1 || return 1
    fi
  done
}

wait_for_safe_publishing_start_lock_candidate_resolution() {
  while start_lock_publish_barrier_exists postpublish; do
    if [ "$safe_retiring_start_lock_candidate_barrier" -eq 1 ]; then
      wait_for_safe_retiring_start_lock_candidate_resolution || return 1
    else
      [ "$fresh_start_lock_order_barrier" -eq 1 ] || return 1
      start_budget_has_time_for 1 || return 1
      sleep 0.1 || return 1
    fi
  done
}
# WIRESTRIDE_CURRENT_START_LOCK_CANDIDATE_BARRIER_END

publish_start_lock() {
  start_lock_publish_retryable=0
  starter_process_start_time=$(read_process_start_time "$$") || return 1
  starter_boot_id=$(read_boot_id) || return 1
  owned_start_lock_candidate_identity=
  [ ! -e "$start_lock_candidate" ] && [ ! -L "$start_lock_candidate" ] || return 1
  mkdir "$start_lock_candidate" 2>/dev/null || return 1
  owned_start_lock_candidate_identity=$(
    stat -c '%d:%i' "$start_lock_candidate" 2>/dev/null
  ) || return 1
  if [ ! -d "$start_lock_candidate" ] ||
     [ -L "$start_lock_candidate" ] ||
     [ "$(stat -c %u -- "$start_lock_candidate" 2>/dev/null)" != "$(id -u)" ] ||
     [ "$(stat -c %a -- "$start_lock_candidate" 2>/dev/null)" != 700 ] ||
     [ "$(stat -c '%d:%i' "$start_lock_candidate" 2>/dev/null)" != \
       "$owned_start_lock_candidate_identity" ]; then
    discard_start_lock_candidate
    return 1
  fi
  if ! printf '%s\n' "$$" >"$start_lock_candidate/pid"; then
    discard_start_lock_candidate
    return 1
  fi
  if ! printf '%s
' "$starter_process_start_time" >"$start_lock_candidate/start-time"; then
    discard_start_lock_candidate
    return 1
  fi
  if ! printf '%s
' "$starter_boot_id" >"$start_lock_candidate/boot-id"; then
    discard_start_lock_candidate
    return 1
  fi
  if ! chmod 600 "$start_lock_candidate/pid" "$start_lock_candidate/start-time"     "$start_lock_candidate/boot-id"; then
    discard_start_lock_candidate
    return 1
  fi
# WIRESTRIDE_CURRENT_START_LOCK_FRESH_CANDIDATE_BEGIN
  fresh_start_lock_candidate_pending_marker="$start_lock_candidate/fresh-publish.pending"
  if [ -e "$start_lock_candidate/fresh-publish" ] ||
     [ -L "$start_lock_candidate/fresh-publish" ] ||
     [ -e "$fresh_start_lock_candidate_pending_marker" ] ||
     [ -L "$fresh_start_lock_candidate_pending_marker" ] ||
     ! printf 'wirestride-start-candidate-fresh-v1\n' \
       >"$fresh_start_lock_candidate_pending_marker" ||
     ! chmod 600 "$fresh_start_lock_candidate_pending_marker" ||
     ! protocol_file_has_exact_value \
       "$fresh_start_lock_candidate_pending_marker" \
       "wirestride-start-candidate-fresh-v1" ||
     ! mv -n -T -- \
       "$fresh_start_lock_candidate_pending_marker" \
       "$start_lock_candidate/fresh-publish" 2>/dev/null ||
     [ -e "$fresh_start_lock_candidate_pending_marker" ] ||
     [ -L "$fresh_start_lock_candidate_pending_marker" ]; then
    discard_start_lock_candidate
    return 1
  fi
  owned_fresh_start_lock_candidate_marker_identity=$(
    stat -c '%d:%i' "$start_lock_candidate/fresh-publish" 2>/dev/null
  ) || {
    discard_start_lock_candidate
    return 1
  }
  if ! fresh_start_lock_candidate_marker_is_unchanged \
    "$start_lock_candidate" \
    "$owned_fresh_start_lock_candidate_marker_identity"; then
    discard_start_lock_candidate
    return 1
  fi
# WIRESTRIDE_CURRENT_START_LOCK_FRESH_CANDIDATE_END
  candidate_lock_identity=$(stat -c '%d:%i' "$start_lock_candidate" 2>/dev/null) || {
    discard_start_lock_candidate
    return 1
  }
  if [ "$candidate_lock_identity" != "$owned_start_lock_candidate_identity" ]; then
    discard_start_lock_candidate
    return 1
  fi
  if ! wait_for_fresh_start_lock_publish_turn ||      ! retire_owned_fresh_start_lock_candidate_marker ||      ! mv -n -T -- "$start_lock_candidate" "$start_lock_dir" 2>/dev/null ||      [ -e "$start_lock_candidate" ] || [ -L "$start_lock_candidate" ]; then
    discard_start_lock_candidate
    start_lock_publish_retryable=1
    return 1
  fi
  published_lock_identity=$(stat -c '%d:%i' "$start_lock_dir" 2>/dev/null) || return 1
  [ "$published_lock_identity" = "$candidate_lock_identity" ] || return 1
  acquired_start_lock_identity=$published_lock_identity
  if ! wait_for_safe_publishing_start_lock_candidate_resolution; then
    current_starter_pid=$(cat "$start_lock_dir/pid" 2>/dev/null || true)
    current_starter_start_time=$(cat "$start_lock_dir/start-time" 2>/dev/null || true)
    current_starter_boot_id=$(cat "$start_lock_dir/boot-id" 2>/dev/null || true)
    if [ "$current_starter_pid" = "$$" ] &&        [ "$current_starter_start_time" = "$starter_process_start_time" ] &&        [ "$current_starter_boot_id" = "$starter_boot_id" ]; then
      mv -n -T -- "$start_lock_dir" "$start_lock_candidate" 2>/dev/null || true
    fi
    acquired_start_lock_identity=
    discard_start_lock_candidate
    start_lock_publish_retryable=1
    return 1
  fi
  current_start_lock_identity=$(stat -c '%d:%i' "$start_lock_dir" 2>/dev/null) || return 1
  current_starter_pid=$(cat "$start_lock_dir/pid" 2>/dev/null || true)
  current_starter_start_time=$(cat "$start_lock_dir/start-time" 2>/dev/null || true)
  current_starter_boot_id=$(cat "$start_lock_dir/boot-id" 2>/dev/null || true)
  [ "$current_start_lock_identity" = "$acquired_start_lock_identity" ] &&     [ "$current_starter_pid" = "$$" ] &&     [ "$current_starter_start_time" = "$starter_process_start_time" ] &&     [ "$current_starter_boot_id" = "$starter_boot_id" ]
}

restore_reclaimed_start_lock() {
  restore_attempt=0
  while [ -e "$start_reclaim_dir" ] || [ -L "$start_reclaim_dir" ]; do
    if [ ! -e "$start_lock_dir" ] && [ ! -L "$start_lock_dir" ]; then
      mv -n -T -- "$start_reclaim_dir" "$start_lock_dir" 2>/dev/null || true
      if [ ! -e "$start_reclaim_dir" ] && [ ! -L "$start_reclaim_dir" ]; then
        return 0
      fi
    fi
    [ "$restore_attempt" -lt 50 ] || return 1
    start_budget_has_time_for 1 || return 1
    sleep 0.1
    restore_attempt=$((restore_attempt + 1))
  done
  return 0
}

# WIRESTRIDE_CURRENT_EXACT_RECLAIM_AND_ACQUIRE_BEGIN
reclaim_and_acquire_start_lock() {
  observed_lock_identity=$(stat -c '%d:%i' "$start_lock_dir" 2>/dev/null) || return 1
  start_lock_is_stale || return 1
  observed_starter_pid=$starter_pid
  observed_starter_start_time=$starter_lock_start_time
  observed_starter_boot_id=$starter_lock_boot_id
# WIRESTRIDE_CURRENT_PRELAUNCH_QUARANTINE_RECOVERY_BEGIN
  recover_abandoned_prelaunch_quarantine || return 1
# WIRESTRIDE_CURRENT_PRELAUNCH_QUARANTINE_RECOVERY_END
  recover_abandoned_start_guard_release || return 1
  if start_reclaim_recovery_exists; then
    return 1
  fi
  [ ! -e "$start_reclaim_dir" ] && [ ! -L "$start_reclaim_dir" ] || return 1
  publish_start_reclaimer_manifest || return 1
  if ! remove_abandoned_private_start_lock_intermediate; then
    discard_owned_start_reclaimer_manifest_at "$start_lock_dir"
    return 1
  fi
  if ! observed_start_lock_generation_is_unchanged "$start_lock_dir" ||
     ! start_lock_recovery_has_only_protocol_entries "$start_lock_dir" 1 ||
     ! owned_start_reclaimer_manifest_is_unchanged_at "$start_lock_dir"; then
    discard_owned_start_reclaimer_manifest_at "$start_lock_dir"
    return 1
  fi
  if ! mv -n -T -- "$start_lock_dir" "$start_reclaim_dir" 2>/dev/null; then
    discard_owned_start_reclaimer_manifest_at "$start_lock_dir"
    return 1
  fi
  moved_lock_identity=$(stat -c '%d:%i' "$start_reclaim_dir" 2>/dev/null) || {
    restore_reclaimed_start_lock || true
    discard_owned_start_reclaimer_manifest_at "$start_lock_dir"
    return 1
  }
  moved_starter_pid=$(cat "$start_reclaim_dir/pid" 2>/dev/null || true)
  moved_starter_start_time=$(cat "$start_reclaim_dir/start-time" 2>/dev/null || true)
  moved_starter_boot_id=$(cat "$start_reclaim_dir/boot-id" 2>/dev/null || true)
  if [ "$moved_lock_identity" != "$observed_lock_identity" ] ||
     [ "$moved_starter_pid" != "$observed_starter_pid" ] ||
     [ "$moved_starter_start_time" != "$observed_starter_start_time" ] ||
     [ "$moved_starter_boot_id" != "$observed_starter_boot_id" ] ||
     ! owned_start_reclaimer_manifest_is_unchanged_at "$start_reclaim_dir"; then
    restore_reclaimed_start_lock || true
    discard_owned_start_reclaimer_manifest_at "$start_lock_dir"
    return 1
  fi
  start_lock_recovery_has_only_protocol_entries "$start_reclaim_dir" 1 ||
    return 1
  observed_start_lock_generation_is_unchanged "$start_reclaim_dir" || return 1
  owned_start_reclaimer_manifest_is_unchanged_at "$start_reclaim_dir" || return 1
  quarantine_start_reclaim_for_removal 1 || return 1
  if ! observed_start_lock_generation_is_unchanged "$start_reclaim_recovery_path" ||
     ! start_lock_recovery_has_only_protocol_entries \
       "$start_reclaim_recovery_path" 1 ||
     ! owned_start_reclaimer_manifest_is_unchanged_at \
       "$start_reclaim_recovery_path" ||
     ! start_guard_release_is_absent_at "$start_reclaim_recovery_path"; then
    restore_start_reclaim_recovery || true
    return 1
  fi
  observed_recovery_reclaimer_manifest_present=1
  observed_recovery_reclaimer_manifest_identity=$owned_start_reclaimer_manifest_identity
  observed_recovery_reclaimer_pid=$owned_start_reclaimer_pid
  observed_recovery_reclaimer_start_time=$owned_start_reclaimer_start_time
  observed_recovery_reclaimer_boot_id=$owned_start_reclaimer_boot_id
  remove_observed_start_lock_recovery "$start_reclaim_recovery_path" || return 1
  start_reclaim_recovery_path=
  owned_start_reclaimer_manifest_identity=
  publish_start_lock
}
# WIRESTRIDE_CURRENT_EXACT_RECLAIM_AND_ACQUIRE_END

# WIRESTRIDE_CURRENT_START_RECLAIM_GENERATION_BEGIN
observed_start_reclaim_generation_is_unchanged() {
  unchanged_start_reclaim_path=$1
  start_guard_release_is_absent_at "$unchanged_start_reclaim_path" || return 1
  current_start_reclaim_identity=$(
    stat -c '%d:%i' "$unchanged_start_reclaim_path" 2>/dev/null
  ) || return 1
  [ "$current_start_reclaim_identity" = "$observed_start_reclaim_identity" ] || return 1
  current_reclaimed_starter_pid=$(
    cat "$unchanged_start_reclaim_path/pid" 2>/dev/null || true
  )
  current_reclaimed_starter_start_time=$(
    cat "$unchanged_start_reclaim_path/start-time" 2>/dev/null || true
  )
  current_reclaimed_starter_boot_id=$(
    cat "$unchanged_start_reclaim_path/boot-id" 2>/dev/null || true
  )
  [ "$current_reclaimed_starter_pid" = "$observed_reclaimed_starter_pid" ] &&     [ "$current_reclaimed_starter_start_time" =       "$observed_reclaimed_starter_start_time" ] &&     [ "$current_reclaimed_starter_boot_id" = "$observed_reclaimed_starter_boot_id" ] ||     return 1
  current_start_reclaimer_manifest="$unchanged_start_reclaim_path/$start_reclaimer_manifest_name"
  current_start_reclaimer_manifest_identity=$(
    stat -c '%d:%i' "$current_start_reclaimer_manifest" 2>/dev/null
  ) || return 1
  [ "$current_start_reclaimer_manifest_identity" =     "$observed_start_reclaimer_manifest_identity" ] || return 1
  read_start_reclaimer_manifest "$current_start_reclaimer_manifest" || return 1
  [ "$start_reclaimer_pid" = "$observed_start_reclaimer_pid" ] &&     [ "$start_reclaimer_start_time" = "$observed_start_reclaimer_start_time" ] &&     [ "$start_reclaimer_boot_id" = "$observed_start_reclaimer_boot_id" ]
}
# WIRESTRIDE_CURRENT_START_RECLAIM_GENERATION_END

# WIRESTRIDE_CURRENT_EXACT_ABANDONED_START_RECLAIM_BEGIN
remove_abandoned_start_reclaim() {
  start_budget_has_time_for 0 || return 1
  if start_reclaim_recovery_exists; then
    return 1
  fi
  [ -d "$start_reclaim_dir" ] && [ ! -L "$start_reclaim_dir" ] || return 1
  abandoned_start_reclaimer_manifest="$start_reclaim_dir/$start_reclaimer_manifest_name"
  if [ ! -e "$abandoned_start_reclaimer_manifest" ] &&      [ ! -L "$abandoned_start_reclaimer_manifest" ]; then
    observed_legacy_reclaim_identity=$(
      stat -c '%d:%i' "$start_reclaim_dir" 2>/dev/null
    ) || return 1
    observed_lock_identity=$observed_legacy_reclaim_identity
    observed_starter_pid=$(cat "$start_reclaim_dir/pid" 2>/dev/null || true)
    observed_starter_start_time=$(
      cat "$start_reclaim_dir/start-time" 2>/dev/null || true
    )
    observed_starter_boot_id=$(
      cat "$start_reclaim_dir/boot-id" 2>/dev/null || true
    )
    reclaim_time=$(stat -c %Y "$start_reclaim_dir" 2>/dev/null) || return 1
    now=$(date +%s)
    [ $((now - reclaim_time)) -gt 60 ] || return 1
    observed_start_lock_generation_is_unchanged "$start_reclaim_dir" || return 1
    start_lock_recovery_has_only_protocol_entries "$start_reclaim_dir" 0 ||
      return 1
    quarantine_start_reclaim_for_removal 0 || return 1
    quarantined_legacy_reclaim_identity=$(
      stat -c '%d:%i' "$start_reclaim_recovery_path" 2>/dev/null
    ) || {
      restore_start_reclaim_recovery || true
      return 1
    }
    if [ "$quarantined_legacy_reclaim_identity" !=       "$observed_legacy_reclaim_identity" ]; then
      restore_start_reclaim_recovery || true
      return 1
    fi
    if ! observed_start_lock_generation_is_unchanged \
         "$start_reclaim_recovery_path" ||
       ! start_lock_recovery_has_only_protocol_entries \
         "$start_reclaim_recovery_path" 0 ||
       ! start_guard_release_is_absent_at "$start_reclaim_recovery_path"; then
      restore_start_reclaim_recovery || true
      return 1
    fi
    observed_recovery_reclaimer_manifest_present=0
    remove_observed_start_lock_recovery "$start_reclaim_recovery_path" || return 1
    start_reclaim_recovery_path=
    return
  fi
  observed_start_reclaim_identity=$(
    stat -c '%d:%i' "$start_reclaim_dir" 2>/dev/null
  ) || return 1
  observed_reclaimed_starter_pid=$(cat "$start_reclaim_dir/pid" 2>/dev/null || true)
  observed_reclaimed_starter_start_time=$(
    cat "$start_reclaim_dir/start-time" 2>/dev/null || true
  )
  observed_reclaimed_starter_boot_id=$(
    cat "$start_reclaim_dir/boot-id" 2>/dev/null || true
  )
  observed_start_reclaimer_manifest_identity=$(
    stat -c '%d:%i' "$abandoned_start_reclaimer_manifest" 2>/dev/null
  ) || return 1
  read_start_reclaimer_manifest "$abandoned_start_reclaimer_manifest" || return 1
  observed_start_reclaimer_pid=$start_reclaimer_pid
  observed_start_reclaimer_start_time=$start_reclaimer_start_time
  observed_start_reclaimer_boot_id=$start_reclaimer_boot_id
  observed_lock_identity=$observed_start_reclaim_identity
  observed_starter_pid=$observed_reclaimed_starter_pid
  observed_starter_start_time=$observed_reclaimed_starter_start_time
  observed_starter_boot_id=$observed_reclaimed_starter_boot_id
  start_reclaimer_owner_is_abandoned     "$observed_start_reclaimer_pid" "$observed_start_reclaimer_start_time"     "$observed_start_reclaimer_boot_id" || return 1
  observed_start_reclaim_generation_is_unchanged "$start_reclaim_dir" || return 1
  start_lock_recovery_has_only_protocol_entries "$start_reclaim_dir" 1 ||
    return 1
  start_reclaimer_owner_is_abandoned     "$observed_start_reclaimer_pid" "$observed_start_reclaimer_start_time"     "$observed_start_reclaimer_boot_id" || return 1
  quarantine_start_reclaim_for_removal 1 || return 1
  if ! observed_start_reclaim_generation_is_unchanged \
       "$start_reclaim_recovery_path" ||
     ! start_lock_recovery_has_only_protocol_entries \
       "$start_reclaim_recovery_path" 1 ||
     ! start_reclaimer_owner_is_abandoned \
       "$observed_start_reclaimer_pid" "$observed_start_reclaimer_start_time" \
       "$observed_start_reclaimer_boot_id" ||
     ! start_guard_release_is_absent_at "$start_reclaim_recovery_path"; then
    restore_start_reclaim_recovery || true
    return 1
  fi
  observed_recovery_reclaimer_manifest_present=1
  observed_recovery_reclaimer_manifest_identity=$observed_start_reclaimer_manifest_identity
  observed_recovery_reclaimer_pid=$observed_start_reclaimer_pid
  observed_recovery_reclaimer_start_time=$observed_start_reclaimer_start_time
  observed_recovery_reclaimer_boot_id=$observed_start_reclaimer_boot_id
  remove_observed_start_lock_recovery "$start_reclaim_recovery_path" || return 1
  start_reclaim_recovery_path=
}
# WIRESTRIDE_CURRENT_EXACT_ABANDONED_START_RECLAIM_END

abandoned_start_candidate_generation_is_preserved() {
  preserved_candidate_path=$1
  [ -d "$preserved_candidate_path" ] && [ ! -L "$preserved_candidate_path" ] ||
    return 1
  preserved_candidate_identity=$(stat -c '%d:%i' "$preserved_candidate_path" 2>/dev/null) ||
    return 1
  [ -n "${preserved_abandoned_start_candidate_generations:-}" ] || return 1
  while IFS= read -r tracked_preserved_candidate_path; do
    [ -n "$tracked_preserved_candidate_path" ] || continue
    IFS= read -r tracked_preserved_candidate_identity || return 1
    if [ "$tracked_preserved_candidate_path" = "$preserved_candidate_path" ] &&
       [ "$tracked_preserved_candidate_identity" = "$preserved_candidate_identity" ]; then
      return 0
    fi
  done <<EOF
${preserved_abandoned_start_candidate_generations:-}
EOF
  return 1
}

remove_abandoned_start_candidates() {
# WIRESTRIDE_CURRENT_START_LOCK_CANDIDATE_FILTER_INIT_BEGIN
  abandoned_candidate_filter=${1:-}
# WIRESTRIDE_CURRENT_START_LOCK_CANDIDATE_FILTER_INIT_END
  abandoned_candidate_cleanup_sequence=0
  for abandoned_candidate in "$root"/watchdog-start.candidate.*; do
# WIRESTRIDE_CURRENT_START_LOCK_CANDIDATE_FILTER_PATH_BEGIN
    [ -z "$abandoned_candidate_filter" ] ||
      [ "$abandoned_candidate" = "$abandoned_candidate_filter" ] || continue
# WIRESTRIDE_CURRENT_START_LOCK_CANDIDATE_FILTER_PATH_END
    [ -d "$abandoned_candidate" ] && [ ! -L "$abandoned_candidate" ] || continue
    start_budget_has_time_for 0 || return 0
    abandoned_candidate_identity=$(
      stat -c '%d:%i' "$abandoned_candidate" 2>/dev/null
    ) || continue
    if abandoned_start_candidate_generation_is_preserved "$abandoned_candidate"; then
      continue
    fi
    abandoned_pid=$(cat "$abandoned_candidate/pid" 2>/dev/null || true)
    abandoned_start_time=$(cat "$abandoned_candidate/start-time" 2>/dev/null || true)
    abandoned_boot_id=$(cat "$abandoned_candidate/boot-id" 2>/dev/null || true)
    case "$abandoned_pid:$abandoned_start_time" in
      *[!0-9:]*|:*|*:|0*:*)
        abandoned_time=$(stat -c %Y "$abandoned_candidate" 2>/dev/null) || continue
        now=$(date +%s)
        [ $((now - abandoned_time)) -gt 60 ] || continue
        ;;
      *)
        if ! process_is_zombie "$abandoned_pid"; then
          abandoned_boot_identity_matches=1
          abandoned_requires_command_identity=0
          case "$abandoned_boot_id" in
            '') abandoned_requires_command_identity=1 ;;
            *[!0-9a-f-]*)
              kill -0 "$abandoned_pid" 2>/dev/null && continue
              abandoned_boot_identity_matches=0
              ;;
            *)
              if actual_abandoned_boot_id=$(read_boot_id 2>/dev/null); then
                [ "$actual_abandoned_boot_id" = "$abandoned_boot_id" ] ||                   abandoned_boot_identity_matches=0
              elif kill -0 "$abandoned_pid" 2>/dev/null; then
                continue
              else
                abandoned_boot_identity_matches=0
              fi
              ;;
          esac
          if [ "$abandoned_boot_identity_matches" -eq 1 ]; then
            if actual_abandoned_start_time=$(
              read_process_start_time "$abandoned_pid" 2>/dev/null
            ); then
              if [ "$actual_abandoned_start_time" = "$abandoned_start_time" ]; then
                if [ "$abandoned_requires_command_identity" -eq 0 ]; then
                  continue
                fi
                start_owner_command_state=unknown
                if start_owner_command_matches "$abandoned_pid"; then
                  confirmed_abandoned_start_time=$(
                    read_process_start_time "$abandoned_pid" 2>/dev/null
                  ) || continue
                  [ "$confirmed_abandoned_start_time" = "$abandoned_start_time" ] && continue
                fi
                [ "$start_owner_command_state" = mismatched ] || continue
              fi
            elif kill -0 "$abandoned_pid" 2>/dev/null; then
              continue
            fi
          fi
        fi
        ;;
    esac
    abandoned_candidate_cleanup_sequence=$((abandoned_candidate_cleanup_sequence + 1))
    abandoned_candidate_quarantine="$root/watchdog-start.candidate.cleanup.$$.$abandoned_candidate_cleanup_sequence"
    [ ! -e "$abandoned_candidate_quarantine" ] &&       [ ! -L "$abandoned_candidate_quarantine" ] || continue
    mv -n -T -- "$abandoned_candidate" "$abandoned_candidate_quarantine"       2>/dev/null || continue
    quarantined_candidate_identity=$(
      stat -c '%d:%i' "$abandoned_candidate_quarantine" 2>/dev/null
    ) || {
      if [ ! -e "$abandoned_candidate" ] && [ ! -L "$abandoned_candidate" ]; then
        mv -n -T -- "$abandoned_candidate_quarantine" "$abandoned_candidate"           2>/dev/null || true
      fi
      continue
    }
    quarantined_pid=$(cat "$abandoned_candidate_quarantine/pid" 2>/dev/null || true)
    quarantined_start_time=$(
      cat "$abandoned_candidate_quarantine/start-time" 2>/dev/null || true
    )
    quarantined_boot_id=$(
      cat "$abandoned_candidate_quarantine/boot-id" 2>/dev/null || true
    )
    if [ ! -d "$abandoned_candidate_quarantine" ] ||        [ -L "$abandoned_candidate_quarantine" ] ||        [ "$quarantined_candidate_identity" != "$abandoned_candidate_identity" ] ||        [ "$quarantined_pid" != "$abandoned_pid" ] ||        [ "$quarantined_start_time" != "$abandoned_start_time" ] ||        [ "$quarantined_boot_id" != "$abandoned_boot_id" ]; then
      if [ ! -e "$abandoned_candidate" ] && [ ! -L "$abandoned_candidate" ]; then
        mv -n -T -- "$abandoned_candidate_quarantine" "$abandoned_candidate"           2>/dev/null || true
        if [ -d "$abandoned_candidate" ] && [ ! -L "$abandoned_candidate" ]; then
          restored_candidate_identity=$(
            stat -c '%d:%i' "$abandoned_candidate" 2>/dev/null
          ) || continue
          if [ "$restored_candidate_identity" = "$quarantined_candidate_identity" ]; then
            preserved_abandoned_start_candidate_generations="${preserved_abandoned_start_candidate_generations:-}${abandoned_candidate}
${restored_candidate_identity}
"
          fi
        fi
      fi
      continue
    fi
    rm -rf -- "$abandoned_candidate_quarantine"
  done
}

# WIRESTRIDE_CURRENT_ROW_NAMESPACE_BEGIN
validate_current_row_namespace_for_start() {
  for current_row_candidate in "$jobs_dir"/*.job; do
    [ -e "$current_row_candidate" ] || [ -L "$current_row_candidate" ] || continue
    [ -f "$current_row_candidate" ] && [ ! -L "$current_row_candidate" ] || return 1
    [ "$(stat -c %u -- "$current_row_candidate" 2>/dev/null || true)" = "$(id -u)" ] ||
      return 1
    [ "$(stat -c %a -- "$current_row_candidate" 2>/dev/null || true)" = 600 ] ||
      return 1
    [ "$(stat -c %h -- "$current_row_candidate" 2>/dev/null || true)" = 1 ] ||
      return 1
    current_row_identity=$(stat -c '%d:%i' -- "$current_row_candidate" 2>/dev/null) ||
      return 1
    current_row_protocol_status=0
    current_row_protocol_count=$(grep -c '^ROW_PROTOCOL=' "$current_row_candidate" 2>/dev/null) ||
      current_row_protocol_status=$?
    case "$current_row_protocol_status:$current_row_protocol_count" in
      0:1) ;;
      1:0) ;;
      *) return 1 ;;
    esac
    current_row_protocol=$(sed -n 's/^ROW_PROTOCOL=//p' "$current_row_candidate") || return 1
    [ "$(stat -c '%d:%i' -- "$current_row_candidate" 2>/dev/null || true)" = \
      "$current_row_identity" ] || return 1
    [ -f "$current_row_candidate" ] && [ ! -L "$current_row_candidate" ] || return 1
    [ "$(stat -c %u -- "$current_row_candidate" 2>/dev/null || true)" = "$(id -u)" ] ||
      return 1
    [ "$(stat -c %a -- "$current_row_candidate" 2>/dev/null || true)" = 600 ] ||
      return 1
    [ "$(stat -c %h -- "$current_row_candidate" 2>/dev/null || true)" = 1 ] ||
      return 1
    if [ "$current_row_protocol_count" = 0 ]; then
      return 2
    fi
    [ "$current_row_protocol" = "claim-before-stop-v1" ] || return 1
  done
  return 0
}

require_current_row_namespace_for_start() {
  current_row_namespace_status=0
  validate_current_row_namespace_for_start || current_row_namespace_status=$?
  case "$current_row_namespace_status" in
    0) return 0 ;;
    2)
      printf 'remote watchdog controlled drain required\n' >&2
      exit 75
      ;;
    *)
      printf 'watchdog registry row is unsafe or unsupported\n' >&2
      exit 75
      ;;
  esac
}
# WIRESTRIDE_CURRENT_ROW_NAMESPACE_END

# WIRESTRIDE_CURRENT_FLOCK_CAPABILITY_BEGIN
require_current_operation_capabilities() {
  command -v flock >/dev/null 2>&1 || {
    printf 'watchdog operation fencing requires flock\n' >&2
    exit 75
  }
  [ -d "/proc/$$/fd" ] || {
    printf 'watchdog operation fencing requires Linux procfs descriptor identity\n' >&2
    exit 75
  }
}
if [ "$cmd" = run ]; then
  require_current_operation_capabilities
fi
# WIRESTRIDE_CURRENT_FLOCK_CAPABILITY_END

case "$cmd" in
  run)
    run_loop
    ;;
  start)
    umask 077
    require_known_predecessor=${WIRESTRIDE_WATCHDOG_REQUIRE_KNOWN_PREDECESSOR:-0}
    case "$require_known_predecessor" in
      0|1) ;;
      *) exit 75 ;;
    esac
    start_total_budget_limit=150
    start_wait_limit=150
    start_child_term_wait_limit=20
    start_child_kill_wait_limit=20
    start_child_cleanup_guard=10
    start_child_cleanup_reserve=$((
      start_child_term_wait_limit + start_child_kill_wait_limit +
      start_child_cleanup_guard
    ))
    start_budget_started_at=$(read_monotonic_deciseconds) || {
      printf 'watchdog startup clock is unavailable
' >&2
      exit 75
    }
    start_budget_deadline=$((start_budget_started_at + start_total_budget_limit))
    mkdir -p "$jobs_dir" "$retired_dir"
    chmod 700 "$root" "$jobs_dir" "$retired_dir"
    preserved_abandoned_start_candidate_generations=
    remove_abandoned_start_candidates
    remove_abandoned_start_reclaim_recoveries || true
    remove_abandoned_start_reclaim || true
    if ! start_budget_has_time_for 0; then
      printf 'watchdog startup budget exhausted during stale state cleanup
' >&2
      exit 75
    fi
# WIRESTRIDE_CURRENT_SERIALIZED_REUSE_PREFLIGHT_BEGIN
    # Current-worker reuse is serialized by the post-acquisition check below.
# WIRESTRIDE_CURRENT_SERIALIZED_REUSE_PREFLIGHT_END
    trap release_start_lock EXIT
    trap 'exit 75' INT TERM
# WIRESTRIDE_CURRENT_START_LOCK_CANDIDATE_TRACKING_BEGIN
    observed_foreign_start_lock_candidate=
    observed_foreign_start_lock_candidate_identity=
    observed_foreign_start_lock_candidate_state=
    observed_foreign_start_lock_candidate_was_fresh=
# WIRESTRIDE_CURRENT_START_LOCK_CANDIDATE_TRACKING_END
    start_lock_acquired=0
    start_wait_attempt=0
    while [ "$start_wait_attempt" -le "$start_wait_limit" ]; do
      start_budget_has_time_for 0 || break
# WIRESTRIDE_CURRENT_START_LOCK_CANDIDATE_RESWEEP_BEGIN
      if [ -n "$observed_foreign_start_lock_candidate" ]; then
        tracked_foreign_start_lock_candidate=$observed_foreign_start_lock_candidate
        remove_abandoned_start_candidates "$tracked_foreign_start_lock_candidate"
        if [ ! -e "$tracked_foreign_start_lock_candidate" ] &&
           [ ! -L "$tracked_foreign_start_lock_candidate" ]; then
          observed_foreign_start_lock_candidate=
          observed_foreign_start_lock_candidate_identity=
          observed_foreign_start_lock_candidate_state=
          observed_foreign_start_lock_candidate_was_fresh=
        elif [ -n "$observed_foreign_start_lock_candidate_identity" ] &&
             [ "$(stat -c '%d:%i' "$tracked_foreign_start_lock_candidate" \
               2>/dev/null || true)" = \
               "$observed_foreign_start_lock_candidate_identity" ] &&
             abandoned_start_candidate_generation_is_preserved \
               "$tracked_foreign_start_lock_candidate"; then
          observed_foreign_start_lock_candidate=
          observed_foreign_start_lock_candidate_identity=
          observed_foreign_start_lock_candidate_state=
          observed_foreign_start_lock_candidate_was_fresh=
        fi
      fi
# WIRESTRIDE_CURRENT_START_LOCK_CANDIDATE_RESWEEP_END
      remove_abandoned_start_reclaim_recoveries || true
      remove_abandoned_start_reclaim || true
      start_budget_has_time_for 0 || break
# WIRESTRIDE_CURRENT_SERIALIZED_REUSE_WAIT_BEGIN
      # Wait for any live launcher's rollback authority to resolve before reuse.
# WIRESTRIDE_CURRENT_SERIALIZED_REUSE_WAIT_END
      if publish_start_lock; then
        start_lock_acquired=1
        break
      fi
      if [ "$start_lock_publish_retryable" -eq 0 ] &&          [ ! -e "$start_lock_dir" ] && [ ! -L "$start_lock_dir" ]; then
        break
      fi
      if reclaim_and_acquire_start_lock; then
        start_lock_acquired=1
        break
      fi
      [ "$start_lock_publish_retryable" -eq 1 ] || break
      [ "$start_wait_attempt" -lt "$start_wait_limit" ] || break
      start_budget_has_time_for 1 || break
      sleep 0.1
      start_wait_attempt=$((start_wait_attempt + 1))
    done
    if [ "$start_lock_acquired" -eq 0 ]; then
      printf 'watchdog start lock remained busy without a live worker
' >&2
      exit 75
    fi
    if ! revalidate_preserved_abandoned_start_candidates; then
      printf 'watchdog start candidate remained unresolved\n' >&2
      exit 75
    fi
    if [ -n "$observed_foreign_start_lock_candidate" ]; then
      tracked_foreign_start_lock_candidate=$observed_foreign_start_lock_candidate
      remove_abandoned_start_candidates "$tracked_foreign_start_lock_candidate"
      if [ -e "$tracked_foreign_start_lock_candidate" ] ||
         [ -L "$tracked_foreign_start_lock_candidate" ]; then
        tracked_foreign_start_lock_candidate_suffix=${tracked_foreign_start_lock_candidate#"$root/watchdog-start.candidate."}
        final_candidate_read_identity=$(stat -c '%d:%i' \
          "$tracked_foreign_start_lock_candidate" 2>/dev/null || true)
        foreign_start_lock_candidate_identity=
        if ! read_foreign_start_lock_candidate \
             "$tracked_foreign_start_lock_candidate" \
             "$tracked_foreign_start_lock_candidate_suffix"; then
          if ! final_start_candidate_retired_safely; then
            printf 'watchdog start candidate remained unresolved\n' >&2
            exit 75
          fi
        elif ! different_observed_foreign_start_candidate_is_current_fresh_generation &&
           ! observed_start_candidate_completed_as_current_fresh_generation &&
           ! final_start_candidate_retired_safely; then
          if [ "${observed_foreign_start_lock_candidate_state:-}" = unknown ] ||
             [ -z "$observed_foreign_start_lock_candidate_identity" ] ||
             [ "$foreign_start_lock_candidate_identity" != \
               "$observed_foreign_start_lock_candidate_identity" ] ||
             ! abandoned_start_candidate_generation_is_preserved \
               "$tracked_foreign_start_lock_candidate" ||
             ! foreign_start_lock_candidate_owner_is_abandoned; then
            printf 'watchdog start candidate remained unresolved\n' >&2
            exit 75
          fi
          observed_lock_identity=$foreign_start_lock_candidate_identity
          observed_starter_pid=$foreign_start_lock_candidate_pid
          observed_starter_start_time=$foreign_start_lock_candidate_start_time
          observed_starter_boot_id=$foreign_start_lock_candidate_boot_id
          if ! foreign_start_lock_candidate_generation_is_unchanged ||
             ! foreign_start_lock_candidate_owner_is_abandoned ||
             ! foreign_start_lock_candidate_generation_is_unchanged; then
            printf 'watchdog start candidate remained unresolved\n' >&2
            exit 75
          fi
        fi
      fi
      observed_foreign_start_lock_candidate=
      observed_foreign_start_lock_candidate_identity=
      observed_foreign_start_lock_candidate_state=
      observed_foreign_start_lock_candidate_was_fresh=
    fi
    if [ "$require_known_predecessor" -eq 0 ] && capture_live_watchdog_snapshot; then
# WIRESTRIDE_CURRENT_ROW_REUSE_GATE_BEGIN
      require_current_row_namespace_for_start
# WIRESTRIDE_CURRENT_ROW_REUSE_GATE_END
      if revalidate_live_watchdog_snapshot 0 &&
         final_start_candidate_gate &&
         revalidate_live_watchdog_snapshot 0; then
        exit 0
      fi
      if [ "${start_candidate_final_revalidation_failed:-0}" -eq 1 ]; then
        printf 'watchdog start candidate remained unresolved\n' >&2
        exit 75
      fi
      printf 'watchdog worker changed during startup reuse validation\n' >&2
      exit 75
    fi
# WIRESTRIDE_KNOWN_PREDECESSOR_UPGRADE_BEGIN
    if identify_known_predecessor_watchdog; then
      if [ "$require_known_predecessor" -eq 1 ]; then
        capture_identified_known_predecessor_snapshot
        if revalidate_identified_known_predecessor_snapshot &&
           final_start_candidate_gate &&
           revalidate_identified_known_predecessor_snapshot; then
          printf 'WATCHDOG_KNOWN_PREDECESSOR_RETAINED\n'
          exit 0
        fi
        if [ "${start_candidate_final_revalidation_failed:-0}" -eq 1 ]; then
          printf 'watchdog start candidate remained unresolved\n' >&2
          exit 75
        fi
        printf 'known predecessor watchdog changed during retention validation\n' >&2
        exit 75
      fi
      printf 'remote watchdog controlled drain required\n' >&2
      exit 75
    fi
# WIRESTRIDE_KNOWN_PREDECESSOR_UPGRADE_END
    if [ "$require_known_predecessor" -eq 1 ]; then
      printf 'known predecessor watchdog is not running
' >&2
      exit 75
    fi
# WIRESTRIDE_CURRENT_START_GATE_BEGIN
    require_current_row_namespace_for_start
    require_current_operation_capabilities
# WIRESTRIDE_CURRENT_START_GATE_END
    if has_untrusted_live_watchdog_process; then
      printf 'watchdog identity metadata is inconsistent
' >&2
      exit 75
    fi
    if ! start_budget_has_time_for "$start_child_cleanup_reserve"; then
      printf 'watchdog startup budget exhausted before worker launch
' >&2
      exit 75
    fi
# WIRESTRIDE_CURRENT_PRELAUNCH_GENERATION_BEGIN
    if ! prepare_watchdog_generation_for_launch; then
      printf 'watchdog generation changed before worker launch
' >&2
      exit 75
    fi
    if ! start_budget_has_time_for "$start_child_cleanup_reserve"; then
      printf 'watchdog startup budget exhausted before worker launch
' >&2
      exit 75
    fi
    if ! publish_compatibility_script; then
      printf 'watchdog compatibility script could not be published
' >&2
      exit 75
    fi
    if ! start_budget_has_time_for "$start_child_cleanup_reserve"; then
      printf 'watchdog startup budget exhausted before worker launch
' >&2
      exit 75
    fi
    if ! prelaunch_generation_guard_is_unchanged; then
      printf 'watchdog generation changed before worker launch
' >&2
      exit 75
    fi
    if ! release_prelaunch_generation_guard; then
      printf 'watchdog generation changed before worker launch
' >&2
      exit 75
    fi
    if ! start_budget_has_time_for "$start_child_cleanup_reserve"; then
      printf 'watchdog startup budget exhausted before worker launch
' >&2
      exit 75
    fi
# WIRESTRIDE_CURRENT_PRELAUNCH_GENERATION_END
# WIRESTRIDE_CURRENT_START_SIGNAL_LAUNCH_BEGIN
    if ! prepare_start_child_gate; then
      printf 'watchdog start child gate could not be prepared\n' >&2
      exit 75
    fi
    child_pid=
    child_identity_captured=0
    start_signal_pending=0
    start_signal_cleanup_active=0
    trap defer_start_signal INT TERM
    WIRESTRIDE_WATCHDOG_START_GATE_IDENTITY="$start_child_gate_identity"       WIRESTRIDE_WATCHDOG_SOURCE_PATH="$watchdog_script_path"       WIRESTRIDE_WATCHDOG_SOURCE_DIGEST="$watchdog_script_digest"       sh "$watchdog_process_path" run "$root" "$scan_interval" 8>&- >/dev/null 2>&1 &
    child_pid=$!
    command exec 7<&-
    start_child_gate_reader_open=0
    if capture_start_child_identity; then
      child_identity_captured=1
    fi
    start_child_gate_authorize_attempt=0
    while [ "$child_identity_captured" -eq 1 ] &&
          [ "${start_child_gate_writer_open:-0}" -eq 1 ] &&
          [ "$start_child_gate_authorize_attempt" -lt 50 ]; do
      authorize_start_child_gate && break
      [ "$start_child_revalidation" = unknown ] || break
      start_budget_has_time_for "$start_child_cleanup_reserve" || break
      sleep 0.1 || break
      start_child_gate_authorize_attempt=$((start_child_gate_authorize_attempt + 1))
    done
    if [ "${start_child_gate_writer_open:-0}" -eq 1 ]; then
      discard_start_child_gate || true
    fi
    trap cleanup_interrupted_start_child INT TERM
    if [ "$start_signal_pending" -eq 1 ]; then
      cleanup_interrupted_start_child
    fi
# WIRESTRIDE_CURRENT_START_SIGNAL_LAUNCH_END
    i=0
    while [ "$i" -lt 50 ]; do
      start_budget_has_time_for "$start_child_cleanup_reserve" || break
      started_worker_is_stably_ready && exit 0
      [ "${start_candidate_final_revalidation_failed:-0}" -eq 0 ] || break
      kill -0 "$child_pid" 2>/dev/null || break
      start_budget_has_time_for "$start_child_cleanup_reserve" || break
      sleep 0.1 || break
      i=$((i + 1))
    done
# WIRESTRIDE_CURRENT_START_SIGNAL_CLEANUP_BEGIN
    start_signal_cleanup_active=1
    trap '' INT TERM
# WIRESTRIDE_CURRENT_START_SIGNAL_CLEANUP_END
    cleanup_failed_start_child || true
# WIRESTRIDE_CURRENT_START_LOCK_CANDIDATE_FINAL_FAILURE_BEGIN
    if [ "${start_candidate_final_revalidation_failed:-0}" -eq 1 ]; then
      printf 'watchdog start candidate remained unresolved\n' >&2
      exit 75
    fi
# WIRESTRIDE_CURRENT_START_LOCK_CANDIDATE_FINAL_FAILURE_END
    printf 'watchdog worker did not become stably ready
' >&2
    exit 75
    ;;
  stop)
    if is_live_watchdog; then
      watchdog_pid=$old_pid
      watchdog_start_time=$old_start_time
      watchdog_boot_id=$old_boot_id
      watchdog_boot_id_present=$global_boot_id_present
      if ! is_live_watchdog || [ "$old_pid" != "$watchdog_pid" ] ||          [ "$old_start_time" != "$watchdog_start_time" ] ||          [ "$old_boot_id" != "$watchdog_boot_id" ] ||          [ "$global_boot_id_present" != "$watchdog_boot_id_present" ]; then
        printf 'watchdog identity changed before signal
' >&2
        exit 75
      fi
      kill "$watchdog_pid" 2>/dev/null || {
        printf 'failed to signal watchdog %s
' "$watchdog_pid" >&2
        exit 75
      }
      i=0
      while [ "$i" -lt 50 ]; do
        if process_is_zombie "$watchdog_pid"; then
          exit 0
        elif actual_watchdog_start_time=$(read_process_start_time "$watchdog_pid" 2>/dev/null); then
          [ "$actual_watchdog_start_time" = "$watchdog_start_time" ] || exit 0
        elif ! kill -0 "$watchdog_pid" 2>/dev/null; then
          exit 0
        fi
        sleep 0.1
        i=$((i + 1))
      done
      printf 'watchdog %s did not stop
' "$watchdog_pid" >&2
      exit 75
    elif has_untrusted_live_watchdog_process; then
      printf 'watchdog identity metadata is inconsistent
' >&2
      exit 75
    fi
    ;;
  status)
    if is_live_watchdog; then
      printf 'RUNNING\n'
    elif has_untrusted_live_watchdog_process; then
      printf 'watchdog identity metadata is inconsistent
' >&2
      exit 75
    else
      printf 'STOPPED\n'
    fi
    ;;
  *)
    printf 'unknown command: %s\n' "$cmd" >&2
    exit 64
    ;;
esac
