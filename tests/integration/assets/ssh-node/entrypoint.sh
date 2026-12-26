#!/bin/sh
set -eu

user_name="${SSH_USER:-hopper}"
user_home="/home/${user_name}"
sudo_mode="${SUDO_MODE:-nopasswd}"
user_password="${USER_PASSWORD:-}"
enable_tcpdump_file_caps="${ENABLE_TCPDUMP_FILE_CAPS:-0}"

if [ "${enable_tcpdump_file_caps}" = "1" ]; then
  setcap cap_net_raw,cap_net_admin=eip "$(command -v tcpdump)"
fi

# Optional BusyBox-style `stat` shim: reject the GNU-only `stat -c`/`--format` the way BusyBox
# does, so a host can mimic the minimal-userland capture target (the PDB). It shadows GNU stat via
# /usr/local/bin (earlier on PATH). The least-privilege capture path must never call `stat -c`.
if [ "${INSTALL_BUSYBOX_STAT_SHIM:-0}" = "1" ]; then
  cat > /usr/local/bin/stat <<'SHIM'
#!/bin/sh
for shim_arg in "$@"; do
  case "$shim_arg" in
    -c|-c*|--format|--format=*)
      echo "stat: invalid option -- 'c'" >&2
      echo "BusyBox v1.34.1 () multi-call binary." >&2
      exit 1
      ;;
  esac
done
exec /usr/bin/stat "$@"
SHIM
  chmod +x /usr/local/bin/stat
fi

if ! id "${user_name}" >/dev/null 2>&1; then
  useradd -m -s /bin/sh "${user_name}"
fi

if [ -n "${user_password}" ]; then
  printf '%s:%s\n' "${user_name}" "${user_password}" | chpasswd
  printf 'root:%s\n' "${user_password}" | chpasswd
fi

mkdir -p "${user_home}/.ssh"
chmod 700 "${user_home}/.ssh"
chown -R "${user_name}:${user_name}" "${user_home}/.ssh"

if [ -f /etc/wirestride/authorized_keys ]; then
  cp /etc/wirestride/authorized_keys "${user_home}/.ssh/authorized_keys"
  chmod 600 "${user_home}/.ssh/authorized_keys"
  chown "${user_name}:${user_name}" "${user_home}/.ssh/authorized_keys"
fi

if [ -f /etc/wirestride/ssh_host_rsa_key ]; then
  rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub
  cp /etc/wirestride/ssh_host_rsa_key /etc/ssh/ssh_host_rsa_key
  chmod 600 /etc/ssh/ssh_host_rsa_key
fi

if [ -f /etc/wirestride/ssh_host_rsa_key.pub ]; then
  cp /etc/wirestride/ssh_host_rsa_key.pub /etc/ssh/ssh_host_rsa_key.pub
fi

case "${sudo_mode}" in
  nopasswd)
    printf '%s ALL=(ALL) NOPASSWD:ALL\n' "${user_name}" > /etc/sudoers.d/wirestride
    ;;
  password)
    printf '%s ALL=(ALL) ALL\n' "${user_name}" > /etc/sudoers.d/wirestride
    ;;
  none)
    rm -f /etc/sudoers.d/wirestride
    ;;
  tcpdump_only)
    # Hardened policy: passwordless sudo ONLY for tcpdump. Generic `sudo -n true` is denied,
    # mirroring the security-hardened capture targets on the rig.
    : > /etc/sudoers.d/wirestride
    for binary in /usr/sbin/tcpdump /usr/bin/tcpdump /sbin/tcpdump /bin/tcpdump; do
      if [ -x "${binary}" ]; then
        printf '%s ALL=(root) NOPASSWD: %s\n' "${user_name}" "${binary}" >> /etc/sudoers.d/wirestride
      fi
    done
    ;;
  *)
    printf 'unsupported SUDO_MODE: %s\n' "${sudo_mode}" >&2
    exit 64
    ;;
esac
if [ -f /etc/sudoers.d/wirestride ]; then
  chmod 440 /etc/sudoers.d/wirestride
fi

exec /usr/sbin/sshd -D -e
