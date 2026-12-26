#!/bin/sh
set -eu

# Self-contained §11.3 host: this single container is BOTH the controller (guardian + owner) and
# the capture sensor (sshd on localhost). The supervision machinery only needs the controller to be
# Linux, which this container provides, so the whole crash-recovery scenario runs here.

ssh-keygen -A

if ! id hopper >/dev/null 2>&1; then
  useradd -m -s /bin/sh hopper
fi

# Remote watchdog provisioning deliberately rejects a group/world-writable existing base. Debian's
# per-user-group SSH umask is 0002, so prepare this disposable sensor's base explicitly instead of
# letting the first SSH-side `mkdir -p` create it as 0775.
remote_base=/tmp/wirestride
if [ -e "${remote_base}" ] || [ -L "${remote_base}" ]; then
  echo "remote base unexpectedly exists before harness setup: ${remote_base}" >&2
  exit 1
fi
install -d -m 0700 -o hopper -g hopper -- "${remote_base}"
test ! -L "${remote_base}"
test "$(stat -c %u -- "${remote_base}")" = "$(id -u hopper)"
test "$(stat -c %g -- "${remote_base}")" = "$(id -g hopper)"
test "$(stat -c %a -- "${remote_base}")" = 700

mkdir -p /home/hopper/.ssh
ssh-keygen -t rsa -b 2048 -N '' -f /home/hopper/.ssh/id_rsa
cat /home/hopper/.ssh/id_rsa.pub > /home/hopper/.ssh/authorized_keys
chmod 700 /home/hopper/.ssh
chmod 600 /home/hopper/.ssh/authorized_keys /home/hopper/.ssh/id_rsa
chown -R hopper:hopper /home/hopper/.ssh

# Hardened policy: passwordless sudo ONLY for tcpdump (so the scenario also proves least-privilege).
: > /etc/sudoers.d/wirestride
for binary in /usr/sbin/tcpdump /usr/bin/tcpdump /sbin/tcpdump /bin/tcpdump; do
  if [ -x "${binary}" ]; then
    printf 'hopper ALL=(root) NOPASSWD: %s\n' "${binary}" >> /etc/sudoers.d/wirestride
  fi
done
chmod 440 /etc/sudoers.d/wirestride

mkdir -p /run/sshd
/usr/sbin/sshd

# Give sshd a moment to bind before the controller connects.
known_hosts_tmp=/tmp/supervision-node-known-hosts
i=0
while [ "$i" -lt 50 ]; do
  if ssh-keyscan -p 22 127.0.0.1 > "${known_hosts_tmp}" 2>/dev/null; then
    break
  fi
  sleep 0.1
  i=$((i + 1))
done
if [ ! -s "${known_hosts_tmp}" ]; then
  echo "sshd did not publish a host key" >&2
  exit 1
fi
mv "${known_hosts_tmp}" /home/hopper/.ssh/known_hosts
chmod 600 /home/hopper/.ssh/known_hosts
chown hopper:hopper /home/hopper/.ssh/known_hosts

export PYTHONPATH=/opt/wirestride/src
exec python3 /scenario.py
