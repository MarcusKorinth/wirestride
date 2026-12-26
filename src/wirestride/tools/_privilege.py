"""Shared helpers for privilege escalation execution."""

from __future__ import annotations

from wirestride.utils import privilege_stdin, su_sh_c, sudo_sh_c


def check_sudo(session, *, sudo_password: str | None):
    """Check that sudo is available for the current user."""

    result = session.exec("command -v sudo >/dev/null 2>&1")
    if result.exit_code != 0:
        return result
    if sudo_password is None:
        return session.exec("sudo -n true >/dev/null 2>&1")
    session.exec("sudo -k >/dev/null 2>&1 || true")
    return session.exec(
        sudo_sh_c("true >/dev/null 2>&1", password_via_stdin=True),
        stdin_data=privilege_stdin(sudo_password=sudo_password),
    )


def check_su(session, *, su_user: str, su_password: str | None):
    """Check detached password-backed su with the same no-PTY mode as JobRunner."""

    result = session.exec("command -v su >/dev/null 2>&1")
    if result.exit_code != 0:
        return result
    return session.exec(
        su_sh_c("true >/dev/null 2>&1", user=su_user),
        stdin_data=privilege_stdin(su_password=su_password),
    )
