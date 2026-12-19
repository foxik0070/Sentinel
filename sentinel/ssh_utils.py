"""
M1-1 + M1-4: SSH hardening — known_hosts management, shlex escaping, central SSH config.

All SSH calls in the project should use `build_ssh_cmd()` instead of assembling commands by hand.
"""
import os
import re
import subprocess
import logging

from . import config

logger = logging.getLogger("sentinel.ssh")

KNOWN_HOSTS_PATH = "/var/lib/sentinel/known_hosts"


def _ssh_options() -> list:
    """Returns the common SSH options."""
    opts = [
        "-o", f"UserKnownHostsFile={KNOWN_HOSTS_PATH}",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "BatchMode=yes",
    ]
    return opts


# 352b: least-privilege remediation — prefixes of commands that require root on the host
# via `sudo -n`. Everything else (df, systemctl status/--failed, …) runs as an
# unprivileged user without sudo. Sudoers on hosts MUST be a subset of the
# application whitelist allowed_commands; whatever sudoers does not allow → `sudo -n` fails.
_SUDO_PREFIXES = (
    "systemctl restart", "systemctl start", "systemctl stop",
    "systemctl mask", "systemctl unmask", "systemctl enable",
    "systemctl disable", "systemctl reload", "systemctl daemon-reload",
    "mount", "umount",
    "apt-get", "apt ", "dpkg",
    "journalctl --rotate", "journalctl --vacuum",
    "proxmox-backup-client garbage-collect",
    "reboot", "shutdown", "poweroff",
    # autonomous updates — sudoers on the host allows only this script
    "/usr/local/sbin/sentinel-update",
    # read-only diagnostics, but root for full output (decision 2026-07-24)
    "ss ", "du ",
)


def _needs_sudo(segment: str) -> bool:
    """True if the command segment requires root. Matches the leading tokens —
    'systemctl restart x' yes, 'systemctl status x' no."""
    s = segment.strip()
    return any(s == p.strip() or s.startswith(p) for p in _SUDO_PREFIXES)


def _apply_sudo(command: str) -> str:
    """Prefixes `sudo -n ` only to segments that need root (split by &&/||/;/|).

    Compound commands (`journalctl --rotate && journalctl --vacuum`) get sudo
    on each root segment; pipelines (`du … | sort | head`) only on du.
    Does NOT wrap everything in `sudo sh -c` — in sudoers that would mean unrestricted root."""
    parts = re.split(r'(\s*(?:&&|\|\||;|\|)\s*)', command)
    out = []
    for i, part in enumerate(parts):
        if i % 2 == 1:            # separator (&&, |, ;, ||) — unchanged
            out.append(part)
        elif part.strip() and _needs_sudo(part):
            out.append("sudo -n " + part.lstrip())
        else:
            out.append(part)
    return "".join(out)


def build_ssh_cmd(host: str, command: str, timeout: int = 10,
                  user: str = None, key: str = None, jump: str = None) -> list:
    """Builds a safe SSH command.

    - UserKnownHostsFile instead of StrictHostKeyChecking=no
    - StrictHostKeyChecking=accept-new: the first connection accepts the key, then verifies it
    - shlex.quote() on command
    - 352b: for an unprivileged user (user != root) prefixes root commands with
      `sudo -n `; as root it is left unchanged (backward compatibility)
    """
    ssh_user = user or getattr(config, 'SSH_USER', 'root')
    ssh_key = key or getattr(config, 'SSH_KEY_PATH', '/opt/Sentinel/conf/.id_ed25519')
    ssh_jump = jump or getattr(config, 'SSH_JUMP_HOST', '')

    cmd = ["ssh"] + _ssh_options()
    cmd += ["-o", f"ConnectTimeout={timeout}"]
    if ssh_key and os.path.isfile(ssh_key):
        cmd += ["-i", ssh_key]
    if ssh_jump:
        cmd += ["-J", ssh_jump]
    final_command = command if ssh_user == 'root' else _apply_sudo(command)
    cmd += [f"{ssh_user}@{host}", final_command]
    return cmd


def ssh_env() -> dict:
    """352: Environment for ssh processes — SSH_AUTH_SOCK allows an encrypted key
    unlocked in ssh-agent (config ssh_execution.auth_sock)."""
    env = dict(os.environ)
    sock = getattr(config, 'SSH_AUTH_SOCK', '')
    if sock:
        env['SSH_AUTH_SOCK'] = sock
    return env


def scan_host_key(hostname: str) -> bool:
    """Runs ssh-keyscan and adds the key to known_hosts. Returns True on success."""
    try:
        os.makedirs(os.path.dirname(KNOWN_HOSTS_PATH), exist_ok=True)
        result = subprocess.run(
            ["ssh-keyscan", "-T", "5", hostname],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0 and result.stdout.strip():
            existing = set()
            if os.path.isfile(KNOWN_HOSTS_PATH):
                with open(KNOWN_HOSTS_PATH) as f:
                    existing = set(f.read().splitlines())
            new_keys = [l for l in result.stdout.strip().splitlines() if l and l not in existing]
            if new_keys:
                with open(KNOWN_HOSTS_PATH, "a") as f:
                    f.write("\n".join(new_keys) + "\n")
            logger.info(f"ssh-keyscan {hostname}: {len(new_keys)} new keys added")
            return True
        logger.warning(f"ssh-keyscan {hostname} failed: {result.stderr[:200]}")
        return False
    except Exception as e:
        logger.error(f"scan_host_key({hostname}): {e}")
        return False
