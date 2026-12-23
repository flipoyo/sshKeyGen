"""The ssh-agent of a name of temporary keys (AdditionalSpecs 2.7, I1b and I3).

One ``ssh-agent`` per name listens at ``<dir>/<name>.sock``; a live key is added to it with a
lifetime, and a key taken back leaves it before its files are removed. The caller's own
``SSH_AUTH_SOCK`` is never read: every call builds its own environment for the child. A process is
signalled only after ``/proc/<pid>/cmdline`` names ``ssh-agent`` and the socket. The keys passed in
are ``temp.TempKey`` objects (fields name, owner, repo, provider, expires, folder, state, fingerprint).
"""

from __future__ import annotations

import os
import signal
import stat
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

from .keygen import PLATFORMS, KeyGenError

if TYPE_CHECKING:
    from .temp import TempKey

__all__ = [
    "SOCKET_LIMIT",
    "ServeLine",
    "ServeReport",
    "config_lines",
    "held",
    "pid_path",
    "probe",
    "serve",
    "socket_path",
    "stop_if_empty",
    "take_out",
]

SOCKET_LIMIT = 100  # a unix socket path over 107 bytes cannot be bound; 100 leaves room
Runner = Callable[..., subprocess.CompletedProcess]


def _error(message: str) -> KeyGenError:
    """A ``TempError`` when ``temp`` is there, else a ``KeyGenError`` (its base class)."""
    try:
        from .temp import TempError
    except ImportError:  # pragma: no cover - temp.py comes from the other lane
        return KeyGenError(message)
    return TempError(message)


def socket_path(directory: Path, name: str) -> Path:
    """``<dir>/<name>.sock``, absolute; refused when over 100 bytes."""
    path = Path(os.path.abspath(directory)) / f"{name}.sock"
    size = len(os.fsencode(path))
    if size > SOCKET_LIMIT:
        raise _error(f"the socket path would be {size} bytes: the limit is {SOCKET_LIMIT}; use a shorter --dir")
    return path


def pid_path(directory: Path, name: str) -> Path:
    """``<dir>/<name>.pid``: the process number of the agent of the name."""
    return Path(os.path.abspath(directory)) / f"{name}.pid"


def _env(sock: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in ("SSH_AUTH_SOCK", "SSH_AGENT_PID")}
    env["SSH_AUTH_SOCK"] = str(sock)
    return env


def _run(runner: Runner, argv: list[str], sock: Path) -> subprocess.CompletedProcess:
    return runner(argv, env=_env(sock), capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL)


def _first_line(text: str | None) -> str:
    lines = (text or "").strip().splitlines()
    return lines[0] if lines else "no message"


def _drop(*paths: Path) -> None:
    for path in paths:
        try:
            path.unlink()
        except FileNotFoundError:
            pass


def _check_socket(sock: Path) -> bool:
    """True when ``sock`` exists and is a socket; refuses any other kind of file."""
    try:
        mode = os.lstat(sock).st_mode
    except FileNotFoundError:
        return False
    if not stat.S_ISSOCK(mode):
        raise _error(f"{sock} exists and is not a socket: nothing was changed")
    return True


def probe(directory: Path, name: str, *, runner: Runner = subprocess.run) -> str:
    """``none`` (no socket), ``stale`` (a socket nobody answers) or ``alive``."""
    sock = socket_path(directory, name)
    if not _check_socket(sock):
        return "none"
    result = _run(runner, ["ssh-add", "-l"], sock)
    return "alive" if result.returncode in (0, 1) else "stale"


def held(directory: Path, name: str, *, runner: Runner = subprocess.run) -> set[str]:
    """The fingerprints the live agent of the name holds; empty when there is none."""
    sock = socket_path(directory, name)
    if probe(directory, name, runner=runner) != "alive":
        return set()
    result = _run(runner, ["ssh-add", "-l", "-E", "sha256"], sock)
    if result.returncode != 0:
        return set()
    found = set()
    for line in (result.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("SHA256:"):
            found.add(parts[1])
    return found


@dataclass(frozen=True)
class ServeLine:
    """What happened to one key: ``added``, ``already held`` or ``expired`` (not added)."""

    status: str
    key: TempKey
    seconds: int = 0


@dataclass(frozen=True)
class ServeReport:
    """The agent of a name after ``serve``: its socket, whether it was started, one line per key."""

    name: str
    socket: Path
    started: bool
    lines: tuple[ServeLine, ...]


def _start(sock: Path, pid_file: Path, runner: Runner) -> None:
    result = _run(runner, ["ssh-agent", "-a", str(sock), "-s"], sock)
    if result.returncode != 0:
        raise _error(f"ssh-agent failed: {_first_line(result.stderr)}")
    pid = ""
    for part in (result.stdout or "").replace("\n", ";").split(";"):
        part = part.strip()
        if part.startswith("SSH_AGENT_PID="):
            pid = part.split("=", 1)[1].strip()
    if not pid.isdigit():
        raise _error("ssh-agent did not say its process number")
    fd = os.open(pid_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(pid + "\n")
    os.chmod(pid_file, 0o600)


def serve(
    directory: Path,
    name: str,
    keys: Sequence[TempKey],
    lifetime: timedelta | None = None,
    *,
    now: Callable[[], datetime],
    runner: Runner = subprocess.run,
    dry_run: bool = False,
) -> ServeReport:
    """Start or reuse the agent of ``name`` and add each live key not already held."""
    sock = socket_path(directory, name)
    state = probe(directory, name, runner=runner)
    moment = now()
    seconds: list[int] = []
    for key in keys:
        left = int((key.expires - moment).total_seconds())
        if lifetime is not None:
            left = min(left, int(lifetime.total_seconds()))
        seconds.append(left if key.state == "live" and left > 0 else 0)
    # no live key and no live agent: start nothing, leave no socket or pid file
    started = state != "alive" and any(seconds)
    if started and not dry_run:
        if state == "stale":
            _drop(sock, pid_path(directory, name))
        _start(sock, pid_path(directory, name), runner)
    have = held(directory, name, runner=runner) if state == "alive" else set()
    lines: list[ServeLine] = []
    for key, left in zip(keys, seconds, strict=True):
        if left == 0:
            lines.append(ServeLine("expired", key))
        elif key.fingerprint and key.fingerprint in have:
            lines.append(ServeLine("already held", key))
        else:
            if not dry_run:
                result = _run(runner, ["ssh-add", "-t", str(left), str(key.folder / "key")], sock)
                if result.returncode != 0:
                    raise _error(f"ssh-add failed for {key.owner}/{key.repo}: {_first_line(result.stderr)}")
            lines.append(ServeLine("added", key, left))
    return ServeReport(name, sock, started, tuple(lines))


def _agent_pid(directory: Path, name: str) -> int | None:
    """The pid in the pid file, only when its process is an ssh-agent of this socket."""
    sock = socket_path(directory, name)
    try:
        pid = int(pid_path(directory, name).read_text().strip())
        argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except (OSError, ValueError):
        return None
    args = [os.fsdecode(a) for a in argv if a]
    if not args or os.path.basename(args[0]) != "ssh-agent" or str(sock) not in args:
        return None
    return pid


def _stop(directory: Path, name: str) -> bool:
    pid = _agent_pid(directory, name)
    if pid is None:
        return False
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    for _ in range(50):
        if not Path(f"/proc/{pid}").exists():
            break
        time.sleep(0.05)
    _drop(socket_path(directory, name), pid_path(directory, name))
    return True


def take_out(directory: Path, name: str, key: TempKey, *, runner: Runner = subprocess.run) -> str:
    """Remove ``key`` from the agent: ``removed``, ``not held``, ``no agent`` or ``agent stopped``."""
    sock = socket_path(directory, name)
    state = probe(directory, name, runner=runner)
    if state == "none":
        return "no agent"
    if state == "stale":
        _drop(sock, pid_path(directory, name))
        return "no agent"
    result = _run(runner, ["ssh-add", "-d", str(key.folder / "key.pub")], sock)
    if result.returncode == 0:
        return "removed"
    if result.returncode == 1:
        return "not held"
    _stop(directory, name)
    return "agent stopped"


def stop_if_empty(directory: Path, name: str, *, runner: Runner = subprocess.run) -> bool:
    """Stop the agent when it holds no key; True when it did."""
    sock = socket_path(directory, name)
    if probe(directory, name, runner=runner) != "alive":
        return False
    if _run(runner, ["ssh-add", "-l"], sock).returncode != 1:
        return False
    return _stop(directory, name)


def config_lines(directory: Path, keys: Sequence[TempKey]) -> str:
    """The ``ssh_config`` blocks of I3, one per key, sorted by alias, never written anywhere."""
    blocks = []
    for key in keys:
        alias = f"{key.provider}-{key.name}-{key.owner}-{key.repo}".lower()
        blocks.append(
            (
                alias,
                (
                    f"Host {alias}\n"
                    f"    HostName {PLATFORMS[key.provider][0]}\n"
                    "    User git\n"
                    f'    IdentityFile "{key.folder / "key.pub"}"\n'
                    "    IdentitiesOnly yes\n"
                    f'    IdentityAgent "{socket_path(directory, key.name)}"\n'
                ),
            )
        )
    return "\n".join(text for _, text in sorted(blocks))
