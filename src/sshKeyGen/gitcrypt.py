"""git-crypt for sshKeyGen: bytes in, bytes out, nothing of the store.

The key of a repository travels on git-crypt's standard input and on its standard output
only (S6, S10): it is in no argument, no environment value, no file and no message.
git-crypt 0.8.0 reads ``unlock -`` from stdin, so no temporary key file exists.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import signal
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .keygen import UNIVERSAL_KEY_DIR, UNIVERSAL_KEY_DIR_ENV, KeyGenError

MAGIC = b"\0GITCRYPT\0"
DEFAULT_REMAIN = 5
MAX_REMAIN = 1440
PID_FILE = "genkey-relock.pid"
HELPER_MARKER = "genkey-relock"
# The detached helper (D7): sleeps to the end time, then runs ``crypt-lock`` (never --force),
# then removes its pid file if the file still holds its own pid. No secret is in its arguments.
HELPER_CODE = (
    "import os, subprocess, sys, time\n"
    "end, tree, pidfile = float(sys.argv[2]), sys.argv[3], sys.argv[4]\n"
    "while True:\n"
    "    left = end - time.time()\n"
    "    if left <= 0:\n"
    "        break\n"
    "    time.sleep(min(left, 30.0))\n"
    "null = subprocess.DEVNULL\n"
    "subprocess.run([sys.executable, '-m', 'sshKeyGen', 'crypt-lock', tree],\n"
    "               stdin=null, stdout=null, stderr=null, check=False)\n"
    "try:\n"
    "    if open(pidfile).read().strip() == str(os.getpid()):\n"
    "        os.unlink(pidfile)\n"
    "except OSError:\n"
    "    pass\n"
)
STDERR_LIMIT = 200
_NAME_PART = re.compile(r"[A-Za-z0-9._-]+")


GIT_SAFE = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.untrackedCache=false"]
"""Placed right after ``git``: a repository's own config must not run a program for us (S11)."""


def safe_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """The environment of every git and git-crypt call: no system config, no optional lock, no prompt.

    ``GIT_CONFIG_COUNT`` carries the same three settings to the git that git-crypt starts itself.
    """
    env = dict(os.environ if base is None else base)
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0",
                "GIT_CONFIG_COUNT": "3",
                "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "false",
                "GIT_CONFIG_KEY_1": "core.hooksPath", "GIT_CONFIG_VALUE_1": "/dev/null",
                "GIT_CONFIG_KEY_2": "core.untrackedCache", "GIT_CONFIG_VALUE_2": "false"})
    return env


class GitCryptError(KeyGenError):
    """git-crypt or git refused, or the repository is not in a state the action needs.

    ``stdin_unsupported`` is True only when git-crypt said it cannot read the key from standard input
    (``STDIN_REFUSALS``); no caller reads the message text (S25).
    """

    def __init__(self, message: str = "", *, stdin_unsupported: bool = False) -> None:
        super().__init__(message)
        self.stdin_unsupported = stdin_unsupported


# git-crypt's own refusal texts for a key it cannot read from standard input (case sensitive).
STDIN_REFUSALS: tuple[str, ...] = (
    "-: unable to read key file",
    "I/O error: basic_filebuf::underflow error reading the file",
)


def _is_stdin_refusal(stderr: str) -> bool:
    """Whether the full stderr holds one of git-crypt's standard-input refusal texts."""
    return any(text in stderr for text in STDIN_REFUSALS)


@dataclass(frozen=True)
class LockReport:
    locked: list[Path]
    skipped: list[tuple[Path, str]]
    remaining: list[str]


@dataclass(frozen=True)
class UnlockReport:
    """What a timed unlock set up: when the repository relocks, and by what."""

    repo: Path
    relock_at: datetime  # local time
    minutes: int
    mechanism: str  # "systemd" | "helper"
    replaced: bool  # an earlier timer of this repository was replaced (D8)


def _tail(raw: bytes | None) -> str:
    text = (raw or b"").decode("utf-8", "replace").strip()
    text = " ".join(text.split())
    return text if len(text) <= STDERR_LIMIT else text[:STDERR_LIMIT] + "..."


def _run(args: list[str], cwd: Path, data: bytes | None = None, *, extra_env: dict[str, str] | None = None) -> bytes:
    """Run one command, no shell. Returns stdout. Raises GitCryptError with a truncated stderr.

    ``extra_env`` adds values (a ``GNUPGHOME`` path, never a secret) to the safe environment.
    """
    shown = " ".join(args[:2])
    if args and args[0] == "git":
        args = ["git", *GIT_SAFE, *args[1:]]
    try:
        env = safe_env()
        if extra_env:
            env.update(extra_env)
        done = subprocess.run(args, cwd=cwd, input=data, capture_output=True, check=False, env=env)
    except FileNotFoundError as exc:
        raise GitCryptError(f"{args[0]} is not installed or not on the PATH") from exc
    except OSError as exc:
        raise GitCryptError(f"{args[0]} could not be run: {exc.strerror or 'error'}") from exc
    if done.returncode != 0:
        why = _tail(done.stderr) or f"exit status {done.returncode}"
        flag = args[:3] == ["git-crypt", "unlock", "-"] and _is_stdin_refusal(done.stderr.decode("utf-8", "replace"))
        raise GitCryptError(f"{shown} failed: {why}", stdin_unsupported=flag)
    return done.stdout


def _git_dir(work_tree: Path) -> Path:
    out = _run(["git", "rev-parse", "--absolute-git-dir"], Path(work_tree)).decode().strip()
    return Path(out)


def _has_key(git_dir: Path) -> bool:
    keys = git_dir / "git-crypt" / "keys"
    return keys.is_dir() and any(p.is_file() for p in keys.iterdir())


class _Terminated(BaseException):
    """SIGTERM reached ``GitCrypt.run``: the command is gone, the relock still happens."""


def _raise_terminated(signum: int, frame: Any) -> None:
    raise _Terminated()


def _relock_after_run(tree: Path, name: str) -> None:
    try:
        report = GitCrypt.lock_all(tree)
        reason = report.skipped[0][1] if report.skipped else ""
    except GitCryptError as exc:
        reason = str(exc)
    if reason:
        print(f"warning: {name} could not be relocked: {reason}; run genkey crypt-lock", file=sys.stderr)


def _local_now() -> datetime:
    return datetime.now().astimezone()


def _read_cmdline(pid: int) -> bytes | None:
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return None


def _unit(tree: Path) -> str:
    return "genkey-relock-" + hashlib.sha256(str(tree).encode()).hexdigest()[:12]


def _check_minutes(minutes: int) -> int:
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not 1 <= minutes <= MAX_REMAIN:
        raise GitCryptError(f"the time before relock is 1 to {MAX_REMAIN} minutes")
    return minutes


def _try(runner: Callable[..., Any], args: list[str]) -> Any | None:
    """Run a small tool through the seam; None when it cannot be run."""
    try:
        return runner(args, capture_output=True, check=False)
    except OSError:
        return None


def _systemd_ok(runner: Callable[..., Any], which: Callable[[str], str | None]) -> bool:
    """systemd-run and systemctl are on the path and a user manager answers."""
    if not which("systemd-run") or not which("systemctl"):
        return False
    done = _try(runner, ["systemctl", "--user", "show", "--property=Version"])
    return done is not None and done.returncode == 0


def _cancel(
    tree: Path,
    git_dir: Path,
    runner: Callable[..., Any],
    which: Callable[[str], str | None],
    kill: Callable[[int, int], None],
    read_cmdline: Callable[[int], bytes | None],
) -> bool:
    """Stop an earlier timer or helper of this tree. True when one existed."""
    existed = False
    if _systemd_ok(runner, which):
        unit = _unit(tree)
        active = _try(runner, ["systemctl", "--user", "is-active", "--quiet", f"{unit}.timer"])
        existed = active is not None and active.returncode == 0
        _try(runner, ["systemctl", "--user", "stop", f"{unit}.timer", f"{unit}.service"])
    pidfile = git_dir / PID_FILE
    try:
        pid = int(pidfile.read_text().strip())
    except (OSError, ValueError):
        pid = 0
    if pid > 1:
        cmd = read_cmdline(pid)
        if cmd is not None and HELPER_MARKER.encode() in cmd and str(tree).encode() in cmd:
            try:
                kill(pid, signal.SIGTERM)
                existed = True
            except OSError:
                pass
    if pidfile.exists() or pidfile.is_symlink():
        try:
            pidfile.unlink()
        except OSError:
            pass
    return existed


class GitCrypt:
    @staticmethod
    def repo_name(work_tree: Path) -> str:
        """OWNER/NAME from the path of the origin remote, whatever the form of its URL."""
        try:
            url = _run(["git", "config", "--get", "remote.origin.url"], Path(work_tree)).decode().strip()
        except GitCryptError as exc:
            raise GitCryptError("this repository has no origin remote: give --name OWNER/NAME") from exc
        if not url:
            raise GitCryptError("this repository has no origin remote: give --name OWNER/NAME")
        if "://" in url:
            path = urlparse(url).path
        elif re.match(r"^[^/]*:", url):
            path = url.split(":", 1)[1]
        else:
            path = url
        parts = [p for p in path.replace("\\", "/").split("/") if p]
        if parts and parts[-1].endswith(".git"):
            parts[-1] = parts[-1][:-4]
        if len(parts) < 2 or not all(_NAME_PART.fullmatch(p) and p not in (".", "..") for p in parts[-2:]):
            raise GitCryptError("the origin remote gives no OWNER/NAME: give --name OWNER/NAME")
        return f"{parts[-2]}/{parts[-1]}"

    @staticmethod
    def is_unlocked(work_tree: Path) -> bool:
        """True when the repository holds git-crypt's key, so its files are in clear."""
        try:
            return _has_key(_git_dir(work_tree))
        except GitCryptError:
            return False

    @staticmethod
    def is_encrypted(path: Path) -> bool:
        """True when the file starts with git-crypt's magic bytes. False when absent."""
        try:
            with open(path, "rb") as handle:
                return handle.read(len(MAGIC)) == MAGIC
        except OSError:
            return False

    @staticmethod
    def init(work_tree: Path) -> bytes:
        """Set git-crypt up in a repository it has not touched, and return the exported key."""
        work_tree = Path(work_tree)
        git_dir = _git_dir(work_tree)
        if (git_dir / "git-crypt").exists():
            raise GitCryptError("git-crypt is already set up in this repository")
        _run(["git-crypt", "init"], work_tree)
        return GitCrypt.export(work_tree)

    @staticmethod
    def export(work_tree: Path) -> bytes:
        """The key of an unlocked repository, into memory."""
        key = _run(["git-crypt", "export-key", "-"], Path(work_tree))
        if not key:
            raise GitCryptError("git-crypt exported no key")
        return key

    @staticmethod
    def unlock(work_tree: Path, key: bytes) -> None:
        """Unlock a repository, the key on git-crypt's stdin."""
        if not key:
            raise GitCryptError("no key to unlock with")
        _run(["git-crypt", "unlock", "-"], Path(work_tree), bytes(key))

    @staticmethod
    def lock_all(directory: Path) -> LockReport:
        """Lock every unlocked work tree under directory; never --force."""
        locked: list[Path] = []
        skipped: list[tuple[Path, str]] = []
        for tree in _find_trees(Path(directory)):
            why = config_refusal(tree)
            if why:
                skipped.append((tree, why))
                continue
            try:
                dirty = _run(["git", "status", "--porcelain"], tree).strip()
            except GitCryptError as exc:
                skipped.append((tree, str(exc)))
                continue
            if dirty:
                skipped.append((tree, "uncommitted changes: commit or discard, then lock again"))
                continue
            try:
                _run(["git-crypt", "lock"], tree)
            except GitCryptError as exc:
                skipped.append((tree, str(exc)))
                continue
            locked.append(tree)
        return LockReport(locked, skipped, _remaining(skipped))

    @staticmethod
    def schedule_relock(
        work_tree: Path,
        remain_minutes: int,
        *,
        runner: Callable[..., Any] = subprocess.run,
        which: Callable[[str], str | None] = shutil.which,
        clock: Callable[[], datetime] = _local_now,
        spawn: Callable[..., Any] = subprocess.Popen,
        kill: Callable[[int, int], None] = os.kill,
        read_cmdline: Callable[[int], bytes | None] = _read_cmdline,
    ) -> UnlockReport:
        """Close the repository by itself in N minutes: ``genkey crypt-lock`` by a timer, never --force.

        A systemd user timer where one answers, else a detached helper (D7). An earlier timer of
        the same repository is replaced (D8). Nothing in the command or its arguments is secret.
        """
        minutes = _check_minutes(remain_minutes)
        tree = Path(work_tree).resolve()
        git_dir = _git_dir(tree)
        relock_at = clock() + timedelta(minutes=minutes)
        replaced = _cancel(tree, git_dir, runner, which, kill, read_cmdline)
        command = [sys.executable, "-m", "sshKeyGen", "crypt-lock", str(tree)]
        if _systemd_ok(runner, which):
            unit = _unit(tree)
            args = ["systemd-run", "--user", "--quiet", "--collect", f"--on-active={minutes}m", f"--unit={unit}",
                    f"--setenv=PATH={os.environ.get('PATH', '')}", "--", *command]
            done = _try(runner, args)
            if done is None or done.returncode != 0:
                why = _tail(getattr(done, "stderr", None)) or "systemd-run did not start the timer"
                raise GitCryptError(f"could not schedule the relock: {why}")
            return UnlockReport(tree, relock_at, minutes, "systemd", replaced)
        pidfile = git_dir / PID_FILE
        helper = [sys.executable, "-c", HELPER_CODE, HELPER_MARKER, repr(relock_at.timestamp()), str(tree), str(pidfile)]
        try:
            proc = spawn(
                helper,
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
            )
            fd = os.open(pidfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as handle:
                handle.write(f"{proc.pid}\n")
        except OSError as exc:
            raise GitCryptError(f"could not schedule the relock: {exc.strerror or 'error'}") from exc
        return UnlockReport(tree, relock_at, minutes, "helper", replaced)

    @staticmethod
    def cancel_relock(
        work_tree: Path,
        *,
        runner: Callable[..., Any] = subprocess.run,
        which: Callable[[str], str | None] = shutil.which,
        kill: Callable[[int, int], None] = os.kill,
        read_cmdline: Callable[[int], bytes | None] = _read_cmdline,
    ) -> bool:
        """Stop the timer or helper of this repository (``crypt-run`` ends its fallback timer with it). True when one existed."""
        tree = Path(work_tree).resolve()
        return _cancel(tree, _git_dir(tree), runner, which, kill, read_cmdline)

    @staticmethod
    def unlock_timed(
        work_tree: Path,
        key: bytes,
        remain_minutes: int = DEFAULT_REMAIN,
        *,
        runner: Callable[..., Any] = subprocess.run,
        which: Callable[[str], str | None] = shutil.which,
        clock: Callable[[], datetime] = _local_now,
        spawn: Callable[..., Any] = subprocess.Popen,
        unlocker: Callable[[Path], None] | None = None,
        **seams: Any,
    ) -> UnlockReport:
        """``unlock`` then ``schedule_relock``; if scheduling fails the repository is locked again at once.

        ``unlocker`` replaces the symmetric unlock (``key`` is then unused): the GPG path of a repository
        whose crypt store holds no symmetric key, ``lambda tree: gpg.unlock(tree, record)``.
        """
        _check_minutes(remain_minutes)
        if unlocker is None:
            GitCrypt.unlock(work_tree, key)
        else:
            unlocker(Path(work_tree))
        try:
            return GitCrypt.schedule_relock(
                work_tree, remain_minutes, runner=runner, which=which, clock=clock, spawn=spawn, **seams
            )
        except GitCryptError as exc:
            why = str(exc)
            try:
                report = GitCrypt.lock_all(Path(work_tree))
                left = "" if not report.skipped else "; it could not be locked again: run genkey crypt-lock"
            except GitCryptError as err:
                left = f"; it could not be locked again ({err}): run genkey crypt-lock"
            raise GitCryptError(f"{why}{left}") from None

    @staticmethod
    def run(
        work_tree: Path,
        key: bytes,
        argv: Sequence[str],
        *,
        runner: Callable[..., Any] = subprocess.run,
        unlocker: Callable[[Path], None] | None = None,
    ) -> int:
        """Unlock, run ``argv`` with the caller's environment, input, output and folder, relock in a ``finally``.

        Returns the command's exit status (a signal ``s`` as 128 + s; not found 127; not runnable 126).
        A repository already unlocked is left unlocked as found. ``unlocker`` replaces the symmetric unlock
        (the GPG path; ``key`` is then unused).
        """
        if not argv:
            raise GitCryptError("no command to run")
        tree = Path(work_tree)
        already = GitCrypt.is_unlocked(tree)
        try:
            name = GitCrypt.repo_name(tree)
        except GitCryptError:
            name = tree.name or "the repository"
        if already:
            print(f"note: {name} was already unlocked: left unlocked", file=sys.stderr)
        elif unlocker is None:
            GitCrypt.unlock(tree, key)
        else:
            unlocker(tree)
        code = 0
        missing = ""
        previous = None
        try:
            try:
                previous = signal.signal(signal.SIGTERM, _raise_terminated)
            except ValueError:  # not the main thread
                previous = None
            try:
                done = runner(list(argv), check=False)
                rc = int(done.returncode)
                code = 128 - rc if rc < 0 else rc
            except FileNotFoundError:
                code, missing = 127, f"command not found: {argv[0]}"
            except PermissionError:
                code, missing = 126, f"command not runnable: {argv[0]}"
            except KeyboardInterrupt:
                code = 128 + signal.SIGINT
            except _Terminated:
                code = 128 + signal.SIGTERM
        finally:
            if previous is not None:
                signal.signal(signal.SIGTERM, previous)
            if not already:
                _relock_after_run(tree, name)
        if missing:
            print(missing, file=sys.stderr)
        return code


REFUSED_CONFIG = "its git configuration runs a program (filter): not locked"
_GC_VALUE = re.compile(r'^"((?:/[^"\n]*/)?git-crypt)" (smudge|clean|diff)$')
_SINGLE = {"core.fsmonitor", "core.sshcommand", "core.pager", "core.editor", "core.askpass", "core.gitproxy",
           "diff.external", "include.path", "core.hookspath"}


def _risky(key: str, value: str, tree: Path) -> bool:
    """True when this local setting of a repository can make git run a program of the repository's author."""
    low = key.lower()
    parts = key.split(".")
    if parts[0].lower() == "filter" and len(parts) >= 3 or parts[0].lower() == "diff" and len(parts) >= 3:
        name = ".".join(parts[1:-1])
        var = parts[-1].lower()
        if name == "git-crypt":
            if var in ("smudge", "clean", "textconv"):
                m = _GC_VALUE.match(value)
                return not m or (m.group(1).startswith('/') and Path(m.group(1)).is_relative_to(tree))
            return var not in ("required",)
        return parts[0].lower() == "filter" or var in ("textconv", "command")
    if low == "core.hookspath":
        return value != "/dev/null"
    if low == "core.fsmonitor":
        return value.lower() not in ("false", "0", "no", "off")
    if low in _SINGLE or low.startswith(("alias.", "includeif.")) or low.endswith(".helper"):
        return True
    return parts[0].lower() == "merge" and parts[-1].lower() in ("driver", "recursive") or low == "credential.helper"


def config_refusal(tree: Path) -> str:
    """'' when the repository's own config runs nothing of its author's; else why it is not locked.

    Reads ``git config --local --null --list`` (it executes nothing) before any ``git status`` or ``git-crypt lock``:
    a filter other than git-crypt's own, ``core.fsmonitor``, a hooks path, ``core.sshCommand``, pager, editor,
    askPass, ``diff.external``, a textconv, a credential helper, an alias or an include is refused (S11).
    """
    try:
        raw = _run(["git", "config", "--local", "--no-includes", "--null", "--list"], tree)
    except GitCryptError:
        return REFUSED_CONFIG
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        key, _sep, value = entry.decode("utf-8", "replace").partition("\n")
        if _risky(key, value, tree):
            return REFUSED_CONFIG
    return ""


def _find_trees(directory: Path) -> list[Path]:
    found: list[Path] = []
    for root, dirs, _files in os.walk(directory):
        git = Path(root) / ".git"
        if ".git" in dirs and not git.is_symlink() and _has_key(git):
            found.append(Path(root))
        dirs[:] = sorted(d for d in dirs if d != ".git")
    return found


def _remaining(skipped: list[tuple[Path, str]]) -> list[str]:
    lines: list[str] = []
    base = os.environ.get(UNIVERSAL_KEY_DIR_ENV)
    ukey = Path(base) if base else Path.home() / UNIVERSAL_KEY_DIR
    if ukey.is_dir():
        for entry in sorted(ukey.iterdir()):
            if entry.is_file():
                lines.append(f"sealed file {entry}: rm it when the session is over")
    if os.environ.get("SSH_AUTH_SOCK"):
        try:
            done = subprocess.run(["ssh-add", "-l"], capture_output=True, check=False)
            count = len(done.stdout.decode("utf-8", "replace").strip().splitlines()) if done.returncode == 0 else 0
        except OSError:
            count = 0
        if count:
            lines.append(f"{count} ssh key(s) in the agent until their lifetime ends: ssh-add -D")
    for path, reason in skipped:
        lines.append(f"{path} still unlocked: {reason}")
    return lines
