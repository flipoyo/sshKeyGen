"""Temporary GPG keys that end (AdditionalSpecs 2.7 and the TempGpgKeys ticket; rules S18, S19, S28).

One GPG key per name and repository, made in a throwaway home with an empty passphrase and a key expiry equal to its
lifetime. The secret half rests in a 0600 file of the temp layout (``<folder>/gpg/secret.gpg``); it enters a throwaway
home from stdin only, never an argument, an environment value, a log line or an exception text. There is no master
password and no crypt store (S28). The key's own expiry stops git-crypt only from adding the key as a user, so genkey
refuses an ended key itself, from the end date in ``meta.toml``.

The words are person or account, and repository: nothing else.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from pathlib import Path

from . import gpg
from .gitcrypt import MAX_REMAIN, GitCrypt, GitCryptError, safe_env
from .gpg import GpgError, throwaway_home
from .temp import TempKey, _fmt, _utc

__all__ = ["make_temp_key", "relock_minutes", "run", "unlock"]

DEFAULT_REMAIN = 5
RUN_REMAIN = 60
GPG_TIMEOUT = 120
_FINGERPRINT = re.compile(r"[0-9A-F]{40}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def _call(runner: Callable[..., object], args: list[str], home: Path, *, cwd: Path | None = None,
          data: bytes | None = None) -> bytes:
    """One command in ``home``: stdout, or a GpgError with a short stderr (never the input)."""
    env = safe_env()
    env.update({"GNUPGHOME": str(home), "LC_ALL": "C"})
    try:
        done = runner(args, cwd=cwd, input=data, capture_output=True, check=False, env=env, timeout=GPG_TIMEOUT)
    except FileNotFoundError:
        raise GpgError(f"{args[0]} is not installed or not on the PATH") from None
    except (OSError, subprocess.SubprocessError):
        raise GpgError(f"{args[0]} could not be run") from None
    if done.returncode != 0:
        text = " ".join((done.stderr or b"").decode("utf-8", "replace").split())
        raise GpgError(f"{' '.join(args[:2])} failed: {text[:200] or 'exit status ' + str(done.returncode)}")
    return done.stdout


def make_temp_key(name: str, owner: str, repo: str, lifetime: timedelta, *, runner: Callable[..., object] = subprocess.run,
                  base: Path | None = None) -> tuple[bytes, bytes, str]:
    """``(secret binary, public armor, fingerprint)`` of a new key ``temp-<name>-<owner>-<repo>`` ending after ``lifetime``."""
    for part in (name, owner, repo):
        if not isinstance(part, str) or not _NAME.fullmatch(part):
            raise GpgError("a name, an owner and a repository are plain texts")
    seconds = int(lifetime.total_seconds())
    if seconds < 1:
        raise GpgError("the lifetime of a key is at least one second")
    uid = f"temp-{name}-{owner}-{repo}"
    with throwaway_home(base=base) as home:
        _call(runner, ["gpg", "--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase", "",
                       "--quick-generate-key", uid, "default", "default", f"seconds={seconds}"], home)
        listing = _call(runner, ["gpg", "--batch", "--no-tty", "--with-colons", "--fingerprint", "--list-keys"],
                        home).decode("utf-8", "replace")
        keys = gpg._primary_keys(listing)
        if len(keys) != 1 or not _FINGERPRINT.fullmatch(keys[0][0]):
            raise GpgError("gpg made no usable key")
        fingerprint = keys[0][0]
        secret = _call(runner, ["gpg", "--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase", "",
                                "--export-secret-keys", fingerprint], home)
        public = _call(runner, ["gpg", "--batch", "--no-tty", "--armor", "--export", fingerprint], home)
    if not secret or not public:
        raise GpgError("gpg exported no key")
    return secret, public, fingerprint


def _label(key: TempKey) -> str:
    return f"{key.owner}/{key.repo}"


def _check(work_tree: Path, key: TempKey, now: Callable[[], datetime]) -> Path:
    """Every refusal of ``unlock``, before any change. Returns the work tree."""
    if getattr(key, "kind", "ssh") != "gpg":
        raise GpgError(f"the key of {key.name} for {_label(key)} is not a GPG key: nothing unlocked")
    tree = gpg._check_tree(work_tree)
    if _utc(now()) >= _utc(key.expires):
        raise GpgError(f"{_label(key)} key of {key.name} ended {_fmt(key.expires)}: nothing unlocked")
    if GitCrypt.is_unlocked(tree):
        raise GpgError(f"{_label(key)} is already unlocked")
    fp = (getattr(key, "fingerprint", "") or "").upper()
    if fp not in gpg.users(tree):
        raise GpgError(f"{fp or 'the key'} is not a user of {_label(key)}: ask the repository's admin to run "
                       f"genkey crypt-add-user REPO --public-key {key.folder}/gpg/public.gpg")
    if gpg._tmpfs_base() is None:
        raise GpgError(gpg.NO_TMPFS)
    return tree


def unlock(work_tree: Path, key: TempKey, *, now: Callable[[], datetime], runner: Callable[..., object] = subprocess.run) -> None:
    """Unlock the repository with the temporary key: the secret enters a throwaway home from stdin only."""
    tree = _check(work_tree, key, now)
    try:
        secret = (Path(key.folder) / "gpg" / "secret.gpg").read_bytes()
    except OSError:
        raise GpgError(f"the secret of the {key.name} key for {_label(key)} cannot be read: nothing unlocked") from None
    if not secret:
        raise GpgError(f"the secret of the {key.name} key for {_label(key)} is empty: nothing unlocked")
    with throwaway_home() as home:
        try:
            _call(runner, ["gpg", "--batch", "--no-tty", "--import"], home, data=secret)
        finally:
            secret = b""
        _call(runner, ["git-crypt", "unlock"], home, cwd=tree)


def relock_minutes(key: TempKey, now: Callable[[], datetime], remain: int | None = None) -> int:
    """``min(remain, floor(seconds left / 60))`` minutes (remain: given or 5, at most MAX_REMAIN); refuses under a minute."""
    seconds = int((_utc(key.expires) - _utc(now())).total_seconds())
    if seconds <= 0:
        raise GpgError(f"{_label(key)} key of {key.name} ended {_fmt(key.expires)}: nothing unlocked")
    left = seconds // 60
    if left < 1:
        raise GpgError(f"{key.name} key of {_label(key)} ends in less than a minute: nothing unlocked")
    asked = DEFAULT_REMAIN if remain is None else remain
    return max(1, min(asked, MAX_REMAIN, left))


def run(work_tree: Path, key: TempKey, argv: Sequence[str], *, now: Callable[[], datetime], remain: int | None = None,
        runner: Callable[..., object] = subprocess.run) -> int:
    """Unlock, run ``argv``, relock in a ``finally`` (``GitCrypt.run``); the status is the command's (126, 127, 128+s).

    The fallback timer (60 minutes, or ``remain`` when given) is capped by the end of the key, so a killed genkey still
    ends locked. A repository found open is left open.
    """
    if GitCrypt.is_unlocked(Path(work_tree)):
        if getattr(key, "kind", "ssh") != "gpg":
            raise GpgError(f"the key of {key.name} for {_label(key)} is not a GPG key: nothing unlocked")
        tree = Path(work_tree)
    else:
        tree = _check(work_tree, key, now)
    minutes = relock_minutes(key, now, RUN_REMAIN if remain is None else remain)
    timer_set = False
    if not GitCrypt.is_unlocked(tree):
        try:
            GitCrypt.schedule_relock(tree, minutes)
            timer_set = True
        except GitCryptError:
            pass
    try:
        return GitCrypt.run(tree, b"", list(argv), unlocker=lambda t: unlock(t, key, now=now, runner=runner))
    finally:
        if timer_set and not GitCrypt.is_unlocked(tree):  # a skipped relock keeps the timer as the safety net (S13)
            try:
                GitCrypt.cancel_relock(tree)
            except GitCryptError:
                pass
