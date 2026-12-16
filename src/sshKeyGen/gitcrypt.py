"""git-crypt for sshKeyGen: bytes in, bytes out, nothing of the store.

The key of a repository travels on git-crypt's standard input and on its standard output
only (S6, S10): it is in no argument, no environment value, no file and no message.
git-crypt 0.8.0 reads ``unlock -`` from stdin, so no temporary key file exists.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from .keygen import UNIVERSAL_KEY_DIR, UNIVERSAL_KEY_DIR_ENV, KeyGenError

MAGIC = b"\0GITCRYPT\0"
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
    """git-crypt or git refused, or the repository is not in a state the action needs."""


@dataclass(frozen=True)
class LockReport:
    locked: list[Path]
    skipped: list[tuple[Path, str]]
    remaining: list[str]


def _tail(raw: bytes | None) -> str:
    text = (raw or b"").decode("utf-8", "replace").strip()
    text = " ".join(text.split())
    return text if len(text) <= STDERR_LIMIT else text[:STDERR_LIMIT] + "..."


def _run(args: list[str], cwd: Path, data: bytes | None = None) -> bytes:
    """Run one command, no shell. Returns stdout. Raises GitCryptError with a truncated stderr."""
    shown = " ".join(args[:2])
    if args and args[0] == "git":
        args = ["git", *GIT_SAFE, *args[1:]]
    try:
        done = subprocess.run(args, cwd=cwd, input=data, capture_output=True, check=False, env=safe_env())
    except FileNotFoundError as exc:
        raise GitCryptError(f"{args[0]} is not installed or not on the PATH") from exc
    except OSError as exc:
        raise GitCryptError(f"{args[0]} could not be run: {exc.strerror or 'error'}") from exc
    if done.returncode != 0:
        why = _tail(done.stderr) or f"exit status {done.returncode}"
        raise GitCryptError(f"{shown} failed: {why}")
    return done.stdout


def _git_dir(work_tree: Path) -> Path:
    out = _run(["git", "rev-parse", "--absolute-git-dir"], Path(work_tree)).decode().strip()
    return Path(out)


def _has_key(git_dir: Path) -> bool:
    keys = git_dir / "git-crypt" / "keys"
    return keys.is_dir() and any(p.is_file() for p in keys.iterdir())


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
