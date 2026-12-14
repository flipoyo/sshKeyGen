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
    try:
        done = subprocess.run(args, cwd=cwd, input=data, capture_output=True, check=False)
    except FileNotFoundError as exc:
        raise GitCryptError(f"{args[0]} is not installed or not on the PATH") from exc
    except OSError as exc:
        raise GitCryptError(f"{args[0]} could not be run: {exc.strerror or 'error'}") from exc
    if done.returncode != 0:
        why = _tail(done.stderr) or f"exit status {done.returncode}"
        raise GitCryptError(f"{' '.join(args[:2])} failed: {why}")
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


def _find_trees(directory: Path) -> list[Path]:
    found: list[Path] = []
    for root, dirs, _files in os.walk(directory):
        if ".git" in dirs and _has_key(Path(root) / ".git"):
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
