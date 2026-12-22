"""Secrets in memory for sshKeyGen: read into a ``bytearray``, used, overwritten (S6, S10, S14).

A git-crypt key taken from the wallet goes from the wallet tool's stdout to git-crypt's stdin
and to the crypt store, and rests on no filesystem. The one file allowed is S10's fallback, in a
0600 file of a fresh 0700 folder on a tmpfs, removed whatever happens. Python cannot promise that
no ``str`` copy, swap page or core dump holds a secret: the buffer is wiped, nothing more.
"""

from __future__ import annotations

import getpass
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .gitcrypt import GitCrypt, GitCryptError
from .keygen import KeyGen, KeyGenError

if TYPE_CHECKING:  # pragma: no cover
    from .wallet import WalletAdapter

__all__ = [
    "AttachmentSource",
    "FdSource",
    "PromptSource",
    "SecretSource",
    "adopt_from_wallet",
    "is_tmpfs",
    "read_secret",
    "wipe",
]

_TMPFS_TYPES = frozenset({"tmpfs", "ramfs"})
_NO_TMPFS = "git-crypt cannot read its key from stdin and no tmpfs folder is available: nothing done"


@dataclass(frozen=True)
class FdSource:
    """A descriptor opened by the caller (``--password-fd``)."""

    fd: int


@dataclass(frozen=True)
class PromptSource:
    """``getpass``: the terminal, nothing written to disk."""

    prompt: str


@dataclass(frozen=True)
class AttachmentSource:
    """The one attachment of a wallet item, through the adapter's stdout, no file."""

    adapter: WalletAdapter
    item: str
    name: str | None = None


SecretSource = FdSource | PromptSource | AttachmentSource


def wipe(buf: bytearray) -> None:
    """Overwrite every byte with 0, then clear. Idempotent."""
    for i in range(len(buf)):
        buf[i] = 0
    buf.clear()


def read_secret(source: SecretSource) -> bytearray:
    """Read one secret into a bytearray; an empty secret is a KeyGenError."""
    if isinstance(source, FdSource):
        buf = bytearray()
        try:
            while True:
                chunk = os.read(source.fd, 4096)
                if not chunk:
                    break
                buf += chunk
                if b"\n" in buf:
                    del buf[buf.index(b"\n"):]
                    break
        except OSError:
            wipe(buf)
            raise KeyGenError("could not read the secret from the given descriptor") from None
        if buf.endswith(b"\r"):
            buf.pop()
    elif isinstance(source, PromptSource):
        text = getpass.getpass(source.prompt)
        buf = bytearray(text.encode())
    elif isinstance(source, AttachmentSource):
        buf = bytearray(source.adapter.read_attachment(source.item, source.name))
    else:
        raise KeyGenError("unknown secret source")
    if not buf:
        raise KeyGenError("the secret is empty")
    return buf


def _unescape(field: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def is_tmpfs(path: Path) -> bool:
    """True only when the filesystem holding path is tmpfs or ramfs (Linux). False elsewhere."""
    try:
        real = os.path.realpath(path)
        with open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return False
    best_len = -1
    best_type = ""
    for line in lines:
        head, sep, tail = line.partition(" - ")
        fields = head.split()
        if not sep or len(fields) < 5 or not tail.split():
            continue
        mount = _unescape(fields[4])
        inside = real == mount or real.startswith(mount.rstrip("/") + "/")
        if inside and len(mount) > best_len:
            best_len = len(mount)
            best_type = tail.split()[0]
    return best_type in _TMPFS_TYPES


def _tmpfs_folder() -> Path | None:
    candidates = [os.environ.get("XDG_RUNTIME_DIR"), "/dev/shm"]
    for candidate in candidates:
        if candidate and os.path.isdir(candidate) and is_tmpfs(Path(candidate)) and os.access(candidate, os.W_OK):
            return Path(candidate)
    return None


def _unlock_with_file(repo: Path, buf: bytearray) -> None:
    """S10's fallback: a 0600 file in a fresh 0700 folder on a tmpfs, removed whatever happens."""
    base = _tmpfs_folder()
    if base is None:
        raise GitCryptError(_NO_TMPFS)
    folder = Path(tempfile.mkdtemp(prefix="genkey-", dir=base))
    path = folder / "key"
    try:
        os.chmod(folder, 0o700)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(bytes(buf))
        result = subprocess.run(["git-crypt", "unlock", str(path)], cwd=repo, capture_output=True, check=False)
        if result.returncode != 0:
            raise GitCryptError("git-crypt could not unlock the repository with this key")
    finally:
        try:
            size = path.stat().st_size
            with open(path, "r+b") as handle:
                handle.write(b"\0" * size)
        except OSError:
            pass
        shutil.rmtree(folder, ignore_errors=True)


def _unlock(repo: Path, buf: bytearray) -> None:
    try:
        GitCrypt.unlock(repo, bytes(buf))
    except GitCryptError as exc:
        text = str(exc).lower()
        if "stdin" in text or "standard input" in text:
            _unlock_with_file(repo, buf)
            return
        raise


def adopt_from_wallet(kg: KeyGen, repo: Path, adapter: WalletAdapter, item: str,
                      name: str | None = None, repo_name: str | None = None) -> str:
    """Take a repository's git-crypt key from the wallet into the crypt store, no file made (A4, S14).

    Returns the name stored (OWNER/NAME). Every refusal comes before the first change; the
    repository is closed again at the end, and the buffer is overwritten in a finally.
    """
    repo = Path(repo)
    stored = repo_name or GitCrypt.repo_name(repo)
    if stored in kg.crypt_names():
        raise KeyGenError(f"{stored} is already in the crypt store")
    if GitCrypt.is_unlocked(repo):
        raise GitCryptError(f"{stored} is already unlocked: run genkey crypt-add without --from-wallet")
    buf = read_secret(AttachmentSource(adapter, item, name))
    unlocked_here = False
    try:
        _unlock(repo, buf)
        unlocked_here = True
        kg.crypt_add(stored, bytes(buf))
        report = GitCrypt.lock_all(repo)
        unlocked_here = GitCrypt.is_unlocked(repo)
        if report.skipped:
            raise GitCryptError(
                "could not lock again: " + "; ".join(f"{path}: {why}" for path, why in report.skipped)
            )
    finally:
        wipe(buf)
        if unlocked_here or GitCrypt.is_unlocked(repo):
            try:
                GitCrypt.lock_all(repo)
            except (GitCryptError, OSError):
                pass
    return stored
