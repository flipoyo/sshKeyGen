"""git-crypt in GPG mode: the engine (I2), one GPG key per repository, users, rotation, migration, unlock.

Every call that needs a GPG key runs in a throwaway ``GNUPGHOME``: a fresh 0700 folder on a tmpfs holding a
``gpg.conf`` with ``trust-model always``. A secret key enters it from stdin only (S18, S19), never an argument, an
environment value, a log line or an exception text. At the end, whatever happens, ``gpgconf --kill gpg-agent`` stops
the agent that gpg started for it, the files are overwritten and the folder is removed.

The words are person or account, and repository: nothing else (§2.6).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .gitcrypt import GitCrypt, GitCryptError, _git_dir, _run
from .keygen import GpgRecord, KeyGenError
from .secret import _tmpfs_folder, _unlock, is_tmpfs

__all__ = [
    "GpgError",
    "RotationReport",
    "add_user",
    "make_key",
    "migrate",
    "remove_user",
    "throwaway_home",
    "unlock",
    "users",
]

NO_TMPFS = "no tmpfs folder is available for a GPG key: nothing done"
NO_USABLE_KEY = "the public key file holds no usable key"
ASIDE = "git-crypt.genkey-old"
KEYS_DIR = Path(".git-crypt") / "keys" / "default" / "0"
_FINGERPRINT = re.compile(r"[0-9A-F]{40}")
_HEX = re.compile(r"[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40}")
_BAD_VALIDITY = {"r", "e", "d"}
GPG_TIMEOUT = 120


class GpgError(KeyGenError):
    """gpg or git-crypt refused, or the repository is not in a state the action needs."""


@dataclass(frozen=True)
class RotationReport:
    """What a removal or a migration did: who went, who remains, and whether the repository key was changed."""

    removed: str
    remaining: tuple[str, ...]
    rotated: bool


# ---------------------------------------------------------------- the throwaway home


def _tmpfs_base() -> Path | None:
    """The folder that holds throwaway homes: a tmpfs one, or None. A seam for the tests."""
    return _tmpfs_folder()


def _kill_agent(home: Path) -> None:
    """Stop the gpg-agent (and any helper) gpg started for this home: it outlives the call otherwise."""
    env = dict(os.environ, GNUPGHOME=str(home))
    for target in ("gpg-agent", "dirmngr"):
        try:
            subprocess.run(["gpgconf", "--kill", target], env=env, capture_output=True, check=False,
                           timeout=30, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            pass


def _scrub(folder: Path) -> None:
    """Overwrite every file, then remove the folder. Never raises."""
    for root, _dirs, files in os.walk(folder):
        for name in files:
            path = Path(root) / name
            try:
                if path.is_symlink():
                    continue
                size = path.stat().st_size
                with open(path, "r+b") as handle:
                    handle.write(b"\0" * size)
            except OSError:
                pass
    shutil.rmtree(folder, ignore_errors=True)


@contextmanager
def throwaway_home(*, base: Path | None = None) -> Iterator[Path]:
    """A fresh 0700 ``GNUPGHOME`` on a tmpfs with ``trust-model always``, scrubbed and removed whatever happens (S19).

    ``base`` is the tmpfs folder to make it in (default: the runtime folder or ``/dev/shm``). With no tmpfs the
    call refuses, nothing is made. The agent gpg started is stopped before the files go.
    """
    root = Path(base) if base is not None else _tmpfs_base()
    if root is None or not root.is_dir() or not is_tmpfs(root):
        raise GpgError(NO_TMPFS)
    try:
        folder = Path(tempfile.mkdtemp(prefix="genkey-gpg-", dir=str(root)))
    except OSError as exc:
        raise GpgError(NO_TMPFS) from exc
    try:
        os.chmod(folder, 0o700)
        conf = folder / "gpg.conf"
        fd = os.open(conf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write("trust-model always\n")
        yield folder
    finally:
        _kill_agent(folder)
        _scrub(folder)


# ---------------------------------------------------------------- small helpers


def _gpg(home: Path, args: Sequence[str], data: bytes | None = None) -> bytes:
    """Run gpg in ``home``; a secret key is ``data`` (stdin), never an argument."""
    env = {"GNUPGHOME": str(home), "LC_ALL": "C"}
    try:
        return _run(["gpg", "--batch", "--no-tty", *args], home, data, extra_env=env)
    except GitCryptError as exc:
        raise GpgError(str(exc)) from None


def _git(tree: Path, *args: str, data: bytes | None = None, home: Path | None = None) -> bytes:
    env = {"GNUPGHOME": str(home), "LC_ALL": "C"} if home is not None else None
    try:
        return _run(["git", *args], tree, data, extra_env=env)
    except GitCryptError as exc:
        raise GpgError(str(exc)) from None


def _gitcrypt(tree: Path, *args: str, home: Path | None = None) -> bytes:
    env = {"GNUPGHOME": str(home), "LC_ALL": "C"} if home is not None else None
    try:
        return _run(["git-crypt", *args], tree, None, extra_env=env)
    except GitCryptError as exc:
        raise GpgError(str(exc)) from None


def _primary_keys(colons: str) -> list[tuple[str, str]]:
    """``(fingerprint, validity)`` of each primary key in gpg's ``--with-colons`` listing."""
    found: list[tuple[str, str]] = []
    pending: str | None = None
    for line in colons.splitlines():
        fields = line.split(":")
        if fields[0] in ("pub", "sec"):
            pending = fields[1] if len(fields) > 1 else ""
        elif fields[0] == "fpr" and pending is not None:
            if len(fields) > 9:
                found.append((fields[9].upper(), pending))
            pending = None
        elif fields[0] in ("sub", "ssb"):
            pending = None
    return found


def _fingerprints(home: Path) -> set[str]:
    out = _gpg(home, ["--with-colons", "--list-keys"]).decode("utf-8", "replace")
    return {fp for fp, _ in _primary_keys(out)}


def _show(home: Path, blob: bytes) -> list[tuple[str, str]]:
    """The primary keys a key blob holds (armored or not), without importing it."""
    try:
        out = _gpg(home, ["--with-colons", "--import-options", "show-only", "--import"], blob)
    except GpgError:
        return []
    return _primary_keys(out.decode("utf-8", "replace"))


def _prepare(home: Path, wanted: Sequence[tuple[str | None, bytes]]) -> list[str]:
    """Import each public key blob into ``home``; each must hold one usable key, and the expected one if named.

    Raises before anything outside ``home`` changed. Returns the fingerprints, in order.
    """
    fingerprints: list[str] = []
    for expected, blob in wanted:
        shown = _show(home, blob) if blob else []
        if len(shown) != 1 or shown[0][1] in _BAD_VALIDITY:
            if expected is not None:
                raise GpgError(f"the public key of {expected} is not held: give it with crypt-add-user --public-key FILE first")
            raise GpgError(NO_USABLE_KEY)
        fp = shown[0][0]
        if expected is not None and fp != expected:
            raise GpgError(f"the public key of {expected} is not held: give it with crypt-add-user --public-key FILE first")
        _gpg(home, ["--import"], blob)
        fingerprints.append(fp)
    return fingerprints


def _norm(value: str) -> str:
    return re.sub(r"\s+", "", value or "").upper().removeprefix("0X")


def _name(tree: Path) -> str:
    try:
        return GitCrypt.repo_name(tree)
    except GitCryptError:
        return tree.name or "the repository"


def _own_blob(record: GpgRecord) -> bytes:
    """The key of the record as a user: its public half, else the secret blob (which holds the public half)."""
    return bytes(record.public) if record.public else bytes(record.secret)


def _check_tree(work_tree: Path) -> Path:
    tree = Path(work_tree)
    label = tree.name or str(tree)
    if not tree.is_dir():
        raise GpgError(f"{label} is not a git work tree")
    try:
        top = _git(tree, "rev-parse", "--show-toplevel").decode().strip()
    except GpgError:
        raise GpgError(f"{label} is not a git work tree") from None
    if not top or Path(top).resolve() != tree.resolve():
        raise GpgError(f"{label} is not a git work tree")
    return tree


def _check_clean(tree: Path, name: str) -> None:
    if _git(tree, "status", "--porcelain").strip():
        raise GpgError(f"{name} has uncommitted changes: commit or discard them first")


def _check_unlocked(tree: Path, name: str) -> None:
    if not GitCrypt.is_unlocked(tree):
        raise GpgError(f"{name} is locked: unlock it first with genkey crypt-unlock")


def _head(tree: Path) -> str:
    try:
        return _git(tree, "rev-parse", "--verify", "-q", "HEAD").decode().strip()
    except GpgError:
        raise GpgError("this repository has no commit yet: commit first") from None


def users(work_tree: Path) -> list[str]:
    """Sorted fingerprints of the users of a repository: ``.git-crypt/keys/default/0/<fingerprint>.gpg``."""
    folder = Path(work_tree) / KEYS_DIR
    if not folder.is_dir():
        return []
    return sorted(p.stem.upper() for p in folder.iterdir() if p.suffix == ".gpg" and p.is_file())


def _resolve_user(present: Sequence[str], ident: str, name: str) -> str:
    """A key id (16 hex) or a fingerprint (40 hex) to the fingerprint of a user; refuses otherwise."""
    text = _norm(ident)
    if _HEX.fullmatch(text):
        hits = [fp for fp in present if fp == text or (len(text) == 16 and fp.endswith(text))]
        if len(hits) == 1:
            return hits[0]
    raise GpgError(f"{text or ident} is not a user of {name}")


# ---------------------------------------------------------------- make a key


def make_key(name: str) -> GpgRecord:
    """A GPG key for the repository ``name``, in a throwaway home, with an empty passphrase (S18).

    The secret half is the master password's to protect once it is sealed in ``<uid>.gpg.ukey``; it is returned in
    memory and never written anywhere else.
    """
    if not isinstance(name, str) or not name.strip() or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise GpgError("the name of a GPG key is a plain, non-empty text")
    with throwaway_home() as home:
        _gpg(home, ["--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key", name.strip(),
                    "default", "default", "never"])
        keys = _primary_keys(_gpg(home, ["--with-colons", "--list-keys"]).decode("utf-8", "replace"))
        if len(keys) != 1:
            raise GpgError("gpg made no usable key")
        fingerprint = keys[0][0]
        secret = _gpg(home, ["--pinentry-mode", "loopback", "--passphrase", "", "--export-secret-keys", fingerprint])
        public = _gpg(home, ["--export", fingerprint])
    if not secret or not public:
        raise GpgError("gpg exported no key")
    created = datetime.now(UTC).strftime("%Y-%m-%d")
    return GpgRecord(keyid=fingerprint[-16:], fingerprint=fingerprint, created=created, secret=secret, public=public,
                     users={})


# ---------------------------------------------------------------- add a user


def add_user(work_tree: Path, record: GpgRecord, *, public: bytes | None = None) -> str:
    """Add a user: the key of ``record`` (``public`` None) or the given public key. Returns the fingerprint.

    A repository git-crypt has not touched is set up first. The new file is committed alone.
    """
    tree = _check_tree(work_tree)
    name = _name(tree)
    git_dir = _git_dir(tree)
    fresh = not (git_dir / "git-crypt").exists() and not (tree / ".git-crypt").exists()
    if not fresh:
        _check_unlocked(tree, name)
    _check_clean(tree, name)
    blob = _own_blob(record) if public is None else bytes(public)
    with throwaway_home() as home:
        (fp,) = _prepare(home, [(None, blob)])
        if fp in users(tree):
            raise GpgError(f"{fp} is already a user of {name}")
        if fresh:
            _gitcrypt(tree, "init")
        _gitcrypt(tree, "add-gpg-user", "-n", "--trusted", fp, home=home)
    try:
        _git(tree, "add", "--", ".git-crypt")
        _git(tree, "commit", "-q", "-m", "add a user", "--", ".git-crypt")
    except GpgError:
        _git(tree, "reset", "-q", "--", ".git-crypt")
        (tree / KEYS_DIR / f"{fp}.gpg").unlink(missing_ok=True)
        raise
    return fp


# ---------------------------------------------------------------- rotation


def _restore(tree: Path, git_dir: Path, old_head: str, aside: Path | None) -> str:
    """Put the old key back and the index and tree at the old commit. Returns '' or what could not be done."""
    problems: list[str] = []
    try:
        if aside is not None and aside.exists():
            shutil.rmtree(git_dir / "git-crypt", ignore_errors=True)
            aside.rename(git_dir / "git-crypt")
    except OSError:
        problems.append(f"the old key is in {git_dir / ASIDE}")
    try:
        _git(tree, "reset", "-q", "--hard", old_head)
    except GpgError as exc:
        problems.append(f"the tree could not be reset ({exc})")
    return "; ".join(problems)


def _rotate(tree: Path, wanted: Sequence[tuple[str | None, bytes]], *, message: str, remove_files: bool) -> list[str]:
    """Steps 2 to 5 of §2.6 with the users in ``wanted``; on a failure the old state is restored and the error raised."""
    git_dir = _git_dir(tree)
    aside = git_dir / ASIDE
    if aside.exists():
        raise GpgError(f"an earlier rotation left {ASIDE} in .git: look at it first, nothing changed")
    old_head = _head(tree)
    with throwaway_home() as home:
        fingerprints = _prepare(home, wanted)  # every refusal about the keys comes before the first change
        moved = False
        try:
            if remove_files and (tree / KEYS_DIR).is_dir():
                _git(tree, "rm", "-r", "-q", "--", str(KEYS_DIR))
            if (git_dir / "git-crypt").exists():
                (git_dir / "git-crypt").rename(aside)
                moved = True
            _gitcrypt(tree, "init")
            for fp in fingerprints:
                _gitcrypt(tree, "add-gpg-user", "-n", "--trusted", fp, home=home)
            _git(tree, "add", "--", ".git-crypt")
            _renormalize(tree)
            _git(tree, "commit", "-q", "-m", message)
        except BaseException as exc:
            left = _restore(tree, git_dir, old_head, aside if moved else None)
            if left and isinstance(exc, GpgError):
                raise GpgError(f"{exc}; the old state could not be fully restored: {left}") from None
            raise
    shutil.rmtree(aside, ignore_errors=True)
    return fingerprints


def _renormalize(tree: Path) -> None:
    """Re-encrypt every encrypted file with the new repository key."""
    _git(tree, "add", "--renormalize", ".")


def remove_user(work_tree: Path, record: GpgRecord, fingerprint: str, *, rotate: bool = True) -> RotationReport:
    """Remove a user, and (default) rotate the repository key so the new head is closed to them.

    Refuses before any change: not a work tree, uncommitted changes, locked, not a user, no user left, a remaining
    user's public key not held, no tmpfs. The removed person keeps what they already read, and the old history stays
    readable with the old key; the caller says so (S20).
    """
    tree = _check_tree(work_tree)
    name = _name(tree)
    _check_clean(tree, name)
    _check_unlocked(tree, name)
    present = users(tree)
    target = _resolve_user(present, fingerprint, name)
    remaining = [fp for fp in present if fp != target]
    if not remaining:
        raise GpgError(f"{name} would have no user: nothing changed")
    if not rotate:
        old_head = _head(tree)
        try:
            _git(tree, "rm", "-q", "--", str(KEYS_DIR / f"{target}.gpg"))
            _git(tree, "commit", "-q", "-m", "remove a user")
        except BaseException:
            _git(tree, "reset", "-q", "--hard", old_head)
            raise
        return RotationReport(target, tuple(remaining), False)
    held: dict[str, bytes] = {fp: bytes(blob) for fp, blob in record.users.items()}
    held = {_norm(fp): blob for fp, blob in held.items()}
    held[_norm(record.fingerprint)] = _own_blob(record)
    wanted: list[tuple[str | None, bytes]] = []
    for fp in remaining:
        if fp not in held or not held[fp]:
            raise GpgError(f"the public key of {fp} is not held: give it with crypt-add-user --public-key FILE first")
        wanted.append((fp, held[fp]))
    if _tmpfs_base() is None:
        raise GpgError(NO_TMPFS)
    _rotate(tree, wanted, message="rotate the key and remove a user", remove_files=True)
    return RotationReport(target, tuple(remaining), True)


def migrate(work_tree: Path, record: GpgRecord, symmetric_key: bytes, publics: Sequence[bytes] = ()) -> RotationReport:
    """Move a repository from a symmetric key to GPG mode: a new key, the users ``record`` and ``publics``, one commit.

    The repository is unlocked with ``symmetric_key`` when it is locked; it stays unlocked with the new key. The old
    key still opens the old history and any clone that holds it; the caller drops it from the crypt store (S20).
    """
    tree = _check_tree(work_tree)
    name = _name(tree)
    _check_clean(tree, name)
    if users(tree):
        raise GpgError(f"{name} already has GPG users: nothing to move")
    _head(tree)
    if _tmpfs_base() is None:
        raise GpgError(NO_TMPFS)
    was_unlocked = GitCrypt.is_unlocked(tree)
    buf = bytearray(symmetric_key)
    try:
        if not was_unlocked:
            try:
                _unlock(tree, buf)
            except GitCryptError as exc:
                raise GpgError(str(exc)) from None
    finally:
        for i in range(len(buf)):
            buf[i] = 0
    try:
        _check_clean(tree, name)
        wanted: list[tuple[str | None, bytes]] = [(None, _own_blob(record))]
        wanted.extend((None, bytes(p)) for p in publics)
        fingerprints = _rotate(tree, wanted, message="move to GPG users and a new key", remove_files=False)
    except BaseException:
        if not was_unlocked:
            try:
                _gitcrypt(tree, "lock")
            except GpgError:
                pass
        raise
    return RotationReport("", tuple(sorted(set(fingerprints))), True)


# ---------------------------------------------------------------- unlock


def unlock(work_tree: Path, record: GpgRecord) -> None:
    """Unlock a repository with the GPG key of ``record``: the secret enters a throwaway home from stdin only."""
    tree = _check_tree(work_tree)
    name = _name(tree)
    if GitCrypt.is_unlocked(tree):
        raise GpgError(f"{name} is already unlocked")
    fp = _norm(record.fingerprint)
    if fp not in users(tree):
        raise GpgError(f"{fp} is not a user of {name}")
    with throwaway_home() as home:
        _gpg(home, ["--import"], bytes(record.secret))
        _gitcrypt(tree, "unlock", home=home)
