"""Places 3 to 5 of the local memory clean-up: the trash, key files out of place, the store's backups.

Key content is never read beyond the first 256 bytes and never printed. A key file is removed by one
pass of random bytes over its whole size, fsync, unlink. Nothing here follows a symbolic link, enters
a proper place or the wallet, or removes a file tracked by git (S11).

Key material removed by default is only an ssh private key, a git-crypt key and a sealed-file copy
(owner, D1 of LocalMemoryCleanUpCheck): any other private key (TLS, PGP, another project's) is kept,
reported, not counted, and removed only when the user names it with ``--file``.
"""
from __future__ import annotations

import errno
import os
import stat
from collections.abc import Callable
from pathlib import Path

from ..gitcrypt import GIT_SAFE
from .report import CleanItem, LocalEnv, Seams, ent

__all__ = ["ARCHIVE_KEPT_DETAIL", "ARCHIVE_KIND", "ARCHIVE_PLAN_DETAIL", "ARCHIVE_SUFFIX", "ARCHIVE_UNOPENED_DETAIL",
           "OTHER_KEY", "OTHER_KEY_DETAIL", "key_kind", "out_of_place", "store_backups", "trash"]

MAX_SCAN = 1024 * 1024
_SKIP_DIRS = {".cache", "node_modules", ".pixi"}
_WALLET_EXACT = {".password-store", "keyrings"}
_WALLET_FOLD = {"bitwarden", "1password", "proton pass", "protonpass"}
_GITCRYPT_KEY = b"\x00GITCRYPTKEY"
_NAME_SUFFIXES = (".ukey", ".ukey.bak", ".crypt.ukey", ".id.ukey", ".id.ukey.bak", ".gpg.ukey", ".gpg.ukey.bak")
_OPENSSH = b"-----BEGIN OPENSSH PRIVATE KEY-----"
_PEM_SSH = tuple(b"-----BEGIN %s PRIVATE KEY-----" % alg for alg in (b"RSA", b"EC", b"DSA"))

OTHER_KEY = "other private key"
"""The kind of a private key that is not ssh's: kept, never counted, removed only with ``--file``."""
OTHER_KEY_DETAIL = "other private key: not touched (name it with --file to remove it)"

ARCHIVE_SUFFIX = ".bck.ukey"
ARCHIVE_KIND = "backup archive"
"""A backup archive of the store: kept by the walk, erased only when named with ``--archive-in-wallet``."""
ARCHIVE_KEPT_DETAIL = "backup archive: not touched (name it with --archive-in-wallet once it is in your wallet)"
ARCHIVE_UNOPENED_DETAIL = "backup archive: not opened by this master password: kept"
ARCHIVE_PLAN_DETAIL = "a real run opens it with your master password first"


def _seams(seams: Seams | None) -> Seams:
    return seams if seams is not None else Seams.real()


def _real(path: Path | str) -> Path:
    return Path(os.path.realpath(path))


def _show(path: Path, home: Path) -> str:
    """A path as shown in a report: ``~/...`` under home (as given or resolved), else absolute."""
    for base in (home, _real(home)):
        if path == base:
            return "~"
        try:
            return "~/" + str(path.relative_to(base))
        except ValueError:
            continue
    return str(path)


def _why(exc: OSError) -> str:
    if isinstance(exc, _Refused):
        return str(exc.args[1])
    if exc.errno in (errno.EACCES, errno.EPERM):
        return "permission denied"
    if exc.errno == errno.ENOENT:
        return "vanished"
    return exc.strerror.lower() if exc.strerror else "error"


class _Refused(OSError):
    """A file the clean-up refuses to touch: ``args[1]`` is the reason shown."""

    def __init__(self, reason: str) -> None:
        super().__init__(errno.EINVAL, reason)


def _looks_ssh(path: Path) -> bool:
    """A PEM RSA, EC or DSA key is an ssh key when its name starts with ``id_`` or ``<name>.pub`` sits beside it."""
    return path.name.startswith("id_") or os.path.lexists(path.with_name(path.name + ".pub"))


def key_kind(path: Path, size: int | None = None) -> str:
    """The kind of key material ``path`` is (a regular file), or ``""``. Reads at most 256 bytes.

    ``ssh private key`` (an OpenSSH key; a PEM RSA, EC or DSA key named ``id_*`` or with a ``.pub``
    sibling), ``git-crypt key``, ``sealed file``, ``store-named file``; any other private key is
    ``OTHER_KEY``, which the callers keep. A name ending ``.bck.ukey`` is ``ARCHIVE_KIND`` (tested first).
    """
    name = path.name
    if name.endswith(ARCHIVE_SUFFIX):
        return ARCHIVE_KIND
    if name.endswith(_NAME_SUFFIXES):
        return "store-named file"
    try:
        if size is None:
            size = path.lstat().st_size
        if size == 0 or size > MAX_SCAN:
            return ""
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
        try:
            head = os.read(fd, 256)
        finally:
            os.close(fd)
    except OSError:
        return ""
    if head.startswith(_OPENSSH):
        return "ssh private key"
    if head.startswith(_PEM_SSH) and _looks_ssh(path):
        return "ssh private key"
    if head.startswith(b"-----BEGIN ") and b"PRIVATE KEY" in head:
        return OTHER_KEY
    if head.startswith(_GITCRYPT_KEY):
        return "git-crypt key"
    if head.startswith(b"CGSG"):
        return "sealed file"
    return ""


def _is_wallet_dir(name: str) -> bool:
    return name in _WALLET_EXACT or name.lower() in _WALLET_FOLD


def _is_wallet_file(name: str) -> bool:
    return name.lower().endswith(".kdbx")


def _store_dir(s: Seams) -> Path:
    env = s.environ.get("ATCGS_UKEYS")
    return Path(env) if env else s.home / ".cgs" / ".ukey"


def _under(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _resolve(raw: Path) -> Path:
    """The path with its parent resolved by ``realpath`` (``..`` and every link); the last name stays as given."""
    text = os.fspath(raw)
    head, name = os.path.split(text)
    if name in ("", ".", ".."):
        return _real(text)
    return _real(head or ".") / name


def _real_ssh_store(s: Seams) -> list[Path]:
    return [_real(s.home / ".ssh"), _real(_store_dir(s))]


def _proper_or_wallet(path: Path, s: Seams) -> str:
    """'' when the resolved ``path`` is outside every proper place and the wallet, else a reason."""
    ssh, store = _real_ssh_store(s)
    if _under(path, ssh) or _under(path, s.home / ".ssh"):
        return "in a proper place"
    if (_under(path, store) or _under(path, _store_dir(s))) and not path.name.endswith(".bak"):
        return "in a proper place"
    parts = path.parts
    if ".git" in parts and "git-crypt" in parts[parts.index(".git") + 1:]:
        return "in a proper place"
    for i in range(len(parts) - 2):
        if parts[i + 1] == "git-crypt" and parts[i + 2] == "keys" and Path(*parts[: i + 1], "HEAD").is_file():
            return "in a proper place"
    if _is_wallet_file(path.name) or any(_is_wallet_dir(p) for p in parts[:-1]):
        return "in the wallet"
    return ""


_NOT_REPO = b"not a git repository"


def _has_git_entry(directory: Path) -> bool:
    return any(os.path.lexists(d / ".git") for d in (directory, *directory.parents))


def _tracked(path: Path, s: Seams) -> bool | None:
    """True when git tracks ``path``, False when it does not, None when we cannot tell (never guessed)."""
    directory = path.parent
    if not _has_git_entry(directory):
        return False
    argv = ["git", *GIT_SAFE, "--literal-pathspecs", "-C", str(directory),
            "ls-files", "--error-unmatch", "--", "./" + path.name]
    try:
        r = s.run(argv)
    except Exception:  # noqa: BLE001 - a runner must not raise; if it does we cannot tell
        return None
    if r.returncode == 0:
        return True
    if r.returncode == 1 and _NOT_REPO not in (r.stderr or b""):
        return False
    return None


def _ident(path: Path) -> tuple | None:
    """What the plan saw of a file: device, inode and the real parent folder."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino, os.path.realpath(path.parent))


def _shred(path: Path, uid: int, expect: tuple | None = None, at: tuple[int, str] | None = None) -> str:
    """One pass of random bytes over the whole size, fsync, unlink. Never follows a link.

    Opened with ``O_NOFOLLOW`` and checked by ``fstat`` (a regular file, the file the plan saw). A file with
    more than one name is unlinked without being overwritten (its data is shared): the detail says so.
    ``at=(directory descriptor, name)`` acts relative to a folder held open (a trash), so the folder's path is
    never resolved again.
    """
    dfd, name = at if at else (None, str(path))
    if at is None and expect is not None and os.path.realpath(path.parent) != expect[2]:
        raise _Refused("changed since the plan")
    flags = os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)

    def open_checked(mode: int) -> tuple[int, os.stat_result]:
        try:
            fd = os.open(name, mode | flags, dir_fd=dfd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise _Refused("a symbolic link") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise _Refused("not a regular file")
            if expect is not None and (st.st_dev, st.st_ino) != tuple(expect[:2]):
                raise _Refused("changed since the plan")
        except BaseException:
            os.close(fd)
            raise
        return fd, st

    try:
        fd, st = open_checked(os.O_RDONLY)
    except PermissionError:
        lst = os.lstat(name, dir_fd=dfd)
        if not stat.S_ISREG(lst.st_mode) or lst.st_uid != uid:
            raise
        os.chmod(name, 0o600, dir_fd=dfd)
        fd, st = open_checked(os.O_RDONLY)
    try:
        if st.st_nlink > 1:
            now = os.lstat(name, dir_fd=dfd)
            if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
                raise _Refused("changed since the plan")
            os.unlink(name, dir_fd=dfd)
            return "hard link: removed without overwriting"
        if st.st_uid == uid:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
    finally:
        os.close(fd)
    wfd, st2 = open_checked(os.O_WRONLY)
    try:
        if (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino) or st2.st_nlink > 1:
            raise _Refused("changed since the plan")
        left = st2.st_size
        while left > 0:
            n = min(left, 1 << 16)
            os.write(wfd, os.urandom(n))
            left -= n
        os.fsync(wfd)
    finally:
        os.close(wfd)
    os.unlink(name, dir_fd=dfd)
    return ""


def _key_item(place: str, path: Path, kind: str, size: int, dry_run: bool, s: Seams,
              expect: dict | None = None, at: tuple[int, str] | None = None) -> CleanItem:
    if dry_run:
        return CleanItem(place, str(path), "would-clean", f"{size} bytes", True, kind, _ident(path))
    try:
        detail = _shred(path, s.uid, (expect or {}).get(str(path)), at)
    except OSError as exc:
        return CleanItem(place, str(path), "could-not", _why(exc), True, kind)
    return CleanItem(place, str(path), "cleaned", detail, True, kind)


def _entries(d: Path) -> list[Path]:
    try:
        return sorted(d.iterdir())
    except OSError:
        return []


def _trash_key_files(files: Path) -> list[tuple[Path, str, int]]:
    """Key files inside a trash's ``files`` folder, links never followed."""
    found: list[tuple[Path, str, int]] = []
    stack = [files]
    while stack:
        d = stack.pop()
        for e in _entries(d):
            try:
                st = e.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            if stat.S_ISDIR(st.st_mode):
                stack.append(e)
            elif stat.S_ISREG(st.st_mode):
                kind = key_kind(e, st.st_size)
                if kind:
                    found.append((e, kind, st.st_size))
    return sorted(found)


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _open_dir(name, dir_fd: int | None = None, dev: int | None = None) -> int:
    """Open a folder once, never through a link; ``dev`` is the device it must be on."""
    fd = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or (dev is not None and st.st_dev != dev):
            raise _Refused("a symbolic link")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _list_fd(fd: int) -> list[str]:
    """The names inside an open folder, sorted."""
    try:
        return sorted(os.listdir(fd))
    except OSError:
        return []


def _remove_at(dir_fd: int, name: str) -> None:
    """Remove an entry relative to an open folder: a link is unlinked itself, a folder is entered by descriptor."""
    if stat.S_ISDIR(os.lstat(name, dir_fd=dir_fd).st_mode):
        sub = _open_dir(name, dir_fd)
        try:
            failed = None
            for child in _list_fd(sub):
                try:
                    _remove_at(sub, child)
                except OSError as exc:
                    failed = exc
            if failed:
                raise failed
        finally:
            os.close(sub)
        os.rmdir(name, dir_fd=dir_fd)
    else:
        os.unlink(name, dir_fd=dir_fd)


def _trash_refusal(t: Path, s: Seams) -> str:
    """'' when ``t`` is a trash we may touch, else the reason: a link, or a place that is not where it should be."""
    if t.is_symlink() or (t / "files").is_symlink() or (t / "info").is_symlink():
        return "a symbolic link"
    rt, rhome = _real(t), _real(s.home)
    if _under(t, s.home) or _under(t, rhome):
        return "" if _under(rt, rhome) else "a symbolic link"
    return "" if rt == t else "a symbolic link"


def trash(env: LocalEnv, dry_run: bool, full: bool, *, seams: Seams | None = None,
          expect: dict | None = None) -> list[CleanItem]:
    """Place 3. One ``key`` item per key file in a trash (its ``.trashinfo`` goes with it).

    Another private key (``OTHER_KEY``) is a ``kept`` item, ``key`` false, and the trash entry holding it
    stays, even with ``full``. With ``full``, one more item per trash: every other entry removed
    (``detail`` "<n> entries").
    A trash that is a link, or whose ``files`` or ``info`` is one, or that sits outside the home it should
    be in, is ``could-not`` (``a symbolic link``) and nothing in it is touched.
    """
    s = _seams(seams)
    items: list[CleanItem] = []
    for t in env.trashes:
        shown = _show(t, s.home)
        files, info = t / "files", t / "info"
        if not os.path.lexists(t):
            items.append(CleanItem("trash", shown, "not-found"))
            continue
        why = _trash_refusal(t, s)
        if why:
            items.append(CleanItem("trash", shown, "could-not", why))
            continue
        if not t.is_dir():
            items.append(CleanItem("trash", shown, "not-found"))
            continue
        ffd = ifd = None
        if not dry_run:  # the folders are opened once; every removal is relative to these descriptors
            try:
                dev = os.stat(t).st_dev
                ffd = _open_dir(files, dev=dev) if files.is_dir() else None
                ifd = _open_dir(info, dev=dev) if info.is_dir() else None
            except OSError:
                for fd in (ffd, ifd):
                    if fd is not None:
                        os.close(fd)
                items.append(CleanItem("trash", shown, "could-not", "a symbolic link"))
                continue
        try:
            items += _trash_one(t, shown, files, ffd, ifd, dry_run, full, s, expect)
        finally:
            for fd in (ffd, ifd):
                if fd is not None:
                    os.close(fd)
    return items


def _unlink_info(ifd: int | None, name: str) -> None:
    if ifd is None:
        return
    try:
        os.unlink(name + ".trashinfo", dir_fd=ifd)
    except OSError:
        pass


def _rel_dirs(ffd: int, parts: tuple[str, ...]) -> tuple[int, list[int]]:
    """Open the folders on ``parts`` one by one below ``ffd``; returns the last and every one opened."""
    opened: list[int] = []
    cur = ffd
    try:
        for part in parts:
            cur = _open_dir(part, cur)
            opened.append(cur)
    except BaseException:
        for fd in opened:
            os.close(fd)
        raise
    return cur, opened


def _trash_one(t: Path, shown: str, files: Path, ffd: int | None, ifd: int | None, dry_run: bool, full: bool,
               s: Seams, expect: dict | None) -> list[CleanItem]:
    items: list[CleanItem] = []
    found = _trash_key_files(files) if files.is_dir() else []
    keys = [k for k in found if k[1] != OTHER_KEY]
    held: set[str] = set()  # the top-level entries holding another private key: kept, even with --full
    for path, kind, _size in found:
        if kind == OTHER_KEY:
            held.add(path.relative_to(files).parts[0])
            items.append(CleanItem("trash", str(path), "kept", OTHER_KEY_DETAIL, False, OTHER_KEY))
    for path, kind, size in keys:
        if dry_run or ffd is None:
            item = _key_item("trash", path, kind, size, dry_run, s, expect)
        else:
            rel = path.relative_to(files).parts
            try:
                parent, opened = _rel_dirs(ffd, rel[:-1])
            except OSError as exc:
                items.append(CleanItem("trash", str(path), "could-not", _why(exc), True, kind))
                continue
            try:
                item = _key_item("trash", path, kind, size, dry_run, s, expect, at=(parent, rel[-1]))
            finally:
                for fd in opened:
                    os.close(fd)
        items.append(item)
        if item.status == "cleaned" and ffd is not None:
            top = path.relative_to(files).parts[0]
            try:
                os.lstat(top, dir_fd=ffd)
            except FileNotFoundError:  # the entry is gone: its .trashinfo goes with it
                _unlink_info(ifd, top)
            except OSError:
                pass
    if not full:
        if not keys:
            items.append(CleanItem("trash", shown, "not-found", "no key file"))
        return items
    if dry_run:
        n = len([e for e in _entries(files) if e.name not in held]) if files.is_dir() else 0
        items.append(CleanItem("trash", shown, "would-clean", ent(n)))
        return items
    names = [n for n in (_list_fd(ffd) if ffd is not None else []) if n not in held]
    failed = 0
    for name in names:
        try:
            _remove_at(ffd, name)
        except OSError:
            failed += 1
            continue
        _unlink_info(ifd, name)
    if failed:
        items.append(CleanItem("trash", shown, "could-not", f"{ent(failed)} remain"))
    else:
        items.append(CleanItem("trash", shown, "cleaned", ent(len(names))))
    return items


def _walk(root: Path, s: Seams, skip: list[Path], only_own: bool, unread: list[int]):
    """Yield (path, st) of regular files and ('kept', path, reason) markers; links never followed."""
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            it = list(os.scandir(d))
        except OSError:
            unread.append(1)
            continue
        for e in sorted(it, key=lambda x: x.name):
            p = Path(e.path)
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            if only_own and st.st_uid != s.uid:
                continue
            if stat.S_ISDIR(st.st_mode):
                if any(_under(p, k) for k in skip):
                    continue
                in_git = ".git" in d.parts or d.name == ".git" or (d / "HEAD").is_file()
                if _is_wallet_dir(e.name):
                    yield ("kept", p, "wallet")
                elif e.name in _SKIP_DIRS or e.name == "objects" and in_git:
                    continue
                elif e.name == "git-crypt" and in_git:
                    yield ("kept", p, "proper")
                else:
                    stack.append(p)
            elif stat.S_ISREG(st.st_mode):
                if _is_wallet_file(e.name):
                    yield ("kept", p, "wallet")
                else:
                    yield ("file", p, st)


class _Items(list):
    """The items of ``out_of_place``, with the count of folders it could not read."""

    unreadable = 0


def out_of_place(
    env: LocalEnv, extra: list[Path], dry_run: bool, *, seams: Seams | None = None,
    expect: dict | None = None, show_paths: bool | None = None,
    archives: list[Path] | tuple[Path, ...] = (), check_archive: Callable[[Path], str] | None = None,
) -> list[CleanItem]:
    """Place 4. Key files found in home, /tmp and the runtime folder, plus the ``--file`` paths.

    Proper places and the wallet give ``kept`` items; tracked files are ``kept`` (``tracked by git``)
    and not counted as keys; a file whose tracking cannot be told is ``kept`` (``could not tell if git
    tracks it``). Another private key is ``kept`` (``OTHER_KEY_DETAIL``, ``key`` false, not counted) unless a
    ``--file`` path names it. One item per file, a file found twice once. A ``--file`` path has its parent resolved
    (``..`` and every link) and every decision runs on the resolved path; one outside home, /tmp and the
    runtime folder is ``could-not`` (``outside this home``).

    A backup archive (``.bck.ukey``) found by the walk is ``kept`` (``ARCHIVE_KEPT_DETAIL``, ``key`` false,
    never counted, never overwritten). One in ``archives`` is judged like a ``--file`` path and must have the
    archive name; ``check_archive`` (None under a dry run) answers "" when it opens with the master password:
    then it is erased and counted once, else it is ``kept`` (``ARCHIVE_UNOPENED_DETAIL``, the reason never shown).
    """
    s = _seams(seams)
    show = dry_run if show_paths is None else show_paths
    items: _Items = _Items()
    done: set[Path] = set()
    rhome = _real(s.home)
    ssh, store = _real_ssh_store(s)
    skip = [_real(t) for t in env.trashes] + list(env.trashes) + [s.home / ".ssh", _store_dir(s), ssh, store]
    kept_seen: set[Path] = set()
    unread: list[int] = []

    def keep_proper(p: Path, what: str) -> None:
        if p in kept_seen:
            return
        kept_seen.add(p)
        if what == "wallet":
            items.append(CleanItem("wallet", _show(p, s.home), "kept", "never touched"))
        else:
            items.append(CleanItem("key-file", _show(p, s.home), "kept", "in its proper place"))

    for p in (s.home / ".ssh", _store_dir(s)):
        if p.is_dir() and not p.is_symlink():
            keep_proper(p, "proper")

    others: dict[Path, int] = {}  # another private key found by the walk -> the index of its kept item

    def judge(p: Path, kind: str, size: int) -> CleanItem:
        tracked = _tracked(p, s)
        if tracked is None:
            return CleanItem("key-file", _show(p, s.home), "kept", "could not tell if git tracks it", True, kind)
        if tracked:
            return CleanItem("key-file", _show(p, s.home), "kept", "tracked by git", True, kind)
        return _key_item("key-file", p, kind, size, dry_run, s, expect)

    def consider(p: Path, kind: str, size: int) -> None:
        if p in done:
            return
        done.add(p)
        if p in others:  # named with --file: the user's choice replaces the kept line
            items[others.pop(p)] = judge(p, kind, size)
        else:
            items.append(judge(p, kind, size))

    def keep_other(p: Path, kind: str = OTHER_KEY, detail: str = OTHER_KEY_DETAIL) -> None:
        if p in others or p in done:
            return
        others[p] = len(items)
        items.append(CleanItem("key-file", _show(p, s.home), "kept", detail, False, kind))

    def archive_item(p: Path, size: int) -> CleanItem:
        """A named archive: judged like a file, then opened with the master password before it is erased."""
        shown = _show(p, s.home)
        tracked = _tracked(p, s)
        if tracked is None:
            return CleanItem("key-file", shown, "kept", "could not tell if git tracks it", True, ARCHIVE_KIND)
        if tracked:
            return CleanItem("key-file", shown, "kept", "tracked by git", True, ARCHIVE_KIND)
        if check_archive is None:
            return CleanItem("key-file", shown, "would-clean", ARCHIVE_PLAN_DETAIL, True, ARCHIVE_KIND, _ident(p))
        try:
            reason = check_archive(p)
        except Exception:  # noqa: BLE001 - a checker that fails did not open it
            reason = "error"
        if reason:  # the reason is never printed
            return CleanItem("key-file", shown, "kept", ARCHIVE_UNOPENED_DETAIL, False, ARCHIVE_KIND)
        return _key_item("key-file", p, ARCHIVE_KIND, size, dry_run, s, expect)

    roots: list[tuple[Path, bool]] = [(rhome, False)]
    for r in (s.tmp, Path(s.environ["XDG_RUNTIME_DIR"]) if s.environ.get("XDG_RUNTIME_DIR") else None):
        if r is not None and r != s.home and not r.is_symlink() and r.is_dir():
            roots.append((_real(r), True))
    for root, own in roots:
        for tag, p, extra_info in _walk(root, s, skip, own, unread):
            if tag == "kept":
                keep_proper(p, extra_info)
                continue
            kind = key_kind(p, extra_info.st_size)
            if kind == OTHER_KEY:
                keep_other(p)
            elif kind == ARCHIVE_KIND:
                keep_other(p, ARCHIVE_KIND, ARCHIVE_KEPT_DETAIL)
            elif kind:
                consider(p, kind, extra_info.st_size)
    items.unreadable = len(unread)

    in_store = lambda p: _under(p, store) or _under(p, _store_dir(s))
    def named(raw: Path, archive: bool) -> None:
        p = _resolve(raw)
        shown = _show(p, s.home)
        if in_store(p) and not show:
            shown = f"{_show(_store_dir(s), s.home)}/<store file>"
        if not any(_under(p, r) for r, _own in roots):
            items.append(CleanItem("key-file", shown, "could-not", "outside this home"))
            return
        try:
            st = p.lstat()
        except FileNotFoundError:
            items.append(CleanItem("key-file", shown, "not-found"))
            return
        except OSError as exc:
            items.append(CleanItem("key-file", shown, "could-not", _why(exc)))
            return
        if stat.S_ISLNK(st.st_mode):
            items.append(CleanItem("key-file", shown, "could-not", "a symbolic link"))
        elif not stat.S_ISREG(st.st_mode):
            items.append(CleanItem("key-file", shown, "could-not", "not a regular file"))
        elif archive and not p.name.endswith(ARCHIVE_SUFFIX):
            items.append(CleanItem("key-file", shown, "could-not", "not a backup archive: its name must end .bck.ukey"))
        elif (why := _proper_or_wallet(p, s)):
            items.append(CleanItem("key-file", shown, "could-not", why))
        elif archive:
            if p in done:
                return
            done.add(p)
            item = archive_item(p, st.st_size)
            if p in others:
                items[others.pop(p)] = item
            else:
                items.append(item)
        elif p.name.endswith(ARCHIVE_SUFFIX):  # --file never erases an archive: --archive-in-wallet does
            keep_other(p, ARCHIVE_KIND, ARCHIVE_KEPT_DETAIL)
        elif p in done:
            return
        else:
            consider(p, key_kind(p, st.st_size) or "named file", st.st_size)

    for raw in extra:
        named(raw, False)
    for raw in archives:
        named(raw, True)
    return items


def store_backups(dry_run: bool, *, seams: Seams | None = None, expect: dict | None = None,
                  show_paths: bool | None = None) -> list[CleanItem]:
    """Place 5. The ``*.bak`` files of the store folder; the store itself stays. ``key`` is false.

    A run names no file (``<backup file>``): the exact name shows only under the user's ``--dry-run``
    (``show_paths``), never in the plan printed before a real run's confirmation.
    """
    s = _seams(seams)
    show = dry_run if show_paths is None else show_paths
    d = _store_dir(s)
    shown = _show(d, s.home)
    if d.is_symlink() or not d.is_dir():
        return [CleanItem("store-backup", shown, "not-found")]
    baks = []
    for e in _entries(d):
        try:
            st = e.lstat()
        except OSError:
            continue
        if e.name.endswith(".bak") and stat.S_ISREG(st.st_mode):
            baks.append((e, st))
    if not baks:
        return [CleanItem("store-backup", shown, "not-found", "no .bak file")]
    items = []
    for e, st in baks:
        real = f"{shown}/{e.name}"
        target = real if show else f"{shown}/<backup file>"
        if dry_run:
            items.append(CleanItem("store-backup", target, "would-clean", f"{st.st_size} bytes", ident=_ident(e),
                                   ekey=real))
            continue
        try:
            detail = _shred(e, s.uid, (expect or {}).get(real))
            items.append(CleanItem("store-backup", target, "cleaned", detail))
        except OSError as exc:
            items.append(CleanItem("store-backup", target, "could-not", _why(exc)))
    return items
