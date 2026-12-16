"""Places 3 to 5 of the local memory clean-up: the trash, key files out of place, the store's backups.

Key content is never read beyond the first 256 bytes and never printed. A key file is removed by one
pass of random bytes over its whole size, fsync, unlink. Nothing here follows a symbolic link, enters
a proper place or the wallet, or removes a file tracked by git (S11).
"""
from __future__ import annotations

import errno
import os
import shutil
import stat
from pathlib import Path

from .report import CleanItem, LocalEnv, Seams

__all__ = ["key_kind", "out_of_place", "store_backups", "trash"]

MAX_SCAN = 1024 * 1024
_SKIP_DIRS = {".cache", "node_modules", ".pixi"}
_WALLET_EXACT = {".password-store", "keyrings"}
_WALLET_FOLD = {"bitwarden", "1password", "proton pass", "protonpass"}
_GITCRYPT_KEY = b"\x00GITCRYPTKEY"
_NAME_SUFFIXES = (".ukey", ".ukey.bak", ".crypt.ukey")


def _seams(seams: Seams | None) -> Seams:
    return seams if seams is not None else Seams.real()


def _show(path: Path, home: Path) -> str:
    """A path as shown in a report: ``~/...`` under home, else absolute."""
    try:
        return "~/" + str(path.relative_to(home)) if path != home else "~"
    except ValueError:
        return str(path)


def _why(exc: OSError) -> str:
    if exc.errno in (errno.EACCES, errno.EPERM):
        return "permission denied"
    if exc.errno == errno.ENOENT:
        return "vanished"
    return exc.strerror.lower() if exc.strerror else "error"


def key_kind(path: Path, size: int | None = None) -> str:
    """The kind of key material ``path`` is (a regular file), or ``""``. Reads at most 256 bytes."""
    name = path.name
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
    if head.startswith(b"-----BEGIN ") and b"PRIVATE KEY" in head:
        return "ssh private key"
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


def _proper_or_wallet(path: Path, s: Seams) -> str:
    """'' when ``path`` is outside every proper place and the wallet, else a reason."""
    if _under(path, s.home / ".ssh"):
        return "in a proper place"
    if _under(path, _store_dir(s)) and not path.name.endswith(".bak"):
        return "in a proper place"
    parts = path.parts
    for i in range(len(parts) - 1):
        if parts[i] == ".git" and parts[i + 1] == "git-crypt":
            return "in a proper place"
    if _is_wallet_file(path.name) or any(_is_wallet_dir(p) for p in parts[:-1]):
        return "in the wallet"
    return ""


def _tracked(path: Path, s: Seams) -> bool:
    try:
        r = s.run(["git", "-C", str(path.parent), "ls-files", "--error-unmatch", "--", path.name])
    except Exception:  # noqa: BLE001 - a runner must not raise; stay safe if it does
        return False
    return r.returncode == 0


def _shred(path: Path, own: bool) -> None:
    """One pass of random bytes over the whole size, fsync, unlink. Never follows a link."""
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise OSError(errno.EINVAL, "not a regular file")
    if own:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW)
    try:
        left = st.st_size
        while left > 0:
            n = min(left, 1 << 16)
            os.write(fd, os.urandom(n))
            left -= n
        os.fsync(fd)
    finally:
        os.close(fd)
    os.unlink(path)


def _key_item(place: str, path: Path, kind: str, size: int, dry_run: bool, s: Seams) -> CleanItem:
    if dry_run:
        return CleanItem(place, str(path), "would-clean", f"{size} bytes", True, kind)
    try:
        own = path.lstat().st_uid == s.uid
        _shred(path, own)
    except OSError as exc:
        return CleanItem(place, str(path), "could-not", _why(exc), True, kind)
    return CleanItem(place, str(path), "cleaned", "", True, kind)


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


def _remove_any(p: Path) -> None:
    if p.is_symlink() or not p.is_dir():
        p.unlink()
    else:
        shutil.rmtree(p)


def trash(env: LocalEnv, dry_run: bool, full: bool, *, seams: Seams | None = None) -> list[CleanItem]:
    """Place 3. One ``key`` item per key file in a trash (its ``.trashinfo`` goes with it).

    With ``full``, one more item per trash: every entry removed (``detail`` "<n> entries").
    """
    s = _seams(seams)
    items: list[CleanItem] = []
    for t in env.trashes:
        shown = _show(t, s.home)
        files, info = t / "files", t / "info"
        if t.is_symlink() or not t.is_dir():
            items.append(CleanItem("trash", shown, "not-found"))
            continue
        keys = _trash_key_files(files) if files.is_dir() and not files.is_symlink() else []
        for path, kind, size in keys:
            item = _key_item("trash", path, kind, size, dry_run, s)
            items.append(item)
            if item.status == "cleaned":
                try:
                    top = path.relative_to(files).parts[0]
                    (info / (top + ".trashinfo")).unlink(missing_ok=True)
                except OSError:
                    pass
        entries = _entries(files) if files.is_dir() and not files.is_symlink() else []
        if not full:
            if not keys:
                items.append(CleanItem("trash", shown, "not-found", "no key file"))
            continue
        n = len(entries)
        if dry_run:
            items.append(CleanItem("trash", shown, "would-clean", f"{n} entries"))
            continue
        failed = 0
        for e in entries + _entries(info):
            try:
                _remove_any(e)
            except OSError:
                failed += 1
        if failed:
            items.append(CleanItem("trash", shown, "could-not", f"{failed} entries remain"))
        else:
            items.append(CleanItem("trash", shown, "cleaned", f"{n} entries"))
    return items


def _walk(root: Path, s: Seams, skip: list[Path], only_own: bool):
    """Yield (path, st) of regular files and ('kept', path, reason) markers; links never followed."""
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            it = list(os.scandir(d))
        except OSError:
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
                if _is_wallet_dir(e.name):
                    yield ("kept", p, "wallet")
                elif e.name in _SKIP_DIRS or e.name == "objects" and d.name == ".git":
                    continue
                elif e.name == "git-crypt" and d.name == ".git":
                    yield ("kept", p, "proper")
                else:
                    stack.append(p)
            elif stat.S_ISREG(st.st_mode):
                if _is_wallet_file(e.name):
                    yield ("kept", p, "wallet")
                else:
                    yield ("file", p, st)


def out_of_place(
    env: LocalEnv, extra: list[Path], dry_run: bool, *, seams: Seams | None = None
) -> list[CleanItem]:
    """Place 4. Key files found in home, /tmp and the runtime folder, plus the ``--file`` paths.

    Proper places and the wallet give ``kept`` items; tracked files are ``kept`` (``tracked by git``)
    and not counted as keys. One item per file, a file found twice once.
    """
    s = _seams(seams)
    items: list[CleanItem] = []
    done: set[Path] = set()
    skip = list(env.trashes) + [s.home / ".ssh", _store_dir(s)]
    kept_seen: set[Path] = set()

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

    def consider(p: Path, kind: str, size: int, named: bool = False) -> None:
        if p in done:
            return
        done.add(p)
        if _tracked(p, s):
            items.append(CleanItem("key-file", _show(p, s.home), "kept", "tracked by git", True, kind))
            return
        items.append(_key_item("key-file", p, kind, size, dry_run, s))

    roots: list[tuple[Path, bool]] = [(s.home, False)]
    for r in (s.tmp, Path(s.environ["XDG_RUNTIME_DIR"]) if s.environ.get("XDG_RUNTIME_DIR") else None):
        if r is not None and r != s.home and not r.is_symlink() and r.is_dir():
            roots.append((r, True))
    for root, own in roots:
        for tag, p, extra_info in _walk(root, s, skip, own):
            if tag == "kept":
                keep_proper(p, extra_info)
                continue
            kind = key_kind(p, extra_info.st_size)
            if kind:
                consider(p, kind, extra_info.st_size)

    for raw in extra:
        p = Path(raw)
        shown = _show(p, s.home)
        try:
            st = p.lstat()
        except FileNotFoundError:
            items.append(CleanItem("key-file", shown, "not-found"))
            continue
        except OSError as exc:
            items.append(CleanItem("key-file", shown, "could-not", _why(exc)))
            continue
        if stat.S_ISLNK(st.st_mode):
            items.append(CleanItem("key-file", shown, "could-not", "a symbolic link"))
        elif not stat.S_ISREG(st.st_mode):
            items.append(CleanItem("key-file", shown, "could-not", "not a regular file"))
        elif (why := _proper_or_wallet(p, s)):
            items.append(CleanItem("key-file", shown, "could-not", why))
        elif p in done:
            continue
        else:
            consider(p, key_kind(p, st.st_size) or "named file", st.st_size, True)
    return items


def store_backups(dry_run: bool, *, seams: Seams | None = None) -> list[CleanItem]:
    """Place 5. The ``*.bak`` files of the store folder; the store itself stays. ``key`` is false."""
    s = _seams(seams)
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
        target = f"{shown}/{e.name}"
        if dry_run:
            items.append(CleanItem("store-backup", target, "would-clean", f"{st.st_size} bytes"))
            continue
        try:
            _shred(e, st.st_uid == s.uid)
            items.append(CleanItem("store-backup", target, "cleaned"))
        except OSError as exc:
            items.append(CleanItem("store-backup", target, "could-not", _why(exc)))
    return items
