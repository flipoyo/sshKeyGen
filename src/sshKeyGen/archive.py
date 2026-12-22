"""The archive (A2): every sealed file of the store in one tar, sealed again under the main identity.

``pack_store`` makes it, ``archive_info`` reads what it says, ``unpack_store`` puts the files back. The tar
is sealed with ``KeyGen.blob_seal(BACKUP_INFO, ...)``; each member keeps its own seal (its own identity's),
so the archive never holds a plain key. ``unpack_store`` checks everything before the first write (S12).

Imports ``keygen``; ``keygen`` never imports this module.
"""

from __future__ import annotations

import io
import json
import re
import tarfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sshKeyGen.cleanup.report import safe_text
from sshKeyGen.keygen import (
    BACKUP_INFO,
    CRYPT_INFO,
    CRYPT_SUFFIX,
    GPG_INFO,
    GPG_SUFFIX,
    INDEX_INFO,
    INDEX_SUFFIX,
    UNIVERSAL_KEY_SUFFIX,
    KeyGen,
    KeyGenError,
    UniversalKeyError,
    inside_git_worktree,
)

__all__ = [
    "ARCHIVE_SUFFIX",
    "ArchiveError",
    "ArchiveInfo",
    "archive_info",
    "archive_name",
    "check_pseudo",
    "default_pseudo",
    "item_title",
    "pack_store",
    "parse_archive_name",
    "parse_item_title",
    "select_archives",
    "unpack_store",
]

ARCHIVE_SUFFIX = ".bck.ukey"  # the archive's file name ends with it (D2); a member never does
_MANIFEST = "archive.json"
_FORMAT = 1
_MEMBER_MAX = 16 * 1024 * 1024  # most bytes of one member
_TOTAL_MAX = 128 * 1024 * 1024  # most bytes of all members
_MEMBERS_MAX = 256  # most members of the tar, archive.json included
_PSEUDO = re.compile(r"^[A-Za-z0-9._@+-]{1,229}$")
_ARCHIVE_FILE = re.compile(r"^(\d{8}T\d{6}Z)-([0-9a-f]{64})" + re.escape(ARCHIVE_SUFFIX) + "$")
_ITEM_TITLE = re.compile(r"^(\d{8}T\d{6}Z)-([A-Za-z0-9._@+-]{1,229})" + re.escape(ARCHIVE_SUFFIX) + "$")
_UID = re.compile(r"^[0-9a-f]{64}$")
_MEMBER_NAME = re.compile(r"^[A-Za-z0-9._-]+$")
_MADE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")


class ArchiveError(KeyGenError):
    """The archive cannot be made or read; the message never holds a secret and says nothing was written."""


@dataclass(frozen=True)
class ArchiveInfo:
    """What an archive says about itself: the pseudo, the UTC date it was made, its member names (sorted)."""

    pseudo: str
    made: str  # "YYYY-MM-DDTHH:MM:SSZ", UTC
    files: tuple[str, ...]


def check_pseudo(pseudo: str) -> str:
    """The pseudo when it is 1 to 229 of ``[A-Za-z0-9._@+-]`` and does not start with ``.`` or ``-``; else ``ArchiveError``."""
    if not isinstance(pseudo, str) or not _PSEUDO.fullmatch(pseudo) or pseudo[0] in ".-":
        raise ArchiveError(f"refusing the pseudo {safe_text(str(pseudo))!r}: "
                           "use 1 to 229 letters, digits, dot, dash, underscore, @ or +")
    return pseudo


def default_pseudo(email: str) -> str:
    """The full ``email``, any other character as ``_``, cut at 229, no leading ``.`` or ``-``; empty gives ``genkey``."""
    cleaned = re.sub(r"[^A-Za-z0-9._@+-]", "_", email)[:229].lstrip(".-")
    return cleaned or "genkey"


def compact_ts(made: str | datetime) -> str:
    """``YYYYMMDDTHHMMSSZ`` (UTC) from a manifest date ``YYYY-MM-DDTHH:MM:SSZ`` or from a datetime (a naive one is taken as UTC)."""
    if isinstance(made, datetime):
        moment = made.astimezone(UTC) if made.tzinfo is not None else made
        return moment.strftime("%Y%m%dT%H%M%SZ")
    if not isinstance(made, str) or not _MADE.fullmatch(made):
        raise ArchiveError(f"refusing the date {safe_text(str(made))!r}")
    return made.replace("-", "").replace(":", "")


def archive_name(uid: str, made: str | datetime) -> str:
    """``<TS>-<uid>.bck.ukey``: the local file name and the wallet attachment; no e-mail. ``uid`` is the main identity's."""
    if not isinstance(uid, str) or not _UID.fullmatch(uid):
        raise ArchiveError("refusing the uid: it is 64 hex digits")
    return f"{compact_ts(made)}-{uid}{ARCHIVE_SUFFIX}"


def item_title(label: str, made: str | datetime) -> str:
    """``<TS>-<label>.bck.ukey``: the wallet item's title, the only place an e-mail goes."""
    return f"{compact_ts(made)}-{check_pseudo(label)}{ARCHIVE_SUFFIX}"


def parse_archive_name(name: str) -> tuple[str, str] | None:
    """``(ts, uid)`` of a file name ``<TS>-<uid>.bck.ukey``, else ``None``."""
    found = _ARCHIVE_FILE.fullmatch(name) if isinstance(name, str) else None
    return (found.group(1), found.group(2)) if found else None


def parse_item_title(title: str) -> tuple[str, str] | None:
    """``(ts, label)`` of a title ``<TS>-<label>.bck.ukey``, else ``None`` (an older ``<pseudo>.bck.ukey`` is not one)."""
    found = _ITEM_TITLE.fullmatch(title) if isinstance(title, str) else None
    return (found.group(1), found.group(2)) if found else None


def select_archives(names: Sequence[str], label: str, at: str | None = None) -> list[str]:
    """The titles of ``label`` (``<TS>-<label>.bck.ukey``), newest first; with ``at``, only those whose TS starts with it."""
    hits = []
    for name in names:
        parsed = parse_item_title(name)
        if parsed and parsed[1] == label and (not at or parsed[0].startswith(at)):
            hits.append((parsed[0], name))
    return [name for _, name in sorted(hits, reverse=True)]


def _store_dir(kg: KeyGen, directory: Path | None) -> Path:
    return Path(directory) if directory is not None else kg.universal_path().parent


def _uid_of_member(name: str) -> str:
    """The uid a sealed file's name carries (``<uid>.ukey``, ``<uid>.crypt.ukey``, ``<uid>.id.ukey`` or ``<uid>.gpg.ukey``)."""
    if name.endswith(CRYPT_SUFFIX):
        return name[:-len(CRYPT_SUFFIX)]
    if name.endswith(GPG_SUFFIX):
        return name[:-len(GPG_SUFFIX)]
    if name.endswith(INDEX_SUFFIX):
        return name[:-len(INDEX_SUFFIX)]
    return name[:-len(UNIVERSAL_KEY_SUFFIX)]


def _opens(kg: KeyGen, name: str, data: bytes) -> bool:
    """True when ``kg`` opens the sealed file ``name`` (a UniversalKey, or the crypt store or the index by its suffix)."""
    try:
        if name.endswith(CRYPT_SUFFIX):
            kg._open(CRYPT_INFO, data, "crypt store")
        elif name.endswith(GPG_SUFFIX):
            kg.blob_open(GPG_INFO, data)
        elif name.endswith(INDEX_SUFFIX):
            kg.blob_open(INDEX_INFO, data)
        else:
            kg.universal_open(data)
    except (KeyGenError, ValueError, KeyError, TypeError):
        return False
    return True


def _now_utc(now: Callable[[], datetime] | None) -> str:
    moment = now() if now else datetime.now(UTC)
    if moment.tzinfo is not None:
        moment = moment.astimezone(UTC)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _tar_member(name: str, data: bytes) -> tuple[tarfile.TarInfo, io.BytesIO]:
    info = tarfile.TarInfo(name)
    info.size, info.mode, info.mtime = len(data), 0o600, 0
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.type = tarfile.REGTYPE
    return info, io.BytesIO(data)


def pack_store(kg: KeyGen, directory: Path | None = None, *, pseudo: str,
               others: Sequence[KeyGen] = (), now: Callable[[], datetime] | None = None) -> tuple[bytes, list[str]]:
    """Seal every sealed file of the store into one archive under ``kg``; return it and the member names, sorted.

    The members are the files of ``KeyGen.store_files(directory)`` that are not a ``.bak`` (nor an archive),
    of every identity, bytes unchanged. A file ``kg`` does not open is packed only when one of ``others``
    (same uid) opens it (D4); else ``ArchiveError``. Nothing is written: the caller writes the bytes.
    """
    check_pseudo(pseudo)
    found = [f for f in KeyGen.store_files(directory) if f.kind != "bak" and not f.path.name.endswith(ARCHIVE_SUFFIX)]
    if not found:
        raise ArchiveError("no sealed file to pack: nothing made. Make the first with: genkey create --email EMAIL --universal")
    members: dict[str, bytes] = {}
    unopened: list[tuple[str, str]] = []
    for item in found:
        name = item.path.name
        data = item.path.read_bytes()
        uid = _uid_of_member(name)
        if uid == kg.uid:
            if not _opens(kg, name, data):
                raise ArchiveError(f"{name} does not open with this e-mail and master password: nothing made")
        else:
            owner = next((o for o in others if o.uid == uid), None)
            if owner is None or not _opens(owner, name, data):
                changed = datetime.fromtimestamp(item.mtime).strftime("%Y-%m-%d %H:%M")
                unopened.append((name, changed))
                continue
        if len(data) > _MEMBER_MAX:
            raise ArchiveError(f"{name} is larger than {_MEMBER_MAX // (1024 * 1024)} MiB: nothing made")
        members[name] = data
    if unopened:
        listing = "\n".join(f"  {safe_text(name)}  (changed {changed})" for name, changed in unopened)
        raise ArchiveError(
            f"nothing made: {len(unopened)} sealed file(s) of the store are sealed under an identity "
            f"that none of the --email you gave opens:\n{listing}\n"
            "A sealed file cannot name its own e-mail, and no e-mail is stored beside the files, so genkey "
            "cannot tell you which one it is. It is the e-mail used when that file was made (a second person, "
            "or a work or personal address).\n"
            "Next: give it as another --email, for example: genkey bck-up create --email <first e-mail> --email <second e-mail> "
            "--to-wallet. To test one e-mail alone, run: genkey list --file --email <that e-mail> (it opens only the "
            "file of that e-mail and master password). Nothing was written, and nothing was sent to the wallet.")
    names = sorted(members)
    if len(names) + 1 > _MEMBERS_MAX:
        raise ArchiveError(f"more than {_MEMBERS_MAX - 1} sealed files: nothing made")
    if sum(len(d) for d in members.values()) > _TOTAL_MAX:
        raise ArchiveError(f"the sealed files hold more than {_TOTAL_MAX // (1024 * 1024)} MiB: nothing made")
    manifest = json.dumps({"format": _FORMAT, "pseudo": pseudo, "made": _now_utc(now), "files": names},
                          sort_keys=True).encode()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in [(_MANIFEST, manifest), *((n, members[n]) for n in names)]:
            info, handle = _tar_member(name, data)
            tar.addfile(info, handle)
    return kg.blob_seal(BACKUP_INFO, buffer.getvalue()), names


def _damaged() -> ArchiveError:
    return ArchiveError("the archive is damaged or was not made by genkey: nothing written")


def _not_sealed(name: str) -> ArchiveError:
    return ArchiveError(f"the archive holds a member that is not a sealed file ({safe_text(name)!r}): nothing written")


def _valid_member_name(name: str) -> bool:
    return (bool(_MEMBER_NAME.fullmatch(name)) and name not in (".", "..") and name[0] not in ".-"
            and name.endswith(UNIVERSAL_KEY_SUFFIX) and not name.endswith(ARCHIVE_SUFFIX))


def _read_archive(kg: KeyGen, sealed: bytes) -> tuple[ArchiveInfo, dict[str, bytes]]:
    """Open and check the whole archive; the manifest and the members in tar order. Writes nothing."""
    try:
        tar_bytes = kg.blob_open(BACKUP_INFO, sealed)
    except UniversalKeyError:
        raise ArchiveError("the archive does not open with this e-mail and master password: nothing written") from None
    members: dict[str, bytes] = {}
    manifest: dict | None = None
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tar:
            infos = tar.getmembers()
            if not infos or infos[0].name != _MANIFEST:
                raise _damaged()
            if len(infos) > _MEMBERS_MAX:
                raise _not_sealed(infos[_MEMBERS_MAX].name)
            total = 0
            for index, info in enumerate(infos):
                if not info.isreg():
                    raise _not_sealed(info.name)
                if info.size > _MEMBER_MAX:
                    raise _not_sealed(info.name)
                handle = tar.extractfile(info)
                if handle is None:
                    raise _not_sealed(info.name)
                data = handle.read()
                if len(data) != info.size:  # a tar cut short inside a member
                    raise _damaged()
                if index == 0:
                    try:
                        manifest = json.loads(data)
                    except ValueError:
                        raise _damaged() from None
                    continue
                if not _valid_member_name(info.name) or not data:
                    raise _not_sealed(info.name)
                if info.name in members:
                    raise ArchiveError(f"the archive holds {safe_text(info.name)} twice: nothing written")
                total += len(data)
                if total > _TOTAL_MAX:
                    raise _not_sealed(info.name)
                members[info.name] = data
    except ArchiveError:
        raise
    except (tarfile.TarError, EOFError, OSError, ValueError):
        raise _damaged() from None
    if (not isinstance(manifest, dict) or manifest.get("format") != _FORMAT
            or not isinstance(manifest.get("pseudo"), str) or not _PSEUDO.fullmatch(manifest["pseudo"])
            or manifest["pseudo"][0] in ".-" or not isinstance(manifest.get("made"), str)
            or not _MADE.fullmatch(manifest["made"]) or not isinstance(manifest.get("files"), list)
            or not all(isinstance(n, str) for n in manifest["files"]) or not manifest["files"]):
        raise _damaged()
    listed = manifest["files"]
    if len(set(listed)) != len(listed):
        raise _damaged()
    for name in sorted(set(members) - set(listed)):  # an extra member
        raise _not_sealed(name)
    for name in sorted(set(listed) - set(members)):  # a missing member
        raise _not_sealed(name)
    for name, data in members.items():
        if _uid_of_member(name) == kg.uid and not _opens(kg, name, data):
            raise ArchiveError(f"{name} in the archive does not open with this e-mail and master password: nothing written")
    return ArchiveInfo(manifest["pseudo"], manifest["made"], tuple(sorted(members))), members


def archive_info(kg: KeyGen, sealed: bytes) -> ArchiveInfo:
    """The pseudo, date and member names of an archive, after the same whole check as ``unpack_store``. Writes nothing."""
    return _read_archive(kg, sealed)[0]


def unpack_store(kg: KeyGen, sealed: bytes, directory: Path | None = None, *,
                 force: bool = False) -> list[tuple[str, str]]:
    """Write the archive's files into the store folder; ``(name, "written" | "same" | "kept .bak")`` in member order.

    Everything is checked first (the archive, the folder, each file already there); a refusal leaves the
    folder untouched. Each file is written by ``KeyGen._write_store`` (atomic, 0600, folder 0700, S5). A
    differing file is refused unless ``force``, which keeps the old one as ``<name>.bak``.
    """
    _, members = _read_archive(kg, sealed)
    target = _store_dir(kg, directory)
    if inside_git_worktree(target):
        raise ArchiveError(f"refusing to write a sealed file inside a git work tree: {target}")
    plan: list[tuple[str, bytes, str]] = []
    for name, data in members.items():
        path = target / name
        if not path.exists() and not path.is_symlink():
            plan.append((name, data, "written"))
        elif path.is_symlink() or not path.is_file():
            raise ArchiveError(f"{name} here is not a regular file: nothing written")
        elif path.read_bytes() == data:
            plan.append((name, data, "same"))
        elif force:
            plan.append((name, data, "kept .bak"))
        else:
            raise ArchiveError(f"{name} here differs from the one in the archive: nothing written; "
                               f"run again with --force to keep the old one as {name}.bak")
    for name, data, status in plan:
        if status != "same":
            KeyGen._write_store(target / name, data)
    return [(name, status) for name, _, status in plan]
