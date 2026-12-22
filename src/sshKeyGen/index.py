"""The index of Host records (AdditionalSpecs 2.5, H1): the sealed file ``<uid>.id.ukey``.

For each key it keeps the ``Host`` block that makes ssh use it, so that another machine can rebuild its keys
and its part of ``~/.ssh/config``. The file is a blob sealed under ``INDEX_INFO``; it never opens as a keys
file, a crypt store or an archive. It holds no profile and no vocabulary of labels, and keeps, unchanged,
any top-level key and any record field it does not know.

Imports ``keygen``; ``keygen`` never imports this module.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sshKeyGen.keygen import INDEX_INFO, KeyGen, KeyGenError, UniversalKeyError, inside_git_worktree

__all__ = ["HostRecord", "UkeyIndex"]

_VERSION = 1
_KNOWN = ("machine", "alias", "hostname", "port", "user", "kind", "level")


@dataclass(frozen=True)
class HostRecord:
    """What genkey knows of one key's ``Host`` block. ``hostname`` is an address: never in a repr or a message."""

    machine: str
    alias: str
    hostname: str = field(repr=False)
    port: int | None
    user: str
    kind: str  # "provider", "server" or "deploy"
    level: str = ""  # the opaque label, "" for none


def _damaged() -> KeyGenError:
    return KeyGenError("the index is damaged: nothing changed")


def _record_of(raw: Any) -> HostRecord:
    """The record in a decoded entry, or ``KeyGenError`` when a known field has the wrong type."""
    if not isinstance(raw, dict):
        raise _damaged()
    texts = {k: raw.get(k, "") for k in ("machine", "alias", "hostname", "user", "kind", "level")}
    port = raw.get("port")
    if not all(isinstance(v, str) for v in texts.values()):
        raise _damaged()
    if port is not None and (type(port) is not int or not 0 <= port <= 65535):
        raise _damaged()
    return HostRecord(texts["machine"], texts["alias"], texts["hostname"], port, texts["user"], texts["kind"],
                      texts["level"])


class UkeyIndex:
    """The records of one identity's keys, by key name, with whatever else the file held."""

    def __init__(self, hosts: dict[str, HostRecord] | None = None, *, top: dict[str, Any] | None = None,
                 extras: dict[str, dict[str, Any]] | None = None) -> None:
        self._hosts: dict[str, HostRecord] = dict(hosts or {})
        self._top: dict[str, Any] = dict(top or {})  # unknown top-level keys, written back
        self._extras: dict[str, dict[str, Any]] = dict(extras or {})  # unknown fields of a record, by name

    @classmethod
    def open(cls, kg: KeyGen, path: Path | None = None) -> UkeyIndex:
        """Open this identity's index; an absent file is an empty index.

        A wrong password, a changed bit or a file that is not an index: ``KeyGenError``, nothing changed.
        """
        target = Path(path) if path is not None else kg.index_path()
        if not target.exists():
            return cls()
        try:
            payload = kg.blob_open(INDEX_INFO, target.read_bytes())
        except UniversalKeyError:
            raise KeyGenError(
                "the index does not open with this e-mail and master password: nothing changed") from None
        try:
            doc = json.loads(payload)
        except ValueError:
            raise _damaged() from None
        if not isinstance(doc, dict) or "v" not in doc:
            raise _damaged()
        if type(doc["v"]) is not int or doc["v"] != _VERSION:
            raise KeyGenError("the index is of a newer format: nothing changed")
        raw_hosts = doc.get("hosts", {})
        if not isinstance(raw_hosts, dict):
            raise _damaged()
        hosts = {name: _record_of(raw) for name, raw in raw_hosts.items()}
        extras = {name: {k: v for k, v in raw.items() if k not in _KNOWN} for name, raw in raw_hosts.items()}
        top = {k: v for k, v in doc.items() if k not in ("v", "hosts")}
        return cls(hosts, top=top, extras={n: e for n, e in extras.items() if e})

    def hosts(self) -> dict[str, HostRecord]:
        """A copy of the records, by key name."""
        return dict(self._hosts)

    def record(self, name: str, record: HostRecord) -> None:
        """Replace the record of ``name`` (fields of the old one that genkey does not know are kept)."""
        self._hosts[name] = record

    def forget(self, name: str) -> bool:
        """Drop the record of ``name``; True when there was one."""
        self._extras.pop(name, None)
        return self._hosts.pop(name, None) is not None

    def save(self, kg: KeyGen, path: Path | None = None) -> Path:
        """Seal the index under ``INDEX_INFO`` and write it (atomic, 0600, folder 0700, the old file as ``.bak``; S5)."""
        target = Path(path) if path is not None else kg.index_path()
        if inside_git_worktree(target.parent):
            raise KeyGenError(f"refusing to write a sealed file inside a git work tree: {target.parent}")
        hosts: dict[str, Any] = {}
        for name, rec in self._hosts.items():
            entry = dict(self._extras.get(name, {}))
            entry.update(machine=rec.machine, alias=rec.alias, hostname=rec.hostname, port=rec.port,
                         user=rec.user, kind=rec.kind, level=rec.level)
            hosts[name] = entry
        doc = {**self._top, "v": _VERSION, "hosts": hosts}
        sealed = kg.blob_seal(INDEX_INFO, json.dumps(doc, sort_keys=True).encode())
        KeyGen._write_store(target, sealed)
        return target
