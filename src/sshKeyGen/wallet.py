"""The wallet adapter (AdditionalSpecs 2.4, A3): keep one sealed archive in a password manager and read an attachment of any item.

Only Bitwarden's ``bw`` is supported. The sealed files are already encrypted; the wallet only keeps
copies. No password, session value or file byte is put in an argument, a message or a log (S12).
"""

from __future__ import annotations

import datetime
import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .cleanup.report import safe_text
from .keygen import KeyGenError

__all__ = ["ENTRY_NAME", "WALLETS", "BitwardenAdapter", "WalletAdapter", "WalletError", "get_adapter"]

WALLETS: tuple[str, ...] = ("bitwarden",)
ENTRY_NAME: str = "genkey sealed files"


class WalletError(KeyGenError):
    """Every refusal of the wallet connector."""


@runtime_checkable
class WalletAdapter(Protocol):
    """What a password manager must offer: one entry, attachments by name, and any item's attachment by stdout."""

    name: str

    def available(self) -> bool: ...

    def push(self, name: str, data: bytes) -> None: ...

    def pull(self, name: str) -> bytes: ...

    def names(self) -> list[str]: ...

    def read_attachment(self, item: str, name: str | None = None) -> bytearray: ...


def _check_name(name: str) -> str:
    if not isinstance(name, str) or not name or any(bad in name for bad in ("/", "\\", "\0", "..")):
        raise WalletError(f"refusing the wallet name {name!r}")
    return name


def _notes() -> str:
    return f"sealed files of genkey, updated {datetime.date.today().isoformat()}"


class BitwardenAdapter:
    """``WalletAdapter`` for the Bitwarden command-line tool; ``BW_SESSION`` is inherited, never read or set."""

    name = "bitwarden"

    def __init__(self, runner: Callable[..., Any] = subprocess.run,
                 which: Callable[[str], str | None] = shutil.which,
                 environ: Mapping[str, str] | None = None,
                 resolve: Callable[[str], str] = os.path.realpath, home: Path | None = None) -> None:
        self._runner = runner
        self._which = which
        self._environ = environ
        self._resolve = resolve
        self._home = home

    def is_snap(self) -> bool:
        """True when ``bw`` resolves to a snap: a path under /snap/, or a file named snap or snapd."""
        try:
            found = self._which("bw")
            if found is None:
                return False
            real = str(self._resolve(found))
        except Exception:  # noqa: BLE001 - a seam that fails is not a snap
            return False
        return real.startswith("/snap/") or Path(real).name in ("snap", "snapd")

    # --- the one place that runs bw -----------------------------------------------------------

    def _bw(self, *args: str, stdin: bytes | None = None) -> bytes:
        env = None if self._environ is None else dict(self._environ)
        try:
            done = self._runner(["bw", "--nointeraction", *args], input=stdin, capture_output=True, env=env, check=False)
        except OSError as exc:
            raise WalletError(f"bw failed: {safe_text(str(exc))[:200]}") from None
        if done.returncode != 0:
            err = done.stderr if isinstance(done.stderr, str) else (done.stderr or b"").decode("utf-8", "replace")
            first = (err.strip().splitlines() or [""])[0]
            raise WalletError(f"bw failed: {safe_text(first)[:200]}")
        out = done.stdout or b""
        return out.encode() if isinstance(out, str) else out

    def _json(self, *args: str, stdin: bytes | None = None) -> Any:
        try:
            return json.loads(self._bw(*args, stdin=stdin) or b"null")
        except json.JSONDecodeError:
            raise WalletError("bw failed: its answer is not JSON") from None

    def _encode(self, item: dict[str, Any]) -> bytes:
        return self._bw("encode", stdin=json.dumps(item).encode())

    # --- WalletAdapter ------------------------------------------------------------------------

    def available(self) -> bool:
        try:
            if self._which("bw") is None:
                return False
            status = self._json("status")
            return isinstance(status, dict) and status.get("status") == "unlocked"
        except Exception:  # noqa: BLE001 - available never raises
            return False

    def _find(self, create: bool) -> dict[str, Any] | None:
        items = self._json("list", "items", "--search", ENTRY_NAME) or []
        same = [i for i in items if isinstance(i, dict) and i.get("name") == ENTRY_NAME]
        if len(same) > 1:
            raise WalletError(f"several wallet entries are named {ENTRY_NAME}: keep one")
        if same:
            return same[0]
        if not create:
            return None
        item = {"type": 2, "name": ENTRY_NAME, "notes": _notes(), "secureNote": {"type": 0}}
        made = self._json("create", "item", stdin=self._encode(item))
        if not isinstance(made, dict) or not made.get("id"):
            raise WalletError("bw failed: the entry was not created")
        return made

    def _temp(self) -> Path:
        """A fresh 0700 folder (mkdtemp); for a snap bw under ~/snap/bw/common, the only folder it sees."""
        if self.is_snap():
            base = (self._home if self._home is not None else Path.home()) / "snap" / "bw" / "common"
            if not base.is_dir():
                raise WalletError("the snap bw has no ~/snap/bw/common folder: run bw once, then try again")
            return Path(tempfile.mkdtemp(prefix="genkey-wallet-", dir=str(base.absolute())))
        return Path(tempfile.mkdtemp(prefix="genkey-wallet-"))

    @staticmethod
    def _nothing() -> WalletError:
        return WalletError("bw wrote nothing: it exited without error but no file was made; "
                           "a snap bw only sees ~/snap/bw/common")

    def push(self, name: str, data: bytes) -> None:
        """Upload the attachment first, delete the old one(s) only after it is read back."""
        _check_name(name)
        entry = self._find(create=True)
        assert entry is not None
        item_id = str(entry["id"])
        old = {str(a.get("id")) for a in entry.get("attachments") or [] if a.get("fileName") == name}
        folder = self._temp()
        try:
            tmp = folder / name
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            self._bw("create", "attachment", "--file", str(tmp), "--itemid", item_id)
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        current = self._json("get", "item", item_id)
        attachments = current.get("attachments") if isinstance(current, dict) else None
        if not any(a.get("fileName") == name and str(a.get("id")) not in old for a in attachments or []):
            raise self._nothing()
        for att_id in sorted(old):
            try:
                self._bw("delete", "attachment", att_id, "--itemid", item_id)
            except WalletError as exc:
                raise WalletError(f"uploaded {name}, but the old copy was not removed: {exc}") from None
        current = self._json("get", "item", item_id)  # again: the deletions changed its attachments
        if isinstance(current, dict):
            current["notes"] = _notes()
            self._bw("edit", "item", item_id, stdin=self._encode(current))

    def pull(self, name: str) -> bytes:
        """The bytes of attachment ``name`` of the entry, through a 0600 file of a fresh 0700 folder."""
        _check_name(name)
        entry = self._find(create=False)
        if entry is None:
            raise WalletError(f"the wallet holds no {name}")
        item_id = str(entry["id"])
        att = next((a for a in entry.get("attachments") or [] if a.get("fileName") == name), None)
        if att is None:
            raise WalletError(f"the wallet holds no {name}")
        folder = self._temp()
        try:
            tmp = folder / "sealed"
            self._bw("get", "attachment", str(att["id"]), "--itemid", item_id, "--output", str(tmp))
            if not tmp.is_file():
                raise self._nothing()
            return tmp.read_bytes()
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def names(self) -> list[str]:
        """The attachment names of the entry, sorted; empty when the entry is absent."""
        entry = self._find(create=False)
        if entry is None:
            return []
        return sorted(str(a.get("fileName")) for a in entry.get("attachments") or [] if a.get("fileName"))

    def read_attachment(self, item: str, name: str | None = None) -> bytearray:
        """The one attachment of any item, from ``bw``'s stdout into a bytearray: no file, no folder."""
        items = self._json("list", "items", "--search", item) or []
        same = [i for i in items if isinstance(i, dict) and i.get("name") == item]
        if len(same) > 1:
            raise WalletError(f"several wallet items are named {safe_text(item)}: keep one")
        if not same:
            raise WalletError(f"the wallet holds no item {safe_text(item)}")
        found = same[0]
        atts = [a for a in found.get("attachments") or [] if a.get("fileName")]
        files = [str(a["fileName"]) for a in atts]
        if not files:
            raise WalletError(f"item {safe_text(item)} holds no attachment")
        if name is None:
            if len(files) > 1:
                raise WalletError(f"item {safe_text(item)} holds several attachments ({', '.join(sorted(files))}): "
                                  "choose one with --attachment")
            name = files[0]
        elif name not in files:
            raise WalletError(f"item {safe_text(item)} holds no attachment {safe_text(name)}")
        att = next(a for a in atts if a["fileName"] == name)  # its id: a name may match by substring in bw
        raw = self._bw("get", "attachment", str(att["id"]), "--itemid", str(found["id"]), "--raw")
        buf = bytearray(raw)
        del raw
        return buf


def get_adapter(name: str) -> WalletAdapter:
    """The adapter of a wallet named in ``WALLETS``; any other name is a ``WalletError``."""
    if name not in WALLETS:
        raise WalletError(f"unknown wallet {name}: use one of {', '.join(WALLETS)}")
    return BitwardenAdapter()
