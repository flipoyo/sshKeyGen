"""The wallet adapter (AdditionalSpecs 2.4, A3): keep each sealed archive as one item of a password manager and read an attachment of any item.

Only Bitwarden's ``bw`` is supported. The sealed files are already encrypted; the wallet only keeps
copies. No password, session value or file byte is put in an argument, a message or a log (S12).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .cleanup.report import safe_text
from .keygen import KeyGenError

__all__ = ["ARCHIVE_SUFFIX", "WALLETS", "BitwardenAdapter", "WalletAdapter", "WalletError", "get_adapter"]

WALLETS: tuple[str, ...] = ("bitwarden",)
ARCHIVE_SUFFIX: str = ".bck.ukey"  # a wallet item of genkey is titled <TS>-<label>.bck.ukey; its attachment <TS>-<uid>.bck.ukey
_TITLE = re.compile(r"^\d{8}T\d{6}Z-.+" + re.escape(ARCHIVE_SUFFIX) + "$")


class WalletError(KeyGenError):
    """Every refusal of the wallet connector."""


@runtime_checkable
class WalletAdapter(Protocol):
    """What a password manager must offer: one item per archive (a title, one attachment), and any item's attachment by stdout."""

    name: str

    def available(self) -> bool: ...

    def push(self, title: str, attachment_name: str, data: bytes) -> None: ...

    def pull(self, title: str) -> bytes: ...

    def names(self) -> list[str]: ...

    def read_attachment(self, item: str, name: str | None = None) -> bytearray: ...


def _check_name(name: str) -> str:
    if not isinstance(name, str) or not name or any(bad in name for bad in ("/", "\\", "\0", "..")):
        raise WalletError(f"refusing the wallet name {name!r}")
    return name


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

    def _items_titled(self, name: str) -> list[dict[str, Any]]:
        """The items whose title is exactly ``name``."""
        items = self._json("list", "items", "--search", name) or []
        return [i for i in items if isinstance(i, dict) and i.get("name") == name]

    @staticmethod
    def _holds(item: dict[str, Any], name: str | None = None) -> dict[str, Any] | None:
        """The attachment of ``item`` when it is the only one and (named ``name``, or, with no name, ends ``.bck.ukey``); else None."""
        atts = [a for a in item.get("attachments") or [] if isinstance(a, dict) and a.get("fileName")]
        if len(atts) != 1:
            return None
        file_name = str(atts[0]["fileName"])
        return atts[0] if (file_name == name if name is not None else file_name.endswith(ARCHIVE_SUFFIX)) else None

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

    def push(self, title: str, attachment_name: str, data: bytes) -> None:
        """Make a new item titled ``title`` holding one attachment ``attachment_name``; never touch another item (A3).

        Refused when an item has that exact title. When the upload fails or does not read back, only the
        item just made is deleted.
        """
        _check_name(title)
        _check_name(attachment_name)
        if self._items_titled(title):
            raise WalletError(f"the wallet already holds {safe_text(title)}")
        item = {"type": 2, "name": title, "notes": "", "secureNote": {"type": 0}}
        made = self._json("create", "item", stdin=self._encode(item))
        if not isinstance(made, dict) or not made.get("id"):
            raise WalletError("bw failed: the item was not created")
        item_id = str(made["id"])
        try:
            folder = self._temp()
            try:
                tmp = folder / attachment_name
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                self._bw("create", "attachment", "--file", str(tmp), "--itemid", item_id)
            finally:
                shutil.rmtree(folder, ignore_errors=True)
            current = self._json("get", "item", item_id)
            if not isinstance(current, dict) or self._holds(current, attachment_name) is None:
                raise self._nothing()
        except WalletError as failure:
            try:
                self._bw("delete", "item", item_id, "--permanent")
            except WalletError as gone:
                raise WalletError(f"{failure}; the new item {safe_text(title)} was not removed: {gone}") from None
            raise

    def pull(self, title: str) -> bytes:
        """The bytes of the one ``.bck.ukey`` attachment of the item titled ``title``, through a 0600 file of a fresh 0700 folder."""
        _check_name(title)
        same = self._items_titled(title)
        if len(same) > 1:
            raise WalletError(f"several wallet items are named {safe_text(title)}: keep one")
        att = self._holds(same[0]) if same else None
        if att is None:
            raise WalletError(f"the wallet holds no {safe_text(title)} with exactly one {ARCHIVE_SUFFIX} attachment")
        folder = self._temp()
        try:
            tmp = folder / "sealed"
            self._bw("get", "attachment", str(att["id"]), "--itemid", str(same[0]["id"]), "--output", str(tmp))
            if not tmp.is_file():
                raise self._nothing()
            return tmp.read_bytes()
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def names(self) -> list[str]:
        """The titles of the archive items (``<TS>-<label>.bck.ukey``, one attachment ending ``.bck.ukey``), sorted."""
        items = self._json("list", "items", "--search", ARCHIVE_SUFFIX) or []
        return sorted({str(i["name"]) for i in items if isinstance(i, dict) and isinstance(i.get("name"), str)
                       and _TITLE.fullmatch(i["name"]) and self._holds(i) is not None})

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
