"""The wallet connector (AdditionalSpecs 2.4, WC1): copy the sealed files to and from a password manager.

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
from .keygen import CRYPT_INFO, KeyGen, KeyGenError, inside_git_worktree

WALLETS: tuple[str, ...] = ("bitwarden",)
ENTRY_NAME: str = "genkey sealed files"


class WalletError(KeyGenError):
    """Every refusal of the wallet connector."""


@runtime_checkable
class WalletAdapter(Protocol):
    name: str

    def available(self) -> bool: ...

    def push(self, name: str, data: bytes) -> None: ...

    def pull(self, name: str) -> bytes: ...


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
                 environ: Mapping[str, str] | None = None) -> None:
        self._runner = runner
        self._which = which
        self._environ = environ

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

    @staticmethod
    def _temp() -> Path:
        return Path(tempfile.mkdtemp(prefix="genkey-wallet-"))  # mkdtemp: 0700

    def push(self, name: str, data: bytes) -> None:
        _check_name(name)
        entry = self._find(create=True)
        assert entry is not None
        item_id = str(entry["id"])
        for att in entry.get("attachments") or []:
            if att.get("fileName") == name:
                self._bw("delete", "attachment", str(att["id"]), "--itemid", item_id)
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
        if isinstance(current, dict):
            current["notes"] = _notes()
            self._bw("edit", "item", item_id, stdin=self._encode(current))

    def pull(self, name: str) -> bytes:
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
                raise WalletError(f"the wallet holds no {name}")
            return tmp.read_bytes()
        finally:
            shutil.rmtree(folder, ignore_errors=True)


def get_adapter(name: str) -> WalletAdapter:
    if name not in WALLETS:
        raise WalletError(f"unknown wallet {name}: use one of {', '.join(WALLETS)}")
    return BitwardenAdapter()


def push_sealed(kg: KeyGen, adapter: WalletAdapter, directory: Path | None = None) -> list[str]:
    """Copy every sealed file (ukey or crypt, never a .bak) of the store folder to the wallet; the names pushed."""
    files = sorted((f for f in kg.store_files(directory) if f.kind in ("ukey", "crypt")), key=lambda f: f.path.name)
    if not files:
        raise WalletError("no sealed file to copy: nothing is pushed. Make the first with: genkey create --email EMAIL --universal")
    for f in files:
        adapter.push(f.path.name, f.path.read_bytes())
    return [f.path.name for f in files]


def pull_sealed(kg: KeyGen, adapter: WalletAdapter, directory: Path | None = None) -> list[tuple[str, bool]]:
    """Fetch the user's own sealed files, check each opens, then write it (old one kept as .bak)."""
    own = kg.universal_path()
    base = Path(directory) if directory is not None else own.parent
    if inside_git_worktree(base):
        raise WalletError(f"refusing to write a sealed file inside a git work tree: {base}")
    done: list[tuple[str, bool]] = []
    for target, required in ((base / own.name, True), (base / kg.crypt_path().name, False)):
        name = target.name
        try:
            data = adapter.pull(name)
        except WalletError as exc:
            if required or not str(exc).startswith("the wallet holds no "):
                raise
            continue
        try:
            if required:
                kg.universal_open(data)
            else:
                kg._open(CRYPT_INFO, data, "crypt store")
        except KeyGenError:
            raise WalletError(f"{name} from the wallet does not open with this e-mail and master password: nothing replaced") from None
        replaced = target.exists()
        KeyGen._write_store(target, data)
        done.append((name, replaced))
    return done
