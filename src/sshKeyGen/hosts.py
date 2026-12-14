"""The host inventory: adminSys's hosts.toml, read only (AdditionalSpecs section 1.1).

One table per host, the table name upper case. No message here ever repeats an address.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .keygen import KeyGenError, check_user

_GITCRYPT_MAGIC = b"\0GITCRYPT"
_ADDRESS = re.compile(r"[A-Za-z0-9.:-]+")
_LOGIN = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
_MAX_ADDRESS = 253


@dataclass(frozen=True)
class HostEntry:
    """One host of the inventory. ``address`` stays out of ``repr``."""

    name: str
    address: str = field(repr=False)
    port: int | None
    login: str


def read_host(path: Path, server: str) -> HostEntry:
    """The entry of ``server`` (looked up as the upper-case table name) in the inventory ``path``."""
    path = Path(path)
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        raise KeyGenError(f"the host file {path} does not exist") from None
    except OSError as exc:
        raise KeyGenError(f"the host file {path} cannot be read: {exc.strerror}") from None
    if raw.startswith(_GITCRYPT_MAGIC):
        raise KeyGenError(f"the host file {path} is still encrypted: run genkey crypt-unlock on its repository first")
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        # the parser's message may quote a line, and a line may hold an address
        raise KeyGenError(f"the host file {path} is not valid TOML") from None
    tables = {k: v for k, v in data.items() if isinstance(v, dict)}
    name = server.upper()
    entry = tables.get(name)
    if entry is None:
        names = ", ".join(sorted(tables)) or "none"
        raise KeyGenError(f"no host of that name in {path}; the file holds: {names}")
    address = entry.get("address")
    if not isinstance(address, str) or not address:
        raise KeyGenError(f"host {name}: the address is missing or is not a string")
    if len(address) > _MAX_ADDRESS or address.startswith("-") or not _ADDRESS.fullmatch(address):
        raise KeyGenError(
            f"host {name}: the address must be at most {_MAX_ADDRESS} characters of A-Z a-z 0-9 . : - "
            "and cannot start with '-'"
        )
    port = entry.get("port")
    if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535):
        raise KeyGenError(f"host {name}: the port must be an integer from 1 to 65535")
    login = entry.get("login")
    if not isinstance(login, str) or not _LOGIN.fullmatch(login):
        raise KeyGenError(f"host {name}: the login is missing or does not match [a-z_][a-z0-9_-]{{0,31}}")
    return HostEntry(name=name, address=address, port=port, login=check_user(login))
