"""Which e-mail holds what: the read-only view behind ``genkey identity list`` (AdditionalSpecs 2.4, A6).

Nothing is written and no program runs. A wrong e-mail or password never raises: that pair goes
into ``IdentityList.missing``. The module prints nothing, and no text it builds pairs an e-mail
with a uid (S15); ``IdentityView`` keeps both as data for a Python caller only.
"""

from __future__ import annotations

import datetime
import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .keygen import GPG_SUFFIX, INDEX_SUFFIX, UNIVERSAL_KEY_DIR_ENV, KeyGen, KeyGenError

__all__ = ["IdentityList", "IdentityView", "KeyView", "list_identities"]


@dataclass(frozen=True)
class KeyView:
    """One key of a UniversalKey: its name, its forge or host as the name records it ('' if none), and the date."""

    name: str
    target: str
    created: str


@dataclass(frozen=True)
class IdentityView:
    """One identity whose UniversalKey opened: e-mail and uid as data, its keys and crypt repository names.

    ``rank`` is the 1-based index of its pair in ``pairs`` (two pairs with one e-mail keep their own ranks).
    """

    email: str
    uid: str
    keys: tuple[KeyView, ...]
    crypt_repos: tuple[str, ...]
    rank: int = 0


@dataclass(frozen=True)
class IdentityList:
    """``known``: identities that opened, in the order given; ``others``: sorted ``<uid>.ukey`` names no pair opens;
    ``missing``: the e-mails that opened nothing;
    ``missing_ranks``: the 1-based ranks of those pairs in ``pairs``, in the same order as ``missing``."""

    known: tuple[IdentityView, ...]
    others: tuple[str, ...]
    missing: tuple[str, ...] = ()
    missing_ranks: tuple[int, ...] = ()


def _target(name: str) -> str:
    """The forge or host a key name records: ``id_ed25519_<target>_...``; '' for a bare ``id_ed25519``."""
    parts = name.split("_")
    return parts[2] if len(parts) > 2 else ""


def _date(path: Path) -> str:
    """The store does not record a creation date: the day the UniversalKey file last changed (UTC)."""
    stamp = path.stat().st_mtime
    return datetime.datetime.fromtimestamp(stamp, datetime.UTC).strftime("%Y-%m-%d")


def list_identities(pairs: Sequence[tuple[str, str]], directory: Path | None = None) -> IdentityList:
    """Open each ``(email, password)`` pair's UniversalKey and list what it holds (read-only, never raises for a wrong pair)."""
    env = dict(os.environ)
    if directory is not None:
        env[UNIVERSAL_KEY_DIR_ENV] = str(directory)
    known: list[IdentityView] = []
    missing: list[str] = []
    missing_ranks: list[int] = []
    opened: set[str] = set()
    for rank, (email, password) in enumerate(pairs, 1):
        try:
            kg = KeyGen(email, password, env=env)
            path = kg.universal_path()
            if not path.is_file():
                raise KeyGenError("no file")
            keys = kg.universal_keys(path)
            try:
                repos = tuple(kg.crypt_names())
            except (KeyGenError, ValueError, OSError):
                repos = ()
            day = _date(path)
        except (KeyGenError, ValueError, OSError):
            missing.append(email)
            missing_ranks.append(rank)
            continue
        opened.add(path.name)
        known.append(IdentityView(email, kg.uid, tuple(KeyView(k.repo, _target(k.repo), day) for k in keys), repos, rank))
    others = tuple(sorted(f.path.name for f in KeyGen.store_files(directory)
                          if f.kind == "ukey" and not f.path.name.endswith((INDEX_SUFFIX, GPG_SUFFIX))
                          and f.path.name not in opened))
    return IdentityList(tuple(known), others, tuple(missing), tuple(missing_ranks))
