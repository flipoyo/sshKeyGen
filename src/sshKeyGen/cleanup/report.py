"""The report of the local memory clean-up and the seams it runs through (AdditionalSpecs section 2.3, LC1 and LC2).

Nothing here holds a secret: the lines are counts, kinds and reasons. A key file's path
shows only when the caller asks for it (``--dry-run``).
"""

from __future__ import annotations

import os
import subprocess
import sys
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from ..gitcrypt import safe_env
from ..keygen import KeyGenError

Runner = Callable[..., "subprocess.CompletedProcess[bytes]"]
"""``run(argv: list[str], input: bytes | None = None)``: never raises for a missing program or a timeout."""

NEVER_PROMISED: tuple[str, ...] = (
    "the swap and hibernation files",
    "the memory of other running processes",
    "the blocks of a file already deleted (SSD, copy-on-write, journal): old data may survive",
    "a clipboard manager genkey does not know",
    "the shells still open: type history -c in each open terminal",
    "the wallet: never touched",
)
"""The six texts printed after the items of every report."""

_LABELS = {
    "clipboard-selection": "clipboard selection",
    "clipboard-history": "clipboard history",
    "trash": "trash",
    "key-file": "key file",
    "store-backup": "store backup",
    "repo": "unlocked repository",
    "agent": "ssh-agent",
    "history": "shell history",
    "wallet": "wallet",
}
_STATUS = {
    "cleaned": "cleaned",
    "not-found": "not found",
    "could-not": "could not clean",
    "kept": "kept",
    "would-clean": "would clean",
}


def safe_text(value: object) -> str:
    """Text from the filesystem made safe to print: one place for every path, name and detail (S11).

    ``os.fsdecode`` first, then every control character (newline, carriage return, ESC, DEL, the C1
    controls), format character and line or paragraph separator becomes ``?``; a lone surrogate (a name
    that is not UTF-8) shows as a ``\\udcXX`` escape; what the terminal's encoding cannot show is escaped.
    """
    text = os.fsdecode(value) if isinstance(value, (str, bytes, os.PathLike)) else str(value)
    text = "".join("?" if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") else c for c in text)
    text = text.encode("utf-8", "backslashreplace").decode("utf-8")
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        return text.encode(enc, "backslashreplace").decode(enc)
    except LookupError:
        return text


def ent(count: int) -> str:
    """``1 entry`` or ``N entries``."""
    return f"{count} entry" if count == 1 else f"{count} entries"


class CleanCancelled(KeyGenError):
    """The user did not confirm: nothing was cleaned."""

    def __init__(self, message: str = "nothing cleaned") -> None:
        super().__init__(message)


@dataclass(frozen=True)
class CleanItem:
    """One line of the report: a place, what was looked at, and what became of it."""

    place: str
    """``clipboard-selection``, ``clipboard-history``, ``trash``, ``key-file``, ``store-backup``, ``repo``, ``agent``, ``history`` or ``wallet``."""
    target: str
    """A selection, a manager name, a trash, a key file's absolute path, ``~/.bash_history:<line_no>`` or ``~/.ssh``."""
    status: str
    """``cleaned``, ``not-found``, ``could-not``, ``kept`` or ``would-clean``."""
    detail: str = ""
    """The reason, a hint or a count; never a key file's path, a key or a clipboard text."""
    key: bool = False
    """A hidden key: counted by ``hidden keys found``."""
    kind: str = ""
    """For key items: ``ssh private key``, ``git-crypt key``, ``sealed file``, ``store-named file``, ``named file``, ``backup archive`` (kept; erased only when named
    with ``--archive-in-wallet``) or ``other private key`` (named with ``--file``). A kept other private key has this kind and ``key`` false."""

    ident: tuple | None = field(default=None, compare=False, repr=False)
    """For a file to overwrite: ``(st_dev, st_ino, parent realpath)`` as the plan saw it (D7); never printed."""

    ekey: str = field(default="", compare=False, repr=False)
    """The key under which the plan's ``ident`` is looked up when ``target`` is generic; never printed."""

    def line(self, show_paths: bool = False) -> str:
        """The item as one line, every filesystem text through ``safe_text``."""
        return safe_text(self._line(show_paths))

    def _line(self, show_paths: bool) -> str:
        """The item as one line; a key item shows its kind in place of its path unless ``show_paths``.

        A file kept with a kind but not counted (another private key) shows no path unless ``show_paths``:
        its detail names the kind.
        """
        label = _LABELS.get(self.place, self.place)
        status = _STATUS.get(self.status, self.status)
        if not self.key and self.kind and not show_paths:
            return f"{label}: {status}: {self.detail}" if self.detail else f"{label}: {self.kind}: {status}"
        if self.key and not show_paths:
            text = f"{label}: {self.kind}: {status}"
            return f"{text}: {self.detail}" if self.detail else text
        text = f"{label}: {self.target}: {status}"
        if self.key and show_paths:
            inner = ", ".join(part for part in (self.kind, self.detail) if part)
            return f"{text} ({inner})" if inner else text
        return f"{text}: {self.detail}" if self.detail else text


@dataclass
class CleanReport:
    """What a run did, or a plan of what it would do."""

    items: list[CleanItem]
    never_promised: list[str] = field(default_factory=lambda: list(NEVER_PROMISED))
    hidden_keys: int = 0
    clipboard_entries: int = 0
    dry_run: bool = False
    unreadable: int = 0
    """Folders the walk could not read (counted by ``--explore``)."""

    @property
    def exit_code(self) -> int:
        """1 when any item could not be cleaned, else 0."""
        return 1 if any(item.status == "could-not" for item in self.items) else 0

    def lines(self, show_paths: bool = False) -> list[str]:
        """The items, then the not-promised block."""
        out = [item.line(show_paths) for item in self.items]
        out.append("not promised:")
        out.extend(f"  - {text}" for text in self.never_promised)
        return out

    def summary(self) -> list[str]:
        """The two last lines of the run: counts only."""
        verb = "would be cleaned" if self.dry_run else "cleaned"
        return [
            f"hidden keys found: {self.hidden_keys}",
            f"clipboard history {verb}: {self.clipboard_entries} entries",
        ]


@dataclass(frozen=True)
class LocalEnv:
    """What this machine has, as ``explore`` found it. Read-only data."""

    os_family: str
    """``debian`` or ``rhel``, from ``--os``; it words the install hints only."""
    session: str
    """``x11``, ``wayland``, ``tty`` or ``ssh``."""
    desktop: str
    """``XDG_CURRENT_DESKTOP``, else ``DESKTOP_SESSION``, else empty."""
    clipboard_tools: list[str]
    """Names found on PATH."""
    managers_running: list[str]
    """Lower-case manager names with a process of the user."""
    managers_on_disk: dict[str, Path]
    """Manager name to its history file or folder."""
    trashes: list[Path]
    histories: list[Path]
    """Existing, regular, not a symbolic link."""
    agent: bool
    """``SSH_AUTH_SOCK`` set and ``ssh-add -l`` answers 0 or 1."""
    agent_keys: int = 0
    """Count only."""
    hints: list[str] = field(default_factory=list)
    """What is missing, one line each."""

    def lines(
        self,
        key_files: int = 0,
        hidden_keys: int | None = None,
        clipboard_entries: int = 0,
    ) -> list[str]:
        """The ``--explore`` lines. The three counts come from the other places and default to 0."""
        join = lambda names: ", ".join(names) if names else "none"
        out = [
            f"os family: {self.os_family}",
            f"session: {self.session} (desktop: {self.desktop or 'none'})",
            f"clipboard tools: {join(self.clipboard_tools)}",
            f"clipboard managers running: {join(self.managers_running)}",
            f"clipboard managers on disk: {join(sorted(self.managers_on_disk))}",
            f"trashes: {len(self.trashes)}",
            f"shell histories: {len(self.histories)} file(s)",
            f"agent: {f'{self.agent_keys} key(s)' if self.agent else 'none'}",
            f"key files out of place: {key_files}",
            "kept in their proper place: ~/.ssh, <store directory>, .git/git-crypt/ of unlocked repositories, wallet data",
        ]
        out.extend(f"missing: {hint}" for hint in self.hints or ["none"])
        found = key_files if hidden_keys is None else hidden_keys
        out.append(f"hidden keys found: {found}")
        out.append(f"clipboard history would be cleaned: {clipboard_entries} entries")
        out.append("nothing changed")
        return [safe_text(line) for line in out]


@dataclass(frozen=True)
class Seams:
    """Everything the clean-up reads from the machine, so a test needs no real clipboard, trash, home or agent."""

    run: Runner
    home: Path
    proc_root: Path
    environ: Mapping[str, str]
    tmp: Path
    uid: int

    @staticmethod
    def real() -> Seams:
        """The real machine."""
        return Seams(
            run=_real_run,
            home=Path.home(),
            proc_root=Path("/proc"),
            environ=os.environ,
            tmp=Path("/tmp"),
            uid=os.getuid(),
        )


def _real_run(argv: list[str], input: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    """``subprocess.run`` without a shell, in bytes, 10 s at most; a missing program answers 127, a timeout 124."""
    try:
        env = safe_env() if argv and argv[0] == "git" else None
        return subprocess.run(argv, input=input, capture_output=True, timeout=10, shell=False, check=False, env=env)
    except FileNotFoundError:
        return subprocess.CompletedProcess(argv, 127, b"", b"")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(argv, 124, b"", b"")
    except OSError:
        return subprocess.CompletedProcess(argv, 126, b"", b"")


@dataclass(frozen=True)
class CleanOptions:
    """What the user asked for."""

    dry_run: bool = False
    full: bool = False
    files: tuple[Path, ...] = ()
    repos: tuple[Path, ...] = ()
    history: bool = True
    """False for callers such as crypt-run, which skip place 8."""
    archives: tuple[Path, ...] = ()
    check_archive: Callable[[Path], str] | None = None
