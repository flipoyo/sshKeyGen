"""Place 8 of genkey local-memory-clean-up: the secret lines of the shell histories (S11).

No item, message or repr built here holds a history line unmasked: items carry counts and the
reasons only, and a hit shows its ``masked`` text; the raw entry is ``HistoryHit.text`` (repr off).
"""

from __future__ import annotations

import os
import re
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .report import CleanItem, LocalEnv, Seams, ent

__all__ = ["HistoryHit", "empty_all", "find", "mask", "outside_items", "remove"]

MASK_LIMIT = 80
MAX_BYTES = 64 * 1024 * 1024

_TOKENS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
)
_PASSWORD_OPT = re.compile(r"(--password(?![-\w])(?:=|\s+))(\S+)")
_PASSWORD_EQ = re.compile(r"((?i:\bpassword=))(\S+)")
_DB_LINE = re.compile(r"\b(?:mysql|sshpass)\b.*\s-p\S+")
_DB_OPT = re.compile(r"(?<=\s)(-p)(\S+)")
_CRYPT_UNLOCK = re.compile(r"(\bgit-crypt\s+unlock\s+)(\S+)")
_SSHPASS_P = re.compile(r"(\bsshpass\b[^|;&]*?\s-p\s+)(\S+)")
_ASSIGN = re.compile(
    r"(?i)(\b[A-Za-z_][A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)[A-Za-z0-9_]*=)(\"[^\"]*\"|'[^']*'|\S+)"
)
_PRIVATE = "PRIVATE KEY"


@dataclass(frozen=True)
class HistoryHit:
    """One history entry that carries a secret.

    ``line_no`` is the first physical line of the entry (from 1); ``masked`` is the entry with the
    secret replaced by ``****``, 80 characters at most; ``text`` is the raw entry, never printed.
    """

    path: Path
    line_no: int
    masked: str
    text: str = field(repr=False, compare=False)


def _secrets(text: str) -> list[str]:
    """The secret values found in an entry, empty when the entry is clean."""
    if _PRIVATE in text:
        return [text]
    text = text.replace("\n", " ")  # an entry on several physical lines is matched as one line
    found: list[str] = []
    for pat in (_PASSWORD_OPT, _PASSWORD_EQ, _CRYPT_UNLOCK, _SSHPASS_P, _ASSIGN):
        found += [m.group(2) for m in pat.finditer(text)]
    for m in _DB_LINE.finditer(text):
        found += [x.group(2) for x in _DB_OPT.finditer(m.group(0))]
    for pat in _TOKENS:
        found += [m.group(0) for m in pat.finditer(text)]
    return found


def _mask_group(pat: re.Pattern, group: int, text: str) -> str:
    """``text`` with the span of ``group`` of every match of ``pat`` replaced by ``****``."""
    def repl(m: re.Match) -> str:
        whole = m.group(0)
        start, end = m.start(group) - m.start(), m.end(group) - m.start()
        return whole[:start] + "****" + whole[end:]
    return pat.sub(repl, text)


def mask(text: str) -> str:
    """The entry with every secret part replaced by ``****`` (the whole entry for a private key)."""
    if not _secrets(text):
        return text
    if _PRIVATE in text:
        return "****"
    out = text.replace("\n", " ")
    for pat in (_PASSWORD_OPT, _PASSWORD_EQ, _CRYPT_UNLOCK, _SSHPASS_P, _ASSIGN):
        out = _mask_group(pat, 2, out)
    out = _DB_LINE.sub(lambda m: _mask_group(_DB_OPT, 2, m.group(0)), out)
    for pat in _TOKENS:
        out = _mask_group(pat, 0, out)
    return out


def _display(path: Path, home: Path) -> str:
    try:
        return "~/" + path.relative_to(home).as_posix()
    except ValueError:
        return path.as_posix()


def _kind(path: Path) -> str:
    name = path.name
    if "fish_history" in name or path.parent.name == "fish":
        return "fish"
    if "zsh" in name:
        return "zsh"
    return "plain"


def _continued(line: bytes) -> bool:
    body = line.rstrip(b"\r\n")
    return (len(body) - len(body.rstrip(b"\\"))) % 2 == 1


def _entries(raw: bytes, kind: str) -> list[tuple[int, list[bytes]]]:
    """Split a history file into entries: (first physical line from 1, its physical lines)."""
    lines = raw.splitlines(keepends=True)
    entries: list[tuple[int, list[bytes]]] = []
    i = 0
    while i < len(lines):
        start = i
        group = [lines[i]]
        i += 1
        if kind == "fish":
            while i < len(lines) and lines[i][:1] in (b" ", b"\t"):
                group.append(lines[i])
                i += 1
        else:
            if kind == "plain" and re.fullmatch(rb"#\d+\r?\n?", group[0]) and i < len(lines):
                group.append(lines[i])  # a bash timestamp belongs to the command after it
                i += 1
            while _continued(group[-1]) and i < len(lines):
                group.append(lines[i])
                i += 1
        entries.append((start + 1, group))
    return entries


def _entry_text(group: list[bytes]) -> str:
    return b"".join(group).decode("utf-8", errors="replace").rstrip("\r\n")


def _readable(path: Path) -> bytes | None:
    """The bytes of a regular file that is not a symbolic link and not huge, else None."""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
            return None
        return path.read_bytes()
    except OSError:
        return None


def _histfile(seams: Seams) -> Path | None:
    histfile = seams.environ.get("HISTFILE", "")
    if not histfile:
        return None
    p = Path(histfile.replace("~", str(seams.home), 1)) if histfile.startswith("~") else Path(histfile)
    return p if p.is_absolute() else seams.home / p


def _inside(path: Path, seams: Seams) -> bool:
    """True when the folder of ``path``, links resolved, is the real home or under it (D13)."""
    rhome = Path(os.path.realpath(seams.home))
    parent = Path(os.path.realpath(path.parent))
    return parent == rhome or rhome in parent.parents


def outside_items(seams: Seams) -> list[CleanItem]:
    """A ``HISTFILE`` outside the real home is never rewritten: one ``kept`` item says so."""
    p = _histfile(seams)
    if p is None or _inside(p, seams) or not os.path.lexists(p):
        return []
    return [CleanItem("history", str(p), "kept", "outside this home")]


def _files(env: LocalEnv, seams: Seams) -> list[Path]:
    paths = list(env.histories)
    histfile = _histfile(seams)
    if histfile is not None:
        paths.append(histfile)
    paths = [p for p in paths if _inside(p, seams)]
    seen: set[Path] = set()
    out: list[Path] = []
    for p in paths:
        key = p.parent.resolve() / p.name
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def find(env: LocalEnv, *, seams: Seams | None = None) -> list[HistoryHit]:
    """The history entries that carry a secret, read-only, masked; ``HISTFILE`` is searched too."""
    seams = seams or Seams.real()
    hits: list[HistoryHit] = []
    for path in _files(env, seams):
        raw = _readable(path)
        if raw is None:
            continue
        for line_no, group in _entries(raw, _kind(path)):
            text = _entry_text(group)
            if _secrets(text):
                masked = " ".join(mask(text).split("\n"))[:MASK_LIMIT]
                hits.append(HistoryHit(path, line_no, masked, text))
    return hits


def _replace(path: Path, data: bytes) -> None:
    """Rewrite ``path`` atomically with its mode kept."""
    mode = stat.S_IMODE(os.lstat(path).st_mode)
    fd, tmp = tempfile.mkstemp(prefix=".hist-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def remove(hits: list[HistoryHit], *, seams: Seams | None = None) -> list[CleanItem]:
    """Remove those entries, one rewrite per file; a hit whose entry changed since ``find`` is ``could-not``."""
    seams = seams or Seams.real()
    items: list[CleanItem] = []
    by_path: dict[Path, list[HistoryHit]] = {}
    for hit in hits:
        by_path.setdefault(hit.path, []).append(hit)
    for path, group in by_path.items():
        raw = _readable(path)
        entries = _entries(raw, _kind(path)) if raw is not None else []
        current = {no: (lines, _entry_text(lines)) for no, lines in entries}
        drop: set[int] = set()
        results: list[tuple[HistoryHit, bool, str]] = []
        for hit in group:
            found = current.get(hit.line_no)
            if not _inside(path, seams):
                results.append((hit, False, "outside this home"))
            elif raw is None:
                results.append((hit, False, "file unreadable or a symbolic link"))
            elif found is None or found[1] != hit.text:
                results.append((hit, False, "line changed since it was found"))
            else:
                drop.add(hit.line_no)
                results.append((hit, True, "1 line"))
        if drop and raw is not None and _inside(path, seams):
            kept = b"".join(b"".join(lines) for no, lines in entries if no not in drop)
            try:
                _replace(path, kept)
            except OSError:
                results = [(h, False, "could not rewrite the file") if ok else (h, ok, why) for h, ok, why in results]
        for hit, ok, why in results:
            target = f"{_display(path, seams.home)}:{hit.line_no}"
            items.append(CleanItem("history", target, "cleaned" if ok else "could-not", why))
    return items


def empty_all(env: LocalEnv, dry_run: bool, *, seams: Seams | None = None) -> list[CleanItem]:
    """``--full``: every file of ``env.histories`` emptied (size 0, mode kept); one item per file, counts only."""
    seams = seams or Seams.real()
    items: list[CleanItem] = []
    for path in env.histories:
        target = _display(path, seams.home)
        if not _inside(path, seams):
            items.append(CleanItem("history", target, "kept", "outside this home"))
            continue
        raw = _readable(path)
        if raw is None:
            items.append(CleanItem("history", target, "could-not", "not a regular file, a symbolic link or too large"))
            continue
        count = len(_entries(raw, _kind(path)))
        detail = ent(count)
        if dry_run:
            items.append(CleanItem("history", target, "would-clean", detail))
            continue
        try:
            _replace(path, b"")
        except OSError:
            items.append(CleanItem("history", target, "could-not", "could not rewrite the file"))
        else:
            items.append(CleanItem("history", target, "cleaned", "emptied"))
    return items
