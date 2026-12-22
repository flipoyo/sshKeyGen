"""genkey's own part of ``~/.ssh/config``, between two marks (AdditionalSpecs section 2.5, H2).

Everything outside the marks belongs to the person and is never changed, not even a byte of line ending.
This module imports ``keygen``; ``keygen`` never imports it.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from .keygen import KeyGenError, _write_private, inside_git_worktree

__all__ = ["MARK_BEGIN", "MARK_END", "outside_part", "read_part", "write_part"]

MARK_BEGIN = "# >>> genkey >>>"
MARK_END = "# <<< genkey <<<"

_HOST_LINE = re.compile(r"^[ \t]*Host(?:[ \t]*=[ \t]*|[ \t]+)(\S.*?)[ \t]*$", re.IGNORECASE)


def _read(path: Path) -> list[str]:
    """The file as lines that keep their own line ending; ``[]`` when it is absent."""
    try:
        text = Path(path).read_bytes().decode("utf-8", errors="surrogateescape")
    except FileNotFoundError:
        return []
    return re.findall(r"[^\n]*\n|[^\n]+", text)


def _span(lines: list[str]) -> tuple[int, int] | None:
    """(index of the begin mark, index of the end mark), None when there is no part; refuses an unclosed one."""
    begin = next((i for i, ln in enumerate(lines) if ln.strip() == MARK_BEGIN), None)
    if begin is None:
        return None
    end = next((i for i in range(begin + 1, len(lines)) if lines[i].strip() == MARK_END), None)
    if end is None:
        raise KeyGenError("~/.ssh/config has an unclosed genkey part: nothing changed")
    return begin, end


def _tokens(line: str) -> list[str] | None:
    match = _HOST_LINE.match(line.rstrip("\r\n"))
    return match.group(1).split() if match else None


def read_part(path: Path) -> dict[str, str]:
    """alias -> block text (the ``Host`` line and what follows it) inside the marks; ``{}`` when absent."""
    lines = _read(path)
    span = _span(lines)
    if span is None:
        return {}
    blocks: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in lines[span[0] + 1:span[1]]:
        tokens = _tokens(line)
        if tokens:
            current = blocks.setdefault(tokens[0], [])
            current.clear()
        if current is not None:
            current.append(line.rstrip("\r\n") + "\n")
    result = {}
    for alias, body in blocks.items():
        while body and not body[-1].strip():
            body.pop()
        result[alias] = "".join(body)
    return result


def outside_part(path: Path, alias: str) -> bool:
    """True when a ``Host`` line outside the marks names ``alias`` exactly (case-insensitive)."""
    lines = _read(path)
    try:
        span = _span(lines)
    except KeyGenError:
        span = None
    wanted = alias.lower()
    for i, line in enumerate(lines):
        if span and span[0] <= i <= span[1]:
            continue
        tokens = _tokens(line)
        if tokens and wanted in (token.lower() for token in tokens):
            return True
    return False


def write_part(path: Path, blocks: dict[str, str]) -> Path | None:
    """Replace the whole marked part by ``blocks`` (sorted by alias); append the part when it is absent.

    Returns the config path, or ``None`` and writes nothing when the file sits in a git work tree. Never changes
    a byte outside the marks. Before it changes an existing file it backs it up to ``config.bak`` (0600); it writes
    0600 atomically and creates the folder 0700. A config that is a symbolic link is written through the link.
    Writing what is already there changes nothing, not even the backup.
    """
    path = Path(path).expanduser()
    target = path.resolve()
    part = [MARK_BEGIN + "\n"]
    for alias in sorted(blocks):
        text = blocks[alias]
        if any(line.strip() in (MARK_BEGIN, MARK_END) for line in text.split("\n")):
            raise KeyGenError("a block must not hold a genkey mark: nothing changed")
        part.append(text if text.endswith("\n") else text + "\n")
        part.append("\n")
    if blocks:
        part.pop()
    part.append(MARK_END + "\n")
    lines = _read(target)
    span = _span(lines)  # refuses an unclosed part before anything else
    if inside_git_worktree(target.parent):
        return None
    if span is None:
        head = list(lines)
        if head:
            if not head[-1].endswith("\n"):
                head[-1] += "\n"
            if head[-1].strip():
                head.append("\n")
        new = head + part
    else:
        new = lines[:span[0]] + part + lines[span[1] + 1:]
    data = "".join(new).encode("utf-8", errors="surrogateescape")
    if target.exists():
        old = target.read_bytes()
        if old == data:
            return path
        _write_private(target.with_name(target.name + ".bak"), old, replace=True)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _write_private(target, data, replace=True)
    os.chmod(target, 0o600)
    return path
