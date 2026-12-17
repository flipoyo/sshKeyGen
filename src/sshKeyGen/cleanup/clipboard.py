"""Places 1 and 2 of the local memory clean-up: clipboard selections and managers' histories.

Nothing here prints, returns or puts in an argument any clipboard text (S11, S6): an entry
read from a manager is tested in memory and passed back to the manager on stdin or by index.
Items carry only counts and manager names.
"""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

from .report import CleanItem, LocalEnv, Seams, ent

__all__ = ["MANAGERS", "clean", "is_secret_like"]

MANAGERS: tuple[str, ...] = (
    "gpaste", "copyq", "clipit", "parcellite", "diodon", "klipper",
    "xfce4-clipman", "cliphist", "greenclip",
)
"""The managers genkey knows, lower-case, in report order."""

_TOKENS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
)
_SELECTIVE_NO = "could not clean selectively: use --full"
_MAX_KLIPPER = 1000


def is_secret_like(text: str) -> bool:
    """True when a clipboard entry looks like a secret (frozen patterns, AdditionalSpecs 2.3)."""
    if text.startswith("-----BEGIN ") and "PRIVATE KEY" in text:
        return True
    if any(p.search(text) for p in _TOKENS):
        return True
    stripped = text.strip()
    return len(stripped) >= 16 and not any(c.isspace() for c in stripped)


def _txt(data: bytes | None) -> str:
    return (data or b"").decode("utf-8", "replace")


def _hint(env: LocalEnv) -> str:
    pkg = "wl-clipboard" if env.session == "wayland" else "xsel"
    verb = "dnf" if env.os_family == "rhel" else "apt"
    return f"{verb} install {pkg}"


# ---------------------------------------------------------------- place 1

def _selections(env: LocalEnv, dry_run: bool, run) -> tuple[list[CleanItem], int]:
    place = "clipboard-selection"
    if env.session in ("tty", "ssh"):
        return [CleanItem(place, "CLIPBOARD", "not-found", "no clipboard in this session")], 0
    tools = env.clipboard_tools
    if env.session == "wayland":
        names = {"CLIPBOARD": ["wl-copy", "--clear"], "PRIMARY": ["wl-copy", "--primary", "--clear"]}
        have = "wl-copy" in tools
    else:
        names = {"CLIPBOARD": "clipboard", "PRIMARY": "primary", "SECONDARY": "secondary"}
        have = "xsel" in tools or "xclip" in tools
    if not have:
        hint = _hint(env)
        return [CleanItem(place, n, "could-not", hint) for n in names], 0
    items, count = [], 0
    for name, how in names.items():
        if dry_run:
            items.append(CleanItem(place, name, "would-clean"))
            count += 1
            continue
        if env.session == "wayland":
            argv, data = list(how), None
        elif "xsel" in tools:
            argv, data = ["xsel", f"--{how}", "--clear"], None
        else:
            argv, data = ["xclip", "-selection", how, "-i"], b""
        r = run(argv, input=data)
        if r.returncode == 0:
            items.append(CleanItem(place, name, "cleaned"))
            count += 1
        else:
            items.append(CleanItem(place, name, "could-not", f"{argv[0]} answered {r.returncode}"))
    return items, count


# ---------------------------------------------------------------- place 2

def _lines(data: bytes | None) -> list[bytes]:
    return [x for x in (data or b"").split(b"\n") if x.strip()]


def _item(name: str, status: str, detail: str = "") -> CleanItem:
    return CleanItem("clipboard-history", name, status, detail)


def _sel_result(name: str, found: int, removed: int, failed: int, dry_run: bool):
    """Item and count for a selective pass."""
    if failed:
        return _item(name, "could-not", f"running, {failed} of {ent(found)} not removed"), removed
    if found == 0:
        return _item(name, "not-found", "running, no secret-like entry"), 0
    if dry_run:
        return _item(name, "would-clean", f"running, {ent(found)}"), found
    return _item(name, "cleaned", f"running, {ent(removed)}"), removed


def _gpaste(env, dry_run, full, run):
    r = run(["gpaste-client", "history", "--oneline"])
    if r.returncode != 0:
        return _item("gpaste", "could-not", "client did not answer"), 0
    idx = []
    for ln in _lines(r.stdout):
        m = re.match(rb"\s*(\d+):", ln)
        if m:
            idx.append(int(m.group(1)))
    if full:
        if dry_run:
            return _item("gpaste", "would-clean", f"running, {ent(len(idx))}"), len(idx)
        r = run(["gpaste-client", "empty"])
        if r.returncode != 0:
            return _item("gpaste", "could-not", "client did not answer"), 0
        return _item("gpaste", "cleaned", f"running, {ent(len(idx))}"), len(idx)
    hits = [i for i in idx if is_secret_like(_txt(run(["gpaste-client", "get", str(i)]).stdout))]
    removed = failed = 0
    if not dry_run:
        for i in sorted(hits, reverse=True):  # highest first: indices shift
            if run(["gpaste-client", "delete", str(i)]).returncode == 0:
                removed += 1
            else:
                failed += 1
    return _sel_result("gpaste", len(hits), removed, failed, dry_run)


def _copyq(env, dry_run, full, run):
    r = run(["copyq", "count"])
    try:
        n = int(_txt(r.stdout).strip())
    except ValueError:
        return _item("copyq", "could-not", "client did not answer"), 0
    if full:
        if dry_run:
            return _item("copyq", "would-clean", f"running, {ent(n)}"), n
        r = run(["copyq", "eval", "for (var i = count() - 1; i >= 0; --i) remove(i)"])
        if r.returncode != 0:
            return _item("copyq", "could-not", "client did not answer"), 0
        return _item("copyq", "cleaned", f"running, {ent(n)}"), n
    hits = [i for i in range(n) if is_secret_like(_txt(run(["copyq", "read", str(i)]).stdout))]
    removed = failed = 0
    if not dry_run:
        for i in sorted(hits, reverse=True):
            if run(["copyq", "remove", str(i)]).returncode == 0:
                removed += 1
            else:
                failed += 1
    return _sel_result("copyq", len(hits), removed, failed, dry_run)


def _cliphist(env, dry_run, full, run):
    r = run(["cliphist", "list"])
    if r.returncode != 0:
        return _item("cliphist", "could-not", "client did not answer"), 0
    rows = _lines(r.stdout)
    if full:
        if dry_run:
            return _item("cliphist", "would-clean", f"running, {ent(len(rows))}"), len(rows)
        if run(["cliphist", "wipe"]).returncode != 0:
            return _item("cliphist", "could-not", "client did not answer"), 0
        return _item("cliphist", "cleaned", f"running, {ent(len(rows))}"), len(rows)
    hits = [row for row in rows if is_secret_like(_txt(run(["cliphist", "decode"], input=row).stdout))]
    removed = failed = 0
    if not dry_run:
        for row in hits:  # the row goes on stdin, never in an argument
            if run(["cliphist", "delete"], input=row).returncode == 0:
                removed += 1
            else:
                failed += 1
    return _sel_result("cliphist", len(hits), removed, failed, dry_run)


def _greenclip(env, dry_run, full, run):
    if not full:
        return _item("greenclip", "could-not", _SELECTIVE_NO), 0
    n = len(_lines(run(["greenclip", "print"]).stdout))
    if dry_run:
        return _item("greenclip", "would-clean", f"running, {ent(n)}"), n
    if run(["greenclip", "clear"]).returncode != 0:
        return _item("greenclip", "could-not", "client did not answer"), 0
    return _item("greenclip", "cleaned", f"running, {ent(n)}"), n


_KLIPPER = ["org.kde.klipper", "/klipper", "org.kde.klipper.klipper."]


def _klipper(env, dry_run, full, run):
    if not full:
        return _item("klipper", "could-not", _SELECTIVE_NO), 0
    n = 0
    if "qdbus" in env.clipboard_tools:
        while n < _MAX_KLIPPER:
            r = run(["qdbus", _KLIPPER[0], _KLIPPER[1], _KLIPPER[2] + "getClipboardHistoryItem", str(n)])
            if r.returncode != 0 or not _txt(r.stdout).strip():
                break
            n += 1
    if dry_run:
        return _item("klipper", "would-clean", f"running, {ent(n)}"), n
    if "qdbus" in env.clipboard_tools:
        argv = ["qdbus", _KLIPPER[0], _KLIPPER[1], _KLIPPER[2] + "clearClipboardHistory"]
    else:
        argv = ["dbus-send", "--session", f"--dest={_KLIPPER[0]}", "--type=method_call",
                _KLIPPER[1], _KLIPPER[2] + "clearClipboardHistory"]
    if run(argv).returncode != 0:
        return _item("klipper", "could-not", "client did not answer"), 0
    return _item("klipper", "cleaned", f"running, {ent(n)}"), n


# manager -> (handler, the client program that must be on PATH, or alternatives)
_CLIENTS = {
    "gpaste": (_gpaste, ("gpaste-client",)),
    "copyq": (_copyq, ("copyq",)),
    "cliphist": (_cliphist, ("cliphist",)),
    "greenclip": (_greenclip, ("greenclip",)),
    "klipper": (_klipper, ("qdbus", "dbus-send")),
}


def _running(name, env, dry_run, full, run):
    if not full and name in ("greenclip", "klipper"):  # no client call removes one entry
        return _item(name, "could-not", _SELECTIVE_NO), 0
    entry = _CLIENTS.get(name)
    if entry is None:  # clipit, parcellite, diodon, xfce4-clipman: no client that removes
        return _item(name, "could-not", "could not clean: no client to empty it, quit it and use --full again" if full else _SELECTIVE_NO), 0
    handler, programs = entry
    if not any(p in env.clipboard_tools for p in programs):
        return _item(name, "could-not", f"running, no client found ({programs[0]})"), 0
    return handler(env, dry_run, full, run)


def _disk_count(path: Path) -> int:
    """Entries a history file or folder seems to hold (a count only)."""
    try:
        if path.is_dir():
            return sum(1 for p in path.rglob("*") if p.is_file() and not p.is_symlink())
        data = path.read_bytes()
    except OSError:
        return 0
    xml = data.count(b"<item")
    return xml if xml else len([x for x in data.split(b"\n") if x.strip()])


def _in_home(path: Path, home: Path) -> bool:
    """True when the real path of ``path`` (every link of its folders resolved) is under the real home."""
    real, rhome = Path(os.path.realpath(path)), Path(os.path.realpath(home))
    return real == rhome or rhome in real.parents


def _on_disk(name, path: Path, dry_run, full, home: Path):
    """A manager's history on disk; one found through ``XDG_DATA_HOME`` or ``XDG_CACHE_HOME`` outside the real
    home is ``kept`` (``outside this home``), never removed, even with ``full`` (owner, D3)."""
    if path.is_symlink():
        return _item(name, "could-not", "history path is a symbolic link, not touched"), 0
    if not path.exists():
        return _item(name, "not-found"), 0
    if not _in_home(path, home):
        return _item(name, "kept", "outside this home"), 0
    n = _disk_count(path)
    if not full:
        return _item(name, "could-not", f"on disk only, {ent(n)}: use --full"), 0
    if dry_run:
        return _item(name, "would-clean", f"on disk only, {ent(n)}"), n
    try:
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()
    except OSError as exc:
        return _item(name, "could-not", f"on disk only, not removed ({type(exc).__name__})"), 0
    return _item(name, "cleaned", f"on disk only, {ent(n)}"), n


def clean(env: LocalEnv, dry_run: bool, full: bool, *, seams: Seams | None = None) -> tuple[list[CleanItem], int]:
    """Clean places 1 (selections) and 2 (managers' histories).

    Returns the items in plan order and the entries counted: selections emptied plus
    entries removed from managers (or that would be, under ``dry_run``). Changes nothing
    when ``dry_run``. Never returns or prints clipboard text.
    """
    s = seams or Seams.real()
    items, total = _selections(env, dry_run, s.run)
    seen = False
    for name in MANAGERS:
        running = name in env.managers_running
        path = env.managers_on_disk.get(name)
        if running:
            item, n = _running(name, env, dry_run, full, s.run)
        elif path is not None:
            item, n = _on_disk(name, Path(path), dry_run, full, s.home)
        else:
            continue
        seen = True
        items.append(item)
        total += n
    if not seen:
        items.append(_item("any manager", "not-found"))
    return items, total
