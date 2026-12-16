"""``explore``: what this machine has for the local memory clean-up (AdditionalSpecs section 2.2 and 2.3).

Read-only. It reads the environment, the PATH, ``proc_root`` and the home folder, and runs
only ``ssh-add -l``. It asks no secret and installs nothing: a missing tool is a printed hint.
"""

from __future__ import annotations

import os
import re
import shutil
from collections.abc import Mapping
from pathlib import Path

from .report import LocalEnv, Seams

MANAGERS: tuple[str, ...] = (
    "gpaste", "copyq", "clipit", "parcellite", "diodon", "klipper", "xfce4-clipman", "cliphist", "greenclip",
)
"""The clipboard managers genkey knows, by lower-case name."""

# Process names (``/proc/<pid>/comm``, 15 characters at most) of each manager.
_COMMS: dict[str, tuple[str, ...]] = {
    "gpaste": ("gpaste-daemon", "gpaste-client", "org.gnome.GPaste"),
    "copyq": ("copyq",),
    "clipit": ("clipit",),
    "parcellite": ("parcellite",),
    "diodon": ("diodon",),
    "klipper": ("klipper",),
    "xfce4-clipman": ("xfce4-clipman",),
    "cliphist": ("cliphist",),
    "greenclip": ("greenclip",),
}
# The client a running manager is driven with, as found on the PATH.
_CLIENTS: dict[str, tuple[str, ...]] = {
    "gpaste": ("gpaste-client",),
    "copyq": ("copyq",),
    "cliphist": ("cliphist",),
    "greenclip": ("greenclip",),
    "klipper": ("qdbus", "dbus-send"),
}
_TOOLS = (
    "xsel", "xclip", "wl-copy", "gpaste-client", "copyq", "cliphist", "greenclip",
    "qdbus", "dbus-send", "xfce4-clipman-history",
)
# History files and folders of each manager, relative to a base: ("data"|"config"|"cache", parts).
_DISK: dict[str, tuple[tuple[str, str], ...]] = {
    "gpaste": (("data", "gpaste/history.xml"), ("data", "gpaste")),
    "copyq": (("data", "copyq"),),
    "clipit": (("data", "clipit/history"), ("data", "clipit")),
    "parcellite": (("data", "parcellite/history"), ("data", "parcellite")),
    "diodon": (("data", "diodon"),),
    "klipper": (("data", "klipper/history2.lst"), ("data", "klipper")),
    "xfce4-clipman": (("data", "xfce4/clipman/textsrc"), ("cache", "xfce4/clipman/textsrc")),
    "cliphist": (("cache", "cliphist/db"), ("cache", "cliphist")),
    "greenclip": (("cache", "greenclip.history"), ("cache", "greenclip")),
}


def _hint_install(os_family: str, package: str) -> str:
    return f"{'dnf' if os_family == 'rhel' else 'apt'} install {package}"


def _session(env: Mapping[str, str]) -> str:
    kind = env.get("XDG_SESSION_TYPE", "")
    if env.get("WAYLAND_DISPLAY") or kind == "wayland":
        return "wayland"
    if env.get("DISPLAY") or kind == "x11":
        return "x11"
    return "ssh" if env.get("SSH_CONNECTION") else "tty"


def _base(seams: Seams, kind: str) -> Path:
    env = seams.environ
    var, default = {
        "data": ("XDG_DATA_HOME", ".local/share"),
        "config": ("XDG_CONFIG_HOME", ".config"),
        "cache": ("XDG_CACHE_HOME", ".cache"),
    }[kind]
    value = env.get(var, "")
    return Path(value) if value and Path(value).is_absolute() else seams.home / default


def _running(seams: Seams) -> list[str]:
    found: set[str] = set()
    try:
        entries = list(seams.proc_root.iterdir())
    except OSError:
        return []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            if entry.stat().st_uid != seams.uid:
                continue
            comm = (entry / "comm").read_text(errors="replace").strip()
        except OSError:
            continue
        for name, comms in _COMMS.items():
            if comm in comms:
                found.add(name)
    return [name for name in MANAGERS if name in found]


def _on_disk(seams: Seams) -> dict[str, Path]:
    found: dict[str, Path] = {}
    for name in MANAGERS:
        for kind, rel in _DISK[name]:
            path = _base(seams, kind) / rel
            if path.is_symlink():
                continue
            if path.exists():
                found[name] = path
                break
    return found


def _unescape_mount(text: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), text)


def _trashes(seams: Seams) -> list[Path]:
    candidates = [_base(seams, "data") / "Trash"]
    try:
        mounts = (seams.proc_root / "self" / "mounts").read_text(errors="replace").splitlines()
    except OSError:
        mounts = []
    for row in mounts:
        parts = row.split()
        if len(parts) < 2:
            continue
        point = Path(_unescape_mount(parts[1]))
        candidates.append(point / f".Trash-{seams.uid}")
        candidates.append(point / ".Trash" / str(seams.uid))
    out: list[Path] = []
    for path in candidates:
        try:
            if path.is_dir() and not path.is_symlink() and path not in out:
                out.append(path)
        except OSError:
            continue
    return out


def _in_home(path: Path, seams: Seams) -> bool:
    rhome = Path(os.path.realpath(seams.home))
    parent = Path(os.path.realpath(path.parent))
    return parent == rhome or rhome in parent.parents


def _histories(seams: Seams) -> list[Path]:
    candidates: list[Path] = []
    histfile = seams.environ.get("HISTFILE", "")
    if histfile:
        path = Path(histfile.replace("~", str(seams.home), 1) if histfile.startswith("~") else histfile)
        if path.is_absolute() and _in_home(path, seams):  # a HISTFILE outside the real home is never listed (D13)
            candidates.append(path)
    candidates += [
        seams.home / ".bash_history",
        seams.home / ".zsh_history",
        _base(seams, "data") / "fish" / "fish_history",
        seams.home / ".python_history",
    ]
    out: list[Path] = []
    for path in candidates:
        try:
            if path.is_file() and not path.is_symlink() and path not in out:
                out.append(path)
        except OSError:
            continue
    return out


def _agent(seams: Seams) -> tuple[bool, int]:
    if not seams.environ.get("SSH_AUTH_SOCK"):
        return False, 0
    result = seams.run(["ssh-add", "-l"])
    if result.returncode not in (0, 1):
        return False, 0
    if result.returncode == 1:
        return True, 0
    return True, len([ln for ln in (result.stdout or b"").splitlines() if ln.strip()])


def explore(os_family: str = "debian", *, seams: Seams | None = None) -> LocalEnv:
    """What this machine has: session, tools, running managers, trashes, histories, agent, and the hints for what is missing.

    Read-only: it runs only ``ssh-add -l`` (through ``seams.run``), never a clipboard tool.
    ``os_family`` (``debian`` or ``rhel``) is given, never guessed; it words the install hints.
    """
    seams = seams or Seams.real()
    session = _session(seams.environ)
    desktop = seams.environ.get("XDG_CURRENT_DESKTOP") or seams.environ.get("DESKTOP_SESSION") or ""
    path = seams.environ.get("PATH", "")
    tools = [name for name in _TOOLS if shutil.which(name, path=path)]
    running = _running(seams)
    on_disk = _on_disk(seams)
    agent, keys = _agent(seams)

    hints: list[str] = []
    who = f"{', '.join(running)} running" if running else "no manager running"
    if session == "x11" and not ({"xsel", "xclip"} & set(tools)):
        hints.append(f"clipboard: X11, {who}, no xsel or xclip: could not clean ({_hint_install(os_family, 'xsel')})")
    elif session == "wayland" and "wl-copy" not in tools:
        hints.append(
            f"clipboard: Wayland, {who}, no wl-copy: could not clean ({_hint_install(os_family, 'wl-clipboard')})"
        )
    for name in running:
        clients = _CLIENTS.get(name)
        if clients and not set(clients) & set(tools):
            hints.append(f"clipboard: {name} running, no {' or '.join(clients)} on PATH: could not clean selectively")
    return LocalEnv(
        os_family=os_family,
        session=session,
        desktop=desktop,
        clipboard_tools=tools,
        managers_running=running,
        managers_on_disk=on_disk,
        trashes=_trashes(seams),
        histories=_histories(seams),
        agent=agent,
        agent_keys=keys,
        hints=hints,
    )
