"""explore and the report of the local memory clean-up: a temporary home, a fake /proc, a fake runner."""

from __future__ import annotations

import dataclasses
import os
import subprocess
from pathlib import Path

import pytest

from sshKeyGen.cleanup.explore import explore
from sshKeyGen.cleanup.report import (
    NEVER_PROMISED,
    CleanCancelled,
    CleanItem,
    CleanOptions,
    CleanReport,
    LocalEnv,
    Seams,
)


def fake_run(calls: list, code: int = 0, out: bytes = b""):
    def run(argv, input=None):
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, code, out, b"")

    return run


def make(tmp_path: Path, environ=None, run=None, uid: int | None = None) -> Seams:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    proc = tmp_path / "proc"
    (proc / "self").mkdir(parents=True, exist_ok=True)
    (proc / "self" / "mounts").write_text("")
    return Seams(
        run=run or fake_run([], 127),
        home=home,
        proc_root=proc,
        environ=environ if environ is not None else {"PATH": str(tmp_path / "bin")},
        tmp=tmp_path / "tmp",
        uid=os.getuid() if uid is None else uid,
    )


def add_tool(tmp_path: Path, name: str) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    tool = bin_dir / name
    tool.write_text("#!/bin/sh\nexit 99\n")
    tool.chmod(0o755)


def add_proc(seams: Seams, pid: str, comm: str) -> None:
    d = seams.proc_root / pid
    d.mkdir()
    (d / "comm").write_text(comm + "\n")


def snapshot(root: Path) -> list:
    return sorted((str(p), p.stat().st_mtime_ns) for p in root.rglob("*"))


def test_session_rules(tmp_path):
    cases = [
        ({"WAYLAND_DISPLAY": "w", "DISPLAY": ":0"}, "wayland"),
        ({"XDG_SESSION_TYPE": "wayland"}, "wayland"),
        ({"DISPLAY": ":0"}, "x11"),
        ({"XDG_SESSION_TYPE": "x11"}, "x11"),
        ({"SSH_CONNECTION": "a b c d"}, "ssh"),
        ({}, "tty"),
    ]
    for env, expected in cases:
        assert explore(seams=make(tmp_path, env)).session == expected


def test_desktop_fallback(tmp_path):
    assert explore(seams=make(tmp_path, {"XDG_CURRENT_DESKTOP": "GNOME", "DESKTOP_SESSION": "x"})).desktop == "GNOME"
    assert explore(seams=make(tmp_path, {"DESKTOP_SESSION": "xfce"})).desktop == "xfce"
    assert explore(seams=make(tmp_path, {})).desktop == ""


def test_tools_on_path(tmp_path):
    add_tool(tmp_path, "xsel")
    add_tool(tmp_path, "copyq")
    env = explore(seams=make(tmp_path))
    assert env.clipboard_tools == ["xsel", "copyq"]
    assert env.hints == []


def test_hint_x11_debian_and_rhel(tmp_path):
    seams = make(tmp_path, {"DISPLAY": ":0", "PATH": ""})
    assert explore(seams=seams).hints == [
        "clipboard: X11, no manager running, no xsel or xclip: could not clean (apt install xsel)"
    ]
    assert explore("rhel", seams=seams).hints[0].endswith("(dnf install xsel)")


def test_hint_wayland(tmp_path):
    seams = make(tmp_path, {"WAYLAND_DISPLAY": "w", "PATH": ""})
    assert explore(seams=seams).hints[0].endswith("(apt install wl-clipboard)")
    assert explore("rhel", seams=seams).hints[0].endswith("(dnf install wl-clipboard)")


def test_no_hint_without_display(tmp_path):
    assert explore(seams=make(tmp_path, {"SSH_CONNECTION": "x", "PATH": ""})).hints == []


def test_managers_running_own_processes_only(tmp_path):
    seams = make(tmp_path)
    add_proc(seams, "10", "copyq")
    add_proc(seams, "11", "gpaste-daemon")
    add_proc(seams, "12", "bash")
    other = make(tmp_path, uid=os.getuid() + 1)
    assert explore(seams=seams).managers_running == ["gpaste", "copyq"]
    assert explore(seams=other).managers_running == []


def test_running_manager_without_client_hint(tmp_path):
    seams = make(tmp_path)
    add_proc(seams, "10", "cliphist")
    assert "cliphist running, no cliphist on PATH" in explore(seams=seams).hints[0]


def test_managers_on_disk(tmp_path):
    seams = make(tmp_path)
    h = seams.home
    (h / ".local/share/copyq").mkdir(parents=True)
    (h / ".cache/cliphist").mkdir(parents=True)
    (h / ".cache/cliphist/db").write_text("x")
    (h / ".local/share/gpaste").mkdir(parents=True)
    (h / ".local/share/gpaste/history.xml").write_text("<x/>")
    env = explore(seams=seams)
    assert env.managers_on_disk == {
        "gpaste": h / ".local/share/gpaste/history.xml",
        "copyq": h / ".local/share/copyq",
        "cliphist": h / ".cache/cliphist/db",
    }


def test_xdg_data_home(tmp_path):
    data = tmp_path / "data"
    (data / "Trash").mkdir(parents=True)
    (data / "copyq").mkdir()
    env = explore(seams=make(tmp_path, {"XDG_DATA_HOME": str(data), "PATH": ""}))
    assert env.trashes == [data / "Trash"]
    assert env.managers_on_disk == {"copyq": data / "copyq"}


def test_trashes_mounts(tmp_path):
    seams = make(tmp_path)
    uid = seams.uid
    mnt = tmp_path / "mnt one"
    (mnt / f".Trash-{uid}").mkdir(parents=True)
    (mnt / ".Trash" / str(uid)).mkdir(parents=True)
    bad = tmp_path / "bad"
    bad.mkdir()
    real = tmp_path / "elsewhere"
    real.mkdir()
    (bad / f".Trash-{uid}").symlink_to(real)
    escaped = str(mnt).replace(" ", "\\040")
    (seams.proc_root / "self" / "mounts").write_text(
        f"dev {escaped} ext4 rw 0 0\ndev {bad} ext4 rw 0 0\ndev {tmp_path / 'gone'} ext4 rw 0 0\n"
    )
    assert explore(seams=seams).trashes == [mnt / f".Trash-{uid}", mnt / ".Trash" / str(uid)]


def test_histories(tmp_path):
    seams = make(tmp_path, {"PATH": "", "HISTFILE": str(tmp_path / "home" / "custom_hist")})
    h = seams.home
    (h / "custom_hist").write_text("a")
    (h / ".bash_history").write_text("b")
    (h / ".python_history").symlink_to(h / ".bash_history")
    (h / ".zsh_history").mkdir()
    (h / ".local/share/fish").mkdir(parents=True)
    (h / ".local/share/fish/fish_history").write_text("- cmd: x")
    assert explore(seams=seams).histories == [h / "custom_hist", h / ".bash_history", h / ".local/share/fish/fish_history"]


def test_agent(tmp_path):
    calls: list = []
    one = explore(seams=make(tmp_path, {"SSH_AUTH_SOCK": "/s", "PATH": ""}, fake_run(calls, 0, b"256 SHA256:a x\n256 SHA256:b y\n")))
    assert (one.agent, one.agent_keys) == (True, 2)
    assert calls == [["ssh-add", "-l"]]
    empty = explore(seams=make(tmp_path, {"SSH_AUTH_SOCK": "/s"}, fake_run([], 1, b"The agent has no identities.\n")))
    assert (empty.agent, empty.agent_keys) == (True, 0)
    down = explore(seams=make(tmp_path, {"SSH_AUTH_SOCK": "/s"}, fake_run([], 2)))
    assert down.agent is False


def test_agent_not_asked_without_socket(tmp_path):
    calls: list = []
    env = explore(seams=make(tmp_path, {"PATH": ""}, fake_run(calls)))
    assert env.agent is False and calls == []


def test_explore_changes_nothing_and_runs_only_ssh_add(tmp_path):
    calls: list = []
    seams = make(tmp_path, {"SSH_AUTH_SOCK": "/s", "DISPLAY": ":0"}, fake_run(calls))
    (seams.home / ".bash_history").write_text("x")
    before = snapshot(tmp_path)
    explore(seams=seams)
    assert snapshot(tmp_path) == before
    assert calls == [["ssh-add", "-l"]]


def test_local_env_lines(tmp_path):
    env = LocalEnv("debian", "x11", "", ["xsel"], [], {}, [], [], False, hints=["h1"])
    assert env.lines(key_files=2, clipboard_entries=3) == [
        "os family: debian",
        "session: x11 (desktop: none)",
        "clipboard tools: xsel",
        "clipboard managers running: none",
        "clipboard managers on disk: none",
        "trashes: 0",
        "shell histories: 0 file(s)",
        "agent: none",
        "key files out of place: 2",
        "kept in their proper place: ~/.ssh, <store directory>, .git/git-crypt/ of unlocked repositories, wallet data",
        "missing: h1",
        "hidden keys found: 2",
        "clipboard history would be cleaned: 3 entries",
        "nothing changed",
    ]
    assert "missing: none" in LocalEnv("rhel", "tty", "", [], [], {}, [], [], True, 1).lines()
    assert "agent: 1 key(s)" in LocalEnv("rhel", "tty", "", [], [], {}, [], [], True, 1).lines()


def test_report_lines_and_summary():
    items = [
        CleanItem("clipboard-selection", "CLIPBOARD", "cleaned"),
        CleanItem("key-file", "/home/u/safe/x.key", "would-clean", "411 bytes", key=True, kind="ssh private key"),
        CleanItem("history", "~/.bash_history:3", "would-clean", "mysql -p****"),
        CleanItem("agent", "ssh-agent", "not-found"),
        CleanItem("clipboard-history", "any manager", "could-not", "x"),
    ]
    rep = CleanReport(items, list(NEVER_PROMISED), 1, 4, dry_run=True)
    assert rep.lines(show_paths=True)[:3] == [
        "clipboard selection: CLIPBOARD: cleaned",
        "key file: /home/u/safe/x.key: would clean (ssh private key, 411 bytes)",
        "shell history: ~/.bash_history:3: would clean: mysql -p****",
    ]
    plain = rep.lines()
    assert plain[1] == "key file: ssh private key: would clean: 411 bytes"
    assert "/home/u" not in "\n".join(plain)
    assert plain[-7] == "not promised:"
    assert plain[-6:] == [f"  - {t}" for t in NEVER_PROMISED]
    assert rep.summary() == ["hidden keys found: 1", "clipboard history would be cleaned: 4 entries"]
    assert CleanReport([], [], 0, 2).summary()[1] == "clipboard history cleaned: 2 entries"
    assert rep.exit_code == 1
    assert CleanReport(items[:4], [], 0, 0).exit_code == 0


def test_cancelled_and_options():
    assert str(CleanCancelled()) == "nothing cleaned"
    from sshKeyGen.keygen import KeyGenError

    assert issubclass(CleanCancelled, KeyGenError)
    o = CleanOptions()
    assert (o.dry_run, o.full, o.files, o.repos, o.history) == (False, False, (), (), True)
    with pytest.raises(dataclasses.FrozenInstanceError):
        o.full = True  # type: ignore[misc]


def test_real_seams_and_run(tmp_path):
    s = Seams.real()
    assert s.proc_root == Path("/proc") and s.tmp == Path("/tmp") and s.uid == os.getuid()
    assert s.run(["definitely-not-a-program-xyz"]).returncode == 127
    assert s.run(["true"]).returncode == 0
