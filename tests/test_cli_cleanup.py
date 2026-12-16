"""genkey local-memory-clean-up: the command, the confirmation, the order and the report (ticket LocalMemoryCleanUp, L5).

The place modules (clipboard, files, history, explore) are replaced here by fakes, so these tests prove
the order, the plan, the confirmation, the exit codes and the printing alone. Nothing touches the real
clipboard, trash, home, history or agent: a temporary home, a fake runner and a fake environment.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

import sshKeyGen
from sshKeyGen import cleanup, cli
from sshKeyGen.cleanup import CleanCancelled, CleanItem, LocalEnv
from sshKeyGen.gitcrypt import GitCrypt, LockReport

Seams = cleanup.Seams
KEY_PATH = "/home/u/safe/x.key"
SECRET_WORD = "hunter2hunter2hunter2"


def env(agent_keys: int = 0, histories: tuple[Path, ...] = ()) -> LocalEnv:
    return LocalEnv("debian", "x11", "GNOME", ["xsel"], [], {}, [], list(histories), agent_keys > 0, agent_keys, [])


class Fake:
    """A fake machine: a tmp home, a runner that records, and the place functions."""

    def __init__(self, home: Path, monkeypatch):
        self.home, self.calls, self.order, self.dry_flags = home, [], [], []
        self.agent_rc = 0
        self.env = env(2)
        self.hits: list = []
        self.removed: list = []
        self.key_status = "would-clean"
        self.could_not = False
        self.seams = Seams(self.run, home, home / "proc", {}, home / "tmp", 1000)
        monkeypatch.setattr(cli, "_seams", lambda: self.seams)
        self.password_asked = 0

        def accept(args):  # the master-password check, accepted; tested for real further down
            self.password_asked += 1

        monkeypatch.setattr(cli, "_check_requester", accept)
        monkeypatch.setattr(cleanup, "explore", lambda os_family="debian", *, seams=None: self.env)
        monkeypatch.setattr(cleanup.clipboard, "clean", self.clip)
        monkeypatch.setattr(cleanup.files, "trash", self.trash)
        monkeypatch.setattr(cleanup.files, "out_of_place", self.out)
        monkeypatch.setattr(cleanup.files, "store_backups", self.bak)
        monkeypatch.setattr(cleanup.history, "find", lambda env, *, seams=None: self.hits)
        monkeypatch.setattr(cleanup.history, "remove", self.remove)
        monkeypatch.setattr(cleanup.history, "empty_all", self.empty)

    def run(self, argv, input=None):
        self.calls.append(list(argv))
        return subprocess.CompletedProcess(argv, self.agent_rc, b"", b"")

    def _status(self, dry, done="cleaned"):
        return "would-clean" if dry else done

    def clip(self, env, dry_run, full, *, seams=None):
        self.order.append("clipboard"), self.dry_flags.append(dry_run)
        return [CleanItem("clipboard-selection", "CLIPBOARD", self._status(dry_run))], 3

    def trash(self, env, dry_run, full, *, seams=None):
        self.order.append("trash")
        return [CleanItem("trash", "~/.local/share/Trash", self._status(dry_run), key=True, kind="ssh private key")]

    def out(self, env, extra, dry_run, *, seams=None, **_kw):
        self.order.append("out_of_place")
        status = "could-not" if (self.could_not and not dry_run) else self._status(dry_run)
        return [CleanItem("key-file", KEY_PATH, status, "ssh private key, 411 bytes", key=True, kind="ssh private key"),
                CleanItem("key-file", "/home/u/repo/a.ukey", "kept", "tracked by git")]

    def bak(self, dry_run, *, seams=None, **_kw):
        self.order.append("store_backups")
        return [CleanItem("store-backup", "~/.cgs/.ukey", "not-found")]

    def remove(self, hits, *, seams=None):
        self.order.append("history")
        self.removed = list(hits)
        return [CleanItem("history", f"~/.bash_history:{h.line_no}", "cleaned", "1 line") for h in hits]

    def empty(self, env, dry_run, *, seams=None):
        self.order.append("history-full")
        return [CleanItem("history", "~/.bash_history", self._status(dry_run), "emptied")]


class Hit:
    path = Path("/home/u/.bash_history")
    line_no = 7
    masked = "mysql -u root -p****"
    text = f"mysql -u root -p{SECRET_WORD}"


@pytest.fixture
def fake(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / "tmp").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    return Fake(home, monkeypatch)


def tty(monkeypatch, answers=()):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    given = iter(answers)
    asked: list[str] = []

    def fake_input(prompt=""):
        asked.append(prompt)
        return next(given)

    monkeypatch.setattr("builtins.input", fake_input)
    return asked


def snapshot(root: Path) -> dict:
    return {str(p.relative_to(root)): (p.read_bytes() if p.is_file() else None, p.stat().st_mode)
            for p in sorted(root.rglob("*"))}


def last_two(out: str) -> list[str]:
    return out.rstrip("\n").split("\n")[-2:]


def test_the_package_exports():
    for name in ("CleanItem", "CleanReport", "CleanOptions", "CleanCancelled", "LocalEnv", "explore", "clean_up"):
        assert name in sshKeyGen.__all__ and getattr(sshKeyGen, name) is getattr(cleanup, name)
    assert issubclass(CleanCancelled, sshKeyGen.KeyGenError)
    assert all(getattr(cleanup, name).__doc__ for name in ("CleanCancelled", "CleanOptions", "clean_up", "plan"))


def test_run_with_yes_follows_the_order_and_ends_with_two_lines(fake, capsys):
    fake.hits = [Hit()]
    assert cli.main(["local-memory-clean-up", "--yes"]) == 0
    out = capsys.readouterr().out
    # plan pass (dry) then real pass, each in the frozen order
    assert fake.order[:4] == ["clipboard", "trash", "out_of_place", "store_backups"]
    assert fake.order[4:] == ["clipboard", "trash", "out_of_place", "store_backups", "history"]
    assert fake.dry_flags == [True, False]
    assert ["ssh-add", "-D"] in fake.calls
    assert last_two(out) == ["hidden keys found: 2", "clipboard history cleaned: 3 entries"]
    assert "not promised:" in out
    assert "nothing changed" not in out


def test_the_agent_is_emptied_only_when_it_holds_keys(fake, capsys):
    fake.env = env(0)
    assert cli.main(["local-memory-clean-up", "--yes"]) == 0
    assert ["ssh-add", "-D"] not in fake.calls
    assert "ssh-agent: SSH_AUTH_SOCK: not found" in capsys.readouterr().out


def test_ssh_add_failure_is_could_not_and_exit_1(fake, capsys):
    fake.agent_rc = 1
    assert cli.main(["local-memory-clean-up", "--yes"]) == 1
    assert "ssh-agent: SSH_AUTH_SOCK: could not clean" in capsys.readouterr().out


def test_a_could_not_item_gives_exit_1_and_the_two_lines_still_end_the_run(fake, capsys):
    fake.could_not = True
    assert cli.main(["local-memory-clean-up", "--yes"]) == 1
    out = capsys.readouterr().out
    assert last_two(out)[0].startswith("hidden keys found: ")
    assert last_two(out)[1].startswith("clipboard history cleaned: ")


def test_the_real_run_prints_no_key_path_and_no_secret(fake, capsys):
    fake.hits = [Hit()]
    cli.main(["local-memory-clean-up", "--yes"])
    captured = capsys.readouterr()
    assert KEY_PATH not in captured.out + captured.err
    assert SECRET_WORD not in captured.out + captured.err
    assert "key file: ssh private key: cleaned" in captured.out


def test_dry_run_shows_paths_changes_nothing_and_ends_as_would_be(fake, capsys):
    fake.hits = [Hit()]
    before = snapshot(fake.home)
    assert cli.main(["local-memory-clean-up", "--dry-run", "--yes"]) == 0
    out = capsys.readouterr().out
    assert KEY_PATH in out and SECRET_WORD not in out
    assert fake.dry_flags == [True] and ["ssh-add", "-D"] not in fake.calls and fake.removed == []
    assert last_two(out) == ["hidden keys found: 2", "clipboard history would be cleaned: 3 entries"]
    assert snapshot(fake.home) == before


def test_explore_changes_nothing_and_prints_the_frozen_tail(fake, capsys):
    before = snapshot(fake.home)
    assert cli.main(["local-memory-clean-up", "--explore", "--yes"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "os family: debian"
    assert out[-3:] == ["hidden keys found: 2", "clipboard history would be cleaned: 3 entries", "nothing changed"]
    assert "key files out of place: 2" in out and not any(KEY_PATH in line for line in out)
    assert out.index("key files out of place: 2") < out.index(next(x for x in out if x.startswith("kept in")))
    assert fake.dry_flags == [True] and ["ssh-add", "-D"] not in fake.calls
    assert snapshot(fake.home) == before


def test_explore_with_dry_run_is_a_usage_error(fake, capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(["local-memory-clean-up", "--explore", "--dry-run"])
    assert stop.value.code == 2


def test_no_terminal_and_no_yes_refuses_and_changes_nothing(fake, capsys, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert cli.main(["local-memory-clean-up"]) == 1
    captured = capsys.readouterr()
    assert captured.err.strip() == "no terminal: nothing cleaned. Run in a terminal, or give --yes, --email and --password-fd N"
    assert False not in fake.dry_flags and ["ssh-add", "-D"] not in fake.calls


def test_confirmation_text_and_a_yes_answer(fake, capsys, monkeypatch):
    asked = tty(monkeypatch, ["y"])
    assert cli.main(["local-memory-clean-up"]) == 0
    out = capsys.readouterr().out
    assert "2 key file(s) out of place (1 of them in the trash)" in out
    assert "--full:" not in out
    # would-clean items: the selection, the trash key file, the key file, the agent
    assert asked == ["Clean these 4 items? [y/N] "]
    assert False in fake.dry_flags


@pytest.mark.parametrize("answer", ["", "n", "N", "no", "maybe"])
def test_any_other_answer_cancels(fake, capsys, monkeypatch, answer):
    tty(monkeypatch, [answer])
    assert cli.main(["local-memory-clean-up"]) == 1
    captured = capsys.readouterr()
    assert captured.err.strip() == "nothing cleaned"
    assert False not in fake.dry_flags and ["ssh-add", "-D"] not in fake.calls
    assert "hidden keys found" not in captured.out


def test_end_of_input_cancels(fake, capsys, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    def eof(prompt=""):
        raise EOFError

    monkeypatch.setattr("builtins.input", eof)
    assert cli.main(["local-memory-clean-up"]) == 1
    assert capsys.readouterr().err.strip() == "nothing cleaned"


def test_full_names_the_history_files_and_empties_them(fake, capsys, monkeypatch):
    asked = tty(monkeypatch, ["yes"])
    assert cli.main(["local-memory-clean-up", "--full"]) == 0
    out = capsys.readouterr().out
    assert "--full: 1 shell history file(s), the whole clipboard history and the whole trash will be emptied" in out
    assert "history-full" in fake.order and "history" not in fake.order
    assert asked and asked[0].endswith("items? [y/N] ")


def test_plan_lists_masked_history_lines_and_no_key_path(fake, capsys):
    fake.hits = [Hit()]
    cli.main(["local-memory-clean-up", "--yes"])
    out = capsys.readouterr().out
    first_block = out.split("not promised:")[0]
    assert "-p****" in first_block and KEY_PATH not in first_block


def test_repo_runs_lock_all_and_reports_counts_without_a_path(fake, capsys, tmp_path, monkeypatch):
    (fake.home / "r1").mkdir()
    (fake.home / "r2").mkdir()
    tmp_path = fake.home
    locked: list[Path] = []

    def lock_all(directory):
        locked.append(directory)
        return LockReport([directory / "a"], [], [])

    monkeypatch.setattr(GitCrypt, "lock_all", staticmethod(lock_all))
    assert cli.main(["local-memory-clean-up", "--yes", "--repo", str(tmp_path / "r1"), "--repo", str(tmp_path / "r2")]) == 0
    assert locked == [tmp_path / "r1", tmp_path / "r2"]  # real pass only: the plan never locks
    out = capsys.readouterr().out
    assert "unlocked repository: --repo 1: cleaned: locked 1, skipped 0" in out
    assert str(tmp_path) not in out


def test_a_skipped_repo_is_could_not(fake, capsys, tmp_path, monkeypatch):
    monkeypatch.setattr(GitCrypt, "lock_all", staticmethod(lambda d: LockReport([], [(d, "dirty")], [])))
    assert cli.main(["local-memory-clean-up", "--yes", "--repo", str(fake.home)]) == 1
    assert "unlocked repository: --repo 1: could not clean: locked 0, skipped 1" in capsys.readouterr().out


def test_file_options_reach_the_files_place(fake, monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(cleanup.files, "out_of_place", lambda env, extra, dry_run, *, seams=None, **_kw:
                        seen.append(list(extra)) or [])
    cli.main(["local-memory-clean-up", "--yes", "--file", str(tmp_path / "a"), "--file", str(tmp_path / "b")])
    assert seen == [[tmp_path / "a", tmp_path / "b"]] * 2


def test_the_os_option_reaches_explore(fake, monkeypatch):
    seen = []
    monkeypatch.setattr(cleanup, "explore", lambda os_family="debian", *, seams=None: seen.append(os_family) or fake.env)
    cli.main(["local-memory-clean-up", "--yes", "--os", "rhel"])
    cli.main(["local-memory-clean-up", "--yes"])
    assert seen == ["rhel", "debian"]
    with pytest.raises(SystemExit):
        cli.main(["local-memory-clean-up", "--os", "arch"])


def test_explore_and_dry_run_ask_no_password_a_real_clean_asks_it_once(fake, monkeypatch):
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: pytest.fail("a password was asked"))
    assert cli.main(["local-memory-clean-up", "--explore"]) == 0
    assert cli.main(["local-memory-clean-up", "--dry-run"]) == 0
    assert fake.password_asked == 0
    assert cli.main(["local-memory-clean-up", "--yes"]) == 0
    assert fake.password_asked == 1


def test_a_refused_requester_cleans_nothing(fake, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_check_requester", lambda args: "no UniversalKey on this machine opens with this e-mail: nothing cleaned")
    assert cli.main(["local-memory-clean-up", "--yes"]) == 1
    assert fake.order == []
    assert capsys.readouterr().err.strip() == "no UniversalKey on this machine opens with this e-mail: nothing cleaned"


def test_the_check_comes_before_the_plan(fake, monkeypatch):
    seen = []
    monkeypatch.setattr(cli, "_check_requester", lambda args: seen.append((args.password_fd, args.email_opt, list(fake.order))))
    assert cli.main(["local-memory-clean-up", "--yes", "--email", "me@x.org", "--password-fd", "7"]) == 0
    assert seen == [(7, "me@x.org", [])]  # asked before any place ran


MASTER = "correct horse battery staple 42"
OTHER_MASTER = "another long master password 7"


def make_store(email="me@x.org", master=MASTER):
    import warnings

    from sshKeyGen import KeyGen

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        kg = KeyGen(email, master)
        kg.universal_add(KeyGen.ssh_key("github", "laptop"))
    return kg


def ns(email="me@x.org", fd=None):
    import argparse

    return argparse.Namespace(email_opt=email, password_fd=fd)


def feed(text):
    import os

    r, w = os.pipe()
    os.write(w, (text + "\n").encode())
    os.close(w)
    return r


def test_the_check_accepts_the_master_password_of_the_store_here(monkeypatch, capsys):
    make_store()
    r = feed(MASTER)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert cli._check_requester(ns(fd=r)) is None
    out = capsys.readouterr()
    assert MASTER not in out.out + out.err


def test_the_check_refuses_a_wrong_master_password(monkeypatch):
    make_store()
    r = feed(OTHER_MASTER)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    message = cli._check_requester(ns(fd=r))
    assert "opens with this e-mail and master password" in message and "nothing cleaned" in message
    assert OTHER_MASTER not in message


def test_the_check_refuses_a_machine_with_no_store_and_a_missing_email(monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    r = feed(MASTER)
    assert "no UniversalKey on this machine" in cli._check_requester(ns(fd=r))
    assert "--email is required" in cli._check_requester(ns(email=None))


def test_the_check_needs_a_terminal_or_a_fd(monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert "--password-fd" in cli._check_requester(ns())


def test_the_check_asks_with_getpass_on_a_terminal(monkeypatch):
    make_store()
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": MASTER)
    assert cli._check_requester(ns()) is None
