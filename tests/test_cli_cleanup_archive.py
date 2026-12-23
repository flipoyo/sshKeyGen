"""genkey local-memory-clean-up --archive-in-wallet FILE (ticket FinalCleanup, L2).

Through ``cli.main`` in a temporary HOME with a fake machine: the environment, the clipboard and the history are
fakes, the runner fails on any ``bw`` (the wallet is never called by the clean-up). The master password goes in
by ``--password-fd``. Tests that need the clean-up's own archive handling (lane L3) are skipped in a tree where
``CleanOptions`` has no ``archives`` field.
"""

from __future__ import annotations

import dataclasses
import os
import subprocess
import warnings
from pathlib import Path

import pytest

from sshKeyGen import KeyGen, archive, cleanup, cli
from sshKeyGen.cleanup import LocalEnv

MASTER = "correct horse battery staple 42"
OTHER = "another long master password 7"
EMAIL = "me@x.org"
HAS_L3 = "archives" in {f.name for f in dataclasses.fields(cleanup.CleanOptions)}
needs_l3 = pytest.mark.skipif(not HAS_L3, reason="L3 not merged: CleanOptions.archives / check_archive missing in cleanup/report.py")


def kg_of(email=EMAIL, master=MASTER) -> KeyGen:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        kg = KeyGen(email, master)
    return kg


def with_fd(argv, *secrets):
    reads = []
    for secret in secrets:
        r, w = os.pipe()
        os.write(w, (secret + "\n").encode())
        os.close(w)
        reads.append(r)
    return reads


def run(capsys, args, secret=None):
    reads = with_fd(args, secret) if secret is not None else []
    extra = ["--password-fd", str(reads[0])] if reads else []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            code = cli.main([*args, *extra])
    finally:
        for r in reads:
            os.close(r)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


class Machine:
    def __init__(self, home: Path, monkeypatch):
        self.home, self.calls = home, []
        self.seams = cleanup.Seams(self.runner, home, home / "proc", {"ATCGS_UKEYS": os.environ["ATCGS_UKEYS"]},
                                   home / "tmp", os.getuid())
        env = LocalEnv("debian", "x11", "GNOME", ["xsel"], [], {}, [], [], False, 0, [])
        monkeypatch.setattr(cli, "_seams", lambda: self.seams)
        monkeypatch.setattr(cleanup, "explore", lambda os_family="debian", *, seams=None: env)
        monkeypatch.setattr(cleanup.clipboard, "clean", lambda env, dry_run, full, *, seams=None: ([], 0))
        monkeypatch.setattr(cleanup.history, "find", lambda env, *, seams=None: [])

    def runner(self, argv, input=None):
        assert "bw" not in Path(argv[0]).name, argv  # the wallet is never called
        self.calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, b"", b"")


@pytest.fixture
def machine(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / "tmp").mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    return Machine(home, monkeypatch)


def make_archive(capsys, target: Path, email=EMAIL, master=MASTER) -> Path:
    kg = kg_of(email, master)
    kg.universal_add(KeyGen.ssh_key("github", "laptop"))
    target.parent.mkdir(parents=True, exist_ok=True)
    code, _, err = run(capsys, ["bck-up", "create", "--email", email, "--out", str(target)], master)
    assert (code, err) == (0, "")
    return target


def name_for(email=EMAIL, master=MASTER) -> str:
    return archive.archive_name(kg_of(email, master).uid, "2026-12-01T10:00:00Z")


def clean(capsys, *extra, master=MASTER):
    return run(capsys, ["local-memory-clean-up", "--yes", "--email", EMAIL, *extra], master)


@needs_l3
def test_without_the_flag_an_archive_is_kept(machine, capsys):
    target = make_archive(capsys, machine.home / "Downloads" / name_for())
    before = target.read_bytes()
    _code, out, err = clean(capsys)
    assert target.read_bytes() == before
    assert str(target) not in out + err and MASTER not in out + err


@needs_l3
def test_with_the_flag_and_the_right_password_it_is_overwritten_removed_and_counted(machine, capsys):
    target = make_archive(capsys, machine.home / "Downloads" / name_for())
    code, out, err = clean(capsys, "--archive-in-wallet", str(target))
    assert code == 0, err
    assert not target.exists()
    assert out.rstrip("\n").split("\n")[-2].startswith("hidden keys found: ")
    assert str(target) not in out + err and MASTER not in out + err and EMAIL not in out + err


@needs_l3
def test_a_wrong_master_password_removes_nothing(machine, capsys):
    target = make_archive(capsys, machine.home / "Downloads" / name_for())
    before = target.read_bytes()
    code, _out, _err = clean(capsys, "--archive-in-wallet", str(target), master=OTHER)
    assert code == 1 and target.read_bytes() == before


@needs_l3
def test_another_persons_archive_is_kept(machine, capsys, tmp_path):
    other = make_archive(capsys, machine.home / "Downloads" / name_for("you@y.org", OTHER), "you@y.org", OTHER)
    before = other.read_bytes()
    _code, out, err = clean(capsys, "--archive-in-wallet", str(other))
    assert other.read_bytes() == before and "you@y.org" not in out + err


@needs_l3
def test_a_file_that_is_not_an_archive_is_kept(machine, capsys):
    target = machine.home / "Downloads" / name_for()
    target.parent.mkdir(parents=True)
    target.write_bytes(b"not an archive at all")
    clean(capsys, "--archive-in-wallet", str(target))
    assert target.read_bytes() == b"not an archive at all"


@needs_l3
def test_a_symbolic_link_is_kept(machine, capsys):
    real = make_archive(capsys, machine.home / "elsewhere" / name_for())
    link = machine.home / "Downloads" / name_for()
    link.parent.mkdir(parents=True)
    link.symlink_to(real)
    clean(capsys, "--archive-in-wallet", str(link))
    assert link.is_symlink() and real.exists()


@needs_l3
def test_a_git_tracked_file_is_kept(machine, capsys):
    repo = machine.home / "repo1"
    target = make_archive(capsys, repo / name_for())
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
    for argv in (["init", "-q"], ["add", target.name]):
        subprocess.run(["git", "-C", str(repo), *argv], check=True, env=env)
    clean(capsys, "--archive-in-wallet", str(target))
    assert target.exists()


@needs_l3
def test_a_path_in_the_store_is_kept(machine, capsys):
    store = Path(os.environ["ATCGS_UKEYS"])
    made = make_archive(capsys, machine.home / "Downloads" / name_for())
    store.mkdir(parents=True, exist_ok=True)
    target = store / made.name
    target.write_bytes(made.read_bytes())
    made.unlink()
    clean(capsys, "--archive-in-wallet", str(target))
    assert target.exists()


def test_explore_with_the_flag_is_a_usage_error(machine, capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(["local-memory-clean-up", "--explore", "--archive-in-wallet", "x.bck.ukey"])
    assert stop.value.code == 2
    assert "--archive-in-wallet goes with a real clean or --dry-run, not --explore" in capsys.readouterr().err


@needs_l3
def test_dry_run_asks_no_password_and_removes_nothing(machine, capsys, monkeypatch):
    target = make_archive(capsys, machine.home / "Downloads" / name_for())
    monkeypatch.setattr(cli, "_check_requester", lambda args: pytest.fail("no password under --dry-run"))
    code, out, _err = run(capsys, ["local-memory-clean-up", "--dry-run", "--archive-in-wallet", str(target)])
    assert code == 0 and target.exists()
    assert out.rstrip("\n").split("\n")[-2].startswith("hidden keys found: ")
    assert out.rstrip("\n").split("\n")[-1].startswith("clipboard history would be cleaned")


def test_the_option_names_are_unchanged(capsys):
    with pytest.raises(SystemExit):
        cli.main(["local-memory-clean-up", "--help"])
    text = capsys.readouterr().out
    for option in ("--explore", "--dry-run", "--full", "--file", "--repo", "--os", "--yes", "--email", "--password-fd",
                   "--archive-in-wallet"):
        assert option in text


def test_check_requester_keeps_the_opened_keygen(monkeypatch, tmp_path):
    import argparse

    kg_of().universal_add(KeyGen.ssh_key("github", "laptop"))
    r, w = os.pipe()
    os.write(w, (MASTER + "\n").encode())
    os.close(w)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    args = argparse.Namespace(email_opt=EMAIL, password_fd=r)
    assert cli._check_requester(args) is None
    os.close(r)
    assert isinstance(args.requester_kg, KeyGen)
    check = cli._archive_checker(args)
    good = tmp_path / "a.bck.ukey"
    kg = args.requester_kg
    good.write_bytes(archive.pack_store(kg, pseudo="p")[0])
    assert check(good) == ""
    assert check(tmp_path / "missing") == "cannot be read"
    bad = tmp_path / "bad"
    bad.write_bytes(b"junk")
    assert check(bad) != ""


def test_the_confirmation_names_archives_only_when_there_are_some():
    kind = getattr(cleanup.files, "ARCHIVE_KIND", "backup archive")
    key = cleanup.CleanItem("key-file", "<key>", "would-clean", key=True, kind="ssh private key")
    arc = cleanup.CleanItem("key-file", "<archive>", "would-clean", key=True, kind=kind)
    skipped = cleanup.CleanItem("key-file", "<archive>", "kept", key=True, kind=kind)
    one = cli._confirm_texts(cleanup.CleanReport([key]), False)
    assert one == ["1 key file(s) out of place (0 of them in the trash)"]
    both = cli._confirm_texts(cleanup.CleanReport([key, arc, skipped]), True)
    assert both[0] == "1 key file(s) out of place (0 of them in the trash)"
    assert both[1] == "1 backup archive(s) you say are in your wallet"
    assert both[2].startswith("--full:")
