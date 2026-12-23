"""FinalCleanup L3: a backup archive (``.bck.ukey``) is kept by the walk and erased only when named, opened first.

A temporary home, a fake runner and a fake archive check: never a real path, wallet or password.
"""
from __future__ import annotations

import os
import subprocess

import pytest

from sshKeyGen import cleanup
from sshKeyGen.cleanup.files import (
    ARCHIVE_KEPT_DETAIL,
    ARCHIVE_KIND,
    ARCHIVE_PLAN_DETAIL,
    ARCHIVE_UNOPENED_DETAIL,
    key_kind,
)
from sshKeyGen.cleanup.report import LocalEnv, Seams

NAME = "20261201T101010Z-uid1.bck.ukey"
BODY = b"ARCHIVEBYTES" * 20
REASON = "SECRETREASON wrong password"


class Runner:
    def __init__(self, tracked: bool = False):
        self.tracked = tracked

    def __call__(self, argv, input=None):
        return subprocess.CompletedProcess(argv, 0 if self.tracked else 1, b"", b"")


@pytest.fixture
def box(tmp_path):
    home = tmp_path / "fakehome"
    home.mkdir()
    tmp = tmp_path / "faketmp"
    tmp.mkdir()
    s = Seams(Runner(), home, tmp_path / "proc", {}, tmp, os.getuid())
    env = LocalEnv("debian", "tty", "", [], [], {}, [home / ".local/share/Trash"], [], False)
    return home, s, env


def put(path, data=BODY):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def run(env, s, home, *, archives=(), check=None, files_=(), dry=False, full=False):
    options = cleanup.CleanOptions(dry_run=dry, full=full, files=tuple(files_), archives=tuple(archives),
                                   check_archive=check, history=False)
    return cleanup.clean_up(env, options, seams=s)


def only(report, kind=ARCHIVE_KIND):
    return [i for i in report.items if i.kind == kind]


def test_kind_is_tested_before_the_ukey_name_rule(tmp_path):
    assert key_kind(put(tmp_path / NAME)) == ARCHIVE_KIND
    assert key_kind(put(tmp_path / "a.ukey")) == "store-named file"


@pytest.mark.parametrize("full", [False, True])
def test_walk_keeps_an_archive_uncounted(box, full):
    home, s, env = box
    a = put(home / "docs" / NAME)
    report = run(env, s, home, full=full)
    (item,) = only(report)
    assert (item.status, item.key, item.detail) == ("kept", False, ARCHIVE_KEPT_DETAIL)
    assert report.hidden_keys == 0
    assert a.read_bytes() == BODY


def test_named_and_opened_is_erased_once_and_counted(box):
    home, s, env = box
    a = put(home / "docs" / NAME)
    calls = []
    report = run(env, s, home, archives=[a], check=lambda p: calls.append(p) or "")
    (item,) = only(report)
    assert (item.status, item.key) == ("cleaned", True)
    assert report.hidden_keys == 1
    assert not a.exists()
    assert len(calls) == 2  # the plan and the real pass


def test_named_but_not_opened_is_kept_and_the_reason_never_printed(box):
    home, s, env = box
    a = put(home / NAME)
    report = run(env, s, home, archives=[a], check=lambda p: REASON)
    (item,) = only(report)
    assert (item.status, item.key, item.detail) == ("kept", False, ARCHIVE_UNOPENED_DETAIL)
    assert report.hidden_keys == 0 and a.read_bytes() == BODY
    text = "\n".join(report.lines(True) + report.summary())
    assert "SECRETREASON" not in text


def test_named_under_dry_run_is_would_clean_with_the_plan_detail(box):
    home, s, env = box
    a = put(home / NAME)
    report = run(env, s, home, archives=[a], check=None, dry=True)
    (item,) = only(report)
    assert (item.status, item.key, item.detail) == ("would-clean", True, ARCHIVE_PLAN_DETAIL)
    assert a.read_bytes() == BODY


def test_a_wrong_name_is_refused(box):
    home, s, env = box
    a = put(home / "notes.txt")
    report = run(env, s, home, archives=[a], check=lambda p: "")
    (item,) = [i for i in report.items if i.status == "could-not"]
    assert "must end .bck.ukey" in item.detail
    assert a.exists()


def test_a_symbolic_link_is_refused(box):
    home, s, env = box
    real = put(home / "real" / NAME)
    link = home / "docs" / NAME
    link.parent.mkdir()
    link.symlink_to(real)
    report = run(env, s, home, archives=[link], check=lambda p: "")
    assert any(i.status == "could-not" for i in report.items)
    assert real.read_bytes() == BODY and link.is_symlink()


def test_a_tracked_file_is_kept(box):
    home, s, env = box
    a = put(home / "repo1" / NAME)
    (home / "repo1" / ".git").mkdir()
    tracked = Seams(Runner(True), s.home, s.proc_root, s.environ, s.tmp, s.uid)
    report = run(env, tracked, home, archives=[a], check=lambda p: "")
    assert [i.status for i in only(report)] == ["kept"]
    assert report.hidden_keys == 0 and a.read_bytes() == BODY


def test_a_path_in_the_store_or_outside_is_refused(box, tmp_path):
    home, s, env = box
    store = put(home / ".cgs" / ".ukey" / NAME)
    outside = put(tmp_path / "elsewhere" / NAME)
    report = run(env, s, home, archives=[store, outside], check=lambda p: "")
    assert [i.status for i in report.items if i.kind != "" or i.status == "could-not"].count("could-not") == 2
    assert store.exists() and outside.exists() and report.hidden_keys == 0


def test_file_option_never_erases_an_archive(box):
    home, s, env = box
    a = put(home / NAME)
    report = run(env, s, home, files_=[a])
    assert a.exists() and report.hidden_keys == 0


def test_a_named_archive_replaces_the_walk_line(box):
    home, s, env = box
    a = put(home / NAME)
    report = run(env, s, home, archives=[a], check=lambda p: "")
    assert len(only(report)) == 1 and not a.exists()


def test_the_confirmation_count_is_the_would_clean_archives(box):
    """What the command counts as <A>: the would-clean items of kind ARCHIVE_KIND."""
    home, s, env = box
    put(home / "walk" / NAME)
    a = put(home / "named" / ("2" + NAME))
    none = cleanup.plan(env, cleanup.CleanOptions(history=False), seams=s)
    assert sum(1 for i in none.items if i.kind == ARCHIVE_KIND and i.status == "would-clean") == 0
    named = cleanup.plan(env, cleanup.CleanOptions(history=False, archives=(a,), check_archive=lambda p: ""), seams=s)
    assert sum(1 for i in named.items if i.kind == ARCHIVE_KIND and i.status == "would-clean") == 1
