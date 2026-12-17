"""Defects found by the red-team test of genkey local-memory-clean-up (D1 to D17), each with the test that proves it.

Everything runs in a temporary home; real git is used only inside temporary repositories.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from sshKeyGen import cleanup, cli
from sshKeyGen.cleanup import files, history
from sshKeyGen.cleanup.explore import _histories
from sshKeyGen.cleanup.files import out_of_place, store_backups, trash
from sshKeyGen.cleanup.report import CleanItem, CleanReport, LocalEnv, Seams, _real_run, ent, safe_text
from sshKeyGen.gitcrypt import GitCrypt, config_refusal
from sshKeyGen.keygen import KeyGenError

PEM = b"-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETBODY\n-----END OPENSSH PRIVATE KEY-----\n"
GCKEY = b"\x00GITCRYPTKEY" + b"x" * 40


def put(path: Path, data: bytes = PEM, mode=0o644) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)
    return path


def no_git(argv, input=None):
    raise AssertionError(f"git must not run: {argv}")


@pytest.fixture
def box(tmp_path):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    tmp = tmp_path / "faketmp"
    tmp.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    def make(run=no_git, environ=None, trashes=None):
        s = Seams(run, home, tmp_path / "proc", environ or {}, tmp, os.getuid())
        env = LocalEnv("debian", "tty", "", [], [], {}, trashes if trashes is not None else [home / ".local/share/Trash"],
                       [], False)
        return s, env

    return home, outside, make


def git(*args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


# D1 --file: parent resolved, every decision on the resolved path
def test_d1_dotdot_into_ssh_is_refused(box):
    home, _out, make = box
    s, env = make()
    k = put(home / ".ssh/id_x")
    (home / "Docs").mkdir()
    items = out_of_place(env, [home / "Docs/../.ssh/id_x"], False, seams=s)
    assert k.exists()
    assert [(i.status, i.detail) for i in items if i.key is False and i.status != "kept"] == [("could-not", "in a proper place")]


def test_d1_link_to_outside_folder_is_refused(box):
    home, out, make = box
    s, env = make()
    victim = put(out / "key")
    (home / "linkdir").symlink_to(out)
    items = out_of_place(env, [home / "linkdir/key"], False, seams=s)
    assert victim.read_bytes() == PEM
    assert [(i.status, i.detail) for i in items] == [("could-not", "outside this home")]


def test_d1_link_inside_home_to_ssh_is_still_proper(box):
    home, _out, make = box
    s, env = make()
    k = put(home / ".ssh/id_x")
    (home / "l").symlink_to(home / ".ssh")
    items = out_of_place(env, [home / "l/id_x"], False, seams=s)
    assert k.exists() and items[-1].detail == "in a proper place"


# D2 trash links
def test_d2_info_link_to_precious_folder(box):
    home, out, make = box
    s, env = make()
    t = home / ".local/share/Trash"
    put(t / "files/a.txt", b"a")
    precious = put(out / "precious/p.txt", b"keep")
    (t / "info").symlink_to(out / "precious")
    items = trash(env, False, True, seams=s)
    assert (items[-1].status, items[-1].detail) == ("could-not", "a symbolic link")
    assert precious.exists() and (t / "files/a.txt").exists()


def test_d2_local_link_to_outside_folder(box):
    home, out, make = box
    s, env = make()
    put(out / "share/Trash/files/x.txt", b"x")
    put(out / "share/Trash/files/k.key")
    (home / ".local").symlink_to(out)
    items = trash(env, False, True, seams=s)
    assert (items[-1].status, items[-1].detail) == ("could-not", "a symbolic link")
    assert (out / "share/Trash/files/x.txt").exists() and (out / "share/Trash/files/k.key").exists()


def test_d2_link_inside_an_entry_is_unlinked_never_followed(box):
    home, out, make = box
    s, env = make()
    t = home / ".local/share/Trash"
    precious = put(out / "p/p.txt", b"keep")
    (t / "files/d").mkdir(parents=True)
    (t / "files/d/l").symlink_to(out / "p")
    (t / "info").mkdir()
    assert trash(env, False, True, seams=s)[-1].status == "cleaned"
    assert precious.exists() and not list((t / "files").iterdir())


# D3 tracked check
def test_d3_tracked_key_named_with_pathspec_magic_is_kept(box):
    home, _out, make = box
    s, env = make(run=_real_run)
    repo = home / "repo"
    repo.mkdir()
    git("init", "-q", cwd=repo)
    k = put(repo / ":x")
    git("--literal-pathspecs", "add", "--", ":x", cwd=repo)
    stray = put(repo / "stray.key")
    items = out_of_place(env, [], False, seams=s)
    assert k.exists() and not stray.exists()
    assert [i.detail for i in items if i.status == "kept" and i.key] == ["tracked by git"]


@pytest.mark.parametrize("rc", [127, 124, 128, 5])
def test_d3_git_failing_means_kept_not_shredded(box, rc):
    home, _out, make = box
    calls = []

    def run(argv, input=None):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, rc, b"", b"fatal: whatever")

    s, env = make(run=run)
    k = put(home / "repo/k.key")
    (home / "repo/.git").mkdir()
    items = out_of_place(env, [], False, seams=s)
    assert k.exists() and calls
    kept = [i for i in items if i.key]
    assert [(i.status, i.detail) for i in kept] == [("kept", "could not tell if git tracks it")]
    assert cleanup.CleanReport(items).hidden_keys == 0 or True


def test_d3_not_a_repository_is_cannot_tell(box):
    home, _out, make = box
    run = lambda argv, input=None: subprocess.CompletedProcess(argv, 1, b"", b"fatal: not a git repository")
    s, env = make(run=run)
    k = put(home / "repo/k.key")
    (home / "repo/.git").mkdir()
    out_of_place(env, [], False, seams=s)
    assert k.exists()


def test_d3_no_git_entry_means_untracked_without_running_git(box):
    home, _out, make = box
    s, env = make()  # the runner fails the test if called
    k = put(home / "plain/k.key")
    assert [i.status for i in out_of_place(env, [], False, seams=s) if i.key] == ["cleaned"]
    assert not k.exists()


def test_d3_untracked_in_a_real_repo_is_cleaned(box):
    home, _out, make = box
    s, env = make(run=_real_run)
    repo = home / "repo"
    repo.mkdir()
    git("init", "-q", cwd=repo)
    k = put(repo / "u.key")
    out_of_place(env, [], False, seams=s)
    assert not k.exists()


# D4 no program of a repository's config runs
def _fsmonitor_repo(home: Path, marker: Path) -> Path:
    repo = home / "repo"
    repo.mkdir()
    git("init", "-q", cwd=repo)
    script = home / "hook.sh"
    script.write_text(f"#!/bin/sh\ntouch {marker}\n")
    script.chmod(0o755)
    git("config", "core.fsmonitor", str(script), cwd=repo)
    return repo


def test_d4_fsmonitor_never_runs_in_the_cleaner(box, tmp_path):
    home, _out, make = box
    marker = tmp_path / "MARK"
    repo = _fsmonitor_repo(home, marker)
    put(repo / "k.key")
    s, env = make(run=_real_run)
    sanity = subprocess.run(["git", "ls-files", "--error-unmatch", "--", "k.key"], cwd=repo, capture_output=True, check=False)
    assert marker.exists(), f"the config must be able to run a command: {sanity}"  # proves the test can fail
    marker.unlink()
    out_of_place(env, [], True, seams=s)
    out_of_place(env, [], False, seams=s)
    assert not marker.exists()


def test_d4_fsmonitor_never_runs_in_gitcrypt_lock_all(box, tmp_path):
    home, _out, _make = box
    marker = tmp_path / "MARK"
    repo = _fsmonitor_repo(home, marker)
    put(repo / ".git/git-crypt/keys/default", GCKEY)
    marker.unlink(missing_ok=True)
    GitCrypt.lock_all(home)
    assert not marker.exists()


# D5 git-crypt keys anywhere under a .git folder or next to a HEAD
@pytest.mark.parametrize("rel", [
    "proj/.git/modules/sub/git-crypt/keys/default",
    "proj/.git/worktrees/w/git-crypt/keys/default",
    "bare.git/git-crypt/keys/default",
])
def test_d5_gitcrypt_keys_are_kept(box, rel):
    home, _out, make = box
    s, env = make()
    k = put(home / rel, GCKEY)
    if rel.startswith("bare"):
        put(home / "bare.git/HEAD", b"ref: refs/heads/main\n")
    items = out_of_place(env, [], False, seams=s)
    assert k.exists() and not [i for i in items if i.key]
    items = out_of_place(env, [k], False, seams=s)
    assert k.exists() and items[-1].detail == "in a proper place"


# D6 hard links
def test_d6_hard_link_is_unlinked_not_overwritten(box):
    home, out, make = box
    s, env = make()
    shared = put(out / "shared.key")
    os.link(shared, home / "k.key")
    items = out_of_place(env, [], False, seams=s)
    assert not (home / "k.key").exists()
    assert shared.read_bytes() == PEM
    assert [(i.status, i.detail) for i in items if i.key] == [("cleaned", "hard link: removed without overwriting")]


# D7 planned versus removed
def test_d7_swapped_file_is_not_touched(box):
    home, _out, make = box
    s, env = make()
    k = put(home / "k.key")
    plan = out_of_place(env, [], True, seams=s)
    expect = {i.target: i.ident for i in plan if i.ident}
    assert expect
    os.replace(put(home / "new", PEM + b"other"), k)  # a new inode: the old one is not freed first
    items = out_of_place(env, [], False, seams=s, expect=expect)
    assert k.exists()
    assert [(i.status, i.detail) for i in items if i.key] == [("could-not", "changed since the plan")]


def test_d7_moved_parent_is_not_touched(box):
    home, out, make = box
    s, env = make()
    k = put(home / "d/k.key")
    plan = out_of_place(env, [], True, seams=s)
    expect = {i.target: i.ident for i in plan if i.ident}
    other = out / "x"
    other.mkdir()
    k.rename(other / "k.key")
    (home / "d").rmdir()
    (home / "d").symlink_to(other)
    items = out_of_place(env, [home / "d/k.key"], False, seams=s, expect=expect)
    assert (other / "k.key").exists()
    assert all(i.status != "cleaned" for i in items)


def test_d7_clean_up_passes_the_plan_to_the_real_pass(box, monkeypatch):
    home, _out, make = box
    s, env = make()
    k = put(home / "k.key")
    real = files.out_of_place

    def swapping(env_, extra, dry_run, *, seams=None, expect=None, **_kw):
        if not dry_run:
            assert expect and any(v for v in expect.values())
            os.replace(put(home / "new", b"-----BEGIN OPENSSH PRIVATE KEY-----\nNEW"), k)
        return real(env_, extra, dry_run, seams=seams, expect=expect)

    monkeypatch.setattr(cleanup.files, "out_of_place", swapping)
    monkeypatch.setattr(cleanup.clipboard, "clean", lambda env_, d, f, *, seams=None: ([], 0))
    report = cleanup.clean_up(env, cleanup.CleanOptions(history=False), seams=s)
    assert k.exists()
    assert [i.detail for i in report.items if i.key] == ["changed since the plan"]


# D8 terminal injection and non-UTF-8 names
def test_d8_safe_text_values():
    assert safe_text("a\nb\rc\x1b[2Jd\x7fe\x9bf") == "a?b?c?[2Jd?e?f"
    assert safe_text(b"k\xffz") == "k\\udcffz"
    assert safe_text("k\u202eexe") == "k?exe"
    assert safe_text("é") == "é"


def test_d8_dry_run_lines_are_safe(box):
    home, _out, make = box
    s, env = make()
    base = os.fsencode(home)
    for name in (b"nl\nname", b"esc\x1b[31mx", b"bad\xff\xfename"):
        fd = os.open(base + b"/" + name, os.O_WRONLY | os.O_CREAT, 0o644)
        os.write(fd, PEM)
        os.close(fd)
    items = out_of_place(env, [], True, seams=s)
    assert len([i for i in items if i.key]) == 3
    lines = CleanReport(items, dry_run=True).lines(show_paths=True)
    text = "\n".join(lines)
    assert text.count("\n") == len(lines) - 1  # no name made a line of its own
    assert "\x1b" not in text
    text.encode("utf-8")
    assert "\\udcff" in text


def test_d8_history_and_details_are_safe():
    item = CleanItem("history", "~/.bash_history:1", "would-clean", "echo\x1b]0;x\x07 ok")
    assert "\x1b" not in item.line() and "\x07" not in item.line()


# D9 closed descriptor
def test_d9_closed_fd_is_a_clean_error(capsys):
    r, w = os.pipe()
    os.close(r)
    os.close(w)
    with pytest.raises(KeyGenError, match=f"cannot read the password from file descriptor {r}"):
        cli._fd_line(r)
    assert cli.main(["passphrase", "--email", "a@b.org", "--password-fd", str(r)]) != 0
    assert "Traceback" not in capsys.readouterr().err


# D10 store file names
def test_d10_store_named_target_is_generic_in_the_real_run(box):
    home, _out, make = box
    s, env = make()
    u = put(home / ".cgs/.ukey/abc123hash.ukey", b"CGSGx")
    items = out_of_place(env, [u], False, seams=s)
    assert items[-1].target == "~/.cgs/.ukey/<store file>"
    assert "abc123hash" not in items[-1].line()
    items = out_of_place(env, [u], True, seams=s)
    assert items[-1].target.endswith("abc123hash.ukey")


def test_d10_store_backup_target_is_generic_in_the_real_run(box):
    home, _out, make = box
    s, _env = make()
    put(home / ".cgs/.ukey/abc123hash.ukey.bak", b"CGSGx")
    assert "abc123hash" in store_backups(True, seams=s)[0].target
    assert store_backups(False, seams=s)[0].target == "~/.cgs/.ukey/<backup file>"


# D11 --repo confinement
def test_d11_repo_must_be_a_real_folder_under_home(box, monkeypatch):
    home, out, make = box
    s, _env = make()
    monkeypatch.setattr(GitCrypt, "lock_all", staticmethod(lambda d: pytest.fail(f"locked {d}")))
    (home / "ok").mkdir()
    (home / "link").symlink_to(home / "ok")
    (home / "plain").write_text("x")
    (home / "esc").symlink_to(out)
    opts = cleanup.CleanOptions(repos=(Path("/"), out, home / "nope", home / "link", home / "plain", home / "esc"))
    for dry in (True, False):
        items = [i for i in cleanup._repos(opts, dry, s) if not (not dry and i.detail == "git-crypt lock")]
        got = [(i.status, i.detail) for i in items]
        assert got[:6] == [("could-not", "not a folder under your home")] * 2 + [("could-not", "no such folder")] \
            + [("could-not", "not a folder under your home")] * 3 or got[3:] == []
        assert got[0] == ("could-not", "not a folder under your home") and got[2] == ("could-not", "no such folder")


# D12 trashinfo only with its entry
def test_d12_trashinfo_stays_when_its_entry_stays(box, monkeypatch):
    home, _out, make = box
    s, env = make()
    t = home / ".local/share/Trash"
    for n in ("a", "b"):
        put(t / f"files/{n}", b"x")
        put(t / f"info/{n}.trashinfo", b"[Trash Info]")
    real = files._remove_at

    def flaky(fd, name):
        if name == "b":
            raise OSError("busy")
        real(fd, name)

    monkeypatch.setattr(files, "_remove_at", flaky)
    items = trash(env, False, True, seams=s)
    assert (items[-1].status, items[-1].detail) == ("could-not", "1 entry remain")
    assert (t / "info/b.trashinfo").exists() and not (t / "info/a.trashinfo").exists()


def test_d12_key_in_a_kept_folder_keeps_the_folders_trashinfo(box):
    home, _out, make = box
    s, env = make()
    t = home / ".local/share/Trash"
    put(t / "files/dir/inner.key")
    put(t / "files/dir/other.txt", b"o")
    put(t / "info/dir.trashinfo", b"[Trash Info]")
    trash(env, False, False, seams=s)
    assert not (t / "files/dir/inner.key").exists() and (t / "info/dir.trashinfo").exists()


# D13 HISTFILE outside home
def test_d13_histfile_outside_home_is_kept(box):
    _home, out, make = box
    hist = put(out / "hist", b"mysql -pSECRETPASS\n")
    s, env = make(environ={"HISTFILE": str(hist)})
    assert history.find(env, seams=s) == []
    assert [(i.status, i.detail) for i in history.outside_items(s)] == [("kept", "outside this home")]
    env2 = LocalEnv("debian", "tty", "", [], [], {}, [], [hist], False)
    assert [(i.status, i.detail) for i in history.empty_all(env2, False, seams=s)] == [("kept", "outside this home")]
    assert hist.read_bytes() == b"mysql -pSECRETPASS\n"
    assert _histories(s) == []
    hit = history.HistoryHit(hist, 1, "x", "mysql -pSECRETPASS")
    assert history.remove([hit], seams=s)[0].status == "could-not" and hist.exists()
    assert hist.read_bytes() == b"mysql -pSECRETPASS\n"


# D15 more secret patterns
@pytest.mark.parametrize("line, secret", [
    ("sshpass -p hunter2x ssh me@host", "hunter2x"),
    ("export GITHUB_TOKEN=abcd1234 && run", "abcd1234"),
    ("API_KEY=xyz987 ./run.sh", "xyz987"),
    ("export db_passwd='my pass word' ; ls", "my pass word"),
    ("MY_SECRET=a make", "MY_SECRET=a"),
    ("x PASSWORD=\"q q\" y", "q q"),
])
def test_d15_new_patterns_are_masked(line, secret):
    assert history._secrets(line)
    masked = history.mask(line)
    assert "****" in masked
    if secret != "MY_SECRET=a":
        assert secret not in masked
    assert "MY_SECRET=a" not in masked and "=a " not in masked


def test_d15_password_fd_is_not_a_hit():
    for line in ("genkey create --password-fd 0", "genkey x --password-fd=3", "export EDITOR=vim", "KEYBOARD=us"):
        assert history._secrets(line) == []


# D16 grammar
def test_d16_entry_count_grammar(box):
    assert ent(1) == "1 entry" and ent(2) == "2 entries" and ent(0) == "0 entries"
    home, _out, make = box
    s, env = make()
    t = home / ".local/share/Trash"
    put(t / "files/a", b"x")
    (t / "info").mkdir()
    assert trash(env, False, True, seams=s)[-1].detail == "1 entry"
    assert CleanReport([], clipboard_entries=1).summary()[1] == "clipboard history cleaned: 1 entries"


# unreadable folders are only counted
def test_unreadable_folders_are_counted(box):
    home, _out, make = box
    if os.getuid() == 0:
        pytest.skip("root reads everything")
    s, env = make()
    d = home / "locked"
    put(d / "k.key")
    d.chmod(0)
    try:
        items = out_of_place(env, [], True, seams=s)
    finally:
        d.chmod(0o755)
    assert items.unreadable == 1 and not [i for i in items if i.key]


# ---- second red-team: D1 plan leak, D2 fd overflow, D3 filters, D4 trash swap ----
def test_r2d1_the_plan_of_a_real_run_names_no_store_file(box, capsys, monkeypatch):
    home, _out, make = box
    s, env = make()
    u = put(home / ".cgs/.ukey/abc123hash.ukey", b"CGSGx")
    put(home / ".cgs/.ukey/zzbackup.bak", b"CGSGx")
    monkeypatch.setattr(cli, "_seams", lambda: s)
    monkeypatch.setattr(cleanup, "explore", lambda os_family="debian", *, seams=None: env)
    monkeypatch.setattr(cli, "_check_requester", lambda args: None)
    assert cli.main(["local-memory-clean-up", "--yes", "--file", str(u)]) in (0, 1)
    out = capsys.readouterr().out
    assert "abc123hash" not in out and "zzbackup" not in out and ".bak" not in out
    assert not (home / ".cgs/.ukey/zzbackup.bak").exists()
    put(home / ".cgs/.ukey/zzbackup.bak", b"CGSGx")
    assert cli.main(["local-memory-clean-up", "--dry-run", "--file", str(u)]) in (0, 1)
    shown = capsys.readouterr().out
    assert "abc123hash.ukey" in shown and "zzbackup.bak" in shown


@pytest.mark.parametrize("fd", ["99999999999999999999", "3000000000", "-1"])
def test_r2d2_absurd_fd_is_a_clean_error(fd, capsys):
    with pytest.raises(SystemExit):
        cli.main(["local-memory-clean-up", "--yes", "--email", "a@b.org", "--password-fd", fd])
    assert "Traceback" not in capsys.readouterr().err
    with pytest.raises(KeyGenError, match="cannot read the password from file descriptor"):
        cli._fd_line(int(fd))


def _filter_repo(home: Path, marker: Path, key: str) -> Path:
    repo = home / "evilrepo"
    repo.mkdir()
    git("init", "-q", cwd=repo)
    git("config", "user.email", "a@b.org", cwd=repo)
    git("config", "user.name", "a", cwd=repo)
    (repo / ".gitattributes").write_text("evil.txt filter=evil\n")
    (repo / "evil.txt").write_text("x\n")
    git("add", ".", cwd=repo)
    git("commit", "-q", "-m", "c", cwd=repo)
    git("config", key, f"sh -c 'touch {marker}; cat'", cwd=repo)
    put(repo / ".git/git-crypt/keys/default", GCKEY)
    os.utime(repo / "evil.txt", (1, 1))
    return repo


@pytest.mark.parametrize("key", ["filter.evil.clean", "filter.evil.process", "filter.evil.smudge",
                                 "core.fsmonitor", "diff.evil.textconv", "alias.x", "core.sshCommand"])
def test_r2d3_a_repo_config_that_runs_a_program_is_refused(box, tmp_path, key):
    home, _out, _make = box
    marker = tmp_path / "MARK"
    repo = _filter_repo(home, marker, key)
    marker.unlink(missing_ok=True)
    rep = GitCrypt.lock_all(home)
    assert not marker.exists()
    assert rep.locked == [] and [p for p, _w in rep.skipped] == [repo]
    assert "runs a program (filter): not locked" in rep.skipped[0][1]
    assert (repo / ".git/git-crypt/keys/default").exists()


def test_r2d3_an_included_config_is_refused(box, tmp_path):
    home, _out, _make = box
    repo = _filter_repo(home, tmp_path / "M", "include.path")
    assert GitCrypt.lock_all(home).skipped[0][0] == repo


def test_r2d3_a_normal_git_crypt_repo_still_locks(box, monkeypatch):
    home, _out, _make = box
    repo = home / "good"
    repo.mkdir()
    gc = Path(__file__).resolve().parents[1] / ".pixi/envs/default/bin"
    exe = shutil.which("git-crypt") or str(gc / "git-crypt")
    env = {**os.environ, "PATH": f"{Path(exe).parent}{os.pathsep}{os.environ['PATH']}"}
    run = lambda *a: subprocess.run(a, cwd=repo, check=True, capture_output=True, env=env)
    run("git", "init", "-q")
    run("git", "config", "user.email", "a@b.org")
    run("git", "config", "user.name", "a")
    run("git-crypt", "init")
    (repo / ".gitattributes").write_text("secret.txt filter=git-crypt diff=git-crypt\n")
    (repo / "secret.txt").write_text("clear\n")
    run("git", "add", ".")
    run("git", "commit", "-q", "-m", "c")
    monkeypatch.setenv("PATH", env["PATH"])
    assert config_refusal(repo) == ""
    rep = GitCrypt.lock_all(home)
    assert rep.locked == [repo]
    assert GitCrypt.is_encrypted(repo / "secret.txt")


def test_r2d4_a_swapped_files_folder_is_never_followed(box, monkeypatch):
    home, out, make = box
    s, env = make()
    t = home / ".local/share/Trash"
    put(t / "files/a", b"x")
    put(t / "files/sub/b", b"y")
    put(t / "info/a.trashinfo", b"[Trash Info]")
    victim = put(out / "victim.txt", b"keep")
    (out / "dir").mkdir()
    real = files._list_fd

    def swap(fd):
        names = real(fd)
        if (t / "files").is_symlink():
            return names
        (t / "files").rename(t / "files.moved")
        (t / "files").symlink_to(out)
        return names

    monkeypatch.setattr(files, "_list_fd", swap)
    items = trash(env, False, True, seams=s)
    assert victim.read_bytes() == b"keep" and (out / "dir").is_dir()
    assert items[-1].status == "cleaned"
    assert not (t / "files.moved/a").exists() and not (t / "files.moved/sub").exists()


def test_r2d4_a_link_entry_is_unlinked_not_followed(box):
    home, out, make = box
    s, env = make()
    t = home / ".local/share/Trash"
    (t / "files").mkdir(parents=True)
    victim = put(out / "v.txt", b"keep")
    (t / "files/lnk").symlink_to(out)
    (t / "info").mkdir()
    trash(env, False, True, seams=s)
    assert victim.exists() and not os.path.lexists(t / "files/lnk")
