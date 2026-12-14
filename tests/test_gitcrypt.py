import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from sshKeyGen.gitcrypt import GitCrypt, GitCryptError, LockReport
from sshKeyGen.keygen import KeyGenError

pytestmark = pytest.mark.skipif(shutil.which("git-crypt") is None, reason="git-crypt is not installed")

SECRET = b"hello secret\n"


@pytest.fixture(autouse=True)
def git_env(monkeypatch, isolated):
    for key, value in {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
    }.items():
        monkeypatch.setenv(key, value)


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def make_repo(path: Path, origin: str | None = None) -> Path:
    path.mkdir(parents=True)
    git(path, "init", "-q")
    if origin:
        git(path, "remote", "add", "origin", origin)
    return path


def encrypted_repo(path: Path):
    """A repository with a secret file, committed; returns (path, key)."""
    make_repo(path)
    key = GitCrypt.init(path)
    (path / ".gitattributes").write_text("secret.txt filter=git-crypt diff=git-crypt\n")
    (path / "secret.txt").write_bytes(SECRET)
    git(path, "add", ".")
    git(path, "commit", "-qm", "first")
    return path, key


def clone(src: Path, dst: Path) -> Path:
    git(src.parent, "clone", "-q", str(src), str(dst))
    return dst


@pytest.mark.parametrize(
    "url",
    [
        "git@github-alias:owner/name.git",
        "ssh://git@host.example/owner/name.git",
        "https://host.example/owner/name.git",
        "https://tok:en@host.example/owner/name",
        "git@host.example:owner/name",
    ],
)
def test_repo_name_forms(tmp_path, url):
    assert GitCrypt.repo_name(make_repo(tmp_path / "r", url)) == "owner/name"


def test_repo_name_no_origin(tmp_path):
    with pytest.raises(GitCryptError):
        GitCrypt.repo_name(make_repo(tmp_path / "r"))


def test_repo_name_refuses_without_owner_and_hides_url(tmp_path):
    with pytest.raises(GitCryptError) as err:
        GitCrypt.repo_name(make_repo(tmp_path / "r", "https://tok:SECRETTOKEN@host.example/justname"))
    assert "SECRETTOKEN" not in str(err.value)


def test_error_is_keygen_error():
    assert issubclass(GitCryptError, KeyGenError)


def test_is_encrypted(tmp_path):
    plain = tmp_path / "p"
    plain.write_text("x")
    sealed = tmp_path / "s"
    sealed.write_bytes(b"\0GITCRYPT\0rest")
    assert not GitCrypt.is_encrypted(plain)
    assert GitCrypt.is_encrypted(sealed)
    assert not GitCrypt.is_encrypted(tmp_path / "absent")


def test_init_export_unlock_roundtrip(tmp_path):
    repo, key = encrypted_repo(tmp_path / "src")
    assert key and GitCrypt.is_unlocked(repo)
    assert GitCrypt.export(repo) == key
    other = clone(repo, tmp_path / "clone")
    assert not GitCrypt.is_unlocked(other)
    assert GitCrypt.is_encrypted(other / "secret.txt")
    GitCrypt.unlock(other, key)
    assert GitCrypt.is_unlocked(other)
    assert (other / "secret.txt").read_bytes() == SECRET


def test_init_refuses_set_up_repo(tmp_path):
    repo, _ = encrypted_repo(tmp_path / "src")
    with pytest.raises(GitCryptError):
        GitCrypt.init(repo)


def test_unlock_wrong_key_does_not_leak_key(tmp_path):
    repo, _ = encrypted_repo(tmp_path / "src")
    other = clone(repo, tmp_path / "clone")
    bad = b"NOTAKEY-" * 20
    with pytest.raises(GitCryptError) as err:
        GitCrypt.unlock(other, bad)
    assert "NOTAKEY" not in str(err.value)
    assert len(str(err.value)) < 400


def test_lock_all(tmp_path):
    repo, _ = encrypted_repo(tmp_path / "work" / "a")
    dirty, _ = encrypted_repo(tmp_path / "work" / "deep" / "b")
    (dirty / "new.txt").write_text("uncommitted")
    plain = make_repo(tmp_path / "work" / "c")
    report = GitCrypt.lock_all(tmp_path / "work")
    assert isinstance(report, LockReport)
    assert report.locked == [repo]
    assert [p for p, _ in report.skipped] == [dirty]
    assert "uncommitted" in report.skipped[0][1]
    assert any(str(dirty) in line for line in report.remaining)
    assert GitCrypt.is_encrypted(repo / "secret.txt")
    assert not GitCrypt.is_unlocked(repo)
    assert (dirty / "secret.txt").read_bytes() == SECRET
    assert plain.is_dir()
    # a second run finds only the skipped one
    again = GitCrypt.lock_all(tmp_path / "work")
    assert again.locked == [] and [p for p, _ in again.skipped] == [dirty]


def test_lock_all_remaining_lists_sealed_files_in_atcgs_ukeys(tmp_path, monkeypatch):
    ukey = tmp_path / "elsewhere"
    ukey.mkdir()
    (ukey / "1000.ukey").write_bytes(b"x")
    monkeypatch.setenv("ATCGS_UKEYS", str(ukey))
    report = GitCrypt.lock_all(tmp_path / "none")
    assert any("1000.ukey" in line for line in report.remaining)


def test_lock_all_remaining_default_dir(tmp_path, isolated, monkeypatch):
    monkeypatch.delenv("ATCGS_UKEYS")
    ukey = isolated / ".cgs" / ".ukey"
    ukey.mkdir(parents=True)
    (ukey / "1000.crypt.ukey").write_bytes(b"x")
    report = GitCrypt.lock_all(tmp_path / "none")
    assert any("1000.crypt.ukey" in line for line in report.remaining)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
def test_key_only_on_stdin(tmp_path, monkeypatch):
    spy = tmp_path / "spy"
    spy.mkdir()
    out = tmp_path / "rec"
    out.mkdir()
    script = spy / "git-crypt"
    script.write_text(
        f'#!/bin/sh\nprintf "%s\\n" "$@" > {out}/argv\ncat /proc/self/environ > {out}/environ\ncat > {out}/stdin\n'
    )
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{spy}{os.pathsep}{os.environ['PATH']}")
    work = make_repo(tmp_path / "w")
    key = b"KNOWN-KEY-BYTES-0123456789"
    GitCrypt.unlock(work, key)
    assert (out / "stdin").read_bytes() == key
    assert key not in (out / "argv").read_bytes()
    assert key not in (out / "environ").read_bytes()
    # a failing git-crypt: the key is not in the exception text
    script.write_text(f"#!/bin/sh\ncat > {out}/stdin2\necho bad >&2\nexit 1\n")
    with pytest.raises(GitCryptError) as err:
        GitCrypt.unlock(work, key)
    assert key.decode() not in str(err.value)
    leftovers = [
        p for p in tmp_path.rglob("*") if p.is_file() and key in p.read_bytes() and p.name not in ("stdin", "stdin2")
    ]
    assert leftovers == []


def test_lock_all_empty_dir(tmp_path):
    report = GitCrypt.lock_all(tmp_path)
    assert report.locked == [] and report.skipped == []
