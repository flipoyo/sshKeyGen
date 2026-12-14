"""The crypt commands end to end: the real KeyGen store, GitCrypt and git-crypt, in temporary HOMEs.

Every test runs ``cli.main`` with the master password on ``--password-fd`` and the test KDF
profile (tests/conftest.py sets it). Skipped when git-crypt is not installed.
"""

from __future__ import annotations

import base64
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from sshKeyGen import cli
from sshKeyGen.gitcrypt import GitCrypt

pytestmark = pytest.mark.skipif(shutil.which("git-crypt") is None, reason="git-crypt is not installed")

PASSWORD = "correct horse battery staple 42"
EMAIL = "me@x.org"
ORIGIN = "git@forge-alias:OWNER/secrets.git"
SECRET = b"hello secret\n"


@pytest.fixture(autouse=True)
def git_env(monkeypatch, agent):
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


def genkey(argv, *secrets):
    read, write = os.pipe()
    os.write(write, "".join(s + "\n" for s in secrets).encode())
    os.close(write)
    try:
        return cli.main([*argv, "--password-fd", str(read)])
    finally:
        os.close(read)


@pytest.fixture
def source(tmp_path):
    """A new repository with a secret file, git-crypt set up by genkey crypt-init, committed."""
    path = tmp_path / "work" / "secrets"
    path.mkdir(parents=True)
    git(path, "init", "-q")
    git(path, "remote", "add", "origin", ORIGIN)
    assert genkey(["crypt-init", str(path), "--email", EMAIL], PASSWORD) == 0
    (path / ".gitattributes").write_text("secret.txt filter=git-crypt diff=git-crypt\n")
    (path / "secret.txt").write_bytes(SECRET)
    git(path, "add", ".")
    git(path, "commit", "-qm", "first")
    return path


def crypt_store(tmp_path) -> list[Path]:
    return sorted((tmp_path / "ukeys").glob("*.crypt.ukey"))


def second_home(tmp_path, monkeypatch) -> Path:
    """Another HOME that holds copies of the sealed files, and nothing else."""
    home = tmp_path / "home2"
    home.mkdir()
    shutil.copytree(tmp_path / "ukeys", tmp_path / "ukeys2")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("ATCGS_UKEYS", str(tmp_path / "ukeys2"))
    return home


def clone(source: Path, tmp_path) -> Path:
    target = tmp_path / "clone2" / "secrets"
    target.parent.mkdir()
    git(tmp_path, "clone", "-q", str(source), str(target))
    git(target, "remote", "set-url", "origin", ORIGIN)  # a clone elsewhere, the same OWNER/NAME
    return target


def test_init_then_unlock_a_clone_in_another_home(source, tmp_path, monkeypatch):
    stores = crypt_store(tmp_path)
    assert len(stores) == 1 and stat.S_IMODE(stores[0].stat().st_mode) == 0o600
    second_home(tmp_path, monkeypatch)
    target = clone(source, tmp_path)
    assert GitCrypt.is_encrypted(target / "secret.txt")
    assert genkey(["crypt-unlock", str(target), "--email", EMAIL], PASSWORD) == 0
    assert (target / "secret.txt").read_bytes() == SECRET


def test_a_second_crypt_add_is_refused_and_the_store_does_not_change(source, tmp_path):
    (store,) = crypt_store(tmp_path)
    before = store.read_bytes()
    assert genkey(["crypt-add", str(source), "--email", EMAIL], PASSWORD) == 1
    assert store.read_bytes() == before


def test_list_shows_the_name(source, capsys):
    assert genkey(["list", "--email", EMAIL], PASSWORD) == 0
    assert "OWNER/secrets\tgit-crypt\n" in capsys.readouterr().out


def test_crypt_lock_encrypts_again_and_leaves_no_key(source, tmp_path, capsys):
    assert (source / ".git" / "git-crypt" / "keys").exists()
    assert cli.main(["crypt-lock", str(tmp_path)]) == 0
    assert GitCrypt.is_encrypted(source / "secret.txt")
    keys = source / ".git" / "git-crypt" / "keys"
    assert not keys.exists() or not any(keys.iterdir())  # git-crypt may leave the empty folder
    assert not GitCrypt.is_unlocked(source)
    assert str(source) in capsys.readouterr().out


def test_a_dirty_tree_is_skipped_named_and_the_exit_status_is_1(source, tmp_path, capsys):
    (source / "new.txt").write_text("not committed\n")
    assert cli.main(["crypt-lock", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert f"skipped : {source}" in out and "uncommitted" in out
    assert not GitCrypt.is_encrypted(source / "secret.txt")
    assert (source / ".git" / "git-crypt" / "keys").exists()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
def test_the_key_is_in_no_argv_or_environment_of_the_git_crypt_process(source, tmp_path, monkeypatch):
    real = shutil.which("git-crypt")
    key = GitCrypt.export(source)
    record = tmp_path / "record"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    wrapper = bindir / "git-crypt"
    # records argv and environment of the live process, then runs the real git-crypt with the same stdin
    wrapper.write_text(
        "#!/usr/bin/env python3\nimport os, sys\n"
        f"open({str(record)!r}, 'wb').write(open('/proc/self/cmdline', 'rb').read() + b'\\n'"
        " + open('/proc/self/environ', 'rb').read())\n"
        f"os.execv({real!r}, [{real!r}, *sys.argv[1:]])\n"
    )
    wrapper.chmod(0o755)
    second_home(tmp_path, monkeypatch)
    target = clone(source, tmp_path)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    assert genkey(["crypt-unlock", str(target), "--email", EMAIL], PASSWORD) == 0
    seen = record.read_bytes()
    assert b"unlock" in seen and b"\x00-" in seen  # the wrapper ran, with  unlock -
    assert key not in seen and key.hex().encode() not in seen
    assert base64.b64encode(key) not in seen and PASSWORD.encode() not in seen
    assert (target / "secret.txt").read_bytes() == SECRET
