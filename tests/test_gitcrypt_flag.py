"""The typed stdin_unsupported flag on GitCryptError (S10, S25): no caller reads an error text."""
from __future__ import annotations

import shutil
import subprocess

import pytest

from sshKeyGen import gitcrypt, secret
from sshKeyGen.gitcrypt import STDIN_REFUSALS, GitCrypt, GitCryptError, _is_stdin_refusal

needs_gc = pytest.mark.skipif(shutil.which("git-crypt") is None or shutil.which("git") is None,
                              reason="git-crypt is not installed")


def _fake_run(monkeypatch, stderr: bytes, code: int = 1):
    def run(args, **kw):
        return subprocess.CompletedProcess(args, code, b"", stderr)
    monkeypatch.setattr(gitcrypt.subprocess, "run", run)


def _spy_file(monkeypatch):
    called = []
    monkeypatch.setattr(secret, "_unlock_with_file", lambda repo, buf: called.append(repo))
    return called


def test_flag_default_and_raise_from():
    assert GitCryptError("x").stdin_unsupported is False
    try:
        try:
            raise ValueError("inner")
        except ValueError as inner:
            raise GitCryptError("x", stdin_unsupported=True) from inner
    except GitCryptError as exc:
        assert exc.stdin_unsupported is True and isinstance(exc.__cause__, ValueError)


@pytest.mark.parametrize("text", STDIN_REFUSALS)
def test_each_refusal_text_sets_the_flag_and_takes_the_fallback(monkeypatch, tmp_path, text):
    _fake_run(monkeypatch, f"git-crypt: {text}: Bad file descriptor\n".encode())
    called = _spy_file(monkeypatch)
    secret._unlock(tmp_path, bytearray(b"k"))
    assert called == [tmp_path]


def test_wrong_key_text_with_the_word_stdin_does_not_take_the_fallback(monkeypatch, tmp_path):
    _fake_run(monkeypatch, b"Error: wrong key, nothing on stdin or standard input to blame\n")
    called = _spy_file(monkeypatch)
    with pytest.raises(GitCryptError) as info:
        secret._unlock(tmp_path, bytearray(b"k"))
    assert info.value.stdin_unsupported is False and called == []


def test_refusal_text_is_tested_before_truncation(monkeypatch, tmp_path):
    _fake_run(monkeypatch, b"noise\n" * 200 + STDIN_REFUSALS[0].encode() + b"\n" + b"tail\n" * 200)
    with pytest.raises(GitCryptError) as info:
        GitCrypt.unlock(tmp_path, b"k")
    assert info.value.stdin_unsupported is True


def test_case_sensitive_and_other_commands_never_flagged(monkeypatch, tmp_path):
    assert not _is_stdin_refusal(STDIN_REFUSALS[0].upper())
    _fake_run(monkeypatch, STDIN_REFUSALS[0].encode())
    with pytest.raises(GitCryptError) as info:
        gitcrypt._run(["git-crypt", "lock"], tmp_path)
    assert info.value.stdin_unsupported is False
    with pytest.raises(GitCryptError) as info:
        gitcrypt._run(["git-crypt", "unlock", str(tmp_path / "f")], tmp_path)
    assert info.value.stdin_unsupported is False


# --- the real git-crypt ------------------------------------------------------

@pytest.fixture
def real_repo(tmp_path, monkeypatch):
    home = tmp_path / "gchome"
    gnupg = tmp_path / "gcgnupg"
    home.mkdir()
    gnupg.mkdir(mode=0o700)
    for k, v in {"HOME": str(home), "GNUPGHOME": str(gnupg), "GIT_AUTHOR_NAME": "t",
                 "GIT_AUTHOR_EMAIL": "me@x.org", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "me@x.org",
                 "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}.items():
        monkeypatch.setenv(k, v)

    def make(name):
        repo = tmp_path / name
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True, capture_output=True)
        key = GitCrypt.init(repo)
        (repo / ".gitattributes").write_text("*.sec filter=git-crypt diff=git-crypt\n")
        (repo / "a.sec").write_text("secret\n")
        subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-qm", "x"], cwd=repo, check=True, capture_output=True)
        GitCrypt.lock_all(repo)
        return repo, key
    return make


@needs_gc
def test_real_wrong_key_and_garbage_leave_the_flag_false(real_repo):
    repo, _ = real_repo("repo1")
    _, other = real_repo("repo2")
    for bad in (other, b"garbage input that is no key\n"):
        with pytest.raises(GitCryptError) as info:
            GitCrypt.unlock(repo, bad)
        assert info.value.stdin_unsupported is False


@needs_gc
def test_real_closed_stdin_sets_the_flag(real_repo, monkeypatch):
    import os
    repo, _ = real_repo("repo1")
    real = subprocess.run

    def closed_stdin(args, **kw):
        kw.pop("input", None)
        kw["preexec_fn"] = lambda: os.close(0)  # fd 0 closed, not /dev/null
        return real(args, **kw)
    monkeypatch.setattr(gitcrypt.subprocess, "run", closed_stdin)
    with pytest.raises(GitCryptError) as info:
        GitCrypt.unlock(repo, b"k")
    assert info.value.stdin_unsupported is True
