# ruff: noqa: F811
# ruff: isort: skip_file
"""Temporary GPG keys (L2): make, unlock, run, with the real gpg and git-crypt in temporary repositories, a scratch
GNUPGHOME per call on a tmpfs, a fixed clock, and the harmless relock scheduler of conftest. No secret in a message."""

from __future__ import annotations

import dataclasses
import re
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tests.test_gpg import (  # noqa: F401  (fixtures shared)
    agents_for,
    git,
    git_env,
    pytestmark,
    tmpfs_base,
)
from sshKeyGen import gitcrypt, gpg, temp, tempgpg
from sshKeyGen.gitcrypt import GitCrypt
from sshKeyGen.gpg import GpgError
from sshKeyGen.tempgpg import make_temp_key, relock_minutes, run, unlock

SECRET = b"the secret text\n"
T0 = datetime(2030, 1, 1, 12, 0, 0, tzinfo=UTC)

Key = temp.TempKey


def now0():
    return T0


def new_key(tmp_path, tmpfs_base, *, lifetime=timedelta(hours=2), kind="gpg", expires=None, label="w"):
    secret, public, fp = make_temp_key(label, "org1", "repo1", lifetime, base=tmpfs_base)
    folder = tmp_path / "keys" / label / "org1" / "repo1"
    (folder / "gpg").mkdir(parents=True)
    (folder / "gpg" / "secret.gpg").write_bytes(secret)
    (folder / "gpg" / "secret.gpg").chmod(0o600)
    (folder / "gpg" / "public.gpg").write_bytes(public)
    key = Key(name=label, owner="org1", repo="repo1", provider="github", created=T0, expires=expires or T0 + lifetime,
              serial="a1b2c3d4", folder=folder, state="live", public=public.decode(), fingerprint=fp, kind=kind)
    return key, public, secret


def repo_with(path, public):
    path.mkdir(parents=True)
    git(path, "init", "-q")
    git(path, "remote", "add", "origin", "git@host.example:org1/repo1.git")
    (path / ".gitattributes").write_text("secret.txt filter=git-crypt diff=git-crypt\n")
    git(path, "add", ".")
    git(path, "commit", "-qm", "attributes")
    gpg.add_user(path, None, public=public)
    (path / "secret.txt").write_bytes(SECRET)
    git(path, "add", ".")
    git(path, "commit", "-qm", "secret")
    return path


def reads(tree):
    return (tree / "secret.txt").read_bytes() == SECRET


@pytest.fixture
def world(tmp_path, tmpfs_base):
    """An owner of a repository (not the temporary key) clones it; the temporary key is a user."""
    key, public, secret = new_key(tmp_path, tmpfs_base)
    owner = gpg.make_key("owner-repo")
    origin = repo_with(tmp_path / "origin", owner.public)
    gpg.unlock  # noqa: B018
    # the owner adds the temporary key as a user (needs the repository open: it is, after add_user)
    gpg.add_user(origin, owner, public=public)
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "-q", str(origin), str(clone))
    git(clone, "remote", "set-url", "origin", "git@host.example:org1/repo1.git")
    assert not reads(clone)
    return key, public, secret, clone


def test_make_temp_key_shape_and_expiry(tmp_path, tmpfs_base):
    secret, public, fp = make_temp_key("w", "org1", "repo1", timedelta(hours=2), base=tmpfs_base)
    assert re.fullmatch(r"[0-9A-F]{40}", fp)
    assert public.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----")
    with gpg.throwaway_home(base=tmpfs_base) as home:
        out = gpg._gpg(home, ["--import"], secret)  # from stdin
        listing = gpg._gpg(home, ["--with-colons", "--list-secret-keys"]).decode()
        assert fp in listing
        pub = next(line.split(":") for line in listing.splitlines() if line.startswith("sec:"))
        assert pub[5] and pub[6]
        assert int(pub[6]) - int(pub[5]) in range(7199, 7202)  # the end date equals the lifetime
        assert "temp-w-org1-repo1" in listing
        assert "@" not in listing.split("uid")[1].split("\n")[0]
    assert out == b""
    assert list(tmpfs_base.iterdir()) == [] and agents_for(tmpfs_base) == []


def test_make_temp_key_failure_leaves_nothing(tmpfs_base):
    def failing(args, **kw):
        return subprocess.CompletedProcess(args, 2, b"", b"gpg: boom")

    with pytest.raises(GpgError, match="boom"):
        make_temp_key("w", "org1", "repo1", timedelta(hours=1), runner=failing, base=tmpfs_base)
    assert list(tmpfs_base.iterdir()) == [] and agents_for(tmpfs_base) == []


def test_unlock_opens_the_repository(world, tmpfs_base):
    key, _public, _secret, clone = world
    unlock(clone, key, now=now0)
    assert reads(clone) and GitCrypt.is_unlocked(clone)
    assert list(tmpfs_base.iterdir()) == [] and agents_for(tmpfs_base) == []


def test_secret_in_no_argument_environment_or_error(world):
    key, _p, secret, clone = world
    seen = []

    def spy(args, **kw):
        seen.append((list(args), dict(kw.get("env") or {}), kw.get("input")))
        return subprocess.run(args, **kw)  # noqa: PLW1510

    unlock(clone, key, now=now0, runner=spy)
    assert any(inp == secret for _a, _e, inp in seen)  # stdin only
    for args, env, _inp in seen:
        assert not any(secret in a.encode("latin-1", "ignore") for a in args)
        assert not any(secret[:20] in v.encode("latin-1", "ignore") for v in env.values())

    def failing(args, **kw):
        return subprocess.CompletedProcess(args, 2, b"", b"gpg: import failed")

    GitCrypt.lock_all(clone)
    with pytest.raises(GpgError) as err:
        unlock(clone, key, now=now0, runner=failing)
    assert secret[:20] not in str(err.value).encode("latin-1", "ignore")


def test_an_ended_key_is_refused_though_git_crypt_would_open(tmp_path, tmpfs_base, world):
    key, _p, _s, clone = world
    ended = dataclasses.replace(key, expires=T0 - timedelta(seconds=1))
    with pytest.raises(GpgError, match=r"org1/repo1 key of w ended 2030-01-01T11:59:59Z: nothing unlocked"):
        unlock(clone, ended, now=now0)
    assert not reads(clone)
    unlock(clone, key, now=now0)  # the same key, with a good end date, still opens
    assert reads(clone)


def test_a_non_user_is_refused(tmp_path, tmpfs_base, world):
    _key, _p, _s, clone = world
    other, _pub, _sec = new_key(tmp_path / "o", tmpfs_base, label="x")
    with pytest.raises(GpgError) as err:
        unlock(clone, other, now=now0)
    text = str(err.value)
    assert text.startswith(f"{other.fingerprint} is not a user of org1/repo1: ask the repository's admin to run "
                           "genkey crypt-add-user REPO --public-key ")
    assert text.endswith("/gpg/public.gpg")
    assert not reads(clone)


def test_other_refusals(tmp_path, world):
    key, _p, _s, clone = world
    with pytest.raises(GpgError, match="not a GPG key"):
        unlock(clone, dataclasses.replace(key, kind="ssh"), now=now0)
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(GpgError, match="is not a git work tree"):
        unlock(plain, key, now=now0)
    unlock(clone, key, now=now0)
    with pytest.raises(GpgError, match="already unlocked"):
        unlock(clone, key, now=now0)


def test_no_tmpfs(monkeypatch, world):
    key, _p, _s, clone = world
    monkeypatch.setattr(gpg, "_tmpfs_base", lambda: None)
    with pytest.raises(GpgError, match="no tmpfs folder is available for a GPG key: nothing done"):
        unlock(clone, key, now=now0)
    assert not reads(clone)


def test_run_returns_the_status_and_relocks(world, tmpfs_base, capfd):
    key, _p, _s, clone = world
    code = run(clone, key, ["sh", "-c", f"test -s {clone}/secret.txt && grep -q 'the secret' {clone}/secret.txt; exit 7"],
               now=now0)
    assert code == 7
    assert not GitCrypt.is_unlocked(clone) and not reads(clone)
    assert run(clone, key, ["no-such-command-xyz"], now=now0) == 127
    assert run(clone, key, ["sh", "-c", "exit 0"], now=now0) == 0
    assert list(tmpfs_base.iterdir()) == [] and agents_for(tmpfs_base) == []


def test_run_leaves_an_open_repository_open(world, capfd):
    key, _p, _s, clone = world
    unlock(clone, key, now=now0)
    assert run(clone, key, ["true"], now=now0) == 0
    assert GitCrypt.is_unlocked(clone) and reads(clone)
    assert "note: org1/repo1 was already unlocked: left unlocked" in capfd.readouterr().err


def _spy_timer(monkeypatch):
    calls = {"set": 0, "cancel": 0}
    monkeypatch.setattr(GitCrypt, "schedule_relock", staticmethod(lambda tree, minutes, **_: calls.__setitem__("set", calls["set"] + 1)))
    monkeypatch.setattr(GitCrypt, "cancel_relock", staticmethod(lambda tree, **_: calls.__setitem__("cancel", calls["cancel"] + 1) or True))
    return calls


def test_run_keeps_the_fallback_timer_when_the_relock_was_skipped(world, monkeypatch):
    key, _p, _s, clone = world
    calls = _spy_timer(monkeypatch)
    # the command ran but the relock did not happen (for example uncommitted changes): the repository stays open
    monkeypatch.setattr(GitCrypt, "run", staticmethod(lambda tree, data, argv, unlocker: (unlocker(tree), 0)[1]))
    assert run(clone, key, ["true"], now=now0) == 0
    assert GitCrypt.is_unlocked(clone)
    assert calls == {"set": 1, "cancel": 0}


def test_run_cancels_the_fallback_timer_once_the_repository_is_locked(world, monkeypatch):
    key, _p, _s, clone = world
    calls = _spy_timer(monkeypatch)
    assert run(clone, key, ["true"], now=now0) == 0
    assert not GitCrypt.is_unlocked(clone)
    assert calls == {"set": 1, "cancel": 1}


def test_an_ended_key_on_an_open_repository_says_ended_not_under_a_minute(world):
    key, _p, _s, clone = world
    unlock(clone, key, now=now0)
    with pytest.raises(GpgError, match="ended"):
        run(clone, dataclasses.replace(key, expires=T0), ["true"], now=now0)


def test_run_refuses_an_ended_key_before_any_change(world):
    key, _p, _s, clone = world
    with pytest.raises(GpgError, match="ended"):
        run(clone, dataclasses.replace(key, expires=T0), ["true"], now=now0)
    assert not GitCrypt.is_unlocked(clone)


def test_relock_is_capped_by_the_end_date(world, monkeypatch):
    key, _p, _s, clone = world
    soon = dataclasses.replace(key, expires=T0 + timedelta(minutes=3, seconds=30))
    assert relock_minutes(soon, now0) == 3
    assert relock_minutes(soon, now0, 2) == 2
    assert relock_minutes(key, now0) == 5
    assert relock_minutes(key, now0, 10_000) == 120
    assert relock_minutes(dataclasses.replace(key, expires=T0 + timedelta(days=9)), now0, 10_000) == gitcrypt.MAX_REMAIN
    with pytest.raises(GpgError, match="w key of org1/repo1 ends in less than a minute: nothing unlocked"):
        relock_minutes(dataclasses.replace(key, expires=T0 + timedelta(seconds=59)), now0)
    with pytest.raises(GpgError, match="org1/repo1 key of w ended 2030-01-01T12:00:00Z: nothing unlocked"):
        relock_minutes(dataclasses.replace(key, expires=T0), now0)
    asked = []
    monkeypatch.setattr(GitCrypt, "schedule_relock", staticmethod(lambda t, m, **kw: asked.append(m)))
    assert run(clone, soon, ["true"], now=now0) == 0
    assert asked == [3]  # the 60-minute fallback is capped the same way
    with pytest.raises(GpgError, match="less than a minute"):
        run(clone, dataclasses.replace(key, expires=T0 + timedelta(seconds=30)), ["true"], now=now0)
    assert not GitCrypt.is_unlocked(clone)


def test_s24_vocabulary():
    text = Path(tempgpg.__file__).read_text().lower()
    for word in ("profile", "twin", "login", "identity"):
        assert word not in text
