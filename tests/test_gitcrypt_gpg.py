# ruff: noqa: F811
# ruff: isort: skip_file
"""git-crypt in GPG mode, end to end with the real gpg 2.2 and git-crypt: users, unlock in a clone, removal with the
rotation, ``--no-rotate``, migration, every refusal before a change, a failure in the middle, the unlock paths of
``GitCrypt``. One scratch GNUPGHOME per person, in a throwaway folder on a tmpfs; no secret in a message."""

from __future__ import annotations

import base64
import subprocess

import pytest

from tests.test_gpg import (  # noqa: F401  (first: it stands in for GpgRecord until keygen.py has it; fixtures shared)
    alice,
    bob,
    carol,
    git,
    git_env,
    person,
    pytestmark,
    tmpfs_base,
)
from sshKeyGen import gpg
from sshKeyGen.gitcrypt import GitCrypt, GitCryptError
from sshKeyGen.gpg import GpgError

SECRET = b"the secret text\n"


def gpg_repo(path, first, origin="git@host.example:owner/name.git"):
    """A repository with git-crypt in GPG mode: ``first`` is its only user, ``secret.txt`` is committed encrypted."""
    path.mkdir(parents=True)
    git(path, "init", "-q")
    git(path, "remote", "add", "origin", origin)
    (path / ".gitattributes").write_text("secret.txt filter=git-crypt diff=git-crypt\n")
    git(path, "add", ".")
    git(path, "commit", "-qm", "attributes")
    assert gpg.add_user(path, first) == first.fingerprint
    (path / "secret.txt").write_bytes(SECRET)
    git(path, "add", ".")
    git(path, "commit", "-qm", "secret")
    return path


def head(tree):
    return git(tree, "rev-parse", "HEAD").stdout.decode().strip()


def snapshot(tree):
    """What a refusal must leave as it was: HEAD, status, the key, the user files, the bytes of the work tree."""
    key = GitCrypt.export(tree) if GitCrypt.is_unlocked(tree) else b""
    return (head(tree), git(tree, "status", "--porcelain").stdout, key, gpg.users(tree),
            (tree / "secret.txt").read_bytes(), sorted(p.name for p in (tree / ".git").iterdir() if p.name.startswith("git-crypt")))


def reads(tree):
    return (tree / "secret.txt").read_bytes() == SECRET


def clone(src, dst):
    git(src.parent, "clone", "-q", str(src), str(dst))
    return dst


def raw_unlock(tree, record):
    """git-crypt unlock with ``record``'s key, bypassing the engine's own user check: what git-crypt itself decides."""
    with gpg.throwaway_home() as home:
        env = {"GNUPGHOME": str(home)}
        gpg._gpg(home, ["--import"], bytes(record.secret))
        try:
            gpg._run(["git-crypt", "unlock"], tree, None, extra_env=env)
        except GitCryptError as exc:
            raise GpgError(str(exc)) from None


def test_two_persons_unlock_their_own_clone(tmp_path, alice, bob):
    tree = gpg_repo(tmp_path / "r", alice)
    gpg.add_user(tree, alice, public=bob.public)
    assert GitCrypt.is_unlocked(tree) and reads(tree)
    for who, label in ((alice, "a"), (bob, "b")):
        other = clone(tree, tmp_path / label)
        assert GitCrypt.is_encrypted(other / "secret.txt") and not GitCrypt.is_unlocked(other)
        gpg.unlock(other, who)
        assert GitCrypt.is_unlocked(other) and reads(other)


def test_unlock_refuses_a_stranger_and_an_unlocked_repository(tmp_path, alice, bob):
    tree = gpg_repo(tmp_path / "r", alice)
    with pytest.raises(GpgError, match="already unlocked"):
        gpg.unlock(tree, alice)
    other = clone(tree, tmp_path / "c")
    with pytest.raises(GpgError, match="is not a user of"):
        gpg.unlock(other, bob)
    assert GitCrypt.is_encrypted(other / "secret.txt")


def test_remove_with_rotation(tmp_path, alice, bob):
    tree = gpg_repo(tmp_path / "r", alice)
    gpg.add_user(tree, alice, public=bob.public)
    old_commit = head(tree)
    old_key = GitCrypt.export(tree)
    report = gpg.remove_user(tree, alice, bob.fingerprint)
    assert report == gpg.RotationReport(bob.fingerprint, (alice.fingerprint,), True)
    assert head(tree) != old_commit
    assert git(tree, "rev-parse", "HEAD~1").stdout.decode().strip() == old_commit  # one commit
    assert git(tree, "log", "-1", "--format=%s").stdout.decode().strip() == "rotate the key and remove a user"
    assert gpg.users(tree) == [alice.fingerprint]
    assert GitCrypt.export(tree) != old_key
    assert GitCrypt.is_unlocked(tree) and reads(tree)
    assert git(tree, "status", "--porcelain").stdout == b""
    assert not (tree / ".git" / gpg.ASIDE).exists()
    # a fresh clone of the new head: the remaining person unlocks, the removed one cannot
    ok = clone(tree, tmp_path / "ok")
    gpg.unlock(ok, alice)
    assert reads(ok)
    bad = clone(tree, tmp_path / "bad")
    with pytest.raises(GpgError):
        gpg.unlock(bad, bob)  # the engine's own check
    with pytest.raises(GpgError):
        raw_unlock(bad, bob)  # and git-crypt's: there is no file for them
    assert GitCrypt.is_encrypted(bad / "secret.txt") and not reads(bad)
    # the removed person still reads the old history with their own key
    old = clone(tree, tmp_path / "old")
    git(old, "checkout", "-q", old_commit)
    raw_unlock(old, bob)
    assert reads(old)


def test_remove_without_rotation_removes_the_file_only(tmp_path, alice, bob):
    tree = gpg_repo(tmp_path / "r", alice)
    gpg.add_user(tree, alice, public=bob.public)
    key = GitCrypt.export(tree)
    report = gpg.remove_user(tree, alice, bob.fingerprint, rotate=False)
    assert report == gpg.RotationReport(bob.fingerprint, (alice.fingerprint,), False)
    assert git(tree, "log", "-1", "--format=%s").stdout.decode().strip() == "remove a user"
    assert gpg.users(tree) == [alice.fingerprint]
    assert GitCrypt.export(tree) == key  # nothing revoked: the same repository key
    assert git(tree, "status", "--porcelain").stdout == b""
    ok = clone(tree, tmp_path / "ok")
    gpg.unlock(ok, alice)
    assert reads(ok)
    # the removed person's file is gone from the new head
    with pytest.raises(GpgError):
        raw_unlock(clone(tree, tmp_path / "bad"), bob)


def test_remove_by_key_id_and_three_users(tmp_path, alice, bob, carol):
    tree = gpg_repo(tmp_path / "r", alice)
    gpg.add_user(tree, alice, public=bob.public)
    gpg.add_user(tree, alice, public=carol.public)
    held = alice.__class__(**{**alice.__dict__, "users": {bob.fingerprint: bob.public, carol.fingerprint: carol.public}})
    report = gpg.remove_user(tree, held, bob.keyid.lower())
    assert report.remaining == tuple(sorted([alice.fingerprint, carol.fingerprint]))
    assert gpg.users(tree) == list(report.remaining)
    for who in (alice, carol):
        other = clone(tree, tmp_path / who.keyid)
        gpg.unlock(other, who)
        assert reads(other)


def test_every_refusal_comes_before_any_change(tmp_path, monkeypatch, alice, bob, carol):
    tree = gpg_repo(tmp_path / "r", alice)
    gpg.add_user(tree, alice, public=bob.public)
    before = snapshot(tree)
    secrets = [base64.b64encode(alice.secret).decode()[:30], alice.secret.hex()[:30], "PRIVATE KEY"]

    def refuse(match, *args, **kw):
        with pytest.raises(GpgError, match=match) as err:
            gpg.remove_user(tree, *args, **kw)
        assert not any(s in str(err.value) for s in secrets)
        assert snapshot(tree) == before

    refuse("is not a user of", alice, carol.fingerprint)
    refuse("is not a user of", alice, "zz")
    refuse("is not a user of", alice, carol.fingerprint, rotate=False)
    # the public key of the remaining user is not held (alice's record holds bob's, not another's)
    stranger = alice.__class__(**{**alice.__dict__, "fingerprint": carol.fingerprint, "public": carol.public})
    refuse("public key of .* is not held", stranger, bob.fingerprint)
    wrong = alice.__class__(**{**alice.__dict__, "users": {bob.fingerprint: carol.public}})
    refuse("public key of .* is not held", wrong, alice.fingerprint)
    monkeypatch.setattr(gpg, "_tmpfs_base", lambda: None)
    refuse("no tmpfs folder is available", alice, bob.fingerprint)
    monkeypatch.undo()
    # a dirty tree, staged or not
    (tree / "new.txt").write_text("x")
    with pytest.raises(GpgError, match="uncommitted changes"):
        gpg.remove_user(tree, alice, bob.fingerprint)
    git(tree, "add", "new.txt")
    with pytest.raises(GpgError, match="uncommitted changes"):
        gpg.remove_user(tree, alice, bob.fingerprint)
    git(tree, "rm", "-qf", "new.txt")
    assert snapshot(tree) == before
    # not a work tree
    with pytest.raises(GpgError, match="not a git work tree"):
        gpg.remove_user(tmp_path, alice, bob.fingerprint)
    with pytest.raises(GpgError, match="not a git work tree"):
        gpg.remove_user(tree / ".git", alice, bob.fingerprint)
    # locked
    git(tree, "status")
    subprocess.run(["git-crypt", "lock"], cwd=tree, check=True, capture_output=True)
    with pytest.raises(GpgError, match="is locked: unlock it first with genkey crypt-unlock"):
        gpg.remove_user(tree, alice, bob.fingerprint)


def test_the_last_user_cannot_be_removed(tmp_path, alice):
    tree = gpg_repo(tmp_path / "r", alice)
    before = snapshot(tree)
    for rotate in (True, False):
        with pytest.raises(GpgError, match="would have no user: nothing changed"):
            gpg.remove_user(tree, alice, alice.fingerprint, rotate=rotate)
    assert snapshot(tree) == before


@pytest.mark.parametrize("where", ["renormalize", "add-gpg-user", "commit"])
def test_a_failure_in_the_middle_restores_the_old_state(tmp_path, monkeypatch, alice, bob, carol, where):
    tree = gpg_repo(tmp_path / "r", alice)
    gpg.add_user(tree, alice, public=bob.public)
    gpg.add_user(tree, alice, public=carol.public)
    held = alice.__class__(**{**alice.__dict__, "users": {bob.fingerprint: bob.public, carol.fingerprint: carol.public}})
    before = snapshot(tree)
    if where == "renormalize":
        monkeypatch.setattr(gpg, "_renormalize", lambda tree: (_ for _ in ()).throw(GpgError("boom")))
    else:
        real = gpg._gitcrypt if where == "add-gpg-user" else gpg._git

        def failing(tree, *args, **kw):
            if where == "add-gpg-user" and args[0] == "add-gpg-user":
                raise GpgError("boom")
            if where == "commit" and args[0] == "commit" and "rotate the key and remove a user" in args:
                raise GpgError("boom")
            return real(tree, *args, **kw)

        monkeypatch.setattr(gpg, "_gitcrypt" if where == "add-gpg-user" else "_git", failing)
    with pytest.raises(GpgError, match="boom"):
        gpg.remove_user(tree, held, bob.fingerprint)
    monkeypatch.undo()
    assert snapshot(tree) == before
    assert reads(tree) and not (tree / ".git" / gpg.ASIDE).exists()
    # and the old state is whole: the removal can be done again
    assert gpg.remove_user(tree, held, bob.fingerprint).rotated
    ok = clone(tree, tmp_path / "ok")
    gpg.unlock(ok, carol)
    assert reads(ok)


def test_a_failure_while_unlocking_is_not_a_leak(tmp_path, monkeypatch, alice):
    tree = gpg_repo(tmp_path / "r", alice)
    other = clone(tree, tmp_path / "c")
    monkeypatch.setattr(gpg, "_gitcrypt", lambda *a, **k: (_ for _ in ()).throw(GpgError("git-crypt unlock failed")))
    with pytest.raises(GpgError) as err:
        gpg.unlock(other, alice)
    assert base64.b64encode(alice.secret).decode()[:30] not in str(err.value)


def test_migrate_from_a_symmetric_key(tmp_path, alice, bob):
    path = tmp_path / "r"
    path.mkdir()
    git(path, "init", "-q")
    git(path, "remote", "add", "origin", "git@host.example:owner/name.git")
    key = GitCrypt.init(path)
    (path / ".gitattributes").write_text("secret.txt filter=git-crypt diff=git-crypt\n")
    (path / "secret.txt").write_bytes(SECRET)
    git(path, "add", ".")
    git(path, "commit", "-qm", "first")
    old = head(path)
    report = gpg.migrate(path, alice, key, [bob.public])
    assert report.rotated and report.removed == ""
    assert set(report.remaining) == {alice.fingerprint, bob.fingerprint}
    assert git(path, "rev-parse", "HEAD~1").stdout.decode().strip() == old
    assert GitCrypt.export(path) != key
    assert GitCrypt.is_unlocked(path) and reads(path)
    assert git(path, "status", "--porcelain").stdout == b""
    for who in (alice, bob):
        other = clone(path, tmp_path / who.keyid)
        gpg.unlock(other, who)
        assert reads(other)
    # the old symmetric key no longer opens the new head
    stale = clone(path, tmp_path / "stale")
    keyfile = tmp_path / "old.key"
    keyfile.write_bytes(key)
    subprocess.run(["git-crypt", "unlock", str(keyfile)], cwd=stale, capture_output=True, check=False)
    assert not (stale / "secret.txt").exists() or not reads(stale)


def test_migrate_a_locked_repository_and_its_refusals(tmp_path, monkeypatch, alice):
    path = tmp_path / "r"
    path.mkdir()
    git(path, "init", "-q")
    git(path, "remote", "add", "origin", "git@host.example:owner/name.git")
    key = GitCrypt.init(path)
    (path / ".gitattributes").write_text("secret.txt filter=git-crypt diff=git-crypt\n")
    (path / "secret.txt").write_bytes(SECRET)
    git(path, "add", ".")
    git(path, "commit", "-qm", "first")
    subprocess.run(["git-crypt", "lock"], cwd=path, check=True, capture_output=True)
    before = (head(path), git(path, "status", "--porcelain").stdout)
    monkeypatch.setattr(gpg, "_tmpfs_base", lambda: None)
    with pytest.raises(GpgError, match="no tmpfs"):
        gpg.migrate(path, alice, key)
    monkeypatch.undo()
    with pytest.raises(GpgError, match="not a git work tree"):
        gpg.migrate(tmp_path, alice, key)
    wrong = b"\0" * len(key)
    with pytest.raises(GpgError):
        gpg.migrate(path, alice, wrong)
    assert (head(path), git(path, "status", "--porcelain").stdout) == before
    gpg.migrate(path, alice, key)
    assert reads(path) and gpg.users(path) == [alice.fingerprint]
    with pytest.raises(GpgError, match="already has GPG users"):
        gpg.migrate(path, alice, key)


def test_gitcrypt_unlocks_by_the_gpg_key_when_asked(tmp_path, capfd, alice):
    tree = gpg_repo(tmp_path / "r", alice)
    other = clone(tree, tmp_path / "c")
    report = GitCrypt.unlock_timed(other, b"", 5, unlocker=lambda t: gpg.unlock(t, alice))
    assert report.minutes == 5 and GitCrypt.is_unlocked(other) and reads(other)
    subprocess.run(["git-crypt", "lock"], cwd=other, check=True, capture_output=True)
    code = GitCrypt.run(other, b"", ["cat", str(other / "secret.txt")], unlocker=lambda t: gpg.unlock(t, alice))
    assert code == 0
    assert capfd.readouterr().out.encode() == SECRET
    assert not GitCrypt.is_unlocked(other) and GitCrypt.is_encrypted(other / "secret.txt")  # relocked


def test_run_leaves_an_unlocked_repository_as_found(tmp_path, alice):
    tree = gpg_repo(tmp_path / "r", alice)
    assert GitCrypt.run(tree, b"", ["true"], unlocker=lambda t: pytest.fail("must not unlock")) == 0
    assert GitCrypt.is_unlocked(tree)
