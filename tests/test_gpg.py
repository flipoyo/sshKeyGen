"""The GPG engine (I2): the throwaway home, a key, a user, the list of users. The real gpg 2.2 and git-crypt, in temporary
repositories; a scratch GNUPGHOME in a fresh 0700 folder on a tmpfs, never the owner's ~/.gnupg, keyring or agent."""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import pytest

import sshKeyGen.keygen as _keygen

if not hasattr(_keygen, "GpgRecord"):  # L1's record is merged by the lead; until then a stand-in of the frozen shape (I1)
    from collections.abc import Mapping

    @dataclass(frozen=True)
    class GpgRecord:
        keyid: str
        fingerprint: str
        created: str
        secret: bytes = field(repr=False)
        public: bytes = b""
        users: Mapping[str, bytes] = field(default_factory=dict)

    _keygen.GpgRecord = GpgRecord  # type: ignore[attr-defined]

from sshKeyGen import gpg
from sshKeyGen.gpg import GpgError, make_key, throwaway_home
from sshKeyGen.secret import _tmpfs_folder

pytestmark = pytest.mark.skipif(
    shutil.which("gpg") is None or shutil.which("git-crypt") is None or shutil.which("gpgconf") is None,
    reason="gpg, gpgconf or git-crypt is not installed",
)

REAL_BASE = _tmpfs_folder() if shutil.which("gpg") else None
NAME = "OWNER/NAME"


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def agents_for(folder: Path) -> list[str]:
    """gpg-agent processes started for a home under ``folder`` (their command line holds the home)."""
    out = subprocess.run(["pgrep", "-af", "gpg-agent"], capture_output=True, text=True, check=False).stdout
    return [line for line in out.splitlines() if str(folder) in line]


@pytest.fixture(autouse=True)
def tmpfs_base(monkeypatch):
    """Every throwaway home of a test is made in the test's own folder on a tmpfs, checked empty at the end."""
    if REAL_BASE is None:
        pytest.skip("no tmpfs folder on this machine")
    base = Path(tempfile.mkdtemp(prefix="gpgtest-", dir=REAL_BASE))
    monkeypatch.setattr(gpg, "_tmpfs_base", lambda: base)
    yield base
    left = sorted(p.name for p in base.iterdir())
    agents = agents_for(base)
    shutil.rmtree(base, ignore_errors=True)
    assert left == [], f"throwaway folders left behind: {left}"
    assert agents == [], f"gpg-agent left running: {agents}"


@pytest.fixture(autouse=True)
def git_env(monkeypatch, isolated):
    for key, value in {
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
    }.items():
        monkeypatch.setenv(key, value)


_KEYS: dict[str, object] = {}


def person(label: str):
    """One GPG key per person, made once for the whole run (a key takes about a second to make)."""
    if label not in _KEYS:
        _KEYS[label] = make_key(f"{NAME}-{label}")
    return _KEYS[label]


@pytest.fixture
def alice(tmpfs_base):
    return person("alice")


@pytest.fixture
def bob(tmpfs_base):
    return person("bob")


@pytest.fixture
def carol(tmpfs_base):
    return person("carol")


def test_throwaway_home_is_private_and_gone(tmpfs_base):
    with throwaway_home() as home:
        assert home.parent == tmpfs_base
        assert (home.stat().st_mode & 0o777) == 0o700
        assert (home / "gpg.conf").read_text().strip() == "trust-model always"
        assert ((home / "gpg.conf").stat().st_mode & 0o777) == 0o600
    assert not home.exists()


def test_throwaway_home_is_removed_after_an_error_and_stops_the_agent(tmpfs_base):
    with pytest.raises(RuntimeError), throwaway_home() as home:
        subprocess.run(["gpg", "--batch", "--list-keys"], env=dict(os.environ, GNUPGHOME=str(home)), check=True,
                       capture_output=True)
        subprocess.run(["gpg-connect-agent", "/bye"], env=dict(os.environ, GNUPGHOME=str(home)), check=False,
                       capture_output=True)
        assert agents_for(home)  # gpg-agent started for it
        raise RuntimeError("boom")
    assert not home.exists()
    assert agents_for(home) == []


def test_throwaway_home_refuses_without_a_tmpfs(monkeypatch, tmp_path):
    monkeypatch.setattr(gpg, "_tmpfs_base", lambda: None)
    with pytest.raises(GpgError, match="no tmpfs folder is available for a GPG key: nothing done"), throwaway_home():
        pytest.fail("must not run")
    # a given base that is no tmpfs is refused too
    monkeypatch.setattr(gpg, "is_tmpfs", lambda p: False)
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(GpgError, match="no tmpfs"), throwaway_home(base=plain):
        pytest.fail("must not run")
    assert list(plain.iterdir()) == []


def test_make_key_gives_a_sealed_ready_record(alice):
    assert len(alice.fingerprint) == 40 and alice.fingerprint == alice.fingerprint.upper()
    assert alice.keyid == alice.fingerprint[-16:]
    assert len(alice.created) == 10 and alice.created[4] == "-"
    assert alice.secret and alice.public and alice.secret != alice.public
    assert alice.secret.hex() not in repr(alice) and repr(alice.secret) not in repr(alice)
    assert dict(alice.users) == {}


def test_a_key_has_no_passphrase_and_two_keys_differ(alice, bob):
    assert alice.fingerprint != bob.fingerprint
    with throwaway_home() as home:  # the secret key imports and signs with no passphrase asked
        env = dict(os.environ, GNUPGHOME=str(home))
        subprocess.run(["gpg", "--batch", "--import"], input=alice.secret, env=env, check=True, capture_output=True)
        done = subprocess.run(["gpg", "--batch", "--no-tty", "--pinentry-mode", "error", "--clearsign"], input=b"x",
                              env=env, capture_output=True, check=False)
        assert done.returncode == 0 and b"BEGIN PGP SIGNED MESSAGE" in done.stdout


def test_make_key_refuses_a_bad_name_and_no_tmpfs(monkeypatch):
    with pytest.raises(GpgError):
        make_key("")
    with pytest.raises(GpgError):
        make_key("a\nb")
    monkeypatch.setattr(gpg, "_tmpfs_base", lambda: None)
    with pytest.raises(GpgError, match="no tmpfs"):
        make_key(NAME)


def test_the_secret_never_reaches_an_argument_an_environment_value_or_a_message(monkeypatch, tmp_path, alice):
    seen: list[tuple[list[str], dict[str, str]]] = []
    real = gpg._run

    def spy(args, cwd, data=None, *, extra_env=None):
        seen.append((list(args), dict(extra_env or {})))
        return real(args, cwd, data, extra_env=extra_env)

    monkeypatch.setattr(gpg, "_run", spy)
    key = make_key(f"{NAME}-spy")
    from tests.test_gitcrypt_gpg import clone, gpg_repo

    tree = gpg_repo(tmp_path / "r", alice)
    gpg.unlock(clone(tree, tmp_path / "c"), alice)
    pieces = [base64.b64encode(key.secret).decode()[:40], base64.b64encode(alice.secret).decode()[:40],
              key.secret.hex()[:40], alice.secret.hex()[:40]]
    assert seen
    for args, env in seen:
        joined = " ".join(args) + " " + " ".join(env.values())
        assert all(p not in joined for p in pieces)
        assert b"PRIVATE KEY" not in joined.encode()


def test_users_lists_sorted_fingerprints(tmp_path, alice, bob):
    from tests.test_gitcrypt_gpg import gpg_repo

    tree = gpg_repo(tmp_path / "r", alice)
    assert gpg.users(tree) == [alice.fingerprint]
    fp = gpg.add_user(tree, bob)
    assert fp == bob.fingerprint
    assert gpg.users(tree) == sorted([alice.fingerprint, bob.fingerprint])
    assert gpg.users(tmp_path / "nowhere") == []


def test_add_user_with_a_public_key_only(tmp_path, alice, bob):
    from tests.test_gitcrypt_gpg import gpg_repo

    tree = gpg_repo(tmp_path / "r", alice)
    assert gpg.add_user(tree, alice, public=bob.public) == bob.fingerprint
    assert bob.fingerprint in gpg.users(tree)


def test_add_user_refuses_before_any_change(tmp_path, monkeypatch, alice, bob):
    from tests.test_gitcrypt_gpg import gpg_repo, snapshot

    tree = gpg_repo(tmp_path / "r", alice)
    before = snapshot(tree)
    with pytest.raises(GpgError, match="is already a user of"):
        gpg.add_user(tree, alice)
    with pytest.raises(GpgError, match="no usable key"):
        gpg.add_user(tree, alice, public=b"not a key")
    (tree / "dirty.txt").write_text("x")
    with pytest.raises(GpgError, match="uncommitted changes"):
        gpg.add_user(tree, bob)
    (tree / "dirty.txt").unlink()
    monkeypatch.setattr(gpg, "_tmpfs_base", lambda: None)
    with pytest.raises(GpgError, match="no tmpfs"):
        gpg.add_user(tree, bob)
    with pytest.raises(GpgError, match="not a git work tree"):
        gpg.add_user(tmp_path, bob)
    assert snapshot(tree) == before
