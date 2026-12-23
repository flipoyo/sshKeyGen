"""``genkey temp`` with gpg keys end to end: real ``gpg``, real ``git-crypt``, ``cli.main`` and an injected clock.

The admin is a genkey store (as in ``test_e2e_gpg.py``); two temporary keys are made for the repository, both added with
``crypt-add-user --public-key``; one session opens the repository with ``temp unlock``, the other with ``temp run``; the clock
then passes the end of one key: ``expire`` takes its secret away and says what stays, ``temp unlock`` refuses it, the repository
still lists it until the admin runs ``crypt-remove-user``, after which a fresh clone is closed to a copy of that key (kept here
as the file it had made before) and still open to the other key. The sessions run under a second ``HOME``, as another host.
Nothing reaches the real ``~/.gnupg``, ``~/.ssh`` or ``bw``; the relock scheduler is faked by the guard of ``conftest.py``.
No gpg-agent and no throwaway folder is left: the fixture of ``test_e2e_gpg.py`` checks it after every test.
Skipped when ``gpg`` or ``git-crypt`` is missing, or until the temporary gpg keys of lanes L1 and L2 are merged.
"""

from __future__ import annotations

import datetime as dt
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from sshKeyGen import cli, temp
from sshKeyGen.gitcrypt import GitCrypt

from .test_e2e_gpg import (  # noqa: F401  (fixtures used by name)
    SECRET,
    git,
    git_env,
    home_with_snap,
    no_gpg_leftover,
    world,
)

pytestmark = pytest.mark.skipif(
    shutil.which("gpg") is None or shutil.which("git-crypt") is None or not hasattr(temp, "check_kind")
    or not Path(temp.__file__).with_name("tempgpg.py").exists(),
    reason="gpg or git-crypt is missing, or the temporary gpg keys of lanes L1 and L2 are not merged yet")

NAME = "OWNER/secrets"


class Clock:
    def __init__(self):
        self.moment = dt.datetime.now(dt.UTC).replace(microsecond=0)

    def __call__(self):
        return self.moment

    def advance(self, **kw):
        self.moment += dt.timedelta(**kw)


@pytest.fixture
def clock(monkeypatch):
    clock = Clock()
    monkeypatch.setattr(cli, "_temp_now", clock)
    return clock


@pytest.fixture
def keys_dir(tmp_path):
    folder = tmp_path / "keys"
    folder.mkdir(mode=0o700)
    return folder


@pytest.fixture
def scratch_gnupg():
    """A scratch GNUPGHOME of the test for a person holding a copy of a secret; its gpg-agent is stopped, the folder removed."""
    folder = Path(tempfile.mkdtemp(prefix="gkg-", dir="/tmp"))
    folder.chmod(0o700)
    yield folder
    subprocess.run(["gpgconf", "--kill", "gpg-agent"], env={**os.environ, "GNUPGHOME": str(folder)}, check=False,
                   capture_output=True)
    shutil.rmtree(folder, ignore_errors=True)


def genkey_temp(capsys, *argv):
    code = cli.main(["temp", *argv])
    out = capsys.readouterr()
    return code, out.out, out.err


def unlock_with_a_copy(secret: bytes, tree: Path, home: Path):
    """What a copy of a secret does outside genkey: import it into a scratch home and run ``git-crypt unlock``."""
    env = {**os.environ, "GNUPGHOME": str(home)}
    (home / "gpg.conf").write_text("trust-model always\n")
    subprocess.run(["gpg", "--batch", "--import"], input=secret, env=env, check=True, capture_output=True)
    return subprocess.run(["git-crypt", "unlock"], cwd=tree, env=env, capture_output=True, text=True, check=False)


def test_two_temporary_gpg_keys_one_ends_and_the_admins_rotation_closes_it(world, clock, keys_dir, tmp_path, monkeypatch, capsys,  # noqa: F811
                                                                            scratch_gnupg):
    work = world.work_tree()
    # the admin: her own key makes the repository's first user; the secret is committed
    assert world.run(base_email(), ["gpg-create", "--name", NAME])[0] == 0
    admin_fp = world.fingerprint_of(base_email())
    assert world.run(base_email(), ["crypt-add-user", str(work), "--gpg", admin_fp, "--name", NAME])[0] == 0
    world.commit_secret(work)
    # two temporary keys, one for 1 hour and one for 3 hours
    fingerprints = {}
    for label, hours in (("ka", 1), ("kb", 3)):
        code, out, err = genkey_temp(capsys, "create", "--name", label, "--repo", NAME, "--kind", "gpg", "--lifetime", f"{hours}h",
                                     "--dir", str(keys_dir))
        assert code == 0, err
        lines = out.splitlines()
        assert lines[0] == f"{NAME} on github: {keys_dir / label / 'OWNER' / 'secrets'}  (gpg key)"
        fingerprints[label] = lines[1].removeprefix("fingerprint ")
        assert len(fingerprints[label]) == 40 and "-----BEGIN PGP PUBLIC KEY BLOCK-----" in out
        public = keys_dir / label / "OWNER" / "secrets" / "gpg" / "public.gpg"
        assert lines[-1].endswith(f"genkey crypt-add-user REPO --public-key {public}")
        code, out, err = world.run(base_email(), ["crypt-add-user", str(work), "--public-key", str(public), "--name", NAME])
        assert (code, out) == (0, f"added {fingerprints[label]} to {NAME}\n"), err
    git(work, "push", "-q", "origin", "HEAD:main")
    before_rotation = git(work, "rev-parse", "HEAD")
    code, out, _ = genkey_temp(capsys, "list", "--dir", str(keys_dir))
    assert code == 0 and [line.split("\t")[-1] for line in out.splitlines()[1:]] == ["gpg", "gpg"]
    copy_of_ka = (keys_dir / "ka" / "OWNER" / "secrets" / "gpg" / "secret.gpg").read_bytes()
    # the sessions run on another host (another HOME) and need no master password
    monkeypatch.setenv("HOME", str(tmp_path / "host2"))
    (tmp_path / "host2").mkdir()
    one, two = world.clone(tmp_path / "s1"), world.clone(tmp_path / "s2")
    code, out, err = genkey_temp(capsys, "unlock", str(one), "--name", "ka", "--dir", str(keys_dir))
    assert code == 0, err
    assert out.splitlines()[0] == f"unlocked {NAME} with the temporary key of ka" and out.splitlines()[1].startswith("relock: ")
    assert err.startswith("warning: the git-crypt key stays in .git/git-crypt/ of this repository until it relocks at ")
    assert (one / "secret.txt").read_bytes() == SECRET
    out_file = tmp_path / "out.txt"
    code, out, err = genkey_temp(capsys, "run", str(two), "--name", "kb", "--dir", str(keys_dir), "--", "sh", "-c",
                                 'cat "$1" > "$2"', "sh", str(two / "secret.txt"), str(out_file))
    assert code == 0, err
    assert out_file.read_bytes() == SECRET and GitCrypt.is_encrypted(two / "secret.txt")  # run relocks by itself
    assert cli.main(["crypt-lock", str(one)]) == 0
    capsys.readouterr()
    assert GitCrypt.is_encrypted(one / "secret.txt")
    # the clock passes the end of ka: its secret goes, and what stays is said with the exact command
    clock.advance(hours=1, minutes=1)
    code, out, _ = genkey_temp(capsys, "expire", "--dir", str(keys_dir))
    assert code == 0
    assert out.splitlines()[0].startswith(f"expired {NAME} of ka (gpg key) (ended ")
    assert (f"warning: {fingerprints['ka']} is still a user of {NAME} until the repository's admin runs "
            f"genkey crypt-remove-user REPO --gpg {fingerprints['ka']}: ") in out
    assert not (keys_dir / "ka" / "OWNER" / "secrets" / "gpg" / "secret.gpg").exists()
    assert (keys_dir / "kb" / "OWNER" / "secrets" / "gpg" / "secret.gpg").exists()
    code, out, err = genkey_temp(capsys, "unlock", str(one), "--name", "ka", "--dir", str(keys_dir))
    assert code == 1 and out == "" and GitCrypt.is_encrypted(one / "secret.txt")
    assert "ka" in err
    # the repository still lists the user until its admin removes it with a rotation
    monkeypatch.setenv("HOME", str(Path(os.environ["HOME"]).parent / "home"))
    code, out, _ = world.run(base_email(), ["crypt-users", str(work), "--name", NAME])
    assert fingerprints["ka"] in out
    code, out, err = world.run(base_email(), ["crypt-remove-user", str(work), "--gpg", fingerprints["ka"], "--name", NAME])
    assert code == 0, err
    git(work, "push", "-q", "origin", "HEAD:main")
    # a fresh clone is closed to the copy of ka, still open to kb; the commit before the rotation stays readable (said)
    fresh = world.clone(tmp_path / "fresh")
    done = unlock_with_a_copy(copy_of_ka, fresh, scratch_gnupg)
    assert done.returncode != 0 and GitCrypt.is_encrypted(fresh / "secret.txt")
    old = world.clone(tmp_path / "old")
    git(old, "checkout", "-q", before_rotation)
    assert unlock_with_a_copy(copy_of_ka, old, scratch_gnupg).returncode == 0
    assert (old / "secret.txt").read_bytes() == SECRET
    monkeypatch.setenv("HOME", str(tmp_path / "host2"))
    code, out, err = genkey_temp(capsys, "unlock", str(fresh), "--name", "kb", "--dir", str(keys_dir))
    assert code == 0, err
    assert (fresh / "secret.txt").read_bytes() == SECRET
    assert cli.main(["crypt-lock", str(fresh)]) == 0
    capsys.readouterr()


def base_email() -> str:
    from .test_e2e_gpg import ALICE

    return ALICE
