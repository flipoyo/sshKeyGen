"""G1-e2e of the GitCryptGpg plan: git-crypt in GPG mode from one host to another, with the real modules.

Real ``git-crypt`` and real ``gpg`` in temporary repositories (the throwaway ``GNUPGHOME`` of ``genkey`` lives on a tmpfs
and is gone at the end of each call), a second temporary ``HOME`` standing for another host, and our own fictitious
wallet (``tests/fakes/bw``). Two persons are two genkey stores (two e-mails, two master passwords); a person's public key
is what ``genkey gpg-create`` printed. Nothing reaches the real ``bw``, ``~/.gnupg``, ``~/.ssh``, a timer or a server;
the relock scheduler is faked by the guard of ``conftest.py``, so a repository is closed with ``genkey crypt-lock``.
No e-mail below is real. Skipped when ``gpg`` or ``git-crypt`` is missing, or until ``sshKeyGen.gpg`` can be imported.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import warnings
from pathlib import Path

import pytest

pytest.importorskip("sshKeyGen.gpg", reason="the GPG engine (lane L2) is not merged yet")

from sshKeyGen import KeyGen, cli
from sshKeyGen.gitcrypt import GitCrypt, GitCryptError

from . import test_e2e_fake_bw as base
from .test_e2e_fake_bw import T1, assert_s15, clock, new_host

pytestmark = pytest.mark.skipif(shutil.which("gpg") is None or shutil.which("git-crypt") is None,
                                reason="gpg or git-crypt is not installed")

wallet = base.wallet  # the fake-bw fixtures, by name
home_with_snap = base.home_with_snap

PASSWORD = "correct horse battery staple 42"
BOB_PASSWORD = "another long master password 7"
ALICE, BOB = "me@x.org", "you@y.org"
NAME = "OWNER/secrets"
SECRET = b"hello secret\n"


@pytest.fixture(autouse=True)
def git_env(monkeypatch):
    for key, value in {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
                       "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_GLOBAL": "/dev/null",
                       "GIT_CONFIG_SYSTEM": "/dev/null"}.items():
        monkeypatch.setenv(key, value)


@pytest.fixture(autouse=True)
def no_gpg_leftover():
    """A throwaway home and the gpg-agent started for it are gone at the end of every test (S19)."""
    yield
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            try:
                line = (entry / "cmdline").read_bytes().replace(b"\0", b" ")
            except OSError:
                continue
            assert b"genkey-gpg-" not in line, line
    for root in (Path("/dev/shm"), Path(os.environ.get("XDG_RUNTIME_DIR", "/nonexistent"))):
        if root.is_dir():
            assert not list(root.glob("genkey-gpg-*"))


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def genkey(capsys, argv, *secrets):
    """cli.main in this process; the master password on --password-fd (before a ``--``, as crypt-run needs)."""
    read, write = os.pipe()
    os.write(write, "".join(s + "\n" for s in secrets).encode())
    os.close(write)
    argv = list(argv)
    at = argv.index("--") if "--" in argv else len(argv)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            code = cli.main([*argv[:at], "--password-fd", str(read), *argv[at:]])
    finally:
        os.close(read)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def key_gen(email: str, password: str) -> KeyGen:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        return KeyGen(email, password)


class World:
    """Alice and Bob, each a genkey store, and the repository's remote on a folder."""

    def __init__(self, tmp_path: Path, monkeypatch, capsys):
        self.tmp, self.monkeypatch, self.capsys = tmp_path, monkeypatch, capsys
        self.remote = tmp_path / "forge" / "OWNER" / "secrets.git"
        self.remote.parent.mkdir(parents=True)
        git(tmp_path, "init", "-q", "--bare", "-b", "main", str(self.remote))
        self.stores = {ALICE: Path(os.environ["ATCGS_UKEYS"]), BOB: tmp_path / "ukeys-bob"}

    def as_person(self, email: str, store: Path | None = None) -> str:
        self.monkeypatch.setenv("ATCGS_UKEYS", str(store or self.stores[email]))
        return PASSWORD if email == ALICE else BOB_PASSWORD

    def run(self, email: str, argv, store: Path | None = None):
        password = self.as_person(email, store)
        argv = list(argv)
        at = argv.index("--") if "--" in argv else len(argv)
        return genkey(self.capsys, [*argv[:at], "--email", email, *argv[at:]], password)

    def work_tree(self) -> Path:
        work = self.tmp / "work"
        work.mkdir()
        git(work, "init", "-q", "-b", "main")
        git(work, "remote", "add", "origin", str(self.remote))
        (work / ".gitattributes").write_text("secret.txt filter=git-crypt diff=git-crypt\n")
        git(work, "add", ".")
        git(work, "commit", "-qm", "attributes")
        return work

    def public_key_of(self, email: str, name: str = NAME) -> Path:
        """The person makes their GPG key for the repository; what they hand over is the public key printed."""
        code, out, err = self.run(email, ["gpg-create", "--name", name])
        assert code == 0, err
        lines = out.splitlines()
        block = lines[lines.index("-----BEGIN PGP PUBLIC KEY BLOCK-----"):lines.index("-----END PGP PUBLIC KEY BLOCK-----") + 1]
        path = self.tmp / f"{email.split('@')[0]}.asc"
        path.write_text("\n".join(block) + "\n")
        return path

    def fingerprint_of(self, email: str) -> str:
        code, out, _ = self.run(email, ["gpg-list"])
        assert code == 0
        return out.split()[1]

    def clone(self, where: Path) -> Path:
        git(self.tmp, "clone", "-q", str(self.remote), str(where))
        return where

    def commit_secret(self, work: Path, text: bytes = SECRET) -> str:
        (work / "secret.txt").write_bytes(text)
        git(work, "add", ".")
        git(work, "commit", "-qm", "secret")
        git(work, "push", "-q", "origin", "HEAD:main")
        return git(work, "rev-parse", "HEAD")


@pytest.fixture
def world(tmp_path, monkeypatch, capsys, home_with_snap):
    base.make_store()  # Alice's UniversalKey: the main identity of her backup
    return World(tmp_path, monkeypatch, capsys)


def unlock_reads_secret(world: World, email: str, tree: Path, store: Path | None = None) -> None:
    code, out, err = world.run(email, ["crypt-unlock", str(tree), "--name", NAME], store)
    assert code == 0, err
    assert (tree / "secret.txt").read_bytes() == SECRET
    assert_s15(out)


def lock(world: World, tree: Path) -> None:
    code = cli.main(["crypt-lock", str(tree)])  # asks no password
    assert code == 0, world.capsys.readouterr().err
    world.capsys.readouterr()
    assert GitCrypt.is_encrypted(tree / "secret.txt")


# --- the whole story: two users, a second host, one removed with a rotation ---------------------------------


def test_two_users_a_second_host_and_a_removal_with_rotation(world, wallet, tmp_path, monkeypatch, capsys):
    clock(monkeypatch, T1)
    home1, store1 = os.environ["HOME"], Path(os.environ["ATCGS_UKEYS"])
    work = world.work_tree()
    alice_uid = key_gen(ALICE, PASSWORD).uid
    # Alice makes her key and the repository's first user (git-crypt is set up by that first add)
    code, out, err = world.run(ALICE, ["gpg-create", "--name", NAME])
    assert code == 0 and out.splitlines()[0] == f"created a GPG key for {NAME}", err
    alice_fp = world.fingerprint_of(ALICE)
    assert (code := world.run(ALICE, ["crypt-add-user", str(work), "--gpg", alice_fp, "--name", NAME])[0]) == 0
    world.commit_secret(work)
    # Bob hands his public key over; Alice adds him
    bob_key = world.public_key_of(BOB)
    bob_fp = world.fingerprint_of(BOB)
    code, out, err = world.run(ALICE, ["crypt-add-user", str(work), "--public-key", str(bob_key), "--name", NAME])
    assert (code, out) == (0, f"added {bob_fp} to {NAME}\n"), err
    git(work, "push", "-q", "origin", "HEAD:main")
    with_bob = git(work, "rev-parse", "HEAD")
    code, out, _ = world.run(ALICE, ["crypt-users", str(work), "--name", NAME])
    assert out.splitlines() == sorted([f"{alice_fp}  (this store)", bob_fp])
    assert_s15(out)
    # the sealed file travels through the wallet to another host, unchanged
    gpg_file = Path(os.environ["ATCGS_UKEYS"]) / f"{alice_uid}.gpg.ukey"
    original = gpg_file.read_bytes()
    code, out_create, err = world.run(ALICE, ["bck-up", "create", "--to-wallet"])
    assert code == 0, err
    new_host(tmp_path, monkeypatch, "host2")
    (tmp_path / "host2" / "snap" / "bw" / "common").mkdir(parents=True, exist_ok=True)
    code, out_load, err = world.run(ALICE, ["bck-up", "load", "--from-wallet"], store=Path(os.environ["ATCGS_UKEYS"]))
    assert code == 0, err
    assert (Path(os.environ["ATCGS_UKEYS"]) / gpg_file.name).read_bytes() == original
    assert_s15(out_create, out_load)
    # host 2: the repository is cloned locked; Alice unlocks it by her GPG key alone, no symmetric key anywhere
    host2 = world.stores[ALICE] = Path(os.environ["ATCGS_UKEYS"])
    assert key_gen(ALICE, PASSWORD).crypt_names() == [] and not list(host2.glob("*.crypt.ukey"))
    clone = world.clone(tmp_path / "host2" / "clone")
    assert GitCrypt.is_encrypted(clone / "secret.txt")
    unlock_reads_secret(world, ALICE, clone)
    lock(world, clone)
    code, _, err = world.run(ALICE, ["crypt-run", str(clone), "--name", NAME, "--", "sh", "-c",
                                            f"test \"$(cat {clone / 'secret.txt'})\" = '{SECRET.decode().strip()}'"])
    assert code == 0, err
    assert GitCrypt.is_encrypted(clone / "secret.txt") and not GitCrypt.is_unlocked(clone)
    # Bob, on his own store, unlocks the same clone
    unlock_reads_secret(world, BOB, clone)
    lock(world, clone)
    # Alice removes Bob, with the rotation, in her working copy (still unlocked, clean)
    monkeypatch.setenv("HOME", home1)  # back on the first host
    world.stores[ALICE] = store1
    code, out, err = world.run(ALICE, ["crypt-remove-user", str(work), "--gpg", bob_fp[-16:].lower(), "--name", NAME])
    assert code == 0, err
    assert out.splitlines()[0] == f"removed {bob_fp} from {NAME}"
    assert out.splitlines()[1] == "rotated the repository key: 1 user(s) remain, every file re-encrypted, committed"
    assert f"warning: {bob_fp} keeps anything it already read" in out.splitlines()[2]
    assert_s15(out)
    git(work, "push", "-q", "origin", "HEAD:main")
    # a fresh clone: Alice still unlocks it, Bob cannot
    fresh = world.clone(tmp_path / "fresh")
    unlock_reads_secret(world, ALICE, fresh)
    lock(world, fresh)
    code, _, err = world.run(BOB, ["crypt-unlock", str(fresh), "--name", NAME])
    assert code == 1 and f"is not a user of {NAME}" in err
    assert GitCrypt.is_encrypted(fresh / "secret.txt") and not GitCrypt.is_unlocked(fresh)
    # Bob, with his own key, still reads the old commits: the removal revokes nothing already granted
    old = world.clone(tmp_path / "old")
    git(old, "checkout", "-q", with_bob)
    unlock_reads_secret(world, BOB, old)


def test_removal_without_rotation_removes_the_file_and_says_it_revokes_nothing(world, capsys, tmp_path):
    work = world.work_tree()
    world.run(ALICE, ["gpg-create", "--name", NAME])
    alice_fp = world.fingerprint_of(ALICE)
    assert world.run(ALICE, ["crypt-add-user", str(work), "--gpg", alice_fp, "--name", NAME])[0] == 0
    world.commit_secret(work)
    bob_key = world.public_key_of(BOB)
    bob_fp = world.fingerprint_of(BOB)
    assert world.run(ALICE, ["crypt-add-user", str(work), "--public-key", str(bob_key), "--name", NAME])[0] == 0
    # a second add of the same key, and the removal of the last user, are refused
    code, _, err = world.run(ALICE, ["crypt-add-user", str(work), "--public-key", str(bob_key), "--name", NAME])
    assert code == 1 and f"{bob_fp} is already a user of {NAME}" in err
    code, out, err = world.run(ALICE, ["crypt-remove-user", str(work), "--gpg", bob_fp, "--no-rotate", "--name", NAME])
    assert code == 0, err
    assert out.splitlines() == [
        f"removed {bob_fp} from {NAME} (committed)",
        ("warning: --no-rotate revokes nothing already granted: the old key still opens the old history "
         "and every clone that holds it")]
    assert world.run(ALICE, ["crypt-users", str(work), "--name", NAME])[1] == f"{alice_fp}  (this store)\n"
    code, _, err = world.run(ALICE, ["crypt-remove-user", str(work), "--gpg", alice_fp, "--name", NAME])
    assert code == 1 and "would have no user" in err
    assert world.run(ALICE, ["crypt-users", str(work), "--name", NAME])[1] == f"{alice_fp}  (this store)\n"


def test_a_removal_refuses_a_locked_repository_and_a_dirty_one_before_any_change(world, tmp_path):
    work = world.work_tree()
    world.run(ALICE, ["gpg-create", "--name", NAME])
    alice_fp = world.fingerprint_of(ALICE)
    assert world.run(ALICE, ["crypt-add-user", str(work), "--gpg", alice_fp, "--name", NAME])[0] == 0
    world.commit_secret(work)
    bob_key = world.public_key_of(BOB)
    bob_fp = world.fingerprint_of(BOB)
    assert world.run(ALICE, ["crypt-add-user", str(work), "--public-key", str(bob_key), "--name", NAME])[0] == 0
    head = git(work, "rev-parse", "HEAD")
    (work / "notes.txt").write_text("uncommitted")
    code, _, err = world.run(ALICE, ["crypt-remove-user", str(work), "--gpg", bob_fp, "--name", NAME])
    assert code == 1 and "uncommitted" in err or "changes" in err
    assert git(work, "rev-parse", "HEAD") == head and bob_fp in world.run(ALICE, ["crypt-users", str(work), "--name", NAME])[1]
    (work / "notes.txt").unlink()
    lock(world, work)
    code, _, err = world.run(ALICE, ["crypt-remove-user", str(work), "--gpg", bob_fp, "--name", NAME])
    assert code == 1 and err.strip() == f"genkey: {NAME} is locked: unlock it first with genkey crypt-unlock"


# --- crypt-migrate: a symmetric key becomes GPG users -----------------------------------------------------------


def test_migrate_leaves_no_symmetric_key_and_the_old_key_opens_nothing_new(world, tmp_path):
    work = world.work_tree()
    code, _, err = world.run(ALICE, ["crypt-init", str(work), "--name", NAME])
    assert code == 0, err
    first = world.commit_secret(work)
    kg = key_gen(ALICE, PASSWORD)
    old_key = kg.crypt_get(NAME)
    lock(world, work)
    world.run(ALICE, ["gpg-create", "--name", NAME])
    bob_key = world.public_key_of(BOB)
    code, out, err = world.run(ALICE, ["crypt-migrate", str(work), "--public-key", str(bob_key), "--name", NAME])
    assert code == 0, err
    assert out.splitlines() == [
        f"moved {NAME} to GPG mode: new repository key, 2 user(s), committed",
        f"removed the symmetric key of {NAME} from the crypt store",
        "warning: the old key still opens the old history and any clone that holds it: change the secrets inside"]
    assert_s15(out)
    assert key_gen(ALICE, PASSWORD).crypt_names() == []  # none in the store
    git(work, "push", "-q", "origin", "HEAD:main")
    lock(world, work)
    assert not [p for p in (work / ".git" / "git-crypt").rglob("*") if p.is_file()]  # no key left on the host
    fresh = world.clone(tmp_path / "fresh")
    try:
        GitCrypt.unlock(fresh, old_key)
    except GitCryptError:
        pass
    # the old key does not open the new head: whatever git-crypt left, the secret is not readable
    assert not (fresh / "secret.txt").exists() or (fresh / "secret.txt").read_bytes() != SECRET
    fresh = world.clone(tmp_path / "fresh2")  # a clone the old key never touched
    unlock_reads_secret(world, ALICE, fresh)
    lock(world, fresh)
    unlock_reads_secret(world, BOB, fresh)
    lock(world, fresh)
    old = world.clone(tmp_path / "old")
    git(old, "checkout", "-q", first)
    GitCrypt.unlock(old, old_key)  # the old history stays readable with the old key, as said
    assert (old / "secret.txt").read_bytes() == SECRET


def test_migrate_refuses_when_the_crypt_store_holds_no_key(world, tmp_path):
    work = world.work_tree()
    world.run(ALICE, ["gpg-create", "--name", NAME])
    code, _, err = world.run(ALICE, ["crypt-migrate", str(work), "--name", NAME])
    assert code == 1 and err.strip() == f"genkey: {NAME} holds no symmetric key in the crypt store: nothing to move"


def test_a_public_key_file_with_no_key_is_refused_and_nothing_is_made(world, tmp_path):
    work = world.work_tree()
    world.run(ALICE, ["gpg-create", "--name", NAME])
    bad = tmp_path / "bad.asc"
    bad.write_text("not a key\n")
    code, _, err = world.run(ALICE, ["crypt-add-user", str(work), "--public-key", str(bad), "--name", NAME])
    assert code == 1 and "the public key file holds no usable key" in err
    assert not (work / ".git-crypt").exists()
