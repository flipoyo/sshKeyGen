"""secret.py (A4): read_secret, wipe, is_tmpfs and adopt_from_wallet, with an in-memory wallet.

No real ``bw`` is ever run: the adapter is a fake. The git-crypt end-to-end test is skipped
when git-crypt is not installed. A git-crypt key never rests on a filesystem: the tests compare
the home and temporary trees before and after.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from sshKeyGen import secret
from sshKeyGen.gitcrypt import GitCrypt, GitCryptError, LockReport
from sshKeyGen.keygen import KeyGenError
from sshKeyGen.secret import (
    AttachmentSource,
    FdSource,
    PromptSource,
    adopt_from_wallet,
    is_tmpfs,
    read_secret,
    wipe,
)

KEY = bytes(range(1, 200)) * 2


class FakeWallet:
    def __init__(self, data: bytes = KEY, error: Exception | None = None):
        self.data = data
        self.error = error
        self.calls: list[tuple[str, str | None]] = []

    def read_attachment(self, item, name=None):
        self.calls.append((item, name))
        if self.error:
            raise self.error
        return bytearray(self.data)


def fd_with(data: bytes) -> int:
    read, write = os.pipe()
    os.write(write, data)
    os.close(write)
    return read


# --- read_secret, wipe ------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [(b"abc\n", b"abc"), (b"abc", b"abc"), (b"abc\nrest\n", b"abc"), (b"a b\r\n", b"a b")])
def test_fd_source_reads_to_eof_or_newline(raw, expected):
    fd = fd_with(raw)
    try:
        buf = read_secret(FdSource(fd))
    finally:
        os.close(fd)
    assert isinstance(buf, bytearray) and bytes(buf) == expected


@pytest.mark.parametrize("raw", [b"", b"\n"])
def test_empty_secret_is_refused(raw):
    fd = fd_with(raw)
    try:
        with pytest.raises(KeyGenError):
            read_secret(FdSource(fd))
    finally:
        os.close(fd)


def test_prompt_source_uses_getpass(monkeypatch):
    asked = []
    monkeypatch.setattr(secret.getpass, "getpass", lambda prompt: asked.append(prompt) or "pw value")
    assert bytes(read_secret(PromptSource("Master password: "))) == b"pw value"
    assert asked == ["Master password: "]


def test_attachment_source_reads_through_the_adapter():
    wallet = FakeWallet()
    buf = read_secret(AttachmentSource(wallet, "item one", "key.bin"))
    assert bytes(buf) == KEY and wallet.calls == [("item one", "key.bin")]


def test_wipe_zeroes_and_clears_and_is_idempotent():
    buf = bytearray(b"secret")
    view = memoryview(buf)
    assert bytes(view) == b"secret"
    view.release()
    wipe(buf)
    assert buf == bytearray()
    wipe(buf)
    assert len(buf) == 0


# --- is_tmpfs ---------------------------------------------------------------

def test_is_tmpfs_reads_the_mount_table(tmp_path, monkeypatch):
    table = (
        "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        "30 20 0:25 / /dev/shm rw - tmpfs tmpfs rw\n"
        "31 20 0:26 / /run/user/1000 rw - ramfs none rw\n"
        "32 30 8:2 / /dev/shm/disk rw - ext4 /dev/sdb rw\n"
    )
    real = open

    def fake_open(path, *args, **kwargs):
        if path == "/proc/self/mountinfo":
            path = mount
        return real(path, *args, **kwargs)

    mount = tmp_path / "mountinfo"
    mount.write_text(table)
    monkeypatch.setattr("builtins.open", fake_open)
    assert is_tmpfs(Path("/dev/shm/x")) is True
    assert is_tmpfs(Path("/run/user/1000")) is True
    assert is_tmpfs(Path("/dev/shm/disk/x")) is False
    assert is_tmpfs(Path("/home/me")) is False


def test_is_tmpfs_false_without_a_mount_table(monkeypatch):
    def refuse(*args, **kwargs):
        raise OSError("no /proc")

    monkeypatch.setattr("builtins.open", refuse)
    assert is_tmpfs(Path("/dev/shm")) is False


# --- adopt_from_wallet with a fake git-crypt --------------------------------

class FakeGitCrypt:
    """Stands for GitCrypt: records the order of the calls and the key it was given."""

    def __init__(self, unlocked=False, unlock_error=None, skipped=False):
        self.unlocked = unlocked
        self.unlock_error = unlock_error
        self.skipped = skipped
        self.log: list[str] = []
        self.keys: list[bytes] = []

    def repo_name(self, work_tree):
        self.log.append("repo_name")
        return "OWNER/secrets"

    def is_unlocked(self, work_tree):
        return self.unlocked

    def unlock(self, work_tree, key):
        self.log.append("unlock")
        self.keys.append(bytes(key))
        if self.unlock_error:
            raise self.unlock_error
        self.unlocked = True

    def lock_all(self, directory):
        self.log.append("lock_all")
        if self.skipped:
            return LockReport([], [(Path(directory), "uncommitted changes")], [])
        self.unlocked = False
        return LockReport([Path(directory)], [], [])


@pytest.fixture
def fake_gc(monkeypatch):
    def install(**kwargs):
        fake = FakeGitCrypt(**kwargs)
        for name in ("repo_name", "is_unlocked", "unlock", "lock_all"):
            monkeypatch.setattr(GitCrypt, name, staticmethod(getattr(fake, name)))
        return fake

    return install


def tree(path: Path) -> set[Path]:
    return {p for p in path.rglob("*")} if path.exists() else set()


def test_adopt_stores_the_key_and_relocks(kg, fake_gc, tmp_path):
    fake = fake_gc()
    wallet = FakeWallet()
    home = Path(os.environ["HOME"])
    before_home, before_tmp = tree(home), tree(Path(tempfile.gettempdir()))
    assert adopt_from_wallet(kg, tmp_path, wallet, "keys item", "k.bin") == "OWNER/secrets"
    assert fake.log == ["repo_name", "unlock", "lock_all"]
    assert fake.keys == [KEY] and kg.crypt_get("OWNER/secrets") == KEY
    assert wallet.calls == [("keys item", "k.bin")]
    assert fake.unlocked is False
    assert tree(home) == before_home
    assert {p for p in tree(Path(tempfile.gettempdir())) if "genkey" in p.name} == {
        p for p in before_tmp if "genkey" in p.name
    }


def test_repo_name_override(kg, fake_gc, tmp_path):
    fake = fake_gc()
    assert adopt_from_wallet(kg, tmp_path, FakeWallet(), "i", repo_name="A/b") == "A/b"
    assert "repo_name" not in fake.log


def test_held_name_is_refused_before_any_change(kg, fake_gc, tmp_path):
    kg.crypt_add("OWNER/secrets", b"old")
    fake = fake_gc()
    wallet = FakeWallet()
    with pytest.raises(KeyGenError, match="already in the crypt store"):
        adopt_from_wallet(kg, tmp_path, wallet, "i")
    assert wallet.calls == [] and fake.log == ["repo_name"] and kg.crypt_get("OWNER/secrets") == b"old"


def test_unlocked_repository_is_refused_before_any_change(kg, fake_gc, tmp_path):
    fake = fake_gc(unlocked=True)
    wallet = FakeWallet()
    with pytest.raises(GitCryptError, match="already unlocked"):
        adopt_from_wallet(kg, tmp_path, wallet, "i")
    assert wallet.calls == [] and "unlock" not in fake.log and kg.crypt_names() == []
    assert fake.unlocked is True  # left as found


def test_wallet_refusal_changes_nothing(kg, fake_gc, tmp_path):
    from sshKeyGen.keygen import KeyGenError as Err

    fake = fake_gc()
    with pytest.raises(Err, match="no item"):
        adopt_from_wallet(kg, tmp_path, FakeWallet(error=Err("the wallet holds no item i")), "i")
    assert "unlock" not in fake.log and kg.crypt_names() == []


def test_unlock_failure_stores_nothing(kg, fake_gc, tmp_path):
    fake = fake_gc(unlock_error=GitCryptError("git-crypt failed: wrong key"))
    with pytest.raises(GitCryptError, match="wrong key"):
        adopt_from_wallet(kg, tmp_path, FakeWallet(), "i")
    assert kg.crypt_names() == [] and fake.log.count("lock_all") == 0


def test_store_failure_relocks(kg, fake_gc, tmp_path, monkeypatch):
    fake = fake_gc()
    monkeypatch.setattr(type(kg), "crypt_add", lambda self, n, k: (_ for _ in ()).throw(KeyGenError("disk full")))
    with pytest.raises(KeyGenError, match="disk full"):
        adopt_from_wallet(kg, tmp_path, FakeWallet(), "i")
    assert fake.unlocked is False


def test_skipped_lock_is_an_error_naming_it(kg, fake_gc, tmp_path):
    fake_gc(skipped=True)
    with pytest.raises(GitCryptError, match="uncommitted changes"):
        adopt_from_wallet(kg, tmp_path, FakeWallet(), "i")


def test_buffer_is_wiped_even_when_it_fails(kg, fake_gc, tmp_path, monkeypatch):
    fake_gc(unlock_error=GitCryptError("boom"))
    seen: list[bytearray] = []
    real = secret.read_secret
    monkeypatch.setattr(secret, "read_secret", lambda s: seen.append(real(s)) or seen[-1])
    with pytest.raises(GitCryptError):
        adopt_from_wallet(kg, tmp_path, FakeWallet(), "i")
    assert seen and len(seen[0]) == 0


def test_no_tmpfs_means_refusal_when_stdin_is_unsupported(kg, fake_gc, tmp_path, monkeypatch):
    fake_gc(unlock_error=GitCryptError("git-crypt failed: x", stdin_unsupported=True))
    monkeypatch.setattr(secret, "_tmpfs_folder", lambda: None)
    with pytest.raises(GitCryptError, match="no tmpfs folder is available: nothing done"):
        adopt_from_wallet(kg, tmp_path, FakeWallet(), "i")
    assert kg.crypt_names() == []


# --- end to end with the real git-crypt, in-memory wallet -------------------

@pytest.mark.skipif(shutil.which("git-crypt") is None, reason="git-crypt is not installed")
def test_adopt_with_real_git_crypt_leaves_no_file(kg, tmp_path, monkeypatch):
    for k, v in {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
                 "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_GLOBAL": "/dev/null",
                 "GIT_CONFIG_SYSTEM": "/dev/null"}.items():
        monkeypatch.setenv(k, v)

    def git(cwd, *args):
        subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)

    src = tmp_path / "work" / "src"
    src.mkdir(parents=True)
    git(src, "init", "-q")
    key = GitCrypt.init(src)
    (src / ".gitattributes").write_text("s.txt filter=git-crypt diff=git-crypt\n")
    (src / "s.txt").write_bytes(b"clear\n")
    git(src, "add", ".")
    git(src, "commit", "-qm", "first")
    clone = tmp_path / "work" / "clone"
    git(tmp_path, "clone", "-q", str(src), str(clone))
    git(clone, "remote", "set-url", "origin", "git@alias:OWNER/secrets.git")
    assert GitCrypt.is_encrypted(clone / "s.txt")

    watched = [Path(os.environ["HOME"]), Path(tempfile.gettempdir()), tmp_path / "ukeys"]
    before = [tree(p) for p in watched]
    assert adopt_from_wallet(kg, clone, FakeWallet(data=key), "item") == "OWNER/secrets"
    after = [tree(p) for p in watched]
    new = {p for b, a in zip(before, after) for p in a - b}
    assert not any(p.is_file() and p.read_bytes() == key for p in new)
    assert kg.crypt_get("OWNER/secrets") == key
    assert not GitCrypt.is_unlocked(clone) and GitCrypt.is_encrypted(clone / "s.txt")
