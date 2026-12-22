"""Places 3 to 5 of the clean-up: everything runs in a temporary home with a fake runner."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from sshKeyGen.cleanup import files
from sshKeyGen.cleanup.files import out_of_place, store_backups, trash
from sshKeyGen.cleanup.report import LocalEnv, Seams

PEM = b"-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETBODY\n-----END OPENSSH PRIVATE KEY-----\n"
GCKEY = b"\x00GITCRYPTKEY" + b"x" * 40


class Runner:
    def __init__(self, tracked=()):
        self.tracked = {Path(t) for t in tracked}
        self.calls = []

    def __call__(self, argv, input=None):
        self.calls.append(list(argv))
        assert argv[:7] == ["git", *files.GIT_SAFE, "--literal-pathspecs"][:7]
        i = argv.index("-C")
        assert argv[i + 2:i + 4] == ["ls-files", "--error-unmatch"] and argv[-2] == "--" and argv[-1].startswith("./")
        hit = (Path(argv[i + 1]) / argv[-1][2:]) in self.tracked
        return subprocess.CompletedProcess(argv, 0 if hit else 1, b"", b"")


@pytest.fixture
def box(tmp_path):
    home = tmp_path / "fakehome"
    home.mkdir()
    tmp = tmp_path / "faketmp"
    tmp.mkdir()

    def make(tracked=(), environ=None):
        s = Seams(Runner(tracked), home, tmp_path / "proc", environ or {}, tmp, os.getuid())
        env = LocalEnv("debian", "tty", "", [], [], {}, [home / ".local/share/Trash"], [], False)
        return s, env

    return home, tmp, make


def put(path: Path, data: bytes = PEM, mode=0o644) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)
    return path


def test_key_kinds(tmp_path):
    assert files.key_kind(put(tmp_path / "a", PEM)) == "ssh private key"
    assert files.key_kind(put(tmp_path / "b", GCKEY)) == "git-crypt key"
    assert files.key_kind(put(tmp_path / "c", b"CGSG\x01rest")) == "sealed file"
    assert files.key_kind(put(tmp_path / "d.ukey", b"zz")) == "store-named file"
    assert files.key_kind(put(tmp_path / "d.id.ukey", b"zz")) == "store-named file"
    assert files.key_kind(put(tmp_path / "d.id.ukey.bak", b"zz")) == "store-named file"
    assert files.key_kind(put(tmp_path / "d.gpg.ukey", b"zz")) == "store-named file"
    assert files.key_kind(put(tmp_path / "d.gpg.ukey.bak", b"zz")) == "store-named file"
    assert files.key_kind(put(tmp_path / "e", b"\x00GITCRYPT\x00data")) == ""
    assert files.key_kind(put(tmp_path / "f", b"-----BEGIN CERTIFICATE-----\nx")) == ""
    assert files.key_kind(put(tmp_path / "g", b"-----BEGIN " + b"x" * 300 + b"PRIVATE KEY")) == ""


def test_out_of_place_finds_and_removes(box):
    home, tmp, make = box
    s, env = make()
    k = put(home / "safe/x.key")
    big = put(home / "big.dat", PEM + b"0" * (2 * 1024 * 1024))
    big_ukey = put(home / "huge.ukey", b"z" * (2 * 1024 * 1024))
    other = put(home / "notes.txt", b"hello")
    t = put(tmp / "stray", GCKEY)
    items = out_of_place(env, [], True, seams=s)
    keys = {i.target: i for i in items if i.key}
    assert set(keys) == {str(k), str(t), str(big_ukey)}
    assert keys[str(k)].kind == "ssh private key" and keys[str(k)].status == "would-clean"
    assert all("SECRETBODY" not in i.detail for i in items)
    assert k.exists()
    items = out_of_place(env, [], False, seams=s)
    assert all(i.status == "cleaned" for i in items if i.key)
    assert not k.exists() and not t.exists() and not big_ukey.exists()
    assert big.exists() and other.exists()


def test_symlink_never_followed(box):
    home, tmp, make = box
    s, env = make()
    real = put(tmp.parent / "outside.key")
    (home / "link").symlink_to(real)
    (home / "dirlink").symlink_to(tmp.parent)
    items = out_of_place(env, [], False, seams=s)
    assert not [i for i in items if i.key]
    assert real.exists()
    items = out_of_place(env, [home / "link"], False, seams=s)
    assert items[-1].status == "could-not" and real.exists() and not items[-1].key


def test_proper_places_and_wallet_kept(box):
    home, _tmp, make = box
    s, env = make()
    put(home / ".ssh/id_ed25519")
    put(home / ".cgs/.ukey/u.ukey", b"CGSGx")
    put(home / "work/.git/git-crypt/keys/default", GCKEY)
    put(home / "vault.kdbx", PEM)
    put(home / ".password-store/a.gpg", PEM)
    put(home / "Documents/Bitwarden/data", PEM)
    put(home / ".cache/k", PEM)
    put(home / "proj/node_modules/k", PEM)
    put(home / "proj/.git/objects/ab/cd", PEM)
    items = out_of_place(env, [], False, seams=s)
    assert not [i for i in items if i.key]
    assert {i.place for i in items if i.status == "kept"} == {"key-file", "wallet"}
    assert (home / ".ssh/id_ed25519").exists() and (home / "vault.kdbx").exists()
    assert (home / "work/.git/git-crypt/keys/default").exists()
    assert (home / ".password-store/a.gpg").exists() and (home / ".cache/k").exists()
    assert not [i for i in items if "/" in i.target and i.target.startswith(str(home))]

def test_store_dir_from_environ(box, tmp_path):
    _home, _tmp, make = box
    _home, _tmp, make = box
    store = tmp_path / "custom"
    put(store / "u.ukey", b"CGSGx")
    s, env = make(environ={"ATCGS_UKEYS": str(store)})
    assert not [i for i in out_of_place(env, [], False, seams=s) if i.key]
    assert (store / "u.ukey").exists()


def test_tracked_kept_not_counted(box):
    home, _tmp, make = box
    tr = put(home / "repo/tests/fix.ukey", b"CGSGx")
    (home / "repo/.git").mkdir()
    stray = put(home / "repo/stray.key")
    s, env = make(tracked=[tr])
    items = out_of_place(env, [], False, seams=s)
    kept = [i for i in items if i.detail == "tracked by git"]
    assert len(kept) == 1 and kept[0].key and kept[0].status == "kept"  # key: its path is hidden outside --dry-run
    assert tr.exists() and not stray.exists()
    assert ["git", *files.GIT_SAFE, "--literal-pathspecs", "-C", str(tr.parent),
            "ls-files", "--error-unmatch", "--", "./fix.ukey"] in s.run.calls
    # --file of a tracked file is kept too
    items = out_of_place(env, [tr], False, seams=s)
    assert [i.detail for i in items if i.status == "kept" and i.detail == "tracked by git"] == ["tracked by git"]


def test_file_option(box):
    home, _tmp, make = box
    s, env = make()
    plain = put(home / "n.txt", b"not a key")
    items = out_of_place(env, [plain, home / "nope", home / ".ssh/id", home], False, seams=s)
    by = {i.target: i for i in items}
    assert by[str(plain)].kind == "named file" and by[str(plain)].key and by[str(plain)].status == "cleaned"
    assert not plain.exists()
    assert by["~/nope"].status == "not-found"
    assert [i.status for i in items if i.status == "could-not"] == ["could-not"]


def test_found_twice_once(box):
    home, _tmp, make = box
    s, env = make()
    k = put(home / "k")
    items = out_of_place(env, [k, k], True, seams=s)
    assert len([i for i in items if i.key]) == 1


def test_shred_overwrites(box, monkeypatch):
    home, _tmp, make = box
    s, env = make()
    put(home / "k", PEM, mode=0o400)
    seen = []
    real_unlink = os.unlink

    def spy(p, *a, **kw):
        seen.append(Path(p).read_bytes())
        real_unlink(p, *a, **kw)

    monkeypatch.setattr(os, "unlink", spy)
    out_of_place(env, [], False, seams=s)
    assert seen and len(seen[0]) == len(PEM) and seen[0] != PEM


def test_trash_keys_and_full(box):
    home, _tmp, make = box
    s, env = make()
    t = home / ".local/share/Trash"
    k = put(t / "files/old.key")
    info = put(t / "info/old.key.trashinfo", b"[Trash Info]")
    put(t / "files/dir/inner.key", GCKEY)
    junk = put(t / "files/junk.txt", b"junk")
    put(t / "info/junk.txt.trashinfo", b"[Trash Info]")
    items = trash(env, True, False, seams=s)
    assert {i.target for i in items if i.key} == {str(k), str(t / "files/dir/inner.key")}
    assert k.exists()
    items = trash(env, False, False, seams=s)
    assert all(i.place == "trash" for i in items)
    assert not k.exists() and not info.exists() and junk.exists()
    items = trash(env, True, True, seams=s)
    assert items[-1].detail == "2 entries" and items[-1].key is False and items[-1].status == "would-clean"
    assert junk.exists()
    items = trash(env, False, True, seams=s)
    assert items[-1].status == "cleaned"
    assert not junk.exists() and not list((t / "files").iterdir()) and not list((t / "info").iterdir())


def test_trash_missing_and_link(box):
    home, _tmp, make = box
    s, env = make()
    assert trash(env, False, True, seams=s)[0].status == "not-found"
    t = home / ".local/share/Trash"
    t.parent.mkdir(parents=True)
    victim = home / "victim"
    put(victim / "files/x.key")
    t.symlink_to(victim)
    item = trash(env, False, True, seams=s)[0]
    assert (item.status, item.detail) == ("could-not", "a symbolic link")
    assert (victim / "files/x.key").exists()


def test_store_backups(box, tmp_path):
    home, _tmp, make = box
    s, _ = make()
    assert store_backups(False, seams=s)[0].status == "not-found"
    st = home / ".cgs/.ukey"
    u = put(st / "a.ukey", b"CGSGx")
    b = put(st / "a.ukey.bak", b"CGSGold")
    items = store_backups(True, seams=s)
    assert [i.status for i in items] == ["would-clean"] and not items[0].key and b.exists()
    items = store_backups(False, seams=s)
    assert items[0].status == "cleaned" and not b.exists() and u.exists()
    assert store_backups(False, seams=s)[0].status == "not-found"
