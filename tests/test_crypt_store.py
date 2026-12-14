"""The crypt store (I1): git-crypt keys sealed beside the UniversalKey, under their own key."""

import os
import stat

import pytest

from sshKeyGen import KeyGen, UniversalKeyError
from sshKeyGen.keygen import CRYPT_INFO, KeyGenError

from .conftest import LOGIN, PASSWORD

KEY = bytes(range(256)) * 3


def test_info_string_is_frozen():
    assert CRYPT_INFO == b"gk/crypt/v1"


def test_path_sits_beside_the_universal_key(kg):
    assert kg.crypt_path().name == f"{kg.uid}.crypt.ukey"
    assert kg.crypt_path().parent == kg.universal_path().parent


def test_empty_store(kg):
    assert kg.crypt_names() == []
    with pytest.raises(KeyGenError):
        kg.crypt_get("a/b")


def test_add_get_names_roundtrip(kg):
    path = kg.crypt_add("owner/one", KEY)
    kg.crypt_add("owner/two", b"\x00\x01")
    assert path == kg.crypt_path()
    assert kg.crypt_names() == ["owner/one", "owner/two"]
    assert kg.crypt_get("owner/one") == KEY
    assert kg.crypt_get("owner/two") == b"\x00\x01"
    with pytest.raises(KeyGenError):
        kg.crypt_get("owner/three")


def test_held_name_is_refused(kg):
    kg.crypt_add("owner/one", KEY)
    with pytest.raises(KeyGenError):
        kg.crypt_add("owner/one", b"other")
    assert kg.crypt_get("owner/one") == KEY


def test_modes_backup_and_size(kg):
    path = kg.crypt_add("owner/one", KEY)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert path.stat().st_size == KeyGen.universal_bytes(0)
    assert not path.with_name(path.name + ".bak").exists()
    kg.crypt_add("owner/two", KEY)
    bak = path.with_name(path.name + ".bak")
    assert stat.S_IMODE(bak.stat().st_mode) == 0o600
    assert not list(path.parent.glob("*.tmp"))


def test_store_grows_and_never_shrinks(kg):
    for i in range(30):
        kg.crypt_add(f"owner/r{i}", os.urandom(300))
    assert kg.crypt_path().stat().st_size == KeyGen.universal_bytes(1)
    assert len(kg.crypt_names()) == 30


def test_no_key_in_clear_and_two_stores_differ(kg, tmp_path, monkeypatch):
    kg.crypt_add("owner/one", KEY)
    raw = kg.crypt_path().read_bytes()
    assert KEY[:32] not in raw and b"owner/one" not in raw
    monkeypatch.setenv("ATCGS_UKEYS", str(tmp_path / "other"))
    again = KeyGen(LOGIN, PASSWORD)
    again.crypt_add("owner/one", KEY)
    assert again.crypt_path().read_bytes() != raw


def test_universal_open_refuses_the_crypt_store(kg):
    kg.crypt_add("owner/one", KEY)
    with pytest.raises(UniversalKeyError):
        kg.universal_open(kg.crypt_path().read_bytes())


def test_the_crypt_store_does_not_open_a_universal_key(kg):
    kg.universal_add(kg.ssh_key("github"))
    kg.universal_path().rename(kg.crypt_path())
    with pytest.raises(UniversalKeyError):
        kg.crypt_names()


def test_wrong_password_and_flipped_bit_are_refused(kg):
    kg.crypt_add("owner/one", KEY)
    other = KeyGen(LOGIN, PASSWORD + "x")
    other.crypt_path().parent.mkdir(parents=True, exist_ok=True)
    other.crypt_path().write_bytes(kg.crypt_path().read_bytes())
    with pytest.raises(UniversalKeyError):
        other.crypt_names()
    data = bytearray(kg.crypt_path().read_bytes())
    data[100] ^= 1
    kg.crypt_path().write_bytes(bytes(data))
    with pytest.raises(UniversalKeyError):
        kg.crypt_names()


def test_refused_inside_a_git_work_tree(kg, tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    monkeypatch.setenv("ATCGS_UKEYS", str(repo / "keys"))
    inside = KeyGen(LOGIN, PASSWORD)
    with pytest.raises(KeyGenError):
        inside.crypt_add("owner/one", KEY)
    assert not (repo / "keys").exists()


def test_universal_and_crypt_stores_are_independent(kg):
    kg.universal_add(kg.ssh_key("github"))
    kg.crypt_add("owner/one", KEY)
    assert len(kg.universal_keys()) == 1
    assert kg.crypt_names() == ["owner/one"]
