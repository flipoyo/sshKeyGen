"""H4: one key, one name; the index file kind and path (W1 of HostKeys)."""

import os

import pytest

from sshKeyGen import KeyGenError
from sshKeyGen.keygen import INDEX_INFO, INDEX_SUFFIX, SshKey


def test_index_constants_and_path(kg):
    assert INDEX_INFO == b"gk/index/v1"
    assert INDEX_SUFFIX == ".id.ukey"
    path = kg.index_path()
    assert path.name == f"{kg.uid}.id.ukey"
    assert path.parent == kg.universal_path().parent
    assert path != kg.universal_path() and path != kg.crypt_path()


def test_same_key_under_another_name_is_refused_before_any_write(kg, tmp_path):
    target = tmp_path / "u.ukey"
    first = kg.ssh_key("github", "a")
    kg.universal_add(first, target)
    before = target.read_bytes()
    twin = SshKey("another_name", first.role, first.private)
    with pytest.raises(KeyGenError, match=r"already holds this key as id_ed25519_github_a: one key, one name"):
        kg.universal_add(twin, target)
    assert target.read_bytes() == before
    assert not target.with_name("u.ukey.bak").exists()


def test_same_name_refusal_is_unchanged(kg, tmp_path):
    target = tmp_path / "u.ukey"
    key = kg.ssh_key("github", "a")
    kg.universal_add(key, target)
    with pytest.raises(KeyGenError, match="already holds a key named"):
        kg.universal_add(key, target)


def test_a_file_holding_one_key_twice_still_opens(kg):
    key = kg.ssh_key("github", "a")
    twin = SshKey("twin", key.role, key.private)
    sealed = kg.universal_seal([key, twin])
    assert [k.repo for k in kg.universal_open(sealed)] == [key.repo, "twin"]


def test_store_files_tells_the_index_from_the_rest(tmp_path):
    from sshKeyGen import KeyGen

    folder = tmp_path / "store"
    folder.mkdir()
    for name in ("u1.ukey", "u1.crypt.ukey", "u1.id.ukey", "u1.ukey.bak", "u1.id.ukey.bak"):
        (folder / name).write_bytes(b"x")
        os.chmod(folder / name, 0o600)
    kinds = {f.path.name: f.kind for f in KeyGen.store_files(folder)}
    assert kinds == {"u1.ukey": "ukey", "u1.crypt.ukey": "crypt", "u1.id.ukey": "id",
                     "u1.ukey.bak": "bak", "u1.id.ukey.bak": "bak"}
