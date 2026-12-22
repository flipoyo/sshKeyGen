"""I1, the GPG file ``<uid>.gpg.ukey``: sealed under GPG_INFO, atomic 0600, unknown fields kept, fake bytes only."""

import json

import pytest

from sshKeyGen import KeyGen, KeyGenError, SshKey
from sshKeyGen.keygen import GPG_INFO, GPG_SUFFIX, INDEX_INFO, GpgRecord

from .conftest import LOGIN, PASSWORD

SECRET = b"FAKE-SECRET-KEY-BYTES\x00\x01"
REC = GpgRecord("0123456789ABCDEF", "A" * 40, "2026-12-22", SECRET, b"FAKE-PUB", {"B" * 40: b"FAKE-USER-PUB"})


@pytest.fixture
def store(tmp_path):
    return tmp_path / "ukeys"


def sealed_doc(kg, doc):
    return kg.blob_seal(GPG_INFO, json.dumps(doc).encode())


def test_names_and_path(kg, store):
    assert GPG_SUFFIX == ".gpg.ukey" and GPG_INFO == b"gk/gpg/v1"
    assert kg.gpg_path() == store / f"{kg.uid}.gpg.ukey"


def test_absent_file(kg):
    assert kg.gpg_names() == []
    with pytest.raises(KeyGenError, match=r"no GPG key for o/n in this store"):
        kg.gpg_get("o/n")


def test_put_get_round_trip_and_files(kg, store):
    path = kg.gpg_put("o/n", REC)
    assert path == kg.gpg_path()
    assert path.stat().st_mode & 0o777 == 0o600 and path.parent.stat().st_mode & 0o777 == 0o700
    assert kg.gpg_get("o/n") == REC
    assert kg.gpg_names() == ["o/n"]
    assert [p.name for p in store.iterdir()] == [path.name]
    kg.gpg_put("a/b", REC, replace=False)
    assert kg.gpg_names() == ["a/b", "o/n"]
    assert (store / f"{kg.uid}.gpg.ukey.bak").exists()


def test_secret_is_hidden_from_repr_and_not_in_the_file(kg):
    assert "SECRET" not in repr(REC) and "FAKE-SECRET" not in repr(REC)
    path = kg.gpg_put("o/n", REC)
    assert SECRET not in path.read_bytes()


def test_a_held_name_is_refused_unless_replace(kg):
    kg.gpg_put("o/n", REC)
    before = kg.gpg_path().read_bytes()
    with pytest.raises(KeyGenError, match="already has a GPG key"):
        kg.gpg_put("o/n", REC)
    assert kg.gpg_path().read_bytes() == before
    more = GpgRecord(REC.keyid, REC.fingerprint, REC.created, SECRET, REC.public, {**REC.users, "C" * 40: b"P3"})
    kg.gpg_put("o/n", more, replace=True)
    assert kg.gpg_get("o/n").users == more.users


def test_json_layout_and_unknown_fields_are_kept(kg):
    doc = {"v": 1, "extra": {"x": 1}, "keys": {"o/n": {"keyid": "k", "fingerprint": "f", "created": "2026-01-01",
                                                       "secret": "AAAA", "public": "", "users": {}, "note": "keep"}}}
    kg.gpg_path().parent.mkdir(mode=0o700, parents=True)
    kg.gpg_path().write_bytes(sealed_doc(kg, doc))
    kg.gpg_put("a/b", REC)
    kg.gpg_put("o/n", REC, replace=True)
    out = json.loads(kg.blob_open(GPG_INFO, kg.gpg_path().read_bytes()))
    assert out["extra"] == {"x": 1} and out["keys"]["o/n"]["note"] == "keep" and out["v"] == 1
    assert out["keys"]["o/n"]["keyid"] == REC.keyid
    assert set(out["keys"]["a/b"]) == {"keyid", "fingerprint", "created", "secret", "public", "users"}
    raw = kg.blob_open(GPG_INFO, kg.gpg_path().read_bytes()).decode()
    assert raw == json.dumps(out, sort_keys=True)


def test_a_newer_version_is_refused_and_nothing_changes(kg):
    kg.gpg_path().parent.mkdir(mode=0o700, parents=True)
    sealed = sealed_doc(kg, {"v": 2, "keys": {}})
    kg.gpg_path().write_bytes(sealed)
    with pytest.raises(KeyGenError, match="newer format: nothing changed"):
        kg.gpg_names()
    with pytest.raises(KeyGenError, match="newer format"):
        kg.gpg_put("o/n", REC)
    assert kg.gpg_path().read_bytes() == sealed


def test_a_wrong_password_or_damage_is_refused(kg):
    kg.gpg_put("o/n", REC)
    wrong = KeyGen("other@x.org", PASSWORD)
    assert wrong.gpg_path() != kg.gpg_path()
    wrong.gpg_path().write_bytes(kg.gpg_path().read_bytes())
    with pytest.raises(KeyGenError, match="does not open with this e-mail and master password"):
        wrong.gpg_names()
    kg.gpg_path().write_bytes(sealed_doc(kg, ["not", "a", "doc"]))
    with pytest.raises(KeyGenError, match="damaged"):
        kg.gpg_names()


def test_it_never_opens_as_another_sealed_file_and_none_opens_as_it(kg):
    kg.gpg_put("o/n", REC)
    kg.crypt_add("o/n", b"k")
    kg.universal_add(SshKey("one", "r", "k1"))
    data = kg.gpg_path().read_bytes()
    with pytest.raises(KeyGenError):
        kg.universal_open(data)
    with pytest.raises(KeyGenError):
        kg._open(b"gk/crypt/v1", data, "crypt store")
    with pytest.raises(KeyGenError):
        kg.blob_open(INDEX_INFO, data)
    for other in (kg.universal_path(), kg.crypt_path()):
        with pytest.raises(KeyGenError):
            kg.blob_open(GPG_INFO, other.read_bytes())
    kg.blob_seal(INDEX_INFO, b"{}")
    with pytest.raises(KeyGenError):
        kg.blob_open(GPG_INFO, kg.blob_seal(INDEX_INFO, b"{}"))


def test_refused_inside_a_git_work_tree(kg, tmp_path, monkeypatch):
    import subprocess

    tree = tmp_path / "wt"
    tree.mkdir()
    subprocess.run(["git", "init", "-q", str(tree)], check=True)
    monkeypatch.setenv("ATCGS_UKEYS", str(tree / "ukeys"))
    with pytest.raises(KeyGenError, match="git work tree"):
        KeyGen(LOGIN, PASSWORD).gpg_put("o/n", REC)


def test_store_files_lists_the_kind_before_plain_ukey(kg, store):
    kg.universal_add(SshKey("one", "r", "k1"))
    kg.gpg_put("o/n", REC)
    kg.gpg_put("a/b", REC)
    kinds = {f.path.name: f.kind for f in KeyGen.store_files()}
    assert kinds[f"{kg.uid}.gpg.ukey"] == "gpg" and kinds[f"{kg.uid}.ukey"] == "ukey"
    assert kinds[f"{kg.uid}.gpg.ukey.bak"] == "bak"


def test_crypt_remove(kg, store):
    assert kg.crypt_remove("o/n") is False
    kg.crypt_add("o/n", b"key1")
    kg.crypt_add("a/b", b"key2")
    size = kg.crypt_path().stat().st_size
    assert kg.crypt_remove("o/n") is True
    assert kg.crypt_names() == ["a/b"] and kg.crypt_path().stat().st_size == size
    assert (store / f"{kg.uid}.crypt.ukey.bak").exists()
    assert kg.crypt_remove("o/n") is False
    assert kg.crypt_remove("a/b") is True and kg.crypt_names() == []
