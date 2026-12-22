"""H1, the index file ``<uid>.id.ukey``: sealed under INDEX_INFO, atomic 0600, unknown fields kept, synthetic values only."""

import json
import subprocess

import pytest

from sshKeyGen import KeyGen, KeyGenError, SshKey
from sshKeyGen.index import HostRecord, UkeyIndex
from sshKeyGen.keygen import INDEX_INFO, INDEX_SUFFIX

from .conftest import LOGIN, PASSWORD

NAME = "id_ed25519_htb1_laptop_a1"
REC = HostRecord("laptop", "htb1-a1", "host.example", 2222, "login1", "server", "a1")


@pytest.fixture
def store(tmp_path):
    return tmp_path / "ukeys"


def sealed_doc(kg, doc):
    return kg.blob_seal(INDEX_INFO, json.dumps(doc).encode())


def test_names_and_path(kg, store):
    assert INDEX_SUFFIX == ".id.ukey" and INDEX_INFO == b"gk/index/v1"
    assert kg.index_path() == store / f"{kg.uid}.id.ukey"


def test_absent_file_is_an_empty_index(kg):
    index = UkeyIndex.open(kg)
    assert index.hosts() == {}


def test_save_open_round_trip_and_files(kg, store):
    index = UkeyIndex.open(kg)
    index.record(NAME, REC)
    path = index.save(kg)
    assert path == kg.index_path()
    assert path.stat().st_mode & 0o777 == 0o600 and store.stat().st_mode & 0o777 == 0o700
    assert UkeyIndex.open(kg).hosts() == {NAME: REC}
    doc = json.loads(kg.blob_open(INDEX_INFO, path.read_bytes()))
    assert doc == {"v": 1, "hosts": {NAME: {"machine": "laptop", "alias": "htb1-a1", "hostname": "host.example",
                                             "port": 2222, "user": "login1", "kind": "server", "level": "a1"}}}


def test_json_is_in_sort_keys_order(kg):
    index = UkeyIndex()
    index.record("b", HostRecord("m", "a", "", None, "", "provider"))
    index.record("a", HostRecord("m", "a", "", None, "", "provider"))
    raw = kg.blob_open(INDEX_INFO, index.save(kg).read_bytes())
    assert raw == json.dumps(json.loads(raw), sort_keys=True).encode()


def test_repr_hides_the_address():
    assert "host.example" not in repr(REC)


def test_hosts_is_a_copy(kg):
    index = UkeyIndex()
    index.record(NAME, REC)
    index.hosts().clear()
    assert NAME in index.hosts()


def test_record_replaces_and_forget(kg):
    index = UkeyIndex()
    index.record(NAME, REC)
    other = HostRecord("box", "htb1-a1", "", None, "", "deploy")
    index.record(NAME, other)
    assert index.hosts() == {NAME: other}
    assert index.forget(NAME) is True and index.forget(NAME) is False
    assert index.hosts() == {}


def test_unknown_keys_and_fields_are_kept_and_written_back(kg):
    path = kg.index_path()
    path.parent.mkdir(mode=0o700)
    doc = {"v": 1, "extra": {"x": [1, 2]}, "hosts": {NAME: {
        "machine": "laptop", "alias": "htb1-a1", "hostname": "h", "port": None, "user": "", "kind": "server",
        "level": "", "future": "keep me"}}}
    path.write_bytes(sealed_doc(kg, doc))
    index = UkeyIndex.open(kg)
    index.record("other", HostRecord("m", "o", "", 22, "", "provider"))
    index.record(NAME, HostRecord("laptop", "htb1-a1", "h2", None, "", "server"))  # replaced: the unknown field stays
    index.save(kg)
    back = json.loads(kg.blob_open(INDEX_INFO, path.read_bytes()))
    assert back["extra"] == {"x": [1, 2]} and back["v"] == 1
    assert back["hosts"][NAME]["future"] == "keep me" and back["hosts"][NAME]["hostname"] == "h2"
    assert "future" not in back["hosts"]["other"]


def test_a_newer_version_is_refused(kg):
    path = kg.index_path()
    path.parent.mkdir(mode=0o700)
    path.write_bytes(sealed_doc(kg, {"v": 2, "hosts": {}}))
    with pytest.raises(KeyGenError, match="^the index is of a newer format: nothing changed$"):
        UkeyIndex.open(kg)


@pytest.mark.parametrize("doc", [[], {"hosts": {}}, {"v": 1, "hosts": []}, {"v": 1, "hosts": {"a": 3}},
                                 {"v": 1, "hosts": {"a": {"port": "22"}}}, {"v": True, "hosts": {}}])
def test_a_malformed_document_is_refused(kg, doc):
    path = kg.index_path()
    path.parent.mkdir(mode=0o700)
    path.write_bytes(sealed_doc(kg, doc))
    with pytest.raises(KeyGenError):
        UkeyIndex.open(kg)


def test_wrong_password_and_changed_bit_give_the_frozen_refusal(kg):
    index = UkeyIndex()
    index.record(NAME, REC)
    path = index.save(kg)
    text = "the index does not open with this e-mail and master password: nothing changed"
    wrong = KeyGen(LOGIN, PASSWORD + " typo")
    with pytest.raises(KeyGenError) as caught:
        UkeyIndex.open(wrong, path)
    assert str(caught.value) == text
    data = bytearray(path.read_bytes())
    data[40] ^= 1
    path.write_bytes(bytes(data))
    with pytest.raises(KeyGenError) as caught:
        UkeyIndex.open(kg)
    assert str(caught.value) == text
    assert "host.example" not in str(caught.value) and LOGIN not in str(caught.value)


def test_save_keeps_the_old_file_as_bak(kg):
    index = UkeyIndex()
    index.record(NAME, REC)
    path = index.save(kg)
    first = path.read_bytes()
    index.forget(NAME)
    index.save(kg)
    bak = path.with_name(path.name + ".bak")
    assert bak.read_bytes() == first and bak.stat().st_mode & 0o777 == 0o600


def test_save_refuses_a_git_work_tree(kg, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    with pytest.raises(KeyGenError, match="git work tree"):
        UkeyIndex().save(kg, repo / "x.id.ukey")
    assert not (repo / "x.id.ukey").exists()


def test_an_explicit_path_is_used(kg, tmp_path):
    target = tmp_path / "elsewhere" / "i.id.ukey"
    UkeyIndex().save(kg, target)
    assert UkeyIndex.open(kg, target).hosts() == {}
    assert not kg.index_path().exists()


def test_cross_opening_is_refused_both_ways(kg, store):
    kg.universal_add(SshKey("one", "r", "k1"))
    kg.crypt_add("o/n", b"k")
    index = UkeyIndex()
    index.record(NAME, REC)
    path = index.save(kg)
    sealed = path.read_bytes()
    with pytest.raises(KeyGenError):
        kg.universal_open(sealed)
    with pytest.raises(KeyGenError):
        kg._open(kg_crypt_info(), sealed, "crypt store")
    with pytest.raises(KeyGenError):
        kg.blob_open(b"gk/backup/v1", sealed)
    # a keys file, a crypt store and an archive are not an index
    for other in (kg.universal_path(), kg.crypt_path()):
        with pytest.raises(KeyGenError):
            UkeyIndex.open(kg, other)


def kg_crypt_info():
    from sshKeyGen.keygen import CRYPT_INFO

    return CRYPT_INFO


def test_an_index_never_makes_a_keys_file_unreadable(kg):
    UkeyIndex().save(kg)
    kg.universal_add(SshKey("one", "r", "k1"))
    assert kg.universal_keys(kg.universal_path())[0].repo == "one"
