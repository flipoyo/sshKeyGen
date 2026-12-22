"""identity.list_identities (A6): read-only, wrong pairs go to ``missing``, nothing printed, synthetic values only."""


import pytest

from sshKeyGen.identity import IdentityList, IdentityView, KeyView, list_identities
from sshKeyGen.keygen import KeyGen, SshKey

PW = "correct horse battery staple 42"
PW2 = "another long master password 77"


def _snapshot(folder):
    return {p.name: (p.read_bytes(), p.stat().st_mtime_ns, oct(p.stat().st_mode)) for p in folder.iterdir()}


@pytest.fixture
def store(tmp_path):
    a = KeyGen("me@x.org", PW)
    a.universal_add(a.ssh_key("github", "laptop", "pro"))
    a.universal_add(a.ssh_key("", "box", "", "srv1"))
    a.crypt_add("owner/repo", b"\x01\x02")
    b = KeyGen("you@x.org", PW2)
    b.universal_add(b.ssh_key("gitlab", "pc"))
    c = KeyGen("them@x.org", PW)
    c.universal_add(SshKey.generate("id_ed25519"))
    return a, b, c


def test_known_views_in_given_order(store):
    a, _, _ = store
    res = list_identities([("you@x.org", PW2), ("me@x.org", PW)])
    assert isinstance(res, IdentityList) and res.missing == ()
    assert [v.email for v in res.known] == ["you@x.org", "me@x.org"]
    me = res.known[1]
    assert isinstance(me, IdentityView) and me.uid == a.uid
    assert [(k.name, k.target) for k in me.keys] == [
        ("id_ed25519_github_laptop_pro", "github"), ("id_ed25519_srv1_box", "srv1")]
    assert all(isinstance(k, KeyView) and len(k.created) == 10 for k in me.keys)
    assert me.crypt_repos == ("owner/repo",)
    assert res.known[0].crypt_repos == ()


def test_others_sorted_and_exclude_crypt_and_opened(store):
    a, b, c = store
    res = list_identities([("me@x.org", PW)])
    assert res.others == tuple(sorted([f"{b.uid}.ukey", f"{c.uid}.ukey"]))
    assert list_identities([]).others == tuple(sorted(f"{k.uid}.ukey" for k in (a, b, c)))


def test_wrong_pairs_go_to_missing_never_raise(store):
    res = list_identities([("me@x.org", "wrong password but long enough 1"), ("nobody@x.org", PW),
                           ("me@x.org", "short"), ("you@x.org", PW2)])
    assert res.missing == ("me@x.org", "nobody@x.org", "me@x.org")
    assert [v.email for v in res.known] == ["you@x.org"]


def test_explicit_directory(store, tmp_path, monkeypatch):
    folder = tmp_path / "ukeys"
    monkeypatch.setenv("ATCGS_UKEYS", str(tmp_path / "elsewhere"))
    res = list_identities([("me@x.org", PW)], folder)
    assert len(res.known) == 1 and len(res.others) == 2


def test_read_only(store, tmp_path):
    folder = tmp_path / "ukeys"
    (folder / "x.ukey.bak").write_bytes(b"z")
    before = _snapshot(folder)
    list_identities([("me@x.org", PW), ("you@x.org", "bad bad bad bad bad bad")])
    assert _snapshot(folder) == before


def test_no_store_folder():
    res = list_identities([("me@x.org", PW)])
    assert res == IdentityList((), (), ("me@x.org",), (1,))


def test_prints_nothing(store, capsys):
    list_identities([("me@x.org", PW), ("bad@x.org", PW)])
    out = capsys.readouterr()
    assert out.out == "" and out.err == ""


def test_ranks_of_known_and_missing(store):
    res = list_identities([("me@x.org", "wrong password but long enough 1"), ("you@x.org", PW2),
                           ("me@x.org", PW), ("nobody@x.org", PW)])
    assert [(v.email, v.rank) for v in res.known] == [("you@x.org", 2), ("me@x.org", 3)]
    assert res.missing == ("me@x.org", "nobody@x.org")
    assert res.missing_ranks == (1, 4)


def test_no_missing_ranks_when_all_open(store):
    res = list_identities([("me@x.org", PW)])
    assert res.missing_ranks == () and res.known[0].rank == 1


def test_an_index_is_never_another_identitys_file(store):
    from sshKeyGen.index import UkeyIndex

    a, b, _ = store
    UkeyIndex().save(a)
    UkeyIndex().save(b)
    res = list_identities([("me@x.org", PW)])
    assert not any(name.endswith(".id.ukey") for name in res.others)
    assert res.others == tuple(sorted([f"{b.uid}.ukey", f"{store[2].uid}.ukey"]))


def test_a_gpg_file_is_never_another_identitys_file(store):
    from sshKeyGen.keygen import GpgRecord

    a, b, _ = store
    rec = GpgRecord("0123456789ABCDEF", "A" * 40, "2026-12-22", b"FAKE")
    a.gpg_put("o/n", rec)
    b.gpg_put("o/n", rec)
    res = list_identities([("me@x.org", PW)])
    assert not any(name.endswith(".gpg.ukey") for name in res.others)
    assert res.others == tuple(sorted([f"{b.uid}.ukey", f"{store[2].uid}.ukey"]))
