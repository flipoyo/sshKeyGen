"""A2, the archive: pack, info, unpack, and every refusal, with proof that nothing is written."""

import io
import json
import os
import tarfile
from datetime import UTC, datetime, timedelta, timezone

import pytest

from sshKeyGen import KeyGen, KeyGenError, SshKey, archive
from sshKeyGen.archive import (
    ARCHIVE_SUFFIX,
    ArchiveError,
    ArchiveInfo,
    archive_info,
    archive_name,
    check_pseudo,
    default_pseudo,
    item_title,
    pack_store,
    parse_archive_name,
    parse_item_title,
    select_archives,
    unpack_store,
)
from sshKeyGen.keygen import BACKUP_INFO

from .conftest import LOGIN, PASSWORD

OTHER_LOGIN, OTHER_PASSWORD = "you@y.org", "another long master password 77"
NOW = datetime(2026, 12, 22, 10, 30, 5, tzinfo=UTC)


def now():
    return NOW


@pytest.fixture
def store(tmp_path):
    return tmp_path / "ukeys"


@pytest.fixture
def other():
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        return KeyGen(OTHER_LOGIN, OTHER_PASSWORD)


@pytest.fixture
def filled(kg, store):
    kg.universal_add(SshKey("one", "r", "k1"))
    kg.crypt_add("o/n", b"gitcrypt-key")
    return kg


def tree(folder):
    return {p.name: (p.read_bytes(), p.stat().st_mode & 0o777) for p in sorted(folder.iterdir())} if folder.exists() else {}


def make_tar(entries, first_json=True, **manifest):
    """A sealed-archive tar by hand: entries are (name, bytes | TarInfo-maker)."""
    buffer = io.BytesIO()
    names = [n for n, _ in entries]
    doc = {"format": 1, "pseudo": "me", "made": "2026-12-22T10:30:05Z", "files": sorted(set(names)), **manifest}
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        if first_json:
            raw = json.dumps(doc).encode()
            info = tarfile.TarInfo("archive.json")
            info.size = len(raw)
            tar.addfile(info, io.BytesIO(raw))
        for name, what in entries:
            if isinstance(what, tarfile.TarInfo):
                what.name = name
                tar.addfile(what)
            else:
                info = tarfile.TarInfo(name)
                info.size = len(what)
                tar.addfile(info, io.BytesIO(what))
    return buffer.getvalue()


def seal(kg, tar_bytes):
    return kg.blob_seal(BACKUP_INFO, tar_bytes)


# --- names ---------------------------------------------------------------------------------------

def test_suffix_and_names():
    assert ARCHIVE_SUFFIX == ".bck.ukey"
    uid = "ab" * 32
    assert archive_name(uid, "2026-12-22T16:45:00Z") == f"20261222T164500Z-{uid}.bck.ukey"
    assert archive_name(uid, datetime(2026, 12, 22, 16, 45, 0, tzinfo=UTC)) == f"20261222T164500Z-{uid}.bck.ukey"
    assert item_title("me@x.org", "2026-01-02T03:04:05Z") == "20260102T030405Z-me@x.org.bck.ukey"
    assert item_title("nico", datetime(2026, 12, 22, 16, 45, 0, tzinfo=UTC)) == "20261222T164500Z-nico.bck.ukey"
    with pytest.raises(ArchiveError):
        archive_name("me@x.org", "2026-12-22T16:45:00Z")  # an e-mail is never a file name
    assert check_pseudo("a.b-c_9") == "a.b-c_9"


def test_a_name_with_at_and_plus_passes():
    assert check_pseudo("me+tag@x.org") == "me+tag@x.org"
    assert check_pseudo("x" * 229) and check_pseudo("a@b")


@pytest.mark.parametrize("bad", ["", ".x", "-x", "a/b", "a b", "x" * 230, "é", "a\n", "../x"])
def test_bad_pseudo(bad):
    with pytest.raises(ArchiveError, match="refusing the pseudo .*: use 1 to 229 letters, digits, dot, dash, underscore, @ or"):
        check_pseudo(bad)
    with pytest.raises(ArchiveError):
        item_title(bad, "2026-12-22T16:45:00Z")


def test_archive_name_refuses_a_bad_date():
    with pytest.raises(ArchiveError):
        item_title("me", "yesterday")


@pytest.mark.parametrize("email, want", [
    ("nico@x.org", "nico@x.org"), ("a+b c@x", "a+b_c@x"), ("@x.org", "@x.org"), ("", "genkey"),
    (".-.me@x", "me@x"), ("é@x", "_@x"), ("x" * 300, "x" * 229), ("-.-", "genkey"),
])
def test_default_pseudo(email, want):
    assert default_pseudo(email) == want
    check_pseudo(default_pseudo(email))


def test_parse_item_title():
    assert parse_item_title("20261222T164500Z-me@x.org.bck.ukey") == ("20261222T164500Z", "me@x.org")
    for other in ("me.bck.ukey", "20261222T164500Z-me.txt", "2026-me.bck.ukey", "20261222T164500Z-.bck.ukey"):
        assert parse_item_title(other) is None


def test_parse_archive_name():
    uid = "0f" * 32
    assert parse_archive_name(f"20261222T164500Z-{uid}.bck.ukey") == ("20261222T164500Z", uid)
    for other in ("20261222T164500Z-me@x.org.bck.ukey", f"{uid}.bck.ukey", f"20261222T164500Z-{uid}.txt"):
        assert parse_archive_name(other) is None


def test_select_archives_newest_first_and_at():
    names = ["20261201T000000Z-me.bck.ukey", "20261222T164500Z-me.bck.ukey", "20261222T100000Z-me.bck.ukey",
             "20261230T000000Z-other.bck.ukey", "me.bck.ukey", "junk"]
    assert select_archives(names, "me") == ["20261222T164500Z-me.bck.ukey", "20261222T100000Z-me.bck.ukey",
                                            "20261201T000000Z-me.bck.ukey"]
    assert select_archives(names, "me", "20261222T10") == ["20261222T100000Z-me.bck.ukey"]
    assert select_archives(names, "none") == [] and select_archives(names, "me", "2027") == []


# --- pack ----------------------------------------------------------------------------------------

def test_pack_members_and_frozen_tar_form(filled, store):
    sealed, names = pack_store(filled, store, pseudo="me", now=now)
    assert names == sorted([f"{filled.uid}.ukey", f"{filled.uid}.crypt.ukey"])
    tar_bytes = filled.blob_open(BACKUP_INFO, sealed)
    assert tar_bytes[257:263] == b"ustar\x00" and tar_bytes[:12].rstrip(b"\0") == b"archive.json"  # ustar, no pax header
    assert len(tar_bytes) % 512 == 0
    with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as tar:
        infos = tar.getmembers()
        assert [i.name for i in infos] == ["archive.json", *names]
        for info in infos:
            assert (info.uid, info.gid, info.uname, info.gname, info.mode, info.mtime) == (0, 0, "", "", 0o600, 0)
            assert info.isreg()
        doc = json.loads(tar.extractfile("archive.json").read())
        assert doc == {"format": 1, "pseudo": "me", "made": "2026-12-22T10:30:05Z", "files": names}
        for name in names:
            assert tar.extractfile(name).read() == (store / name).read_bytes()  # bytes unchanged


def test_pack_leaves_the_store_alone(filled, store):
    before = tree(store)
    pack_store(filled, store, pseudo="me", now=now)
    assert tree(store) == before


def test_made_is_utc(filled, store):
    paris = timezone(timedelta(hours=1))
    sealed, _ = pack_store(filled, store, pseudo="me", now=lambda: datetime(2026, 1, 2, 3, 4, 5, tzinfo=paris))
    assert archive_info(filled, sealed).made == "2026-01-02T02:04:05Z"
    sealed, _ = pack_store(filled, store, pseudo="me")
    assert archive_info(filled, sealed).made.endswith("Z")


def test_pack_skips_bak_archives_and_strangers(filled, store):
    (store / f"{filled.uid}.ukey.bak").write_bytes(b"old")
    (store / "x.bck.ukey").write_bytes(b"an earlier archive")
    (store / "notes.txt").write_bytes(b"hi")
    _, names = pack_store(filled, store, pseudo="me")
    assert names == sorted([f"{filled.uid}.ukey", f"{filled.uid}.crypt.ukey"])


def test_pack_default_directory_follows_the_environment(filled):
    _, names = pack_store(filled, pseudo="me")
    assert len(names) == 2


def test_pack_refuses_a_bad_pseudo_and_an_empty_store(kg, store):
    with pytest.raises(ArchiveError, match="refusing the pseudo"):
        pack_store(kg, store, pseudo="..")
    with pytest.raises(ArchiveError) as caught:
        pack_store(kg, store, pseudo="me")
    assert str(caught.value) == ("no sealed file to pack: nothing made. "
                                 "Make the first with: genkey create --email EMAIL --universal")
    store.mkdir()
    (store / f"{kg.uid}.ukey.bak").write_bytes(b"x")
    with pytest.raises(ArchiveError, match="no sealed file to pack"):
        pack_store(kg, store, pseudo="me")


def test_d4_other_identity_needs_its_email(filled, other, store):
    other.universal_add(SshKey("two", "r", "k2"))
    other.crypt_add("p/q", b"k")
    name = min(p.name for p in store.iterdir() if p.name.startswith(other.uid))
    with pytest.raises(ArchiveError) as caught:
        pack_store(filled, store, pseudo="me")
    text = str(caught.value)
    assert text.startswith("nothing made: 2 sealed file(s) of the store are sealed under an identity that none of the --email you gave opens:")
    assert f"  {name}  (changed " in text
    assert "genkey list --file --email <that e-mail>" in text and "nothing was sent to the wallet" in text
    sealed, names = pack_store(filled, store, pseudo="me", others=[other])
    assert len(names) == 4
    assert {n for n in names if n.startswith(other.uid)} == {f"{other.uid}.ukey", f"{other.uid}.crypt.ukey"}
    # the other identity's files stay sealed under their own identity, bytes unchanged
    info = archive_info(filled, sealed)
    assert info.files == tuple(names)


def test_d4_a_given_email_that_does_not_open_the_file_is_not_enough(filled, store):
    stranger = KeyGen(OTHER_LOGIN, OTHER_PASSWORD)
    other_uid_file = store / f"{stranger.uid}.ukey"
    wrong = KeyGen(OTHER_LOGIN, OTHER_PASSWORD + " typo")  # same login, wrong password: another uid
    stranger.universal_add(SshKey("two", "r", "k2"))
    assert other_uid_file.exists()
    with pytest.raises(ArchiveError, match="sealed under an identity that none of the --email you gave opens"):
        pack_store(filled, store, pseudo="me", others=[wrong])


def test_d4_a_file_of_a_uid_that_opens_with_nobody_is_refused(filled, store):
    (store / "deadbeef.ukey").write_bytes(b"\0" * 8192)
    with pytest.raises(ArchiveError, match=r"1 sealed file\(s\) of the store.*\n  deadbeef.ukey  \(changed "):
        pack_store(filled, store, pseudo="me")


def test_own_file_that_does_not_open_is_refused(filled, store):
    path = store / f"{filled.uid}.ukey"
    data = bytearray(path.read_bytes())
    data[100] ^= 1
    path.write_bytes(bytes(data))
    with pytest.raises(ArchiveError, match="does not open with this e-mail and master password: nothing made"):
        pack_store(filled, store, pseudo="me")


def test_pack_size_limits(filled, store, monkeypatch):
    monkeypatch.setattr(archive, "_MEMBER_MAX", 8191)
    with pytest.raises(ArchiveError, match="larger than"):
        pack_store(filled, store, pseudo="me")
    monkeypatch.undo()
    monkeypatch.setattr(archive, "_TOTAL_MAX", 8191)
    with pytest.raises(ArchiveError, match="more than"):
        pack_store(filled, store, pseudo="me")
    monkeypatch.undo()
    monkeypatch.setattr(archive, "_MEMBERS_MAX", 2)  # archive.json plus one file: two sealed files are too many
    with pytest.raises(ArchiveError, match="sealed files"):
        pack_store(filled, store, pseudo="me")


# --- info ----------------------------------------------------------------------------------------

def test_info(filled, store):
    sealed, names = pack_store(filled, store, pseudo="me", now=now)
    assert archive_info(filled, sealed) == ArchiveInfo("me", "2026-12-22T10:30:05Z", tuple(names))


def test_wrong_password_and_wrong_blob(filled, store, tmp_path):
    sealed, _ = pack_store(filled, store, pseudo="me")
    wrong = KeyGen(LOGIN, PASSWORD + " typo")
    msg = "the archive does not open with this e-mail and master password: nothing written"
    for bad in (wrong, KeyGen(OTHER_LOGIN, OTHER_PASSWORD)):
        with pytest.raises(ArchiveError) as caught:
            archive_info(bad, sealed)
        assert str(caught.value) == msg
    target = tmp_path / "clean"
    before = tree(target)
    with pytest.raises(ArchiveError, match="does not open"):
        unpack_store(wrong, sealed, target)
    assert tree(target) == before == {} and not target.exists()
    for blob in (b"", sealed[:-1], filled.universal_path().read_bytes()):
        with pytest.raises(ArchiveError, match="does not open"):
            archive_info(filled, blob)


def test_a_changed_bit_is_refused_anywhere(filled, store, tmp_path):
    sealed, _ = pack_store(filled, store, pseudo="me")
    target = tmp_path / "clean"
    for i in range(0, len(sealed), 997):
        bad = sealed[:i] + bytes([sealed[i] ^ 0x80]) + sealed[i + 1:]
        with pytest.raises(ArchiveError, match="does not open"):
            unpack_store(filled, bad, target)
    assert not target.exists()


# --- unpack: the checks, each with nothing written -------------------------------------------------

def refused(kg, tar_bytes, target, match):
    with pytest.raises(ArchiveError, match=match):
        unpack_store(kg, seal(kg, tar_bytes), target)
    assert not target.exists()  # not even the folder


def good_member(kg):
    return f"{kg.uid}.ukey"


def test_unpack_roundtrip_into_a_clean_store(filled, other, store, tmp_path):
    other.universal_add(SshKey("two", "r", "k2"))
    sealed, names = pack_store(filled, store, pseudo="me", others=[other])
    target = tmp_path / "newhome" / "ukeys"
    result = unpack_store(filled, sealed, target)
    assert result == [(n, "written") for n in names]
    assert tree(target) == {n: (( store / n).read_bytes(), 0o600) for n in names}
    assert os.stat(target).st_mode & 0o777 == 0o700
    assert filled.universal_keys(target / f"{filled.uid}.ukey")[0].repo == "one"
    assert other.universal_keys(target / f"{other.uid}.ukey")[0].repo == "two"


def test_unpack_default_directory(filled, store, tmp_path, monkeypatch):
    sealed, names = pack_store(filled, store, pseudo="me")
    new = tmp_path / "elsewhere"
    monkeypatch.setenv("ATCGS_UKEYS", str(new))
    assert unpack_store(filled, sealed) == [(n, "written") for n in names]
    assert sorted(p.name for p in new.iterdir()) == names


def test_same_is_untouched(filled, store):
    sealed, names = pack_store(filled, store, pseudo="me")
    before = tree(store)
    mtimes = {n: (store / n).stat().st_mtime_ns for n in names}
    assert unpack_store(filled, sealed, store) == [(n, "same") for n in names]
    assert tree(store) == before
    assert {n: (store / n).stat().st_mtime_ns for n in names} == mtimes


def test_differing_file_without_force_writes_nothing(filled, store):
    sealed, _ = pack_store(filled, store, pseudo="me")
    crypt = f"{filled.uid}.crypt.ukey"
    original = (store / crypt).read_bytes()
    filled.crypt_add("o/two", b"more")  # the store now differs from the archive
    (store / f"{filled.uid}.ukey").unlink()  # a second member, missing: would be "written"
    (store / f"{crypt}.bak").unlink(missing_ok=True)
    before = tree(store)
    with pytest.raises(ArchiveError) as caught:
        unpack_store(filled, sealed, store)
    assert str(caught.value) == (f"{crypt} here differs from the one in the archive: nothing written; "
                                 f"run again with --force to keep the old one as {crypt}.bak")
    assert tree(store) == before  # not even the missing file
    assert (store / crypt).read_bytes() != original


def test_force_keeps_the_old_one_as_bak(filled, store):
    sealed, _ = pack_store(filled, store, pseudo="me")
    crypt = f"{filled.uid}.crypt.ukey"
    original = (store / crypt).read_bytes()
    filled.crypt_add("o/two", b"more")
    changed = (store / crypt).read_bytes()
    (store / f"{filled.uid}.ukey").unlink()
    (store / f"{crypt}.bak").unlink(missing_ok=True)
    result = dict(unpack_store(filled, sealed, store, force=True))
    assert result == {f"{filled.uid}.ukey": "written", crypt: "kept .bak"}
    assert (store / crypt).read_bytes() == original
    assert (store / f"{crypt}.bak").read_bytes() == changed
    assert (store / f"{crypt}.bak").stat().st_mode & 0o777 == 0o600
    assert not (store / f"{filled.uid}.ukey.bak").exists()  # a file that was not there makes no .bak
    assert list(dict(unpack_store(filled, sealed, store, force=True)).values()) == ["same", "same"]


def test_result_is_in_member_order(filled, store, tmp_path):
    sealed, names = pack_store(filled, store, pseudo="me")
    assert [n for n, _ in unpack_store(filled, sealed, tmp_path / "t")] == names


def test_refuses_a_git_work_tree_before_any_write(filled, store, tmp_path):
    sealed, _ = pack_store(filled, store, pseudo="me")
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    for folder in (repo / "keys", repo / "a" / "b"):
        with pytest.raises(ArchiveError) as caught:
            unpack_store(filled, sealed, folder)
        assert str(caught.value) == f"refusing to write a sealed file inside a git work tree: {folder}"
    assert [p.name for p in repo.iterdir()] == [".git"]


def test_extra_member_is_refused(filled, tmp_path):
    name = good_member(filled)
    data = (filled.universal_path()).parent
    filled.universal_add(SshKey("a", "r", "k"))
    own = filled.universal_path().read_bytes()
    tar = make_tar([(name, own), ("extra.ukey", b"x")], files=[name])
    refused(filled, tar, tmp_path / "t", r"not a sealed file \('extra.ukey'\): nothing written")
    del data


def test_missing_member_is_refused(filled, tmp_path):
    filled.universal_add(SshKey("a", "r", "k"))
    own = filled.universal_path().read_bytes()
    tar = make_tar([(good_member(filled), own)], files=[good_member(filled), "gone.ukey"])
    refused(filled, tar, tmp_path / "t", r"not a sealed file \('gone.ukey'\)")


@pytest.mark.parametrize("name", [
    "../evil.ukey", "/abs.ukey", "sub/x.ukey", "..\\x.ukey", ".hidden.ukey", "-opt.ukey", "x.bak", "x.ukey.bak",
    "plain.txt", "me.bck.ukey", "x\x00y.ukey", "sp ace.ukey", "..", ".ukey.", "archive.json", "",
])
def test_bad_member_names(filled, tmp_path, name):
    filled.universal_add(SshKey("a", "r", "k"))
    own = filled.universal_path().read_bytes()
    entries = [(good_member(filled), own)]
    try:
        tar = make_tar([*entries, (name, b"x")])
    except ValueError:
        pytest.skip("tar cannot hold this name")
    refused(filled, tar, tmp_path / "t", "not a sealed file|damaged")


def test_duplicate_member_is_refused(filled, tmp_path):
    filled.universal_add(SshKey("a", "r", "k"))
    own = filled.universal_path().read_bytes()
    name = good_member(filled)
    tar = make_tar([(name, own), (name, own)], files=[name])
    refused(filled, tar, tmp_path / "t", f"the archive holds {name} twice: nothing written")


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, tarfile.CHRTYPE, tarfile.FIFOTYPE])
def test_link_directory_device_are_refused(filled, tmp_path, kind):
    filled.universal_add(SshKey("a", "r", "k"))
    own = filled.universal_path().read_bytes()
    special = tarfile.TarInfo("x")
    special.type = kind
    special.linkname = "/etc/passwd" if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE) else ""
    tar = make_tar([(good_member(filled), own), ("other.ukey", special)])
    refused(filled, tar, tmp_path / "t", r"not a sealed file \('other.ukey'\)")


def test_a_link_in_place_of_the_own_file_is_refused(filled, tmp_path):
    special = tarfile.TarInfo("x")
    special.type = tarfile.SYMTYPE
    special.linkname = "/etc/passwd"
    tar = make_tar([(good_member(filled), special)])
    refused(filled, tar, tmp_path / "t", "not a sealed file")


def test_empty_and_oversize_members_are_refused(filled, tmp_path, monkeypatch):
    filled.universal_add(SshKey("a", "r", "k"))
    own = filled.universal_path().read_bytes()
    refused(filled, make_tar([(good_member(filled), own), ("empty.ukey", b"")]), tmp_path / "t", "not a sealed file")
    monkeypatch.setattr(archive, "_MEMBER_MAX", 100)
    refused(filled, make_tar([(good_member(filled), own)]), tmp_path / "u", "not a sealed file")
    monkeypatch.undo()
    monkeypatch.setattr(archive, "_TOTAL_MAX", 100)
    refused(filled, make_tar([(good_member(filled), own)]), tmp_path / "v", "not a sealed file")
    monkeypatch.undo()
    monkeypatch.setattr(archive, "_MEMBERS_MAX", 1)
    refused(filled, make_tar([(good_member(filled), own)]), tmp_path / "w", "not a sealed file")


def test_damaged_tars(filled, tmp_path):
    filled.universal_add(SshKey("a", "r", "k"))
    own = filled.universal_path().read_bytes()
    good = make_tar([(good_member(filled), own)])
    cases = [
        b"", b"not a tar at all" * 100, good[:700], good[:1200],
        make_tar([(good_member(filled), own)], first_json=False),  # no archive.json first
    ]
    for i, tar in enumerate(cases):
        refused(filled, tar, tmp_path / f"t{i}", "(damaged or was not made by genkey|not a sealed file).*nothing written")


@pytest.mark.parametrize("change", [
    {"format": 2}, {"format": "1"}, {"pseudo": "../x"}, {"pseudo": 5}, {"made": "yesterday"}, {"files": []},
    {"files": "no"}, {"files": [5]}, {"files": ["dup.ukey", "dup.ukey"]},
])
def test_bad_manifests(filled, tmp_path, change):
    filled.universal_add(SshKey("a", "r", "k"))
    own = filled.universal_path().read_bytes()
    tar = make_tar([(good_member(filled), own)], **change)
    refused(filled, tar, tmp_path / "t", "damaged or was not made by genkey")


def test_manifest_that_is_not_json(filled, tmp_path):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        info = tarfile.TarInfo("archive.json")
        info.size = 3
        tar.addfile(info, io.BytesIO(b"{{{"))
    refused(filled, buffer.getvalue(), tmp_path / "t", "damaged or was not made by genkey")


def test_own_member_that_does_not_open_is_refused(filled, tmp_path):
    own = bytearray((filled.universal_path()).read_bytes())
    own[200] ^= 1
    tar = make_tar([(good_member(filled), bytes(own))])
    refused(filled, tar, tmp_path / "t", rf"{good_member(filled)} in the archive does not open with this e-mail and master password: nothing written")
    crypt = f"{filled.uid}.crypt.ukey"
    tar = make_tar([(crypt, b"x" * 8192)])
    refused(filled, tar, tmp_path / "u", f"{crypt} in the archive does not open")
    # a UniversalKey where the crypt store should be does not open as it
    tar = make_tar([(crypt, filled.universal_path().read_bytes())])
    refused(filled, tar, tmp_path / "v", f"{crypt} in the archive does not open")


def test_another_identitys_member_is_only_size_checked(filled, tmp_path):
    filled.universal_add(SshKey("a", "r", "k"))
    own = filled.universal_path().read_bytes()
    tar = make_tar([(good_member(filled), own), ("0123456789ab.ukey", b"opaque bytes")])
    result = unpack_store(filled, seal(filled, tar), tmp_path / "t")
    assert dict(result) == {good_member(filled): "written", "0123456789ab.ukey": "written"}


def test_a_failed_check_leaves_an_existing_store_untouched(filled, store):
    before = tree(store)
    sealed_ok, _ = pack_store(filled, store, pseudo="me")
    bad = seal(filled, make_tar([(good_member(filled), b"x" * 8192), ("extra.ukey", b"y")]))
    with pytest.raises(ArchiveError):
        unpack_store(filled, bad, store, force=True)
    assert tree(store) == before
    assert archive_info(filled, sealed_ok).pseudo == "me"


def test_an_existing_non_file_target_is_refused(filled, store, tmp_path):
    sealed, names = pack_store(filled, store, pseudo="me")
    target = tmp_path / "t"
    target.mkdir()
    (target / names[0]).symlink_to(tmp_path / "elsewhere")
    with pytest.raises(ArchiveError, match="not a regular file: nothing written"):
        unpack_store(filled, sealed, target, force=True)
    assert [p.name for p in target.iterdir()] == [names[0]]


def test_the_archive_holds_no_plain_key_and_opens_nowhere_else(filled, store):
    sealed, _ = pack_store(filled, store, pseudo="me")
    assert b"OPENSSH" not in sealed and b"gitcrypt-key" not in sealed
    with pytest.raises(KeyGenError):
        filled.universal_open(sealed)
    with pytest.raises(KeyGenError):
        filled._open(b"gk/crypt/v1", sealed, "crypt store")


# --- the index member (HostKeys H1): `<uid>.id.ukey` -----------------------------------------------

def _with_index(kg):
    from sshKeyGen.index import HostRecord, UkeyIndex

    index = UkeyIndex()
    index.record("id_ed25519_srv_box", HostRecord("box", "srv", "", None, "", "server"))
    return index.save(kg)


def test_pack_takes_the_owners_index(filled, store, tmp_path):
    path = _with_index(filled)
    sealed, names = pack_store(filled, store, pseudo="me")
    assert f"{filled.uid}.id.ukey" in names and len(names) == 3
    result = unpack_store(filled, sealed, tmp_path / "new")
    assert (f"{filled.uid}.id.ukey", "written") in result
    assert (tmp_path / "new" / path.name).read_bytes() == path.read_bytes()
    assert archive_info(filled, sealed).files == tuple(names)


def test_an_owners_index_that_does_not_open_is_refused(filled, store):
    path = _with_index(filled)
    data = bytearray(path.read_bytes())
    data[40] ^= 1
    path.write_bytes(bytes(data))
    with pytest.raises(ArchiveError, match=r"\.id\.ukey does not open with this e-mail and master password: nothing made"):
        pack_store(filled, store, pseudo="me")


def test_another_identitys_index_needs_its_email(filled, other, store):
    other.universal_add(SshKey("two", "r", "k2"))
    _with_index(other)
    with pytest.raises(ArchiveError, match=r"2 sealed file\(s\)"):
        pack_store(filled, store, pseudo="me")
    _, names = pack_store(filled, store, pseudo="me", others=[other])
    assert f"{other.uid}.id.ukey" in names


def test_an_index_is_not_taken_as_another_identitys_keys_file(filled, store):
    _with_index(filled)
    # the uid of the index is the main identity's, never `<uid>.id`
    sealed, names = pack_store(filled, store, pseudo="me")
    assert not any(n.startswith(f"{filled.uid}.id.ukey.") for n in names)
    assert archive_info(filled, sealed).files.count(f"{filled.uid}.id.ukey") == 1


def test_unpack_checks_the_owners_index_in_the_archive(filled, tmp_path):
    filled.universal_add(SshKey("a", "r", "k"))
    tar = make_tar([(good_member(filled), filled.universal_path().read_bytes()),
                    (f"{filled.uid}.id.ukey", b"x" * 100)])
    with pytest.raises(ArchiveError, match="does not open with this e-mail and master password: nothing written"):
        unpack_store(filled, seal(filled, tar), tmp_path / "t")
    assert not (tmp_path / "t").exists()


def test_another_identitys_index_in_an_archive_is_only_size_checked(filled, tmp_path):
    filled.universal_add(SshKey("a", "r", "k"))
    tar = make_tar([(good_member(filled), filled.universal_path().read_bytes()), ("0123456789ab.id.ukey", b"opaque")])
    result = unpack_store(filled, seal(filled, tar), tmp_path / "t")
    assert dict(result)["0123456789ab.id.ukey"] == "written"


# --- the GPG member (GitCryptGpg I1): `<uid>.gpg.ukey` ---------------------------------------------

def _with_gpg(kg):
    from sshKeyGen.keygen import GpgRecord

    return kg.gpg_put("o/n", GpgRecord("0123456789ABCDEF", "A" * 40, "2026-12-22", b"FAKE-SECRET"))


def test_pack_takes_the_owners_gpg_file_and_unpacks_it(filled, store, tmp_path):
    path = _with_gpg(filled)
    sealed, names = pack_store(filled, store, pseudo="me")
    assert f"{filled.uid}.gpg.ukey" in names and len(names) == 3
    assert not any(n.startswith(f"{filled.uid}.gpg.ukey.") for n in names)
    result = unpack_store(filled, sealed, tmp_path / "new")
    assert (f"{filled.uid}.gpg.ukey", "written") in result
    assert (tmp_path / "new" / path.name).read_bytes() == path.read_bytes()
    assert archive_info(filled, sealed).files == tuple(names)


def test_an_owners_gpg_file_that_does_not_open_is_refused(filled, store):
    path = _with_gpg(filled)
    data = bytearray(path.read_bytes())
    data[40] ^= 1
    path.write_bytes(bytes(data))
    with pytest.raises(ArchiveError, match=r"\.gpg\.ukey does not open with this e-mail and master password: nothing made"):
        pack_store(filled, store, pseudo="me")


def test_another_identitys_gpg_file_needs_its_email(filled, other, store):
    other.universal_add(SshKey("two", "r", "k2"))
    _with_gpg(other)
    with pytest.raises(ArchiveError, match=r"2 sealed file\(s\)"):
        pack_store(filled, store, pseudo="me")
    _, names = pack_store(filled, store, pseudo="me", others=[other])
    assert f"{other.uid}.gpg.ukey" in names


def test_unpack_checks_the_owners_gpg_file_in_the_archive(filled, tmp_path):
    filled.universal_add(SshKey("a", "r", "k"))
    tar = make_tar([(good_member(filled), filled.universal_path().read_bytes()),
                    (f"{filled.uid}.gpg.ukey", b"x" * 100)])
    with pytest.raises(ArchiveError, match="does not open with this e-mail and master password: nothing written"):
        unpack_store(filled, seal(filled, tar), tmp_path / "t")
    assert not (tmp_path / "t").exists()


def test_another_identitys_gpg_file_in_an_archive_is_only_size_checked(filled, tmp_path):
    filled.universal_add(SshKey("a", "r", "k"))
    tar = make_tar([(good_member(filled), filled.universal_path().read_bytes()), ("0123456789ab.gpg.ukey", b"opaque")])
    result = unpack_store(filled, seal(filled, tar), tmp_path / "t")
    assert dict(result)["0123456789ab.gpg.ukey"] == "written"
