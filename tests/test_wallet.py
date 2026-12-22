"""The wallet adapter (A3): a fake plain bw and a fake snap bw keep entries in memory; no real bw, no snap."""

import base64
import json
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from sshKeyGen.keygen import KeyGenError
from sshKeyGen.wallet import (
    WALLETS,
    BitwardenAdapter,
    WalletAdapter,
    WalletError,
    get_adapter,
)

SESSION = "SESSION-VALUE-xyz-123"
NOTHING = "bw wrote nothing: it exited without error but no file was made; a snap bw only sees ~/snap/bw/common"


class FakeBw:
    """An in-memory Bitwarden: the runner seam of BitwardenAdapter.

    ``visible`` is the folder a snap bw can see (its own private /tmp and hidden folders are invisible):
    a file outside it is not read (create) nor written (get), with exit status 0, as the real snap does.
    """

    def __init__(self, status="unlocked", visible: Path | None = None):
        self.items: dict[str, dict] = {}
        self.blobs: dict[tuple[str, str], bytes] = {}
        self.calls: list[tuple[list[str], dict | None]] = []
        self.status = status
        self.visible = visible
        self.fail_on: tuple[str, ...] | None = None
        self.tmp_dirs: list[Path] = []
        self.n = 0

    def _sees(self, path: Path) -> bool:
        return self.visible is None or self.visible in path.parents

    def __call__(self, args, input=None, capture_output=True, env=None, check=False):
        self.calls.append((list(args), env))
        a = [x for x in args[1:] if x != "--nointeraction"]
        out = b""
        if self.fail_on and tuple(a[: len(self.fail_on)]) == self.fail_on:
            return SimpleNamespace(returncode=1, stdout=b"item data", stderr=b"boom: line one\nsecret line two")
        if a[0] == "status":
            out = json.dumps({"status": self.status}).encode()
        elif a[:2] == ["list", "items"]:
            out = json.dumps(list(self.items.values())).encode()
        elif a[0] == "encode":
            out = base64.b64encode(input)
        elif a[:2] == ["create", "item"]:
            item = json.loads(base64.b64decode(input))
            self.n += 1
            item["id"] = f"id{self.n}"
            item["attachments"] = []
            self.items[item["id"]] = item
            out = json.dumps(item).encode()
        elif a[:2] == ["create", "attachment"]:
            path = Path(a[a.index("--file") + 1])
            assert path.is_absolute()
            assert path.stat().st_mode & 0o777 == 0o600
            assert path.parent.stat().st_mode & 0o777 == 0o700
            self.tmp_dirs.append(path.parent)
            if self._sees(path):
                item_id = a[a.index("--itemid") + 1]
                self.n += 1
                att = {"id": f"att{self.n}", "fileName": path.name}
                self.items[item_id]["attachments"].append(att)
                self.blobs[(item_id, att["id"])] = path.read_bytes()
            out = b"{}"
        elif a[:2] == ["delete", "attachment"]:
            item_id = a[a.index("--itemid") + 1]
            self.items[item_id]["attachments"] = [x for x in self.items[item_id]["attachments"] if x["id"] != a[2]]
            self.blobs.pop((item_id, a[2]), None)
        elif a[:2] == ["delete", "item"]:
            assert "--permanent" in a
            del self.items[a[2]]
        elif a[:2] == ["get", "item"]:
            out = json.dumps(self.items[a[2]]).encode()
        elif a[:2] == ["edit", "item"]:
            self.items[a[2]].update(json.loads(base64.b64decode(input)))
        elif a[:2] == ["get", "attachment"]:
            item_id = a[a.index("--itemid") + 1]
            att = next((x for x in self.items[item_id]["attachments"] if a[2] == x["id"]), None)
            if att is None:  # like bw with a name that is not an exact id: refuse (a substring could pick the wrong file)
                return SimpleNamespace(returncode=1, stdout=b"", stderr=b"Not found.")
            data = self.blobs[(item_id, att["id"])]
            if "--raw" in a:
                out = data
            else:
                path = Path(a[a.index("--output") + 1])
                self.tmp_dirs.append(path.parent)
                if self._sees(path):
                    path.write_bytes(data)
        else:
            return SimpleNamespace(returncode=1, stdout=b"", stderr=b"unknown")
        return SimpleNamespace(returncode=0, stdout=out, stderr=b"")


def _tree(*roots: Path) -> set[Path]:
    return {p for r in roots for p in r.rglob("*")}


@pytest.fixture
def home(tmp_path):
    (tmp_path / "home" / "snap" / "bw" / "common").mkdir(parents=True)
    return tmp_path / "home"


@pytest.fixture
def bw():
    return FakeBw()


@pytest.fixture
def adapter(bw, home):
    return BitwardenAdapter(runner=bw, which=lambda n: "/usr/bin/bw", resolve=lambda p: p, home=home,
                            environ={"BW_SESSION": SESSION, "PATH": "/x"})


@pytest.fixture
def snap(home):
    fake = FakeBw(visible=home / "snap" / "bw" / "common")
    ad = BitwardenAdapter(runner=fake, which=lambda n: "/snap/bin/bw", resolve=lambda p: "/snap/bw/123/bw",
                          home=home, environ={"BW_SESSION": SESSION})
    return ad, fake


def test_protocol_and_registry():
    assert WALLETS == ("bitwarden",)
    assert isinstance(BitwardenAdapter(), WalletAdapter)
    assert isinstance(get_adapter("bitwarden"), BitwardenAdapter)
    with pytest.raises(WalletError, match="unknown wallet other: use one of bitwarden"):
        get_adapter("other")
    assert issubclass(WalletError, KeyGenError)


def test_removed_functions_are_gone():
    import sshKeyGen.wallet as w
    assert not hasattr(w, "push_sealed") and not hasattr(w, "pull_sealed")


def test_available(bw):
    mk = lambda which: BitwardenAdapter(runner=bw, which=which)
    assert mk(lambda n: "/bw").available()
    assert not mk(lambda n: None).available()
    bw.status = "locked"
    assert not mk(lambda n: "/bw").available()
    bw.status = "unlocked"
    bw.fail_on = ("status",)
    assert not mk(lambda n: "/bw").available()
    assert not BitwardenAdapter(runner=lambda *a, **k: 1 / 0, which=lambda n: "/bw").available()


@pytest.mark.parametrize("which,real,expect", [
    ("/usr/bin/bw", "/usr/bin/bw", False),
    ("/snap/bin/bw", "/snap/bw/9/bw", True),
    ("/usr/local/bin/bw", "/usr/bin/snap", True),
    ("/usr/local/bin/bw", "/usr/lib/snapd/snapd", True),
    (None, "", False),
])
def test_is_snap(which, real, expect):
    assert BitwardenAdapter(which=lambda n: which, resolve=lambda p: real).is_snap() is expect


@pytest.mark.parametrize("name", ["a/b", "a\\b", "a\0b", "..", "x..y", ""])
def test_bad_names_run_nothing(adapter, bw, name):
    with pytest.raises(WalletError, match="refusing the wallet name"):
        adapter.push(name, "att.bck.ukey", b"x")
    with pytest.raises(WalletError, match="refusing the wallet name"):
        adapter.pull(name)
    assert bw.calls == []


def test_push_makes_one_titled_item_with_one_attachment(adapter, bw):
    adapter.push("20261222T164500Z-me@x.org.bck.ukey", "20261222T164500Z-uid.bck.ukey", b"sealed-bytes")
    assert len(bw.items) == 1
    item = next(iter(bw.items.values()))
    assert item["name"] == "20261222T164500Z-me@x.org.bck.ukey" and item["type"] == 2 and item["notes"] == ""
    assert [x["fileName"] for x in item["attachments"]] == ["20261222T164500Z-uid.bck.ukey"]
    assert adapter.names() == ["20261222T164500Z-me@x.org.bck.ukey"]
    assert adapter.pull("20261222T164500Z-me@x.org.bck.ukey") == b"sealed-bytes"


def test_two_pushes_make_two_items_and_names_are_sorted(adapter, bw):
    assert adapter.names() == []
    one, two = "20261201T000000Z-me@x.org.bck.ukey", "20261222T164500Z-me@x.org.bck.ukey"
    adapter.push(two, "att.bck.ukey", b"1")
    adapter.push(one, "att2.bck.ukey", b"2")
    assert len(bw.items) == 2 and adapter.names() == [one, two]
    assert adapter.pull(one) == b"2" and adapter.pull(two) == b"1"


def test_names_lists_only_archive_items(adapter, bw):
    good = "20261222T164500Z-me@x.org.bck.ukey"
    adapter.push(good, "att.bck.ukey", b"1")
    _item(bw, "note.txt", [("note.txt", b"x")])
    _item(bw, "20261222T164500Z-c.bck.ukey", [("other", b"x")])  # no .bck.ukey attachment
    _item(bw, "20261222T164500Z-d.bck.ukey", [("d.bck.ukey", b"x"), ("e.bck.ukey", b"y")])  # two attachments
    _item(bw, "genkey sealed file", [("any.bck.ukey", b"x")])  # an older title is not listed ...
    assert adapter.names() == [good]
    assert adapter.pull("genkey sealed file") == b"x"  # ... but pull reads it by its exact title


def test_a_duplicate_title_is_refused_and_nothing_is_touched(adapter, bw):
    adapter.push("x.bck.ukey", "att.bck.ukey", b"old")
    before = json.dumps(bw.items, sort_keys=True)
    bw.calls.clear()
    with pytest.raises(WalletError, match="the wallet already holds x.bck.ukey"):
        adapter.push("x.bck.ukey", "att.bck.ukey", b"new")
    assert json.dumps(bw.items, sort_keys=True) == before
    assert not any(c[0][2:4] in (["create", "item"], ["create", "attachment"], ["delete", "item"]) for c in bw.calls)
    assert adapter.pull("x.bck.ukey") == b"old"


def test_failed_upload_removes_only_the_new_item(adapter, bw):
    adapter.push("x.bck.ukey", "att.bck.ukey", b"old")
    bw.fail_on = ("create", "attachment")
    with pytest.raises(WalletError, match="bw failed: boom: line one"):
        adapter.push("y.bck.ukey", "att.bck.ukey", b"new")
    bw.fail_on = None
    assert [i["name"] for i in bw.items.values()] == ["x.bck.ukey"]
    deleted = [c[0][4] for c in bw.calls if c[0][2:4] == ["delete", "item"]]
    assert deleted == ["id3"]  # the item just made, never the old one
    assert adapter.pull("x.bck.ukey") == b"old"


def test_upload_that_is_not_listed_removes_the_new_item_and_says_nothing_was_written(adapter, bw, home):
    adapter.push("x.bck.ukey", "att.bck.ukey", b"old")
    bw.visible = home / "elsewhere"  # bw exits 0 and stores nothing
    with pytest.raises(WalletError) as exc:
        adapter.push("y.bck.ukey", "att.bck.ukey", b"new")
    assert str(exc.value) == NOTHING
    bw.visible = None
    assert [i["name"] for i in bw.items.values()] == ["x.bck.ukey"]


def test_failed_removal_of_the_new_item_is_reported(adapter, bw):
    bw.fail_on = ("delete", "item")
    bw.visible = Path("/nowhere")
    with pytest.raises(WalletError) as exc:
        adapter.push("x.bck.ukey", "att.bck.ukey", b"1")
    assert str(exc.value).startswith(NOTHING + "; the new item x.bck.ukey was not removed: bw failed: boom: line one")
    assert "item data" not in str(exc.value) and "line two" not in str(exc.value)


def test_several_items_of_one_title(adapter, bw):
    for i in ("a", "b"):
        _item(bw, "x.bck.ukey", [("x.bck.ukey", b"1")], item_id=i)
    with pytest.raises(WalletError, match="several wallet items are named x.bck.ukey: keep one"):
        adapter.pull("x.bck.ukey")
    with pytest.raises(WalletError, match="the wallet already holds x.bck.ukey"):
        adapter.push("x.bck.ukey", "att.bck.ukey", b"1")


def test_no_secret_in_argv_env_or_item(adapter, bw):
    adapter.push("x.bck.ukey", "att.bck.ukey", b"payload-bytes-0123456789")
    adapter.pull("x.bck.ukey")
    for args, env in bw.calls:
        text = " ".join(args)
        assert SESSION not in text and "payload-bytes" not in text
        assert env == {"BW_SESSION": SESSION, "PATH": "/x"}  # inherited unchanged, never set
    assert SESSION not in json.dumps(next(iter(bw.items.values())))


def test_environment_is_inherited_when_none(bw):
    a = BitwardenAdapter(runner=bw, which=lambda n: "/bw")
    a.available()
    assert bw.calls[0][1] is None


def test_bw_failure_message_is_one_safe_line(adapter, bw):
    bw.fail_on = ("list",)
    with pytest.raises(WalletError) as exc:
        adapter.push("x.bck.ukey", "att.bck.ukey", b"1")
    assert str(exc.value) == "bw failed: boom: line one"
    long = BitwardenAdapter(runner=lambda *a, **k: SimpleNamespace(returncode=1, stdout=b"", stderr=("e" * 500).encode()),
                            which=lambda n: "/bw")
    with pytest.raises(WalletError) as exc:
        long.pull("x.bck.ukey")
    assert len(str(exc.value)) == len("bw failed: ") + 200
    ctl = BitwardenAdapter(runner=lambda *a, **k: SimpleNamespace(returncode=1, stdout=b"", stderr=b"bad \x1b[31mred\n"),
                           which=lambda n: "/bw")
    with pytest.raises(WalletError) as exc:
        ctl.pull("x.bck.ukey")
    assert "\x1b" not in str(exc.value)


def test_no_temp_folder_left_whatever_happens(adapter, bw, home):
    adapter.push("x.bck.ukey", "att.bck.ukey", b"data")
    bw.fail_on = ("create", "attachment")
    with pytest.raises(WalletError):
        adapter.push("y.bck.ukey", "att.bck.ukey", b"data")
    bw.fail_on = ("get", "attachment")
    with pytest.raises(WalletError):
        adapter.pull("x.bck.ukey")
    bw.fail_on = None
    assert adapter.pull("x.bck.ukey") == b"data"
    assert bw.tmp_dirs and all(not d.exists() for d in bw.tmp_dirs)
    assert list(Path(tempfile.gettempdir()).glob("genkey-wallet-*")) == []


def test_pull_absent(adapter):
    with pytest.raises(WalletError, match="the wallet holds no x.bck.ukey"):
        adapter.pull("x.bck.ukey")
    adapter.push("y.bck.ukey", "att.bck.ukey", b"1")
    with pytest.raises(WalletError, match="the wallet holds no x.bck.ukey"):
        adapter.pull("x.bck.ukey")


def test_pull_with_no_file_made_says_bw_wrote_nothing(adapter, bw, home):
    adapter.push("x.bck.ukey", "att.bck.ukey", b"data")
    bw.visible = home / "elsewhere"
    with pytest.raises(WalletError) as exc:
        adapter.pull("x.bck.ukey")
    assert str(exc.value) == NOTHING
    assert list(Path(tempfile.gettempdir()).glob("genkey-wallet-*")) == []


# --- the snap bw: files only under ~/snap/bw/common ------------------------------------------------

def test_snap_push_pull_use_the_snap_common_folder(snap, home):
    ad, fake = snap
    common = home / "snap" / "bw" / "common"
    before = _tree(home)
    ad.push("x.bck.ukey", "att.bck.ukey", b"snap-data")
    assert ad.pull("x.bck.ukey") == b"snap-data"
    assert fake.tmp_dirs and all(common in d.parents and d.name.startswith("genkey-wallet-") for d in fake.tmp_dirs)
    assert all(not d.exists() for d in fake.tmp_dirs)
    assert _tree(home) == before  # nothing left
    assert list(Path(tempfile.gettempdir()).glob("genkey-wallet-*")) == []


def test_snap_without_common_folder(home):
    (home / "snap" / "bw" / "common").rmdir()
    fake = FakeBw()
    ad = BitwardenAdapter(runner=fake, which=lambda n: "/snap/bin/bw", resolve=lambda p: "/snap/bw/1/bw", home=home)
    with pytest.raises(WalletError, match=r"the snap bw has no ~/snap/bw/common folder: run bw once, then try again"):
        ad.push("x.bck.ukey", "att.bck.ukey", b"1")
    with pytest.raises(WalletError, match=r"no ~/snap/bw/common folder"):
        ad._temp()


def test_plain_bw_in_a_snap_blind_place_would_write_nothing(snap, home):
    """The proof the fake is honest: a plain temp folder is invisible to the snap bw, so it exits 0 and stores nothing."""
    _ad, fake = snap
    plain = BitwardenAdapter(runner=fake, which=lambda n: "/usr/bin/bw", resolve=lambda p: p, home=home)
    with pytest.raises(WalletError) as exc:
        plain.push("x.bck.ukey", "att.bck.ukey", b"1")
    assert str(exc.value) == NOTHING


# --- read_attachment ---------------------------------------------------------------------------------

def _item(bw, name, atts, item_id=None):
    bw.n += 1
    item_id = item_id or f"it{bw.n}"
    bw.items[item_id] = {"id": item_id, "name": name,
                         "attachments": [{"id": f"{item_id}-{f}", "fileName": f} for f, _ in atts]}
    for f, data in atts:
        bw.blobs[(item_id, f"{item_id}-{f}")] = data
    return item_id


def test_read_attachment_by_stdout_makes_no_file(adapter, bw, home):
    _item(bw, "crypt key", [("key.bin", b"\x00\x01git-crypt-key")])
    before = (_tree(home), set(Path(tempfile.gettempdir()).glob("genkey-wallet-*")))
    got = adapter.read_attachment("crypt key")
    assert isinstance(got, bytearray) and bytes(got) == b"\x00\x01git-crypt-key"
    assert (_tree(home), set(Path(tempfile.gettempdir()).glob("genkey-wallet-*"))) == before
    assert bw.tmp_dirs == []
    argv = bw.calls[-1][0]
    assert "--raw" in argv and "--output" not in argv and "--file" not in argv
    assert all("git-crypt-key" not in " ".join(c[0]) for c in bw.calls)


def test_read_attachment_named(adapter, bw):
    _item(bw, "k", [("a.bin", b"A"), ("b.bin", b"B")])
    assert adapter.read_attachment("k", "b.bin") == bytearray(b"B")
    with pytest.raises(WalletError, match="item k holds no attachment c.bin"):
        adapter.read_attachment("k", "c.bin")


def test_read_attachment_prefix_names_get_the_right_file(adapter, bw):
    _item(bw, "k", [("key", b"SHORT"), ("key2", b"LONG")])
    assert adapter.read_attachment("k", "key") == bytearray(b"SHORT")
    assert adapter.read_attachment("k", "key2") == bytearray(b"LONG")
    ids = [c[0][c[0].index("attachment") + 1] for c in bw.calls if c[0][2:4] == ["get", "attachment"]]
    assert ids == ["it1-key", "it1-key2"]


def test_read_attachment_refusals(adapter, bw):
    with pytest.raises(WalletError, match="the wallet holds no item nope"):
        adapter.read_attachment("nope")
    _item(bw, "bare", [])
    with pytest.raises(WalletError, match="item bare holds no attachment$"):
        adapter.read_attachment("bare")
    _item(bw, "two", [("b.bin", b"B"), ("a.bin", b"A")])
    with pytest.raises(WalletError, match=r"item two holds several attachments \(a.bin, b.bin\): choose one with --attachment"):
        adapter.read_attachment("two")
    _item(bw, "dup", [("a", b"1")])
    _item(bw, "dup", [("a", b"1")])
    with pytest.raises(WalletError, match="several wallet items are named dup: keep one"):
        adapter.read_attachment("dup")
    assert not any(c[0][2:4] == ["get", "attachment"] for c in bw.calls)


def test_read_attachment_failure_never_repeats_stdout(adapter, bw):
    _item(bw, "k", [("a.bin", b"A")])
    bw.fail_on = ("get", "attachment")
    with pytest.raises(WalletError) as exc:
        adapter.read_attachment("k")
    assert str(exc.value) == "bw failed: boom: line one"
    assert "item data" not in str(exc.value)


def test_subprocess_default_runner_is_used():
    assert BitwardenAdapter()._runner is subprocess.run
