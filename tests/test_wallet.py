"""The wallet connector (WC1, WC3): a fake bw keeps entries in memory; no real bw, no network."""

import base64
import json
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from sshKeyGen import KeyGen
from sshKeyGen.keygen import KeyGenError
from sshKeyGen.wallet import (
    ENTRY_NAME,
    WALLETS,
    BitwardenAdapter,
    WalletAdapter,
    WalletError,
    get_adapter,
    pull_sealed,
    push_sealed,
)

from .conftest import LOGIN, PASSWORD

SESSION = "SESSION-VALUE-xyz-123"


class FakeBw:
    """An in-memory Bitwarden: the runner seam of BitwardenAdapter."""

    def __init__(self, status="unlocked"):
        self.items: dict[str, dict] = {}
        self.blobs: dict[tuple[str, str], bytes] = {}
        self.calls: list[tuple[list[str], dict | None]] = []
        self.status = status
        self.fail_on: str | None = None
        self.tmp_dirs: list[Path] = []
        self.n = 0

    def __call__(self, args, input=None, capture_output=True, env=None, check=False):
        self.calls.append((list(args), env))
        a = [x for x in args[1:] if x != "--nointeraction"]
        out, err, code = b"", b"", 0
        if self.fail_on and a[0] == self.fail_on:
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
            assert path.stat().st_mode & 0o777 == 0o600
            assert path.parent.stat().st_mode & 0o777 == 0o700
            self.tmp_dirs.append(path.parent)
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
        elif a[:2] == ["get", "item"]:
            out = json.dumps(self.items[a[2]]).encode()
        elif a[:2] == ["edit", "item"]:
            self.items[a[2]].update(json.loads(base64.b64decode(input)))
        elif a[:2] == ["get", "attachment"]:
            path = Path(a[a.index("--output") + 1])
            self.tmp_dirs.append(path.parent)
            path.write_bytes(self.blobs[(a[a.index("--itemid") + 1], a[2])])
        else:
            return SimpleNamespace(returncode=1, stdout=b"", stderr=b"unknown")
        return SimpleNamespace(returncode=code, stdout=out, stderr=err)


@pytest.fixture
def bw():
    return FakeBw()


@pytest.fixture
def adapter(bw):
    return BitwardenAdapter(runner=bw, which=lambda n: "/usr/bin/bw", environ={"BW_SESSION": SESSION, "PATH": "/x"})


@pytest.fixture
def sealed(kg):
    from sshKeyGen import SshKey
    kg.universal_add(SshKey.generate("owner/repo"))
    kg.crypt_add("owner/repo", b"k" * 40)
    return kg


def test_protocol_and_registry():
    assert WALLETS == ("bitwarden",)
    assert isinstance(BitwardenAdapter(), WalletAdapter)
    assert isinstance(get_adapter("bitwarden"), BitwardenAdapter)
    with pytest.raises(WalletError, match="unknown wallet other: use one of bitwarden"):
        get_adapter("other")
    assert issubclass(WalletError, KeyGenError)


def test_available(bw):
    mk = lambda which: BitwardenAdapter(runner=bw, which=which)
    assert mk(lambda n: "/bw").available()
    assert not mk(lambda n: None).available()
    bw.status = "locked"
    assert not mk(lambda n: "/bw").available()
    bw.fail_on = "status"
    assert not mk(lambda n: "/bw").available()
    assert not BitwardenAdapter(runner=lambda *a, **k: 1 / 0, which=lambda n: "/bw").available()


@pytest.mark.parametrize("name", ["a/b", "a\\b", "a\0b", "..", "x..y", ""])
def test_bad_names_run_nothing(adapter, bw, name):
    with pytest.raises(WalletError, match="refusing the wallet name"):
        adapter.push(name, b"x")
    with pytest.raises(WalletError, match="refusing the wallet name"):
        adapter.pull(name)
    assert bw.calls == []


def test_push_then_pull_identical_bytes_and_list_opens(sealed, adapter, bw, tmp_path, monkeypatch):
    names = push_sealed(sealed, adapter)
    assert names == sorted([sealed.crypt_path().name, sealed.universal_path().name])
    assert len(bw.items) == 1
    entry = next(iter(bw.items.values()))
    assert entry["name"] == ENTRY_NAME and entry["notes"].startswith("sealed files of genkey, updated ")
    assert sorted(a["fileName"] for a in entry["attachments"]) == names
    original = {f.name: f.read_bytes() for f in sealed.universal_path().parent.iterdir()}

    fresh = tmp_path / "fresh"
    monkeypatch.setenv("ATCGS_UKEYS", str(fresh))
    kg2 = KeyGen(LOGIN, PASSWORD)
    result = pull_sealed(kg2, adapter)
    assert result == [(kg2.universal_path().name, False), (kg2.crypt_path().name, False)]
    for name, data in original.items():
        assert (fresh / name).read_bytes() == data
    assert [k.repo for k in kg2.universal_keys()] == ["owner/repo"]
    assert kg2.crypt_names() == ["owner/repo"]
    assert (fresh.stat().st_mode & 0o777) == 0o700


def test_push_twice_keeps_one_entry_and_one_attachment_each(sealed, adapter, bw):
    push_sealed(sealed, adapter)
    push_sealed(sealed, adapter)
    entry = next(iter(bw.items.values()))
    assert len(bw.items) == 1 and len(entry["attachments"]) == 2
    assert len(bw.blobs) == 2


def test_push_never_copies_bak_and_needs_a_file(sealed, adapter, bw):
    sealed.universal_add(__import__("sshKeyGen").SshKey.generate("owner/two"))  # makes a .bak
    assert any(f.kind == "bak" for f in KeyGen.store_files())
    assert all(not n.endswith(".bak") for n in push_sealed(sealed, adapter))


def test_push_without_file(kg, adapter):
    with pytest.raises(WalletError, match="no sealed file to copy: nothing is pushed. Make the first with: genkey create --email EMAIL --universal"):
        push_sealed(kg, adapter)


def test_several_entries(adapter, bw):
    for i in ("a", "b"):
        bw.items[i] = {"id": i, "name": ENTRY_NAME, "attachments": []}
    with pytest.raises(WalletError, match="several wallet entries are named genkey sealed files: keep one"):
        adapter.push("x.ukey", b"1")


def test_no_secret_in_argv_env_or_item(sealed, adapter, bw):
    push_sealed(sealed, adapter)
    pull_sealed(sealed, adapter)
    blob = b"".join(sealed.universal_path().read_bytes()[i:i + 16] for i in (0, 100, 5000))
    for args, env in bw.calls:
        text = " ".join(args)
        assert PASSWORD not in text and SESSION not in text and LOGIN not in text
        assert blob.hex() not in text
        assert env == {"BW_SESSION": SESSION, "PATH": "/x"}  # inherited unchanged
    item = next(iter(bw.items.values()))
    assert PASSWORD not in json.dumps(item) and SESSION not in json.dumps(item)


def test_environment_is_inherited_when_none(bw):
    a = BitwardenAdapter(runner=bw, which=lambda n: "/bw")
    a.available()
    assert bw.calls[0][1] is None


def test_bw_failure_message(adapter, bw):
    bw.fail_on = "list"
    with pytest.raises(WalletError) as exc:
        adapter.push("x.ukey", b"1")
    assert str(exc.value) == "bw failed: boom: line one"
    assert "item data" not in str(exc.value) and "line two" not in str(exc.value)
    bw.fail_on = None
    long = BitwardenAdapter(runner=lambda *a, **k: SimpleNamespace(returncode=1, stdout=b"", stderr=("e" * 500).encode()),
                            which=lambda n: "/bw")
    with pytest.raises(WalletError) as exc:
        long.pull("x.ukey")
    assert len(str(exc.value)) == len("bw failed: ") + 200


def test_temp_folder_gone_after_success_and_failure(adapter, bw):
    adapter.push("x.ukey", b"data")
    bw.fail_on = "edit"
    with pytest.raises(WalletError):
        adapter.push("y.ukey", b"data")
    bw.fail_on = None
    assert adapter.pull("x.ukey") == b"data"
    bw.fail_on = "get"
    # entry listing is "list", the attachment fetch is "get"; fail the fetch itself
    with pytest.raises(WalletError):
        adapter.pull("x.ukey")
    assert bw.tmp_dirs and all(not d.exists() for d in bw.tmp_dirs)
    leftovers = list(Path(tempfile.gettempdir()).glob("genkey-wallet-*"))
    assert leftovers == []


def test_temp_folder_gone_when_create_attachment_fails(adapter, bw):
    adapter.push("x.ukey", b"1")
    bw.fail_on = "create"
    with pytest.raises(WalletError):
        adapter.push("y.ukey", b"1")
    assert list(Path(tempfile.gettempdir()).glob("genkey-wallet-*")) == []


def test_pull_absent(adapter):
    with pytest.raises(WalletError, match="the wallet holds no x.ukey"):
        adapter.pull("x.ukey")
    adapter.push("y.ukey", b"1")
    with pytest.raises(WalletError, match="the wallet holds no x.ukey"):
        adapter.pull("x.ukey")


def test_pull_without_ukey_is_an_error(kg, adapter):
    adapter.push("other.ukey", b"1")
    with pytest.raises(WalletError, match=f"the wallet holds no {kg.universal_path().name}"):
        pull_sealed(kg, adapter)


def test_pull_skips_missing_crypt_file(sealed, adapter, bw, tmp_path, monkeypatch):
    adapter.push(sealed.universal_path().name, sealed.universal_path().read_bytes())
    monkeypatch.setenv("ATCGS_UKEYS", str(tmp_path / "fresh"))
    kg2 = KeyGen(LOGIN, PASSWORD)
    assert pull_sealed(kg2, adapter) == [(kg2.universal_path().name, False)]
    assert not kg2.crypt_path().exists()


def test_flipped_bit_replaces_nothing(sealed, adapter, bw):
    push_sealed(sealed, adapter)
    before = sealed.universal_path().read_bytes()
    for key, blob in list(bw.blobs.items()):
        bad = bytearray(blob)
        bad[-1] ^= 1
        bw.blobs[key] = bytes(bad)
    with pytest.raises(WalletError, match=r"from the wallet does not open with this e-mail and master password: nothing replaced"):
        pull_sealed(sealed, adapter)
    assert sealed.universal_path().read_bytes() == before
    assert not list(sealed.universal_path().parent.glob("*.bak"))


def test_wrong_password_replaces_nothing(sealed, adapter, tmp_path, monkeypatch):
    other = KeyGen(LOGIN, "another password that is long enough")
    adapter.push(other.universal_path().name, sealed.universal_path().read_bytes())  # sealed under another password
    folder = tmp_path / "other"
    with pytest.raises(WalletError, match="does not open"):
        pull_sealed(other, adapter, folder)
    assert not folder.exists()


def test_second_pull_makes_bak(sealed, adapter):
    push_sealed(sealed, adapter)
    result = pull_sealed(sealed, adapter)
    assert result == [(sealed.universal_path().name, True), (sealed.crypt_path().name, True)]
    folder = sealed.universal_path().parent
    assert (folder / (sealed.universal_path().name + ".bak")).read_bytes() == sealed.universal_path().read_bytes()
    assert sealed.universal_path().stat().st_mode & 0o777 == 0o600


def test_store_in_a_git_work_tree_is_refused(sealed, adapter, tmp_path):
    push_sealed(sealed, adapter)
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    with pytest.raises(WalletError, match="refusing to write a sealed file inside a git work tree: "):
        pull_sealed(sealed, adapter, repo / "ukey")
    assert not (repo / "ukey").exists()


def test_notes_date_refreshed(adapter, bw):
    adapter.push("x.ukey", b"1")
    entry = next(iter(bw.items.values()))
    entry["notes"] = "old"
    adapter.push("y.ukey", b"1")
    assert entry["notes"].startswith("sealed files of genkey, updated ")


def test_subprocess_default_runner_is_used():
    assert BitwardenAdapter()._runner is subprocess.run
