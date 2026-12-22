"""genkey bck-up create and bck-up load, the command line only (ticket GenkeySecretHandling, lane L5, wave W1).

The archive module (lane L1) is replaced by a small in-memory stand-in with the frozen interface
(AdditionalSpecs 2.4, A2), and the wallet adapter by a fake: these tests check order, outputs, exit
codes, refusal texts and that no secret reaches an argument, whether or not L1's code has landed.
Everything runs in a temporary HOME with the real KeyGen and sealed files.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import types
import warnings
from pathlib import Path

import pytest

from sshKeyGen import KeyGen, KeyGenError, cli, wallet

PASSWORD = "correct horse battery staple 42"
OTHER = "another long master password 7"
EMAIL = "me@x.org"
EMAIL2 = "you@y.org"
ABSENT = "bw (the Bitwarden command-line tool) was not found: install it, then run: bw login"
LOCKED = "Bitwarden is locked: run bw unlock, then export the BW_SESSION line it prints, then run genkey {} again"
NO_OPEN = "no UniversalKey opens with this e-mail and master password: nothing made"


class ArchiveError(KeyGenError):
    pass


class FakeArchive(types.ModuleType):
    """A stand-in for sshKeyGen.archive: the 'seal' is a JSON text led by the main e-mail."""

    ARCHIVE_SUFFIX = ".bck.ukey"
    ArchiveError = ArchiveError

    def __init__(self):
        super().__init__("sshKeyGen.archive")
        self.packs: list[tuple] = []

    def check_pseudo(self, pseudo):
        if not pseudo or "/" in pseudo or pseudo.startswith((".", "-")):
            raise ArchiveError(f"refusing the pseudo {pseudo!r}: use 1 to 64 letters, digits, dot, dash or underscore")
        return pseudo

    def default_pseudo(self, email):
        return email.split("@")[0]

    def archive_name(self, pseudo):
        return self.check_pseudo(pseudo) + self.ARCHIVE_SUFFIX

    def pack_store(self, kg, directory=None, *, pseudo, others=()):
        self.packs.append((kg.login, pseudo, [o.login for o in others]))
        files = sorted((f for f in KeyGen.store_files(directory) if f.kind != "bak"), key=lambda f: f.path.name)
        if not files:
            raise ArchiveError("no sealed file to pack: nothing made. Make the first with: genkey create --email EMAIL --universal")
        body = {f.path.name: f.path.read_bytes().hex() for f in files}
        text = json.dumps({"owner": kg.login, "pseudo": pseudo, "files": body})
        return b"STUB" + text.encode(), sorted(body)

    def _read(self, kg, sealed):
        try:
            data = json.loads(sealed[4:])
            assert sealed[:4] == b"STUB" and data["owner"] == kg.login
        except Exception:  # noqa: BLE001
            raise ArchiveError("the archive does not open with this e-mail and master password: nothing written") from None
        return data

    def archive_info(self, kg, sealed):
        data = self._read(kg, sealed)
        return types.SimpleNamespace(pseudo=data["pseudo"], made="2026-12-22T10:00:00Z", files=tuple(sorted(data["files"])))

    def unpack_store(self, kg, sealed, directory=None, *, force=False):
        data = self._read(kg, sealed)
        folder = Path(directory) if directory else kg.universal_path().parent
        plan = []
        for name in sorted(data["files"]):
            blob, target = bytes.fromhex(data["files"][name]), folder / name
            if target.exists() and target.read_bytes() == blob:
                plan.append((name, blob, "same"))
            elif target.exists() and not force:
                raise ArchiveError(f"{name} here differs from the one in the archive: nothing written; run again with --force "
                                   f"to keep the old one as {name}.bak")
            else:
                plan.append((name, blob, "kept .bak" if target.exists() else "written"))
        for name, blob, status in plan:
            target = folder / name
            if status == "kept .bak":
                target.rename(target.with_name(name + ".bak"))
            if status != "same":
                KeyGen._write_store(target, blob)
        return [(n, s) for n, _, s in plan]


class FakeAdapter:
    name = "bitwarden"

    def __init__(self):
        self.unlocked = True
        self.items: dict[str, bytes] = {}
        self.calls: list[str] = []

    def available(self):
        self.calls.append("available")
        return self.unlocked

    def push(self, name, data):
        self.calls.append(f"push {name}")
        self.items[name] = data

    def pull(self, name):
        self.calls.append(f"pull {name}")
        if name not in self.items:
            raise wallet.WalletError(f"the wallet holds no {name}")
        return self.items[name]

    def names(self):
        self.calls.append("names")
        return sorted(self.items)

    def read_attachment(self, item, name=None):  # not used by W1
        raise AssertionError


@pytest.fixture
def archive(monkeypatch):
    fake = FakeArchive()
    monkeypatch.setitem(sys.modules, "sshKeyGen.archive", fake)
    return fake


@pytest.fixture
def adapter(monkeypatch, archive):
    fake = FakeAdapter()
    monkeypatch.setattr(wallet, "get_adapter", lambda name: fake)
    monkeypatch.setattr(cli.shutil, "which", lambda tool: "/usr/bin/bw")
    return fake


def make_kg(email=EMAIL, password=PASSWORD) -> KeyGen:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        return KeyGen(email, password)


def make_store(crypt: bool = False, email=EMAIL, password=PASSWORD) -> KeyGen:
    kg = make_kg(email, password)
    kg.universal_add(KeyGen.ssh_key("github", "laptop"))
    if crypt:
        kg.crypt_add("OWNER/repo", b"\x00key")
    return kg


def run(capsys, args, *secrets):
    """Run the CLI in this process; secrets go through --password-fd, one descriptor each."""
    extra, reads = [], []
    for secret in secrets:
        read, write = os.pipe()
        os.write(write, (secret + "\n").encode())
        os.close(write)
        reads.append(read)
        extra += ["--password-fd", str(read)]
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            code = cli.main([*args, *extra])
    finally:
        for read in reads:
            os.close(read)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def usage_error(args):
    with pytest.raises(SystemExit) as stop:
        cli.main(args)
    assert stop.value.code == 2, args


def store_dir(tmp_path) -> Path:
    return tmp_path / "ukeys"


def clear_store(tmp_path):
    for f in store_dir(tmp_path).iterdir():
        f.unlink()


# --- bck-up create ------------------------------------------------------------------------------------


def test_create_out_prints_the_four_kinds_of_line_and_writes_0600(archive, capsys, tmp_path):
    kg = make_store(crypt=True)
    out_file = tmp_path / "out" / "mine.bck.ukey"
    code, out, err = run(capsys, ["bck-up", "create", "--email", EMAIL, "--out", str(out_file)], PASSWORD)
    assert (code, err) == (0, "")
    names = sorted([kg.universal_path().name, kg.crypt_path().name])
    data = out_file.read_bytes()
    assert out.splitlines() == [*(f"packed {n}" for n in names),
                                f"archive: me.bck.ukey, 2 file(s), sha256 {hashlib.sha256(data).hexdigest()}",
                                f"written to {out_file}"]
    assert out_file.stat().st_mode & 0o777 == 0o600
    assert not list(out_file.parent.glob(".*.tmp"))


def test_create_default_is_the_current_folder_and_never_over_a_file(archive, capsys, tmp_path, monkeypatch):
    make_store()
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    code, out, _ = run(capsys, ["bck-up", "create", "--email", EMAIL, "--pseudo", "nico"], PASSWORD)
    assert code == 0 and (work / "nico.bck.ukey").is_file() and f"written to {work / 'nico.bck.ukey'}" in out
    before = (work / "nico.bck.ukey").read_bytes()
    code, out, err = run(capsys, ["bck-up", "create", "--email", EMAIL, "--pseudo", "nico"], PASSWORD)
    assert (code, out) == (1, "") and err.strip() == "genkey: nico.bck.ukey already exists: choose another --out"
    assert (work / "nico.bck.ukey").read_bytes() == before


def test_create_out_a_folder_gets_the_pseudo_name(archive, capsys, tmp_path):
    make_store()
    folder = tmp_path / "dest"
    folder.mkdir()
    code, _out, _ = run(capsys, ["bck-up", "create", "--email", EMAIL, "--out", str(folder)], PASSWORD)
    assert code == 0 and (folder / "me.bck.ukey").is_file()


@pytest.mark.parametrize("where, text", [
    ("git", "refusing to write an archive inside a git work tree: "),
    ("store", "refusing to write an archive inside the store folder"),
    ("name", "the archive file name must end with .bck.ukey"),
    ("exists", "taken.bck.ukey already exists: choose another --out"),
])
def test_create_refuses_a_bad_target_before_any_password(archive, capsys, tmp_path, monkeypatch, where, text):
    make_store()
    monkeypatch.setattr(cli.getpass, "getpass", lambda *a: pytest.fail("a password was asked"))
    target = {"git": tmp_path / "repo" / "a.bck.ukey", "store": store_dir(tmp_path) / "a.bck.ukey",
              "name": tmp_path / "a.zip", "exists": tmp_path / "taken.bck.ukey"}[where]
    if where == "git":
        (tmp_path / "repo" / ".git").mkdir(parents=True)
    if where == "exists":
        target.write_bytes(b"x")
    code, out, err = run(capsys, ["bck-up", "create", "--email", EMAIL, "--out", str(target)])
    assert (code, out) == (1, "") and text in err
    assert archive.packs == []
    if where == "exists":
        assert target.read_bytes() == b"x"


def test_create_a_bad_pseudo_is_exit_1_before_any_password(archive, capsys, monkeypatch):
    make_store()
    monkeypatch.setattr(cli.getpass, "getpass", lambda *a: pytest.fail("a password was asked"))
    code, out, err = run(capsys, ["bck-up", "create", "--email", EMAIL, "--pseudo", "../x"])
    assert (code, out) == (1, "") and "refusing the pseudo" in err


def test_create_wrong_password_stops_before_any_file_or_wallet_call(archive, adapter, capsys, tmp_path):
    make_store()
    out_file = tmp_path / "a.bck.ukey"
    code, out, err = run(capsys, ["bck-up", "create", "--email", EMAIL, "--out", str(out_file)], "not the right master password 1")
    assert (code, out) == (1, "") and err.strip() == f"genkey: {NO_OPEN}"
    assert not out_file.exists() and archive.packs == []
    code, out, err = run(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], "not the right master password 1")
    assert code == 1 and err.strip() == f"genkey: {NO_OPEN}" and adapter.calls == []


def test_create_to_wallet_pushes_and_names_the_attachment(adapter, capsys):
    make_store()
    code, out, err = run(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)
    assert (code, err) == (0, "")
    assert adapter.calls == ["available", "push me.bck.ukey"]
    assert out.splitlines()[-1] == f'wallet: bitwarden, entry "{wallet.ENTRY_NAME}", attachment me.bck.ukey'
    assert not any(line.startswith("written to") for line in out.splitlines())
    sha = hashlib.sha256(adapter.items["me.bck.ukey"]).hexdigest()
    assert f"sha256 {sha}" in out


def test_create_to_wallet_tool_refusals(adapter, capsys, monkeypatch):
    make_store()
    adapter.unlocked = False
    code, out, err = run(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet", "bitwarden"], PASSWORD)
    assert (code, out) == (1, "") and err.strip() == "genkey: " + LOCKED.format("bck-up create")
    assert adapter.items == {}
    monkeypatch.setattr(cli.shutil, "which", lambda tool: None)
    code, out, err = run(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)
    assert (code, out) == (1, "") and err.strip() == f"genkey: {ABSENT}"


def test_create_two_identities_by_position(archive, capsys, tmp_path):
    make_store()
    make_store(email=EMAIL2, password=OTHER)
    out_file = tmp_path / "both.bck.ukey"
    code, _out, err = run(capsys, ["bck-up", "create", "--email", EMAIL, "--email", EMAIL2, "--out", str(out_file)], PASSWORD, OTHER)
    assert (code, err) == (0, "") and out_file.is_file()
    assert archive.packs == [(EMAIL, "me", [EMAIL2])]


def test_create_second_identity_wrong_is_refused_before_anything_is_made(archive, adapter, capsys, tmp_path):
    make_store()
    make_store(email=EMAIL2, password=OTHER)
    code, out, err = run(capsys, ["bck-up", "create", "--email", EMAIL, "--email", EMAIL2, "--to-wallet"],
                         PASSWORD, "not the right master password 1")
    assert (code, out) == (1, "") and err.strip() == f"genkey: {EMAIL2}: {NO_OPEN}"
    assert adapter.calls == [] and archive.packs == []


def test_create_prompts_once_per_email_in_order(archive, capsys, tmp_path, monkeypatch):
    make_store()
    make_store(email=EMAIL2, password=OTHER)
    asked = []
    answers = iter([PASSWORD, OTHER])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": asked.append(prompt) or next(answers))
    code, _, _ = run(capsys, ["bck-up", "create", "--email", EMAIL, "--email", EMAIL2, "--out", str(tmp_path / "b.bck.ukey")])
    assert code == 0
    assert asked == [f"Master password for {EMAIL}: ", f"Master password for {EMAIL2}: "]


@pytest.mark.parametrize("args", [
    ["bck-up"], ["bck-up", "create"], ["bck-up", "nothing"],
    ["bck-up", "create", "--email", EMAIL, "--out", "x.bck.ukey", "--to-wallet"],
    ["bck-up", "create", "--email", EMAIL, "--to-wallet", "other"],
    ["bck-up", "create", "--email", EMAIL, "--email", EMAIL2, "--password-fd", "3"],
    ["bck-up", "create", "--email", EMAIL, "--password-fd", "3", "--password-fd", "4"],
    ["bck-up", "load", "--email", EMAIL],
    ["bck-up", "load", "--email", EMAIL, "a.bck.ukey", "--from-wallet"],
    ["bck-up", "load", "a.bck.ukey"],
    ["bck-up", "load", "--email", EMAIL, "a.bck.ukey", "--pseudo", "p"],
    ["bck-up", "load", "--email", EMAIL, "--from-wallet", "other"],
    ["wallet"], ["wallet", "sync"], ["wallet", "push"], ["wallet", "pull"],
    ["wallet", "push", "--email", EMAIL, "--wallet", "other"],
    ["wallet", "pull", "--email", EMAIL, "--wallet", "other"],
    ["wallet", "pull", "--email", EMAIL, "--email", EMAIL2],
])
def test_usage_errors_exit_2(archive, capsys, args):
    usage_error(args)
    capsys.readouterr()


# --- bck-up load --------------------------------------------------------------------------------------


def test_load_path_round_trip_into_a_clean_home(archive, capsys, tmp_path):
    kg = make_store(crypt=True)
    original = {f.path.name: f.path.read_bytes() for f in KeyGen.store_files()}
    out_file = tmp_path / "me.bck.ukey"
    assert run(capsys, ["bck-up", "create", "--email", EMAIL, "--out", str(out_file)], PASSWORD)[0] == 0
    clear_store(tmp_path)
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, str(out_file)], PASSWORD)
    assert (code, err) == (0, "")
    lines = out.splitlines()
    names = sorted(original)
    assert lines[:2] == [f"unpacked {n} (written)" for n in names]
    assert lines[2] == "made 2026-12-22T10:00:00Z, pseudo me"
    assert lines[3].startswith("store: ") and "UniversalKeys: 1" in out  # the output of genkey where
    assert {f.path.name: f.path.read_bytes() for f in KeyGen.store_files()} == original
    assert kg.universal_path().stat().st_mode & 0o777 == 0o600
    code, out, _ = run(capsys, ["bck-up", "load", "--email", EMAIL, str(out_file)], PASSWORD)
    assert code == 0 and out.splitlines()[:2] == [f"unpacked {n} (same)" for n in names]


def test_load_a_differing_file_needs_force_and_keeps_the_old_one(archive, capsys, tmp_path):
    kg = make_store()
    out_file = tmp_path / "me.bck.ukey"
    run(capsys, ["bck-up", "create", "--email", EMAIL, "--out", str(out_file)], PASSWORD)
    kg.universal_add(KeyGen.ssh_key("gitlab", "laptop"))  # the store now differs from the archive
    changed = kg.universal_path().read_bytes()
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, str(out_file)], PASSWORD)
    assert (code, out) == (1, "") and "differs from the one in the archive: nothing written" in err
    assert kg.universal_path().read_bytes() == changed
    code, out, _ = run(capsys, ["bck-up", "load", "--email", EMAIL, "--force", str(out_file)], PASSWORD)
    name = kg.universal_path().name
    assert code == 0 and out.splitlines()[0] == f"unpacked {name} (replaced; the old one is {name}.bak)"
    assert kg.universal_path().with_name(name + ".bak").read_bytes() == changed


def test_load_wrong_password_or_missing_file_writes_nothing(archive, capsys, tmp_path):
    make_store()
    out_file = tmp_path / "me.bck.ukey"
    run(capsys, ["bck-up", "create", "--email", EMAIL, "--out", str(out_file)], PASSWORD)
    clear_store(tmp_path)
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL2, str(out_file)], OTHER)
    assert (code, out) == (1, "") and "does not open with this e-mail and master password" in err
    assert list(store_dir(tmp_path).iterdir()) == []
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, str(tmp_path / "none.bck.ukey")], PASSWORD)
    assert (code, out) == (1, "") and err.strip() == f"genkey: cannot read {tmp_path / 'none.bck.ukey'}"


def test_load_from_wallet_the_only_archive_needs_no_pseudo(adapter, capsys, tmp_path):
    make_store()
    run(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)
    clear_store(tmp_path)
    adapter.calls.clear()
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet"], PASSWORD)
    assert (code, err) == (0, "") and out.splitlines()[0].startswith("unpacked ")
    assert adapter.calls == ["available", "names", "pull me.bck.ukey"]


def test_load_from_wallet_none_several_and_a_pseudo(adapter, capsys):
    make_store()
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet"], PASSWORD)
    assert (code, out) == (1, "") and err.strip() == "genkey: the wallet holds no archive"
    adapter.items.update({"a.bck.ukey": b"x", "b.bck.ukey": b"y", "other.txt": b"z"})
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet"], PASSWORD)
    assert err.strip() == "genkey: the wallet holds several archives (a.bck.ukey, b.bck.ukey): choose one with --pseudo"
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--pseudo", "b"], PASSWORD)
    assert code == 1 and "does not open" in err and "pull b.bck.ukey" in adapter.calls  # b.bck.ukey was asked for


def test_load_from_wallet_tool_refusals_come_after_the_password(adapter, capsys):
    make_store()
    adapter.unlocked = False
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet"], PASSWORD)
    assert (code, out) == (1, "") and err.strip() == "genkey: " + LOCKED.format("bck-up load")


# --- secrets never leak -------------------------------------------------------------------------------


def test_no_password_in_argv_output_or_error(adapter, capsys, tmp_path):
    make_store()
    argv = ["bck-up", "create", "--email", EMAIL, "--to-wallet"]
    code, out, err = run(capsys, argv, PASSWORD)
    assert code == 0 and PASSWORD not in " ".join(argv) + out + err
    for call in adapter.calls:
        assert PASSWORD not in call


def test_every_new_command_documents_its_options(capsys):
    for words, options in ((["bck-up", "create"], ["--email", "--password-fd", "--pseudo", "--out", "--to-wallet"]),
                           (["bck-up", "load"], ["--email", "--password-fd", "--force", "--from-wallet", "--pseudo", "PATH"]),
                           (["wallet", "push"], ["--wallet", "--email", "--password-fd", "--pseudo"]),
                           (["wallet", "pull"], ["--wallet", "--email", "--password-fd", "--pseudo", "--force"])):
        with pytest.raises(SystemExit) as stop:
            cli.main([*words, "--help"])
        assert stop.value.code == 0
        text = capsys.readouterr().out
        assert all(option in text for option in options), words


# --- the package surface, and the real archive and wallet modules ----------------------------------------


def test_every_name_of_all_resolves_and_star_import_works():
    import sshKeyGen

    missing = [name for name in sshKeyGen.__all__ if not hasattr(sshKeyGen, name)]
    assert missing == []
    namespace: dict = {}
    exec("from sshKeyGen import *", namespace)  # noqa: S102 - the statement under test
    assert all(name in namespace for name in sshKeyGen.__all__)
    for name in ("ENTRY_NAME", "WALLETS", "BitwardenAdapter", "WalletAdapter", "WalletError", "get_adapter",
                 "pack_store", "unpack_store", "archive_info", "BACKUP_INFO", "BLOB_MAGIC"):
        assert name in sshKeyGen.__all__
    assert "push_sealed" not in sshKeyGen.__all__ and "pull_sealed" not in sshKeyGen.__all__


class MemoryBw:
    """A fake bw runner holding one entry in memory: enough for push, names and pull of one archive."""

    def __init__(self):
        self.attachments: dict[str, bytes] = {}
        self.entry = None

    def __call__(self, args, input=None, capture_output=True, env=None, check=False):
        a = [x for x in args[1:] if x != "--nointeraction"]
        out = b""
        if a[0] == "status":
            out = json.dumps({"status": "unlocked"}).encode()
        elif a[:2] == ["list", "items"]:
            out = json.dumps([self.entry] if self.entry else []).encode()
        elif a[0] == "encode":
            import base64
            out = base64.b64encode(input)
        elif a[:2] == ["create", "item"]:
            import base64
            self.entry = json.loads(base64.b64decode(input))
            self.entry.update(id="item1", attachments=[])
            out = json.dumps(self.entry).encode()
        elif a[:2] == ["create", "attachment"]:
            path = Path(a[a.index("--file") + 1])
            self.attachments[path.name] = path.read_bytes()
            ids = len(self.entry["attachments"]) + 1
            self.entry["attachments"].append({"id": f"att{ids}", "fileName": path.name})
        elif a[:2] == ["get", "item"]:
            out = json.dumps(self.entry).encode()
        elif a[:2] == ["get", "attachment"]:
            name = next(x["fileName"] for x in self.entry["attachments"] if x["id"] == a[2])
            Path(a[a.index("--output") + 1]).write_bytes(self.attachments[name])
        elif a[:2] == ["delete", "attachment"]:
            self.entry["attachments"] = [x for x in self.entry["attachments"] if x["id"] != a[2]]
        return types.SimpleNamespace(returncode=0, stdout=out, stderr=b"")


def test_real_archive_and_wallet_round_trip_through_cli_main(capsys, tmp_path, monkeypatch):
    kg = make_store(crypt=True)
    original = {f.path.name: f.path.read_bytes() for f in KeyGen.store_files()}
    bw = MemoryBw()
    monkeypatch.setattr(wallet, "get_adapter", lambda name: wallet.BitwardenAdapter(runner=bw, which=lambda t: "/usr/bin/bw"))
    monkeypatch.setattr(cli.shutil, "which", lambda tool: "/usr/bin/bw")
    # a file, then back from the file
    out_file = tmp_path / "me.bck.ukey"
    assert run(capsys, ["bck-up", "create", "--email", EMAIL, "--out", str(out_file)], PASSWORD)[0] == 0
    clear_store(tmp_path)
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, str(out_file)], PASSWORD)
    assert (code, err) == (0, "") and "pseudo me" in out
    assert {f.path.name: f.path.read_bytes() for f in KeyGen.store_files()} == original
    # the wallet, with the short forms
    code, out, err = run(capsys, ["wallet", "push", "--email", EMAIL], PASSWORD)
    assert (code, err) == (0, "") and "attachment me.bck.ukey" in out
    clear_store(tmp_path)
    code, out, err = run(capsys, ["wallet", "pull", "--email", EMAIL], PASSWORD)
    assert (code, err) == (0, "")
    assert {f.path.name: f.path.read_bytes() for f in KeyGen.store_files()} == original
    assert kg.universal_path().stat().st_mode & 0o777 == 0o600
    # a wrong password opens nothing
    clear_store(tmp_path)
    code, out, err = run(capsys, ["wallet", "pull", "--email", EMAIL2], OTHER)
    assert (code, out) == (1, "") and list(store_dir(tmp_path).iterdir()) == []
