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
import re
import sys
import types
import warnings
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sshKeyGen import KeyGen, KeyGenError, cli, wallet
from sshKeyGen import archive as real_archive

PASSWORD = "correct horse battery staple 42"
OTHER = "another long master password 7"
EMAIL = "me@x.org"
EMAIL2 = "you@y.org"
ABSENT = "bw (the Bitwarden command-line tool) was not found: install it, then run: bw login"
LOCKED = "Bitwarden is locked: run bw unlock, then export the BW_SESSION line it prints, then run genkey {} again"
NO_OPEN = "no UniversalKey opens with this e-mail and master password: nothing made"


ArchiveError = real_archive.ArchiveError
TS = "20261222T164500Z"  # the fixed clock of the tests
NAME = f"{TS}-{EMAIL}.bck.ukey"  # the wallet item title of EMAIL made at TS


def file_of(kg) -> str:
    """The archive file (and wallet attachment) name: no e-mail, the uid of the main identity."""
    return f"{TS}-{kg.uid}.bck.ukey"


class FakeArchive(types.ModuleType):
    """A stand-in for sshKeyGen.archive: the 'seal' is a JSON text led by the main e-mail."""

    ARCHIVE_SUFFIX = ".bck.ukey"
    ArchiveError = real_archive.ArchiveError

    def __init__(self):
        super().__init__("sshKeyGen.archive")
        self.packs: list[tuple] = []
        self.made = "2026-12-22T16:45:00Z"

    check_pseudo = staticmethod(real_archive.check_pseudo)  # the names are the real module's
    default_pseudo = staticmethod(real_archive.default_pseudo)
    archive_name = staticmethod(real_archive.archive_name)
    item_title = staticmethod(real_archive.item_title)
    parse_archive_name = staticmethod(real_archive.parse_archive_name)
    parse_item_title = staticmethod(real_archive.parse_item_title)
    select_archives = staticmethod(real_archive.select_archives)

    def pack_store(self, kg, directory=None, *, pseudo, others=(), now=None):
        self.packs.append((kg.login, pseudo, [o.login for o in others]))
        self.made = now().strftime("%Y-%m-%dT%H:%M:%SZ")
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
        return types.SimpleNamespace(pseudo=data["pseudo"], made=self.made, files=tuple(sorted(data["files"])))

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

    def push(self, title, attachment_name, data):
        self.calls.append(f"push {title} {attachment_name}")
        self.items[title] = data

    def pull(self, name):
        self.calls.append(f"pull {name}")
        if name not in self.items:
            raise wallet.WalletError(f"the wallet holds no {name}")
        return self.items[name]

    def names(self):
        self.calls.append("names")
        return sorted(n for n in self.items if real_archive.parse_item_title(n))  # as the real adapter does

    def read_attachment(self, item, name=None):  # not used by W1
        raise AssertionError


@pytest.fixture
def archive(monkeypatch):
    fake = FakeArchive()
    monkeypatch.setattr(cli, "_utc_now", lambda: datetime(2026, 12, 22, 16, 45, 0, 123, tzinfo=UTC))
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
    assert out.splitlines() == ["main identity: opens its UniversalKey",
                                *(f"packed {n}" for n in names),
                                f"archive: {file_of(kg)}, 2 file(s), sha256 {hashlib.sha256(data).hexdigest()}",
                                f"written to {out_file}"]
    assert out_file.stat().st_mode & 0o777 == 0o600
    assert not list(out_file.parent.glob(".*.tmp"))


def test_create_default_is_the_current_folder_and_never_over_a_file(archive, capsys, tmp_path, monkeypatch):
    nico = file_of(make_store())
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    code, out, _ = run(capsys, ["bck-up", "create", "--email", EMAIL, "--pseudo", "nico"], PASSWORD)
    assert code == 0 and (work / nico).is_file() and f"written to {work / nico}" in out
    before = (work / nico).read_bytes()
    code, out, err = run(capsys, ["bck-up", "create", "--email", EMAIL, "--pseudo", "nico"], PASSWORD)
    assert (code, out) == (1, "") and err.strip() == f"genkey: {nico} already exists: choose another --out"
    assert (work / nico).read_bytes() == before


def test_create_default_label_is_the_whole_first_email(archive, capsys, tmp_path, monkeypatch):
    kg = make_store()
    monkeypatch.chdir(tmp_path)
    code, _out, _ = run(capsys, ["bck-up", "create", "--email", EMAIL], PASSWORD)
    assert code == 0 and (tmp_path / file_of(kg)).is_file() and not list(tmp_path.glob("*@*")) and archive.made == "2026-12-22T16:45:00Z"


def test_create_out_a_folder_gets_the_generated_name(archive, capsys, tmp_path):
    kg = make_store()
    folder = tmp_path / "dest"
    folder.mkdir()
    code, _out, _ = run(capsys, ["bck-up", "create", "--email", EMAIL, "--out", str(folder)], PASSWORD)
    assert code == 0 and (folder / file_of(kg)).is_file()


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


def test_create_to_wallet_pushes_the_titled_item_with_the_uid_attachment(adapter, capsys):
    kg = make_store()
    code, out, err = run(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)
    assert (code, err) == (0, "")
    assert adapter.calls == ["available", f"push {NAME} {file_of(kg)}"]
    assert out.splitlines()[-1] == "wallet: bitwarden, one item added (made 20261222T164500Z)"
    assert EMAIL not in out.splitlines()[-2]  # the archive line names the uid, never the e-mail
    assert not any(line.startswith("written to") for line in out.splitlines())
    sha = hashlib.sha256(adapter.items[NAME]).hexdigest()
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
    assert archive.packs == [(EMAIL, EMAIL, [EMAIL2])]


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
    ["bck-up", "load", "--email", EMAIL, "a.bck.ukey", "--at", "2026"],
    ["bck-up", "load", "--email", EMAIL, "a.bck.ukey", "--item", "b.bck.ukey"],
    ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--item", "b.bck.ukey", "--at", "2026"],
    ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--at", "yesterday"],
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
    assert lines[2] == "made 2026-12-22T16:45:00Z"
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


def test_load_from_wallet_the_only_archive_needs_no_argument(adapter, capsys, tmp_path):
    make_store()
    run(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)
    clear_store(tmp_path)
    adapter.calls.clear()
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet"], PASSWORD)
    assert (code, err) == (0, "") and out.splitlines()[0] == "using the archive made at 20261222T164500Z" and out.splitlines()[1].startswith("unpacked ")
    assert adapter.calls == ["available", "names", f"pull {NAME}"]


def test_two_pushes_at_different_moments_leave_two_items(adapter, archive, capsys, monkeypatch):
    make_store()
    run(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)
    monkeypatch.setattr(cli, "_utc_now", lambda: datetime(2026, 12, 23, 8, 0, 0, tzinfo=UTC))
    run(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)
    assert sorted(adapter.items) == [NAME, f"20261223T080000Z-{EMAIL}.bck.ukey"]


def test_load_without_a_name_takes_the_newest_and_at_picks_an_older_one(adapter, capsys):
    make_store()
    old, new = f"20261201T090000Z-{EMAIL}.bck.ukey", f"20261223T080000Z-{EMAIL}.bck.ukey"
    other = f"20261230T000000Z-{EMAIL2}.bck.ukey"
    adapter.items.update({old: b"x", NAME: b"y", new: b"z", other: b"w", "other.txt": b"q"})
    code, out, _ = run(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet"], PASSWORD)
    assert code == 1 and out == "using the archive made at 20261223T080000Z\n" and f"pull {new}" in adapter.calls
    code, out, _ = run(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--at", "20261201"], PASSWORD)
    assert out == "using the archive made at 20261201T090000Z\n" and f"pull {old}" in adapter.calls
    code, out, _ = run(capsys, ["bck-up", "load", "--email", EMAIL2, "--from-wallet", "--pseudo", EMAIL], PASSWORD)
    assert out == "using the archive made at 20261223T080000Z\n"


def test_load_by_item_reads_an_older_title(adapter, capsys):
    make_store()
    adapter.items["genkey sealed file"] = b"x"
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--item", "genkey sealed file"], PASSWORD)
    assert code == 1 and out == "using the item you named\n" and "pull genkey sealed file" in adapter.calls
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet"], PASSWORD)  # an older title is not listed
    assert (code, out) == (1, "") and err.strip() == "genkey: the wallet holds no archive"


def test_the_refusal_lists_at_most_ten_names(adapter, capsys):
    make_store()
    for day in range(1, 13):
        adapter.items[f"202612{day:02d}T000000Z-{EMAIL2}.bck.ukey"] = b"x"
    code, _out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet"], PASSWORD)
    assert code == 1 and err.count(".bck.ukey") == 10 and err.strip().endswith("... and 2 more")
    assert err.index("20261212T") < err.index("20261203T") and "20261201T" not in err


def test_load_from_wallet_none_wrong_label_and_no_such_moment(adapter, capsys):
    make_store()
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet"], PASSWORD)
    assert (code, out) == (1, "") and err.strip() == "genkey: the wallet holds no archive"
    adapter.items.update({f"{TS}-{EMAIL2}.bck.ukey": b"x", f"20261201T000000Z-{EMAIL2}.bck.ukey": b"y", "other.txt": b"z"})
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet"], PASSWORD)
    assert (code, out) == (1, "")
    assert err.strip() == (f"genkey: the wallet holds no archive of {EMAIL}; it holds: "
                           f"{TS}-{EMAIL2}.bck.ukey, 20261201T000000Z-{EMAIL2}.bck.ukey")
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--pseudo", EMAIL2, "--at", "2030"], PASSWORD)
    assert (code, out) == (1, "") and f"no archive of {EMAIL2} at 2030; it holds those made at: {TS}, 20261201T000000Z" in err
    assert not any(call.startswith("pull") for call in adapter.calls)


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
                           (["bck-up", "load"], ["--email", "--password-fd", "--force", "--from-wallet", "--pseudo", "--item", "--at", "PATH"]),
                           (["wallet", "push"], ["--wallet", "--email", "--password-fd", "--pseudo"]),
                           (["wallet", "pull"], ["--wallet", "--email", "--password-fd", "--pseudo", "--item", "--at", "--force"])):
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
    for name in ("WALLETS", "BitwardenAdapter", "WalletAdapter", "WalletError", "get_adapter",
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
    monkeypatch.setattr(cli, "_utc_now", lambda: datetime(2026, 12, 22, 16, 45, 0, tzinfo=UTC))
    out_file = tmp_path / "me.bck.ukey"
    assert run(capsys, ["bck-up", "create", "--email", EMAIL, "--out", str(out_file)], PASSWORD)[0] == 0
    clear_store(tmp_path)
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, str(out_file)], PASSWORD)
    assert (code, err) == (0, "") and "made 2026-12-22T16:45:00Z" in out
    assert {f.path.name: f.path.read_bytes() for f in KeyGen.store_files()} == original
    # the wallet, with the short forms
    code, out, err = run(capsys, ["wallet", "push", "--email", EMAIL], PASSWORD)
    assert (code, err) == (0, "") and "one item added" in out
    clear_store(tmp_path)
    code, out, err = run(capsys, ["wallet", "pull", "--email", EMAIL], PASSWORD)
    assert (code, err) == (0, "")
    assert {f.path.name: f.path.read_bytes() for f in KeyGen.store_files()} == original
    assert kg.universal_path().stat().st_mode & 0o777 == 0o600
    # a wrong password opens nothing
    clear_store(tmp_path)
    code, out, err = run(capsys, ["wallet", "pull", "--email", EMAIL2], OTHER)
    assert (code, out) == (1, "") and list(store_dir(tmp_path).iterdir()) == []


def test_no_printed_line_pairs_an_e_mail_with_a_uid(capsys, tmp_path, monkeypatch):
    """Owner rule: the e-mail to uid pairing never reaches the screen, whatever the command or the refusal."""
    kg1, kg2 = make_store(crypt=True), make_store(email=EMAIL2, password=OTHER)
    emails, uids = (EMAIL, EMAIL2), (kg1.uid, kg2.uid)
    bw = MemoryBw()
    monkeypatch.setattr(wallet, "get_adapter", lambda name: wallet.BitwardenAdapter(runner=bw, which=lambda t: "/usr/bin/bw"))
    monkeypatch.setattr(cli.shutil, "which", lambda tool: "/usr/bin/bw")
    monkeypatch.setattr(cli, "_utc_now", lambda: datetime(2026, 12, 22, 16, 45, 0, tzinfo=UTC))
    both = ["--email", EMAIL, "--email", EMAIL2]
    out_file = tmp_path / "both.bck.ukey"
    seen = [run(capsys, ["bck-up", "create", *both, "--to-wallet"], PASSWORD, OTHER),
            run(capsys, ["bck-up", "create", *both, "--out", str(out_file)], PASSWORD, OTHER)]
    clear_store(tmp_path)
    seen.append(run(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet"], PASSWORD))
    clear_store(tmp_path)
    seen.append(run(capsys, ["bck-up", "load", "--email", EMAIL, str(out_file)], PASSWORD))
    assert [s[0] for s in seen] == [0, 0, 0, 0]
    # a refusal: the second identity's files are not opened by the one e-mail given
    seen.append(run(capsys, ["bck-up", "create", "--email", EMAIL, "--out", str(tmp_path / "one.bck.ukey")], PASSWORD))
    assert seen[-1][0] == 1 and "sealed under an identity" in seen[-1][2]
    for _code, out, err in seen:
        text = out + err
        for line in text.splitlines():
            assert not (any(e in line for e in emails) and any(u in line for u in uids)), line
        assert not any(e in text for e in emails), text  # the e-mail is only in the wallet title, never printed
    assert EMAIL in bw.entry["name"]  # held by the wallet, as designed


# === wave W2: crypt-add --from-wallet, crypt-unlock --remain, crypt-run, identity list (lane L5) ===========
#
# secret.py (A4), gitcrypt's new calls (A5) and identity.py (A6) are lanes L3, L4 and L6: here they are
# in-memory stand-ins with the frozen interfaces, so these tests check the command line alone.

from sshKeyGen.gitcrypt import GitCrypt, GitCryptError

REPO = "OWNER/repo"
HEX64 = re.compile(r"[0-9a-f]{64}")


class FakeGit:
    """The calls the CLI makes on GitCrypt (A5), recorded; no process, no timer."""

    def __init__(self, capsys):
        self.capsys, self.calls, self.unlocked, self.status = capsys, [], False, 0
        self.mechanism, self.replaced, self.fail_schedule = "systemd", False, False
        self.stderr_at_unlock = None
        self.cancel_fails, self.stays_open = False, False

    def report(self, minutes):
        return types.SimpleNamespace(relock_at=datetime(2026, 12, 22, 10, 0, 0) + timedelta(minutes=minutes),
                                     minutes=minutes, mechanism=self.mechanism, replaced=self.replaced)

    def install(self, monkeypatch):
        fake = self

        def unlock_timed(repo, key, minutes=5, **_):
            fake.stderr_at_unlock = fake.capsys.readouterr().err
            fake.calls.append(("unlock_timed", repo, key, minutes))
            return fake.report(minutes)

        def schedule_relock(repo, minutes, **_):
            fake.calls.append(("schedule_relock", repo, minutes))
            if fake.fail_schedule:
                raise GitCryptError("no timer could be set")
            return fake.report(minutes)

        def run_command(repo, key, argv, **_):
            fake.calls.append(("run", repo, key, list(argv)))
            fake.unlocked = fake.stays_open  # run relocks in a finally; a skipped relock leaves it open
            return fake.status

        def cancel_relock(repo, **_):
            fake.calls.append(("cancel_relock", repo))
            if fake.cancel_fails:
                raise OSError("no such unit")
            return True

        monkeypatch.setattr(GitCrypt, "repo_name", staticmethod(lambda repo: REPO))
        monkeypatch.setattr(GitCrypt, "is_unlocked", staticmethod(lambda repo: fake.unlocked))
        monkeypatch.setattr(GitCrypt, "unlock_timed", staticmethod(unlock_timed), raising=False)
        monkeypatch.setattr(GitCrypt, "schedule_relock", staticmethod(schedule_relock), raising=False)
        monkeypatch.setattr(GitCrypt, "run", staticmethod(run_command), raising=False)
        monkeypatch.setattr(GitCrypt, "cancel_relock", staticmethod(cancel_relock), raising=False)
        monkeypatch.setattr(cli, "_now", lambda: datetime(2026, 12, 22, 10, 0, 0))


@pytest.fixture
def git(monkeypatch, capsys):
    fake = FakeGit(capsys)
    fake.install(monkeypatch)
    return fake


class FakeSecret(types.ModuleType):
    """A stand-in for sshKeyGen.secret (A4): ``adopt_from_wallet`` recorded."""

    def __init__(self):
        super().__init__("sshKeyGen.secret")
        self.calls, self.error = [], None

    def adopt_from_wallet(self, kg, repo, adapter, item, name=None, repo_name=None):
        self.calls.append({"login": kg.login, "repo": repo, "adapter": adapter, "item": item, "name": name, "repo_name": repo_name})
        if self.error:
            raise self.error
        return repo_name or REPO


@pytest.fixture
def secret(monkeypatch):
    fake = FakeSecret()
    monkeypatch.setitem(sys.modules, "sshKeyGen.secret", fake)
    return fake


class FakeIdentity(types.ModuleType):
    """A stand-in for sshKeyGen.identity (A6): reads the real store with the real KeyGen."""

    def __init__(self):
        super().__init__("sshKeyGen.identity")
        self.pairs = None

    def list_identities(self, pairs, directory=None):
        self.pairs = list(pairs)
        known, missing, opened = [], [], set()
        for rank, (email, password) in enumerate(pairs, start=1):
            try:
                kg = make_kg(email, password)
                keys = kg.universal_open(kg.universal_path().read_bytes())
            except (OSError, ValueError, KeyError, TypeError, cli.KeyGenError):
                missing.append(email)
                continue
            opened.add(kg.universal_path().name)
            views = tuple(types.SimpleNamespace(name=k.repo, target="github", created="2026-12-22") for k in keys)
            names = tuple(kg.crypt_names()) if kg.crypt_path().exists() else ()
            known.append(types.SimpleNamespace(email=email, uid=kg.uid, keys=views, crypt_repos=names, rank=rank))
        others = tuple(sorted(f.path.name for f in KeyGen.store_files() if f.kind == "ukey" and f.path.name not in opened))
        return types.SimpleNamespace(known=tuple(known), others=others, missing=tuple(missing))


@pytest.fixture
def identity(monkeypatch):
    fake = FakeIdentity()
    monkeypatch.setitem(sys.modules, "sshKeyGen.identity", fake)
    return fake


def no_pairing(text: str, emails=(EMAIL, EMAIL2)) -> None:
    """S15: no line holds an e-mail beside a uid (64 hex digits)."""
    for line in text.splitlines():
        assert not (any(e in line for e in emails) and HEX64.search(line)), line


# --- crypt-add --from-wallet --------------------------------------------------------------------------------


def test_crypt_add_from_wallet_prints_the_two_lines_and_passes_the_item(adapter, secret, git, capsys, tmp_path):
    code, out, err = run(capsys, ["crypt-add", str(tmp_path), "--email", EMAIL, "--from-wallet", "my item",
                                  "--attachment", "key.bin", "--name", "acme/other"], PASSWORD)
    assert (code, err) == (0, "")
    assert out.splitlines() == ["stored acme/other in the crypt store (key read from the wallet, no file made)",
                                "acme/other is locked again"]
    [call] = secret.calls
    assert call["repo"] == tmp_path and call["adapter"] is adapter and call["item"] == "my item"
    assert call["name"] == "key.bin" and call["repo_name"] == "acme/other" and call["login"] == EMAIL
    assert adapter.calls == ["available"]  # the tool was checked; nothing else was read by the CLI


def test_crypt_add_from_wallet_defaults(adapter, secret, git, capsys, tmp_path):
    code, out, _ = run(capsys, ["crypt-add", str(tmp_path), "--email", EMAIL, "--from-wallet", "my item"], PASSWORD)
    assert code == 0 and out.startswith(f"stored {REPO} in")
    assert secret.calls[0]["name"] is None and secret.calls[0]["repo_name"] is None


def test_crypt_add_from_wallet_refuses_an_unlocked_repository_before_any_password(adapter, secret, git, capsys, tmp_path, monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda *a: pytest.fail("a password was asked"))
    git.unlocked = True
    code = cli.main(["crypt-add", str(tmp_path), "--email", EMAIL, "--from-wallet", "x", "--password-fd", "999"])
    assert code == 1 and f"{REPO} is already unlocked: run genkey crypt-add without --from-wallet" in capsys.readouterr().err
    assert secret.calls == [] and adapter.calls == []


@pytest.mark.parametrize("which, text", [("absent", ABSENT), ("locked", LOCKED.format("crypt-add"))])
def test_crypt_add_from_wallet_tool_refusals_change_nothing(adapter, secret, git, capsys, tmp_path, monkeypatch, which, text):
    if which == "absent":
        monkeypatch.setattr(cli.shutil, "which", lambda tool: None)
    else:
        adapter.unlocked = False
    code, out, err = run(capsys, ["crypt-add", str(tmp_path), "--email", EMAIL, "--from-wallet", "x"], PASSWORD)
    assert (code, out) == (1, "") and err.strip() == f"genkey: {text}" and secret.calls == []


def test_crypt_add_from_wallet_shows_the_refusal_of_the_adoption_and_no_success_line(adapter, secret, git, capsys, tmp_path):
    secret.error = KeyGenError(f"{REPO} is already in the crypt store")
    code, out, err = run(capsys, ["crypt-add", str(tmp_path), "--email", EMAIL, "--from-wallet", "x"], PASSWORD)
    assert (code, out) == (1, "") and err.strip() == f"genkey: {REPO} is already in the crypt store"


@pytest.mark.parametrize("argv", [
    ["crypt-add", ".", "--email", EMAIL, "--attachment", "k"],   # --attachment without --from-wallet
    ["crypt-add", ".", "--email", EMAIL, "--wallet", "bitwarden"],
    ["crypt-add", ".", "--from-wallet", "x"],                    # no --email
    ["crypt-add", ".", "--email", EMAIL, "--from-wallet", "x", "--wallet", "nowhere"],
    ["crypt-init", ".", "--email", EMAIL, "--from-wallet", "x"],  # crypt-add only
])
def test_crypt_add_from_wallet_usage_errors(argv):
    usage_error(argv)


# --- crypt-unlock --remain ---------------------------------------------------------------------------------


def unlock_store():
    make_store(crypt=True)


@pytest.mark.parametrize("extra, minutes", [([], 5), (["--remain"], 5), (["--remain", "30"], 30), (["--remain", "1440"], 1440)])
def test_crypt_unlock_remain_and_the_warning_comes_first(git, capsys, tmp_path, extra, minutes):
    unlock_store()
    code, out, err = run(capsys, ["crypt-unlock", str(tmp_path), "--email", EMAIL, "--name", REPO, *extra], PASSWORD)
    assert code == 0
    end = (datetime(2026, 12, 22, 10, 0, 0) + timedelta(minutes=minutes)).strftime("%H:%M:%S")
    warning = ("warning: the git-crypt key stays in .git/git-crypt/ of this repository until it relocks at "
               f"{end} or until genkey crypt-lock")
    assert git.stderr_at_unlock.strip() == warning  # said before git-crypt runs
    assert err.strip() == "" or err.strip() == warning  # nothing else on stderr
    assert git.calls[0][0] == "unlock_timed" and git.calls[0][3] == minutes and git.calls[0][2] == b"\x00key"
    assert out.splitlines() == [f"unlocked {REPO}", f"relock: {end} (in {minutes} minutes, by systemd timer)"]
    assert "key" not in out.replace("relock", "").replace("keys", "")


def test_crypt_unlock_names_a_replaced_timer_and_the_helper(git, capsys, tmp_path):
    unlock_store()
    git.replaced, git.mechanism = True, "helper"
    code, out, _ = run(capsys, ["crypt-unlock", str(tmp_path), "--email", EMAIL, "--name", REPO, "--remain", "10"], PASSWORD)
    assert code == 0 and out.splitlines()[1] == "relock: replaced the earlier timer; 10:10:00 (in 10 minutes, by background helper)"


@pytest.mark.parametrize("value", ["0", "1441", "-3", "abc", "2.5", ""])
def test_crypt_unlock_bad_remain_is_a_usage_error(value):
    usage_error(["crypt-unlock", ".", "--email", EMAIL, "--remain", value])


def test_a_second_remain_on_an_unlocked_repository_replaces_the_timer_without_a_password(git, capsys, tmp_path, monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda *a: pytest.fail("a password was asked"))
    git.unlocked, git.replaced = True, True
    code = cli.main(["crypt-unlock", str(tmp_path), "--email", EMAIL, "--remain", "20", "--password-fd", "999"])
    captured = capsys.readouterr()
    assert code == 0 and git.calls == [("schedule_relock", tmp_path, 20)]
    assert captured.out.splitlines() == [f"{REPO} is already unlocked",
                                         "relock: replaced the earlier timer; 10:20:00 (in 20 minutes, by systemd timer)"]
    assert captured.err.startswith("warning: the git-crypt key stays in .git/git-crypt/")
    assert cli.main(["crypt-unlock", str(tmp_path), "--email", EMAIL, "--password-fd", "999"]) == 0  # no --remain: left as found
    assert git.calls == [("schedule_relock", tmp_path, 20)]


# --- crypt-run ---------------------------------------------------------------------------------------------


def crypt_run(argv, secret_text=PASSWORD):
    read, write = os.pipe()
    os.write(write, (secret_text + "\n").encode())
    os.close(write)
    try:
        cut = argv.index("--") if "--" in argv else len(argv)
        return cli.main([*argv[:cut], "--password-fd", str(read), *argv[cut:]])
    finally:
        os.close(read)


def test_crypt_run_passes_the_command_untouched_and_exits_with_its_status(git, capsys, tmp_path):
    unlock_store()
    git.status = 7
    command = ["make", "--email", "-x", "--", "a b"]
    code = crypt_run(["crypt-run", str(tmp_path), "--email", EMAIL, "--name", REPO, "--", *command])
    assert code == 7
    assert ("run", tmp_path, b"\x00key", command) in git.calls
    assert capsys.readouterr().out == ""  # genkey adds nothing to the command's output


def test_crypt_run_sets_a_fallback_timer_before_the_command(git, tmp_path):
    unlock_store()
    assert crypt_run(["crypt-run", str(tmp_path), "--email", EMAIL, "--name", REPO, "--", "true"]) == 0
    assert [c[0] for c in git.calls] == ["schedule_relock", "run", "cancel_relock"] and git.calls[0][2] == 60
    assert git.calls[2] == ("cancel_relock", tmp_path)  # the command ended: its fallback timer is cancelled
    git.calls.clear()
    assert crypt_run(["crypt-run", str(tmp_path), "--email", EMAIL, "--name", REPO, "--remain", "15", "--", "true"]) == 0
    assert git.calls[0] == ("schedule_relock", tmp_path, 15)


def test_crypt_run_leaves_a_repository_found_open_as_found(git, tmp_path):
    unlock_store()
    git.unlocked = True
    assert crypt_run(["crypt-run", str(tmp_path), "--email", EMAIL, "--name", REPO, "--", "true"]) == 0
    assert [c[0] for c in git.calls] == ["run"]  # no fallback timer that would close it, and none to cancel


def test_crypt_run_keeps_the_timer_when_the_repository_stayed_open(git, tmp_path):
    unlock_store()
    git.stays_open = True  # a relock skipped by uncommitted changes: the timer stays as the safety net
    assert crypt_run(["crypt-run", str(tmp_path), "--email", EMAIL, "--name", REPO, "--", "true"]) == 0
    assert [c[0] for c in git.calls] == ["schedule_relock", "run"]


def test_a_failing_cancel_never_changes_the_exit_status(git, tmp_path):
    unlock_store()
    git.cancel_fails, git.status = True, 3
    assert crypt_run(["crypt-run", str(tmp_path), "--email", EMAIL, "--name", REPO, "--", "false"]) == 3
    assert [c[0] for c in git.calls] == ["schedule_relock", "run", "cancel_relock"]


def test_the_timer_is_cancelled_even_when_the_command_raises(git, tmp_path, monkeypatch):
    unlock_store()

    def boom(repo, key, argv, **_):
        raise KeyboardInterrupt

    monkeypatch.setattr(GitCrypt, "run", staticmethod(boom))
    assert crypt_run(["crypt-run", str(tmp_path), "--email", EMAIL, "--name", REPO, "--", "true"]) == 130
    assert [c[0] for c in git.calls] == ["schedule_relock", "cancel_relock"]


def test_crypt_run_still_runs_when_no_fallback_timer_can_be_set(git, capsys, tmp_path):
    unlock_store()
    git.fail_schedule = True
    assert crypt_run(["crypt-run", str(tmp_path), "--email", EMAIL, "--name", REPO, "--", "true"]) == 0
    assert "warning: no fallback relock could be set: no timer could be set" in capsys.readouterr().err
    assert git.calls[-1][0] == "run"


def test_crypt_run_without_a_store_or_a_name_is_refused_before_the_command(git, capsys, tmp_path):
    assert crypt_run(["crypt-run", str(tmp_path), "--email", EMAIL, "--name", REPO, "--", "true"]) == 1
    assert "no crypt store" in capsys.readouterr().err
    assert not any(c[0] == "run" for c in git.calls)


@pytest.mark.parametrize("argv", [
    ["crypt-run", ".", "--email", EMAIL],                        # no command at all
    ["crypt-run", ".", "--email", EMAIL, "--"],                  # nothing after --
    ["crypt-run", ".", "--email", EMAIL, "make"],                # no --
    ["crypt-run", ".", "--email", EMAIL, "--remain", "0", "--", "true"],
    ["crypt-run", ".", "--email", EMAIL, "--remain", "1441", "--", "true"],
    ["crypt-run", ".", "--email", EMAIL, "--remain", "x", "--", "true"],
    ["crypt-run", ".", "--", "true"],                            # no --email
])
def test_crypt_run_usage_errors(argv):
    usage_error(argv)


# --- identity list -----------------------------------------------------------------------------------------


def test_identity_list_prints_ranks_keys_and_repositories_never_an_e_mail_or_uid(identity, capsys):
    kg1, kg2 = make_store(crypt=True), make_store(email=EMAIL2, password=OTHER)
    code, out, err = run(capsys, ["identity", "list", "--email", EMAIL, "--email", EMAIL2], PASSWORD, OTHER)
    assert (code, err) == (0, "")
    assert out.splitlines() == [
        "identity 1: 1 key(s), 1 repository(ies) in its crypt store",
        f"  {KeyGen.ssh_key('github', 'laptop').repo}  github  2026-12-22",
        "  crypt: OWNER/repo",
        "identity 2: 1 key(s), crypt store: none",
        f"  {KeyGen.ssh_key('github', 'laptop').repo}  github  2026-12-22",
    ]
    assert identity.pairs == [(EMAIL, PASSWORD), (EMAIL2, OTHER)]
    assert not any(e in out + err for e in (EMAIL, EMAIL2)) and not any(u in out + err for u in (kg1.uid, kg2.uid))


def test_identity_list_names_files_no_email_opens_and_the_missing_one(identity, capsys):
    kg1, kg2 = make_store(), make_store(email=EMAIL2, password=OTHER)
    code, out, err = run(capsys, ["identity", "list", "--email", EMAIL], PASSWORD)
    assert (code, err) == (0, "")
    assert out.splitlines()[-1] == f"{kg2.universal_path().name}  belongs to another identity"
    assert kg1.universal_path().name not in out
    code, out, err = run(capsys, ["identity", "list", "--email", EMAIL, "--email", EMAIL2], PASSWORD, "wrong horse battery staple 99")
    assert code == 1 and err == ""
    assert out.splitlines()[-2] == "identity 2: no UniversalKey opens with this e-mail and master password"
    assert out.splitlines()[-1].endswith(".ukey  belongs to another identity")  # its file, which no pair opened
    assert out.splitlines()[0].startswith("identity 1: 1 key(s)")  # the rest is printed first, then exit 1
    assert not any(e in out for e in (EMAIL, EMAIL2))


def test_identity_list_uses_the_rank_of_the_view_and_falls_back_without_it(identity, capsys, monkeypatch):
    make_store(crypt=True)
    real = identity.list_identities

    def swapped(pairs, directory=None):  # a view whose rank differs from the order: the rank decides
        result = real(pairs, directory)
        view = result.known[0]
        return types.SimpleNamespace(known=(types.SimpleNamespace(**{**vars(view), "rank": 2}),), others=(), missing=())

    monkeypatch.setattr(identity, "list_identities", swapped)
    code, out, _ = run(capsys, ["identity", "list", "--email", EMAIL2, "--email", EMAIL], PASSWORD, PASSWORD)
    assert code == 1 and out.splitlines()[0] == "identity 1: no UniversalKey opens with this e-mail and master password"
    assert out.splitlines()[1].startswith("identity 2: 1 key(s)")

    def no_rank(pairs, directory=None):
        view = real(pairs, directory).known[0]
        data = {k: v for k, v in vars(view).items() if k != "rank"}
        return types.SimpleNamespace(known=(types.SimpleNamespace(**data),), others=(), missing=())

    monkeypatch.setattr(identity, "list_identities", no_rank)
    code, out, _ = run(capsys, ["identity", "list", "--email", EMAIL], PASSWORD)
    assert code == 0 and out.startswith("identity 1: 1 key(s)")


def test_identity_list_with_no_email_names_every_file_and_asks_nothing(identity, capsys, monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda *a: pytest.fail("a password was asked"))
    kg1, kg2 = make_store(), make_store(email=EMAIL2, password=OTHER)
    assert cli.main(["identity", "list"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[:-1] == sorted(f"{n}  belongs to another identity" for n in (kg1.universal_path().name, kg2.universal_path().name))
    assert lines[-1] == "give --email E to see what a file holds"


@pytest.mark.parametrize("argv", [
    ["identity"], ["identity", "show"],
    ["identity", "list", "--email", EMAIL, "--password-fd", "5", "--password-fd", "6"],  # two descriptors for one e-mail
    ["identity", "list", "--password-fd", "5"],                                           # a descriptor and no e-mail
    ["identity", "list", "--email", EMAIL, "--password-fd", "-1"],
])
def test_identity_list_usage_errors(argv):
    usage_error(argv)


# --- S15 over the new commands, and the help ---------------------------------------------------------------


def test_no_new_command_prints_an_e_mail_beside_a_uid(adapter, secret, git, identity, capsys, tmp_path):
    kg1 = make_store(crypt=True)
    make_store(email=EMAIL2, password=OTHER)
    seen = [run(capsys, ["crypt-add", str(tmp_path), "--email", EMAIL, "--from-wallet", "x"], PASSWORD),
            run(capsys, ["crypt-unlock", str(tmp_path), "--email", EMAIL, "--name", REPO, "--remain", "9"], PASSWORD),
            run(capsys, ["identity", "list", "--email", EMAIL, "--email", EMAIL2], PASSWORD, OTHER),
            run(capsys, ["identity", "list", "--email", EMAIL], PASSWORD),
            run(capsys, ["identity", "list"]),
            run(capsys, ["identity", "list", "--email", EMAIL2], PASSWORD)]  # a wrong password for it: a refusal line
    for _code, out, err in seen:
        no_pairing(out + err)
    assert not any(e in seen[2][1] + seen[3][1] + seen[4][1] + seen[5][1] for e in (EMAIL, EMAIL2))  # identity list: no e-mail at all
    assert kg1.uid not in "".join(out + err for _c, out, err in seen[:2])  # a uid appears only in the file names of identity list


def test_the_new_commands_document_their_options(capsys):
    for words, options in ((["crypt-add"], ["--from-wallet", "--attachment", "--wallet", "--name", "--email", "--password-fd"]),
                           (["crypt-unlock"], ["--remain", "MINUTES", "1440"]),
                           (["crypt-run"], ["--remain", "MINUTES", "--email", "--name"]),
                           (["identity", "list"], ["--email", "--password-fd"])):
        with pytest.raises(SystemExit) as stop:
            cli.main([*words, "--help"])
        assert stop.value.code == 0
        text = capsys.readouterr().out
        assert all(option in text for option in options), words
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    top = capsys.readouterr().out
    assert all(word in top for word in ("crypt-run", "identity list", "--from-wallet", "--remain"))
