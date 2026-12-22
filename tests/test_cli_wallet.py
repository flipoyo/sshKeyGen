"""genkey wallet push and wallet pull: exact short forms of bck-up create --to-wallet and bck-up load --from-wallet.

The 1.4.0 layout (two loose attachments, no master password on push) is dropped (D5): push now asks the
master password and uploads one archive, pull reads it. The archive module and the adapter are stand-ins
(see test_cli_secrets.py); only the command line is under test.
"""

from __future__ import annotations

import pytest

from sshKeyGen import KeyGen, cli

from . import test_cli_secrets as base
from .test_cli_secrets import (
    ABSENT,
    EMAIL,
    EMAIL2,
    LOCKED,
    NAME,
    NO_OPEN,
    OTHER,
    PASSWORD,
    TS,
    clear_store,
    make_store,
    run,
    usage_error,
)

adapter = base.adapter  # the shared fixtures, by name
archive = base.archive


def test_push_is_bck_up_create_to_wallet(adapter, capsys):
    kg = make_store(crypt=True)
    code, out_push, err = run(capsys, ["wallet", "push", "--email", EMAIL], PASSWORD)
    assert (code, err) == (0, "")
    pushed = dict(adapter.items)
    adapter.items.clear()
    code, out_create, _ = run(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)
    assert code == 0
    assert adapter.items.keys() == pushed.keys()
    assert out_push.splitlines()[:2] == out_create.splitlines()[:2]  # the same packed lines
    assert out_push.splitlines()[-1] == f"wallet: bitwarden, item {NAME}, attachment {base.file_of(kg)}"


def test_push_asks_the_master_password_and_a_wrong_one_makes_nothing(adapter, capsys):
    make_store()
    code, out, err = run(capsys, ["wallet", "push", "--email", EMAIL], "not the right master password 1")
    assert (code, out) == (1, "") and err.strip() == f"genkey: {NO_OPEN}" and adapter.calls == []


def test_push_two_identities_and_a_pseudo(adapter, archive, capsys):
    make_store()
    make_store(email=EMAIL2, password=OTHER)
    code, _out, _ = run(capsys, ["wallet", "push", "--email", EMAIL, "--email", EMAIL2, "--pseudo", "pair"], PASSWORD, OTHER)
    assert code == 0 and f"{TS}-pair.bck.ukey" in adapter.items
    assert archive.packs == [(EMAIL, "pair", [EMAIL2])]


def test_push_without_a_sealed_file_exits_1(adapter, capsys, tmp_path):
    make_store()
    kg = make_store(email=EMAIL2, password=OTHER)
    for f in KeyGen.store_files():
        if f.path != kg.universal_path():
            f.path.unlink()
    clear_store(tmp_path)
    code, out, err = run(capsys, ["wallet", "push", "--email", EMAIL], PASSWORD)
    assert (code, out) == (1, "") and err.startswith("genkey: no UniversalKey opens")  # nothing to open: refused first


def test_pull_is_bck_up_load_from_wallet(adapter, capsys, tmp_path):
    make_store(crypt=True)
    original = {f.path.name: f.path.read_bytes() for f in KeyGen.store_files()}
    run(capsys, ["wallet", "push", "--email", EMAIL], PASSWORD)
    clear_store(tmp_path)
    code, out, err = run(capsys, ["wallet", "pull", "--email", EMAIL], PASSWORD)
    assert (code, err) == (0, "")
    assert out.splitlines()[0] == f"using {NAME}"
    assert out.splitlines()[1:3] == [f"unpacked {n} (written)" for n in sorted(original)]
    assert out.splitlines()[3] == f"made 2026-12-22T16:45:00Z, pseudo {EMAIL}"
    assert {f.path.name: f.path.read_bytes() for f in KeyGen.store_files()} == original


def test_pull_force_keeps_the_old_file_as_bak(adapter, capsys):
    kg = make_store()
    run(capsys, ["wallet", "push", "--email", EMAIL], PASSWORD)
    kg.universal_add(KeyGen.ssh_key("gitlab", "laptop"))
    code, out, err = run(capsys, ["wallet", "pull", "--email", EMAIL], PASSWORD)
    assert code == 1 and "run again with --force" in err
    code, out, _ = run(capsys, ["wallet", "pull", "--email", EMAIL, "--force"], PASSWORD)
    name = kg.universal_path().name
    assert code == 0 and out.splitlines()[1] == f"unpacked {name} (replaced; the old one is {name}.bak)"


def test_pull_with_a_pseudo_names_the_attachment(adapter, capsys):
    make_store()
    adapter.items[f"{TS}-p.bck.ukey"] = b"STUB{}"
    code, _, _err = run(capsys, ["wallet", "pull", "--email", EMAIL, "--pseudo", "p"], PASSWORD)
    assert code == 1 and f"pull {TS}-p.bck.ukey" in adapter.calls


@pytest.mark.parametrize("action", ["push", "pull"])
def test_tool_refusals_name_the_wallet_command(adapter, capsys, monkeypatch, action):
    make_store()
    adapter.unlocked = False
    code, out, err = run(capsys, ["wallet", action, "--email", EMAIL], PASSWORD)
    assert (code, out) == (1, "") and err.strip() == "genkey: " + LOCKED.format(f"wallet {action}")
    monkeypatch.setattr(cli.shutil, "which", lambda tool: None)
    code, out, err = run(capsys, ["wallet", action, "--email", EMAIL], PASSWORD)
    assert (code, out) == (1, "") and err.strip() == f"genkey: {ABSENT}"


def test_usage_errors_exit_2(adapter, capsys):
    for args in (["wallet", "push"], ["wallet", "push", "--email", EMAIL, "--wallet", "other"], ["wallet"],
                 ["wallet", "sync"], ["wallet", "pull"], ["wallet", "pull", "--wallet", "other", "--email", EMAIL],
                 ["wallet", "push", "--email", EMAIL, "--email", EMAIL2, "--password-fd", "3"]):
        usage_error(args)
    capsys.readouterr()


def test_password_never_in_argv_or_output(adapter, capsys):
    make_store()
    argv = ["wallet", "push", "--email", EMAIL]
    code, out, err = run(capsys, argv, PASSWORD)
    assert code == 0 and PASSWORD not in " ".join(argv) + out + err
