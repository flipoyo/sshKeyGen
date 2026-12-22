"""The new-store guard of create --universal and make-universal (ticket UkeyErgonomics, lane L1)."""

from __future__ import annotations

import os
import warnings
from pathlib import Path

import pytest

from sshKeyGen import KeyGen, cli

PASSWORD = "correct horse battery staple 42"
OTHER = "another long master password 7"
PASSPHRASE = "my own key passphrase"


def make_kg(login="me@x.org", password=PASSWORD) -> KeyGen:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        return KeyGen(login, password)


def run(capsys, args, *secrets):
    read, write = os.pipe()
    os.write(write, "".join(s + "\n" for s in secrets).encode())
    os.close(write)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            code = cli.main([*args, "--password-fd", str(read)])
    finally:
        os.close(read)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def snapshot(*roots: Path) -> dict[str, bytes]:
    return {str(p): p.read_bytes() for root in roots if root.exists() for p in root.rglob("*") if p.is_file()}


@pytest.fixture
def someone_else(tmp_path):
    """A UniversalKey of another e-mail already sits in the store folder."""
    kg = make_kg("someone@x.org", OTHER)
    kg.universal_add(KeyGen.ssh_key("github", "old"))
    return kg


CREATE = ["create", "--email", "me@x.org", "--git-provider", "github", "--host", "laptop", "--universal", "--no-agent"]
PROMPT = ("No UniversalKey opens with this e-mail and master password; 1 other(s) exist in {directory}. "
          "A different e-mail or master password starts a new one. Start a new UniversalKey? [y/N] ")


def test_under_password_fd_the_guard_refuses_and_writes_nothing(capsys, isolated, tmp_path, someone_else):
    before = snapshot(tmp_path / "ukeys", isolated)
    code, out, err = run(capsys, CREATE, PASSWORD, PASSPHRASE)
    assert code == 1 and out == ""
    assert err.strip() == ("genkey: no UniversalKey opens with this e-mail and master password; 1 other(s) exist. "
                           "Nothing written. To start a new one on purpose, add --new-store")
    assert snapshot(tmp_path / "ukeys", isolated) == before and not (isolated / ".ssh").exists()


def test_new_store_flag_skips_the_question(capsys, isolated, tmp_path, someone_else):
    code, _, err = run(capsys, [*CREATE, "--new-store"], PASSWORD, PASSPHRASE)
    assert code == 0, err
    assert len([p for p in (tmp_path / "ukeys").glob("*.ukey") if not p.name.endswith(".id.ukey")]) == 2


def test_interactive_yes_goes_on_and_the_prompt_is_exact(capsys, isolated, tmp_path, someone_else, monkeypatch):
    asked = []
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or "yes")
    # no --password-fd here: the secrets come from getpass
    answers = iter([PASSWORD, PASSWORD, PASSPHRASE, PASSPHRASE])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        assert cli.main(CREATE) == 0
    assert asked == [PROMPT.format(directory=tmp_path / "ukeys")]
    assert len([p for p in (tmp_path / "ukeys").glob("*.ukey") if not p.name.endswith(".id.ukey")]) == 2


@pytest.mark.parametrize("answer", ["", "n", "no", "maybe"])
def test_anything_but_yes_writes_nothing(capsys, isolated, tmp_path, someone_else, monkeypatch, answer):
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": answer)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": PASSWORD)
    before = snapshot(tmp_path / "ukeys", isolated)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        assert cli.main(CREATE) == 1
    assert "nothing written" in capsys.readouterr().err
    assert snapshot(tmp_path / "ukeys", isolated) == before


def test_no_terminal_means_no(capsys, isolated, tmp_path, someone_else, monkeypatch):
    monkeypatch.setattr(cli, "_interactive", lambda: False)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": PASSWORD)
    before = snapshot(tmp_path / "ukeys", isolated)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        assert cli.main(CREATE) == 1
    assert "genkey: nothing written" in capsys.readouterr().err
    assert snapshot(tmp_path / "ukeys", isolated) == before


def test_no_other_file_asks_nothing(capsys, isolated, tmp_path, monkeypatch):
    def refuse(prompt=""):
        raise AssertionError("asked")

    monkeypatch.setattr("builtins.input", refuse)
    code, _, err = run(capsys, CREATE, PASSWORD, PASSPHRASE)
    assert code == 0, err


def test_the_users_own_store_asks_nothing(capsys, isolated, tmp_path, someone_else, monkeypatch):
    make_kg().universal_add(KeyGen.ssh_key("gitlab", "old"))
    monkeypatch.setattr("builtins.input", lambda prompt="": pytest.fail("asked"))
    code, _, err = run(capsys, CREATE, PASSWORD, PASSPHRASE)
    assert code == 0, err


def test_make_universal_has_the_same_guard(capsys, isolated, tmp_path, someone_else):
    ssh = isolated / ".ssh"
    KeyGen.write_key(KeyGen.ssh_key("github", "plain"), PASSPHRASE, ssh)
    before = snapshot(tmp_path / "ukeys")
    args = ["make-universal", "--email", "me@x.org", "--name", "id_ed25519_github_plain"]
    code, _, err = run(capsys, args, PASSWORD, PASSPHRASE)
    assert code == 1 and "Nothing written" in err and "--new-store" in err
    assert snapshot(tmp_path / "ukeys") == before
    code, _, err = run(capsys, [*args, "--new-store"], PASSWORD, PASSPHRASE)
    assert code == 0, err
    assert len(list((tmp_path / "ukeys").glob("*.ukey"))) == 2
