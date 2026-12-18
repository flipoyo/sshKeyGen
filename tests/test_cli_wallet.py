"""genkey wallet push and pull, the command line only (ticket WalletConnector, lane L2).

The adapter module is replaced by a small stand-in with the frozen interface (AdditionalSpecs 2.4), so
these tests hold whether or not lane L1's wallet.py has landed: they check outputs, exit codes,
refusal texts and that no secret reaches an argument.
"""

from __future__ import annotations

import os
import sys
import types
import warnings

import pytest

import sshKeyGen
from sshKeyGen import KeyGen, KeyGenError, cli

PASSWORD = "correct horse battery staple 42"
EMAIL = "me@x.org"
ENTRY = "genkey sealed files"
ABSENT = "bw (the Bitwarden command-line tool) was not found: install it, then run: bw login"


class WalletError(KeyGenError):
    pass


class FakeAdapter:
    name = "bitwarden"

    def __init__(self, unlocked: bool = True):
        self.unlocked = unlocked
        self.items: dict[str, bytes] = {}
        self.calls: list[str] = []

    def available(self) -> bool:
        self.calls.append("available")
        return self.unlocked

    def push(self, name: str, data: bytes) -> None:
        self.calls.append(f"push {name}")
        self.items[name] = data

    def pull(self, name: str) -> bytes:
        self.calls.append(f"pull {name}")
        if name not in self.items:
            raise WalletError(f"the wallet holds no {name}")
        return self.items[name]


def push_sealed(kg, adapter, directory=None):
    files = sorted((f for f in KeyGen.store_files(directory) if f.kind in {"ukey", "crypt"}),
                   key=lambda f: f.path.name)
    if not files:
        raise WalletError("no sealed file to copy: nothing is pushed. Make the first with: "
                          "genkey create --email EMAIL --universal")
    for f in files:
        adapter.push(f.path.name, f.path.read_bytes())
    return [f.path.name for f in files]


def pull_sealed(kg, adapter, directory=None):
    done = []
    for path, required in ((kg.universal_path(), True), (kg.crypt_path(), False)):
        try:
            data = adapter.pull(path.name)
        except WalletError:
            if required:
                raise
            continue
        replaced = path.exists()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        done.append((path.name, replaced))
    return done


@pytest.fixture
def adapter(monkeypatch):
    fake = FakeAdapter()
    stand_in = types.ModuleType("sshKeyGen.wallet")
    stand_in.WALLETS = ("bitwarden",)
    stand_in.ENTRY_NAME = ENTRY
    stand_in.WalletError = WalletError
    stand_in.get_adapter = lambda name: fake
    stand_in.push_sealed = push_sealed
    stand_in.pull_sealed = pull_sealed
    monkeypatch.setitem(sys.modules, "sshKeyGen.wallet", stand_in)
    monkeypatch.setattr(sshKeyGen, "wallet", stand_in, raising=False)
    monkeypatch.setattr(cli.shutil, "which", lambda tool: "/usr/bin/bw")
    return fake


def run(capsys, args, *secrets):
    extra, read = [], None
    if secrets:
        read, write = os.pipe()
        os.write(write, "".join(s + "\n" for s in secrets).encode())
        os.close(write)
        extra = ["--password-fd", str(read)]
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            code = cli.main([*args, *extra])
    finally:
        if read is not None:
            os.close(read)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def make_store(*, crypt: bool = False) -> KeyGen:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        kg = KeyGen(EMAIL, PASSWORD)
    kg.universal_add(KeyGen.ssh_key("github", "laptop"))
    if crypt:
        kg.crypt_add("OWNER/repo", b"\x00key")
    return kg


def test_push_prints_one_line_per_file_and_a_summary(adapter, capsys):
    kg = make_store(crypt=True)
    code, out, err = run(capsys, ["wallet", "push"])
    assert code == 0 and err == ""
    names = sorted([kg.universal_path().name, kg.crypt_path().name])
    assert out.splitlines() == [*(f"pushed {n}" for n in names), f'wallet: bitwarden, entry "{ENTRY}", 2 file(s)']
    assert sorted(adapter.items) == names


def test_push_asks_no_password(adapter, capsys, monkeypatch):
    make_store()
    monkeypatch.setattr(cli.getpass, "getpass", lambda *a: pytest.fail("push asked a password"))
    assert run(capsys, ["wallet", "push", "--wallet", "bitwarden"])[0] == 0


def test_push_without_a_sealed_file_exits_1(adapter, capsys):
    code, out, err = run(capsys, ["wallet", "push"])
    assert code == 1 and out == ""
    assert err.strip() == ("genkey: no sealed file to copy: nothing is pushed. "
                           "Make the first with: genkey create --email EMAIL --universal")


@pytest.mark.parametrize("action", ["push", "pull"])
def test_absent_tool_refuses_before_anything_is_read(adapter, capsys, monkeypatch, action):
    make_store()
    monkeypatch.setattr(cli.shutil, "which", lambda tool: None)
    args = ["wallet", action] + (["--email", EMAIL] if action == "pull" else [])
    code, out, err = run(capsys, args, *([PASSWORD] if action == "pull" else []))
    assert (code, out) == (1, "")
    assert err.strip() == f"genkey: {ABSENT}"
    assert adapter.calls == []


@pytest.mark.parametrize("action", ["push", "pull"])
def test_locked_tool_refuses_before_anything_is_read(adapter, capsys, action):
    make_store()
    adapter.unlocked = False
    args = ["wallet", action] + (["--email", EMAIL] if action == "pull" else [])
    code, out, err = run(capsys, args, *([PASSWORD] if action == "pull" else []))
    assert (code, out) == (1, "")
    assert err.strip() == ("genkey: Bitwarden is locked: run bw unlock, then export the BW_SESSION line it "
                           f"prints, then run genkey wallet {action} again")
    assert adapter.calls == ["available"]


def test_pull_new_then_replaced(adapter, capsys, tmp_path):
    kg = make_store()
    run(capsys, ["wallet", "push"])
    sealed = kg.universal_path()
    sealed.unlink()
    code, out, err = run(capsys, ["wallet", "pull", "--email", EMAIL], PASSWORD)
    assert code == 0 and err == ""
    assert out.splitlines() == [f"pulled {sealed.name} (new)",
                                f"wallet: bitwarden, 1 file(s); check with: genkey list --email {EMAIL} --file"]
    code, out, _ = run(capsys, ["wallet", "pull", "--email", EMAIL], PASSWORD)
    assert out.splitlines()[0] == f"pulled {sealed.name} (replaced; the old one is {sealed.name}.bak)"


def test_pull_failure_on_crypt_says_the_first_file_stays(adapter, capsys, monkeypatch):
    kg = make_store()
    run(capsys, ["wallet", "push"])
    kg.universal_path().unlink()

    def fail_after_first(kg, adapter, directory=None):
        kg.universal_path().write_bytes(adapter.pull(kg.universal_path().name))
        raise WalletError("bw failed: boom")

    monkeypatch.setattr(sys.modules["sshKeyGen.wallet"], "pull_sealed", fail_after_first)
    code, out, err = run(capsys, ["wallet", "pull", "--email", EMAIL], PASSWORD)
    assert code == 1 and out == ""
    assert "bw failed: boom" in err and "UniversalKey was already written" in err
    assert "Traceback" not in err


def test_pull_wallet_error_is_exit_1_without_stack(adapter, capsys):
    code, out, err = run(capsys, ["wallet", "pull", "--email", EMAIL], PASSWORD)
    assert code == 1 and out == ""
    assert err.strip().startswith("genkey: the wallet holds no ") and "Traceback" not in err


def test_usage_errors_exit_2(adapter, capsys):
    for args in (["wallet", "push", "--wallet", "other"], ["wallet"], ["wallet", "sync"],
                 ["wallet", "pull"], ["wallet", "pull", "--wallet", "other", "--email", EMAIL]):
        with pytest.raises(SystemExit) as stop:
            cli.main(args)
        assert stop.value.code == 2, args
    capsys.readouterr()


def test_password_never_in_argv_or_output(adapter, capsys):
    make_store()
    run(capsys, ["wallet", "push"])
    argv = ["wallet", "pull", "--email", EMAIL]
    code, out, err = run(capsys, argv, PASSWORD)
    assert PASSWORD not in " ".join(argv) and PASSWORD not in out + err
    assert code == 0
    assert EMAIL not in out.replace(f"--email {EMAIL}", "")


def test_where_and_help_mention_nothing_new_without_wallet(capsys):
    assert "wallet" in cli.COMMANDS
    assert cli.main(["where"]) == 0
    assert "none yet" in capsys.readouterr().out
