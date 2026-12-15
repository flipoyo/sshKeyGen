"""genkey use, KeyGen.set_identity_file and use_key, the switch offer and export's early check (UkeyErgonomics, L1).

ssh is never run for real: the test goes through KeyGen.ssh_runner, which these tests replace.
"""

from __future__ import annotations

import os
import warnings
from pathlib import Path

import pytest

from sshKeyGen import KeyGen, KeyGenError, UseReport, cli

PASSWORD = "correct horse battery staple 42"
pytestmark = pytest.mark.filterwarnings("ignore::RuntimeWarning")
PASSPHRASE = "my own key passphrase"
NAME = "id_ed25519_github_laptop"
OLD = "id_ed25519_github_old"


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


class FakeSsh:
    """Replaces KeyGen.ssh_runner: records the command, answers a canned (status, output)."""

    def __init__(self, monkeypatch, status=1, output=""):
        self.calls, self.answer = [], (status, output)
        monkeypatch.setattr(KeyGen, "ssh_runner", staticmethod(self))

    def __call__(self, command):
        self.calls.append(command)
        return self.answer


@pytest.fixture
def ssh(isolated):
    path = isolated / ".ssh"
    path.mkdir(mode=0o700)
    KeyGen.write_key(KeyGen.ssh_key("github", "laptop"), PASSPHRASE, path)
    KeyGen.write_key(KeyGen.ssh_key("github", "old"), PASSPHRASE, path)
    return path


def config_of(ssh: Path, text: str) -> Path:
    config = ssh / "config"
    config.write_bytes(text.encode())
    return config


GITHUB_OLD = "Host *\n    ServerAliveInterval 60\n\nHost github.com\n    HostName github.com\n    User git\n    IdentityFile ~/.ssh/old\n\nHost other\n    User me\n"


# --- set_identity_file -----------------------------------------------------------------------------------

def test_set_identity_file_changes_one_line_and_adds_identities_only(ssh):
    config = config_of(ssh, GITHUB_OLD)
    before, after = KeyGen.set_identity_file(config, "GitHub.com", ssh / NAME)
    assert before == "    IdentityFile ~/.ssh/old"
    assert after == f'    IdentityFile "{ssh / NAME}"\n    IdentitiesOnly yes'
    expected = GITHUB_OLD.replace("    IdentityFile ~/.ssh/old\n",
                                  f'    IdentityFile "{ssh / NAME}"\n    IdentitiesOnly yes\n')
    assert config.read_text() == expected
    assert oct(config.stat().st_mode & 0o777) == "0o600"
    assert not list(ssh.glob("*.tmp"))


def test_set_identity_file_keeps_an_existing_identities_only(ssh):
    text = "Host github.com\n\tIdentityFile a\n\tIdentitiesOnly no\n"
    config = config_of(ssh, text)
    before, after = KeyGen.set_identity_file(config, "github.com", ssh / NAME)
    assert after == f'\tIdentityFile "{ssh / NAME}"' and before == "\tIdentityFile a"
    assert config.read_text() == f'Host github.com\n\tIdentityFile "{ssh / NAME}"\n\tIdentitiesOnly no\n'


def test_set_identity_file_replaces_every_identity_line_by_one_in_the_first_place(ssh):
    config = config_of(ssh, "Host a\n  IdentityFile x\n  User u\n  identityfile = y\n")
    before, _ = KeyGen.set_identity_file(config, "a", ssh / NAME)
    assert before == "  IdentityFile x\n  identityfile = y"
    assert config.read_text() == f'Host a\n  IdentityFile "{ssh / NAME}"\n  IdentitiesOnly yes\n  User u\n'


def test_set_identity_file_without_an_identity_line_adds_one_at_the_end_of_the_block(ssh):
    config = config_of(ssh, "Host a\n    User u\n\nHost b\n    User v\n")
    before, after = KeyGen.set_identity_file(config, "a", ssh / NAME)
    assert before == "" and after.startswith("    IdentityFile ")
    assert config.read_text() == (f'Host a\n    User u\n    IdentityFile "{ssh / NAME}"\n    IdentitiesOnly yes\n'
                                  "\nHost b\n    User v\n")


def test_set_identity_file_keeps_crlf_and_a_missing_final_newline(ssh):
    config = config_of(ssh, "Host a\r\n  IdentityFile x\r\nHost b\r\n  IdentityFile z")
    KeyGen.set_identity_file(config, "a", ssh / NAME)
    assert config.read_bytes() == (f'Host a\r\n  IdentityFile "{ssh / NAME}"\r\n  IdentitiesOnly yes\r\n'
                                   "Host b\r\n  IdentityFile z").encode()
    KeyGen.set_identity_file(config, "b", ssh / NAME)
    assert config.read_bytes().endswith(f'  IdentityFile "{ssh / NAME}"\r\n  IdentitiesOnly yes'.encode())


def test_set_identity_file_refusals_write_nothing(ssh, tmp_path):
    config = config_of(ssh, "Host a\n  IdentityFile x\n")
    with pytest.raises(KeyGenError, match="no Host b"):
        KeyGen.set_identity_file(config, "b", ssh / NAME)
    with pytest.raises(KeyGenError, match="double quote"):
        KeyGen.set_identity_file(config, "a", 'x"y')
    link = ssh / "linked"
    link.symlink_to(config)
    with pytest.raises(KeyGenError, match="symbolic link"):
        KeyGen.set_identity_file(link, "a", ssh / NAME)
    assert config.read_text() == "Host a\n  IdentityFile x\n"


def test_set_identity_file_refuses_a_config_in_a_work_tree(tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    config = repo / "config"
    config.write_text("Host a\n  IdentityFile x\n")
    with pytest.raises(KeyGenError, match="git work tree"):
        KeyGen.set_identity_file(config, "a", "/k")
    assert config.read_text() == "Host a\n  IdentityFile x\n"


# --- use_key -------------------------------------------------------------------------------------------

def test_use_key_edits_backs_up_and_tests(ssh, monkeypatch):
    config = config_of(ssh, GITHUB_OLD)
    fake = FakeSsh(monkeypatch, 1, "Hi flipoyo! You've successfully authenticated, but GitHub does not provide shell access.")
    report = KeyGen.use_key(NAME)
    assert isinstance(report, UseReport) and report.changed
    assert (report.host, report.config_path, report.test, report.account) == ("github.com", config, "authenticated", "flipoyo")
    assert report.before == "    IdentityFile ~/.ssh/old" and report.backup == ssh / "config.bak"
    assert report.backup.read_text() == GITHUB_OLD and oct(report.backup.stat().st_mode & 0o777) == "0o600"
    assert fake.calls == [["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "github.com"]]
    assert KeyGen.host_identity_files(config, "github.com") == [os.path.normpath(str(ssh / NAME))]


def test_use_key_twice_says_nothing_to_change(ssh, monkeypatch):
    config_of(ssh, GITHUB_OLD)
    FakeSsh(monkeypatch, 1, "Hi me! You've successfully authenticated")
    KeyGen.use_key(NAME)
    text = (ssh / "config").read_text()
    again = KeyGen.use_key(NAME)
    assert not again.changed and again.backup is None and (ssh / "config").read_text() == text


def test_use_key_without_a_block_appends_genkeys_block(ssh, monkeypatch):
    config = config_of(ssh, "Host other\n    User me\n")
    FakeSsh(monkeypatch, 255, "ssh: Could not resolve hostname github.com: Name or service not known")
    report = KeyGen.use_key(NAME)
    assert report.changed and report.backup is None and report.test == "offline"
    assert config.read_text() == "Host other\n    User me\n\n" + KeyGen.ssh_config("github", ssh / NAME)


def test_use_key_test_outcomes(ssh, monkeypatch):
    config_of(ssh, GITHUB_OLD)
    FakeSsh(monkeypatch, 255, "git@github.com: Permission denied (publickey).")
    assert KeyGen.use_key(NAME).test == "unknown-key"
    FakeSsh(monkeypatch, 1, "Welcome to GitLab, @someone!")
    assert KeyGen.use_key(NAME).account == "someone"
    fake = FakeSsh(monkeypatch)
    assert KeyGen.use_key(NAME, test=False).test == "skipped" and fake.calls == []


def test_use_key_for_a_server_key_gives_the_ssh_command(ssh, monkeypatch):
    KeyGen.write_key(KeyGen.ssh_key(server="htb1", hostname="laptop"), PASSPHRASE, ssh)
    config_of(ssh, "Host htb1\n    HostName 192.0.2.10\n    IdentityFile ~/.ssh/old\n")
    fake = FakeSsh(monkeypatch)
    report = KeyGen.use_key("id_ed25519_htb1_laptop")
    assert report.host == "htb1" and report.test == "server" and fake.calls == []
    assert "HostName 192.0.2.10" in (ssh / "config").read_text()  # never changed


def test_use_key_cannot_tell_and_missing_key(ssh):
    KeyGen.write_key(KeyGen.ssh_key(hostname="laptop"), PASSPHRASE, ssh)
    with pytest.raises(KeyGenError, match="cannot tell which Host id_ed25519_laptop belongs to: give --host ALIAS"):
        KeyGen.use_key("id_ed25519_laptop")
    with pytest.raises(KeyGenError, match="does not exist"):
        KeyGen.use_key("id_ed25519_github_nothere")


def test_use_key_refuses_a_symlink_and_a_work_tree_and_writes_nothing(ssh, tmp_path, monkeypatch):
    FakeSsh(monkeypatch)
    real = tmp_path / "real_config"
    real.write_text(GITHUB_OLD)
    (ssh / "config").symlink_to(real)
    with pytest.raises(KeyGenError, match="symbolic link") as stop:
        KeyGen.use_key(NAME)
    assert "IdentityFile" in str(stop.value) and real.read_text() == GITHUB_OLD and not (ssh / "config.bak").exists()
    (ssh / "config").unlink()
    (ssh / ".git").mkdir()
    (ssh / "config").write_text(GITHUB_OLD)
    with pytest.raises(KeyGenError, match="git work tree"):
        KeyGen.use_key(NAME)
    assert (ssh / "config").read_text() == GITHUB_OLD and not (ssh / "config.bak").exists()


# --- genkey use ------------------------------------------------------------------------------------------

def test_cli_use_prints_before_after_backup_and_the_account(capsys, ssh, monkeypatch):
    config_of(ssh, GITHUB_OLD)
    FakeSsh(monkeypatch, 1, "Hi flipoyo! You've successfully authenticated")
    code, out, err = cli_use(capsys, [NAME])
    assert code == 0 and err == ""
    assert out.splitlines() == ["Host github.com: IdentityFile changed",
                                "  before: IdentityFile ~/.ssh/old",
                                f'  after : IdentityFile "{ssh / NAME}"',
                                f"backup: {ssh / 'config.bak'}",
                                "authenticated as flipoyo"]


def cli_use(capsys, args):
    code = cli.main(["use", *args])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_cli_use_nothing_to_change(capsys, ssh, monkeypatch):
    config_of(ssh, GITHUB_OLD)
    FakeSsh(monkeypatch)
    cli_use(capsys, [NAME, "--no-test"])
    code, out, _ = cli_use(capsys, [NAME, "--no-test"])
    assert code == 0 and out == f"Host github.com already uses {NAME}: nothing to change\n"


def test_cli_use_unknown_key_prints_the_line_to_paste_and_exits_1(capsys, ssh, monkeypatch):
    config_of(ssh, GITHUB_OLD)
    FakeSsh(monkeypatch, 255, "Permission denied (publickey).")
    code, out, err = cli_use(capsys, [NAME])
    pub = (ssh / f"{NAME}.pub").read_text().strip()
    assert code == 1 and "the forge does not know this key: paste this line at https://github.com/settings/keys" in err
    assert pub in err and pub not in out


def test_cli_use_offline_exits_0_and_a_server_gives_the_command(capsys, ssh, monkeypatch):
    config_of(ssh, GITHUB_OLD)
    FakeSsh(monkeypatch, 255, "Connection timed out")
    code, out, _ = cli_use(capsys, [NAME])
    assert code == 0 and out.rstrip().endswith("could not reach github.com: the config change stands; "
                                               "test later with: ssh -T github.com")
    KeyGen.write_key(KeyGen.ssh_key(server="htb1", hostname="laptop"), PASSPHRASE, ssh)
    code, out, _ = cli_use(capsys, ["id_ed25519_htb1_laptop", "--host", "htb1"])
    assert code == 0 and out.rstrip().endswith("try: ssh htb1")


def test_cli_use_host_overrides_and_cannot_tell_is_said_before_any_secret(capsys, ssh, monkeypatch):
    KeyGen.write_key(KeyGen.ssh_key(hostname="laptop"), PASSPHRASE, ssh)
    code, _, err = cli_use(capsys, ["id_ed25519_laptop"])
    assert code == 1 and err.strip() == "genkey: cannot tell which Host id_ed25519_laptop belongs to: give --host ALIAS"
    FakeSsh(monkeypatch)
    code, out, _ = cli_use(capsys, ["id_ed25519_laptop", "--host", "myhost", "--no-test"])
    assert code == 0 and "block added" in out and "Host myhost" in (ssh / "config").read_text()


def test_cli_use_exports_first_when_the_key_is_not_in_ssh(capsys, isolated, tmp_path, monkeypatch):
    kg = KeyGen("me@x.org", PASSWORD)
    kg.universal_add(KeyGen.ssh_key("github", "laptop"))
    FakeSsh(monkeypatch, 1, "Hi me! You've successfully authenticated")
    code, out, err = run(capsys, ["use", NAME, "--email", "me@x.org"], PASSWORD, PASSPHRASE)
    assert code == 0, err
    assert (isolated / ".ssh" / NAME).exists() and f"exported {isolated / '.ssh' / NAME}" in out
    assert "Host github.com" in (isolated / ".ssh" / "config").read_text()
    assert PASSWORD not in out + err and PASSPHRASE not in out + err
    code, _, err = cli_use(capsys, ["id_ed25519_github_ghost"])
    assert code == 1 and "give --email" in err


# --- export's early check ---------------------------------------------------------------------------------

def test_export_of_a_key_already_there_asks_no_secret_and_writes_nothing(capsys, ssh):
    config = config_of(ssh, GITHUB_OLD)
    before = {p.name: p.read_bytes() for p in ssh.iterdir()}
    code, out, err = run(capsys, ["export", "--email", "me@x.org", "--name", NAME])  # no secret on the pipe at all
    assert code == 1 and out == ""
    assert err.strip() == f"genkey: {NAME} is already in ~/.ssh: nothing to export. To make github.com use it: genkey use {NAME}"
    assert {p.name: p.read_bytes() for p in ssh.iterdir()} == before and config.exists()


def test_export_early_check_has_no_hint_when_the_block_names_the_key(capsys, ssh):
    config_of(ssh, f'Host github.com\n    IdentityFile "{ssh / NAME}"\n')
    _, _, err = run(capsys, ["export", "--email", "me@x.org", "--name", NAME])
    assert err.strip() == f"genkey: {NAME} is already in ~/.ssh: nothing to export."


# --- the switch offer ---------------------------------------------------------------------------------------

def make_store_key(name_host="laptop"):
    kg = KeyGen("me@x.org", PASSWORD)
    kg.universal_add(KeyGen.ssh_key("github", name_host))
    return kg


def test_export_under_password_fd_prints_the_use_command_and_leaves_the_block(capsys, isolated):
    make_store_key()
    ssh = isolated / ".ssh"
    ssh.mkdir(mode=0o700)
    text = "Host github.com\n    IdentityFile ~/.ssh/old\n"
    config_of(ssh, text)
    code, out, err = run(capsys, ["export", "--email", "me@x.org", "--name", NAME], PASSWORD, PASSPHRASE)
    assert code == 0, err
    assert f"Host github.com uses old; to switch it: genkey use {NAME}" in out
    assert (ssh / "config").read_text() == text


def test_create_offer_yes_runs_use_and_no_leaves_the_block(capsys, isolated, monkeypatch):
    ssh = isolated / ".ssh"
    ssh.mkdir(mode=0o700)
    text = "Host github.com\n    IdentityFile ~/.ssh/old\n"
    config_of(ssh, text)
    fake = FakeSsh(monkeypatch, 255, "Permission denied (publickey).")
    answers = iter([PASSPHRASE, PASSPHRASE])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    asked = []
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or "n")
    args = ["create", "--email", "me@x.org", "--git-provider", "github", "--host", "laptop", "--no-agent"]
    assert cli.main(args) == 0
    assert asked == ["Host github.com uses old. Switch it to this key? [y/N] "] and (ssh / "config").read_text() == text
    for p in ssh.glob("id_ed25519_github_laptop*"):
        p.unlink()
    answers = iter([PASSPHRASE, PASSPHRASE])
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    assert cli.main(args) == 0
    out = capsys.readouterr().out
    assert "Host github.com: IdentityFile changed" in out and fake.calls
    assert f'IdentityFile "{ssh / NAME}"' in (ssh / "config").read_text()


def test_no_offer_without_a_block_or_when_the_block_names_the_key(capsys, isolated, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt="": pytest.fail("asked"))
    code, out, err = run(capsys, ["create", "--email", "me@x.org", "--git-provider", "github", "--host", "laptop",
                                  "--no-agent"], PASSPHRASE)
    assert code == 0, err
    assert "uses" not in out
