"""``genkey create --server S --level NAME``, the command line only.

Ticket HostKeys, lane L5, wave W2 (AdditionalSpecs 2.5, H5 and H6). The label's own logic (``check_label``,
``key_name(level=)``, ``level_host`` and the ``level=`` keyword of ``ssh_config``, ``config_host`` and
``registration_message``) is lane L1's, in ``keygen.py``. The tests marked "needs L1" run the real ``KeyGen`` and
pass only once L1 is merged; the others stub ``KeyGen`` and prove the order and the pass-through. Temporary HOME,
no network, no real agent. No address or e-mail below is real (``192.0.2.x``, ``me@x.org``).
"""

from __future__ import annotations

import os
import warnings
from pathlib import Path

import pytest

from sshKeyGen import KeyGen, cli, sshconfig
from sshKeyGen import index as index_module

EMAIL = "me@x.org"
PASSWORD = "correct horse battery staple"
PASSPHRASE = "my own key passphrase"
ADDRESS = "192.0.2.10"


def genkey(capsys, argv, *secrets):
    """cli.main in this process; every secret on one --password-fd, one per line."""
    read, write = os.pipe()
    os.write(write, "".join(s + "\n" for s in secrets).encode())
    os.close(write)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            code = cli.main([*argv, "--password-fd", str(read)])
    finally:
        os.close(read)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def create(capsys, *extra, universal=False):
    argv = ["create", "--email", EMAIL, "--no-agent", *extra]
    if universal:
        argv.insert(1, "--universal")
    return genkey(capsys, argv, *([PASSWORD, PASSPHRASE] if universal else [PASSPHRASE]))


def ssh_dir(isolated: Path) -> Path:
    return isolated / ".ssh"


def written(isolated: Path) -> list[str]:
    ssh = ssh_dir(isolated)
    return sorted(p.name for p in ssh.rglob("*")) if ssh.exists() else []


def ukeys_dir() -> Path:
    return Path(os.environ["ATCGS_UKEYS"])


def nothing_written(isolated: Path) -> bool:
    return written(isolated) == [] and not (ukeys_dir().exists() and any(ukeys_dir().iterdir()))


# ---------------------------------------------------------------- the option, the pass-through (no L1 needed)

def test_help_describes_level_on_create(capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(["create", "--help"])
    assert stop.value.code == 0
    out = capsys.readouterr().out
    assert "--level NAME" in out and "opaque label" in out


def test_level_is_passed_through_to_every_keygen_call(capsys, isolated, monkeypatch):
    seen = {}
    real = {n: getattr(KeyGen, n) for n in ("ssh_key", "ssh_config", "config_host", "registration_message")}

    def spy(name):
        def call(*args, **kwargs):
            seen[name] = kwargs.get("level", "<none>")
            kwargs.pop("level", None)
            return real[name](*args, **kwargs)
        return staticmethod(call)

    for name in real:
        monkeypatch.setattr(KeyGen, name, spy(name))
    code, _out, err = create(capsys, "--server", "htb1", "--host", "laptop", "--level", "A1")
    assert code == 0, err
    assert seen == {"ssh_key": "A1", "ssh_config": "A1", "config_host": "A1", "registration_message": "A1"}


def test_without_level_no_keygen_call_gets_the_keyword(capsys, isolated, monkeypatch):
    seen = {}
    real = {n: getattr(KeyGen, n) for n in ("ssh_key", "ssh_config", "config_host", "registration_message")}

    def spy(name):
        def call(*args, **kwargs):
            seen[name] = dict(kwargs)
            return real[name](*args, **kwargs)
        return staticmethod(call)

    for name in real:
        monkeypatch.setattr(KeyGen, name, spy(name))
    code, _out, err = create(capsys, "--server", "htb1", "--host", "laptop")
    assert code == 0, err
    assert all("level" not in kwargs for kwargs in seen.values()), seen


@pytest.mark.parametrize("extra", [
    ["--git-provider", "github"],
    ["--git-provider", "github", "--deploy-key", "OWNER/adminSys"],
    [],
])
def test_level_without_server_is_refused_before_any_write(capsys, isolated, extra):
    code, out, err = create(capsys, *extra, "--host", "laptop", "--level", "a1", universal=True)
    assert code == 1 and "--level goes with --server only" in err
    assert nothing_written(isolated)
    assert "UNIVKEY" not in out and "KEY PATH" not in out


# ---------------------------------------------------------------- the real names (needs L1)

def test_the_label_gives_its_own_key_alias_block_and_message__needs_L1(capsys, isolated):
    code, out, err = create(capsys, "--server", "htb1", "--user", "me", "--address", ADDRESS, "--host", "laptop",
                            "--level", "A1")
    assert code == 0, err
    name = "id_ed25519_htb1_laptop_a1"  # the label is case-folded
    assert written(isolated) == ["config", name, name + ".pub"]
    config = ssh_dir(isolated) / "config"
    assert sorted(sshconfig.read_part(config)) == ["htb1-a1"]
    block = sshconfig.read_part(config)["htb1-a1"]
    assert "Host htb1-a1\n" in block and "HostName " + ADDRESS in block and "User me" in block
    assert f'IdentityFile "{ssh_dir(isolated) / name}"' in block and "IdentitiesOnly yes" in block
    pub = ssh_dir(isolated) / (name + ".pub")
    assert err == (f"\nYour public key:\n\n{pub.read_text().strip()}\n\n"
                   f"Add it to ~/.ssh/authorized_keys on htb1, e.g. with  ssh-copy-id -o PubkeyAuthentication=no -i {pub} htb1-a1\n"
                   "This key is for label a1 of htb1: give it to the account meant for that label.\n\n"
                   "Then test:  ssh htb1-a1\n\n")
    assert ADDRESS not in out + err


def test_three_labels_are_three_keys_and_three_aliases__needs_L1(capsys, isolated):
    for label in ("a1", "b2", "c3"):
        code, _, err = create(capsys, "--server", "htb1", "--host", "laptop", "--level", label)
        assert code == 0, err
    names = sorted(p.name for p in ssh_dir(isolated).glob("id_ed25519_*") if p.suffix != ".pub")
    assert names == [f"id_ed25519_htb1_laptop_{label}" for label in ("a1", "b2", "c3")]
    assert sorted(sshconfig.read_part(ssh_dir(isolated) / "config")) == ["htb1-a1", "htb1-b2", "htb1-c3"]


def test_no_host_and_a_profile_keep_the_frozen_order__needs_L1(capsys, isolated):
    assert create(capsys, "--server", "htb1", "--level", "a1")[0] == 0
    assert create(capsys, "--server", "htb1", "--host", "laptop", "--profile", "pro", "--level", "a1")[0] == 0
    assert "id_ed25519_htb1_a1" in written(isolated)
    assert "id_ed25519_htb1_laptop_a1_pro" in written(isolated)


@pytest.mark.parametrize("label, message", [
    ("A_1", "the level must be 1 to 16 lower case letters and digits"),
    ("a" * 17, "the level must be 1 to 16 lower case letters and digits"),
    ("a b", "the level must be 1 to 16 lower case letters and digits"),
])
def test_a_label_of_the_wrong_shape_is_refused_before_any_write__needs_L1(capsys, isolated, label, message):
    code, _out, err = create(capsys, "--server", "htb1", "--host", "laptop", "--level", label, universal=True)
    assert code == 1 and message in err
    assert nothing_written(isolated)


@pytest.mark.parametrize("extra", [["--host", "a1"], ["--profile", "a1"], ["--host", "A1"]])
def test_a_host_or_profile_equal_to_the_label_is_refused_before_any_write__needs_L1(capsys, isolated, extra):
    code, _out, err = create(capsys, "--server", "htb1", "--level", "a1", *extra, universal=True)
    assert code == 1 and "is the same word as the level: choose another" in err
    assert nothing_written(isolated)


def test_a_labelled_key_is_recorded_in_the_index_with_its_level__needs_L1(capsys, isolated):
    code, out, err = create(capsys, "--server", "htb1", "--address", ADDRESS, "--host", "laptop", "--level", "a1",
                            universal=True)
    assert code == 0, err
    kg = KeyGen(EMAIL, PASSWORD)
    records = index_module.UkeyIndex.open(kg).hosts()
    assert list(records) == ["id_ed25519_htb1_laptop_a1"]
    record = records["id_ed25519_htb1_laptop_a1"]
    assert (record.alias, record.level, record.kind, record.machine) == ("htb1-a1", "a1", "server", "laptop")
    assert ADDRESS not in out + err


def test_a_second_create_of_the_same_label_says_the_key_exists__needs_L1(capsys, isolated):
    assert create(capsys, "--server", "htb1", "--host", "laptop", "--level", "a1")[0] == 0
    code, _, err = create(capsys, "--server", "htb1", "--host", "laptop", "--level", "a1")
    assert code == 1 and "an ssh key already exists" in err


# ---------------------------------------------------------------- without --level, 2.2.0 byte for byte

def test_without_level_the_name_the_block_and_the_message_are_unchanged(capsys, isolated):
    code, _out, err = create(capsys, "--server", "htb1", "--user", "me", "--address", ADDRESS, "--host", "laptop")
    assert code == 0, err
    name = "id_ed25519_htb1_laptop"
    assert written(isolated) == ["config", name, name + ".pub"]
    part = sshconfig.read_part(ssh_dir(isolated) / "config")
    assert part == {"htb1": (f"Host htb1\n    HostName {ADDRESS}\n    User me\n"
                             f"    IdentityFile \"{ssh_dir(isolated) / name}\"\n    IdentitiesOnly yes\n")}
    pub = ssh_dir(isolated) / (name + ".pub")
    assert err == (f"\nYour public key:\n\n{pub.read_text().strip()}\n\n"
                   f"Add it to ~/.ssh/authorized_keys on htb1, e.g. with  ssh-copy-id -o PubkeyAuthentication=no -i {pub} me@htb1\n\n"
                   "Then test:  ssh me@htb1\n\n")
