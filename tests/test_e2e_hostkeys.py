"""G1-e2e of the HostKeys plan: from a key made here to its Host block on another machine, with the real modules.

Our own fictitious wallet (``tests/fakes/bw``, through the fixtures of ``test_e2e_fake_bw.py``), temporary homes and a
real local ``ssh -G`` (no network, no agent, no real vault, no real timer, no other server). Machine A makes a provider
key and a server key with ``create --universal`` (each is recorded in the sealed index), puts the archive in the
wallet; machine B, a second temporary ``HOME`` with an empty store, runs ``bck-up load --from-wallet --deploy --host``
and gets only that host's key and its block, in genkey's marked part of ``~/.ssh/config``. No address, e-mail or login
below is real (``192.0.2.x``, ``me@x.org``).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import warnings
from pathlib import Path

import pytest

from sshKeyGen import KeyGen, cli, sshconfig

from . import test_e2e_fake_bw as base
from .test_e2e_fake_bw import EMAIL, PASSWORD, T1, assert_s15, clock, new_host, sealed, store_dir

wallet = base.wallet  # the fake-bw fixtures, by name
home_with_snap = base.home_with_snap

PASSPHRASE = "my own key passphrase"
ADDRESS = "192.0.2.10"
SERVER_KEY = "id_ed25519_htb1_desk"
PROVIDER_KEY = "id_ed25519_github_laptop"


def genkey(capsys, argv, *secrets):
    """cli.main in this process; every secret on one --password-fd, one per line (create reads two)."""
    read, write = os.pipe()
    os.write(write, "".join(s + "\n" for s in secrets).encode())
    os.close(write)
    try:
        code = cli.main([*argv, "--password-fd", str(read)])
    finally:
        os.close(read)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def tree(root: Path) -> dict[str, bytes]:
    """Every file under ``root`` by relative name, with its bytes: what a second run must leave as it is."""
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


@pytest.fixture
def machine_a(wallet, capsys, monkeypatch, home_with_snap):
    """Host A: a provider key for ``laptop`` and a server key for ``desk``, both recorded; the archive is in the wallet."""
    clock(monkeypatch, T1)
    made = [
        ["create", "--email", EMAIL, "--universal", "--git-provider", "github", "--host", "laptop", "--no-agent"],
        ["create", "--email", EMAIL, "--universal", "--server", "htb1", "--user", "me", "--address", ADDRESS,
         "--port", "2222", "--host", "desk", "--no-agent"],
    ]
    outputs = []
    for argv in made:
        code, out, err = genkey(capsys, argv, PASSWORD, PASSPHRASE)
        assert code == 0, err
        outputs.append(out + err)
    assert len(list(store_dir().glob("*.id.ukey"))) == 1  # the index, sealed, one file beside the keys file
    code, out, err = genkey(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)
    assert code == 0, err
    assert len(wallet.titles()) == 1
    outputs.append(out + err)
    assert_s15(*outputs, mail_alone_ok=True)
    return {"index": {p.name: p.read_bytes() for p in store_dir().glob("*.id.ukey")}, "home": Path(os.environ["HOME"])}


def other_machine(tmp_path, monkeypatch, name="b"):
    home = new_host(tmp_path, monkeypatch, name)
    return home, home / ".ssh"


def test_a_load_with_deploy_writes_only_that_hosts_key_and_block_and_ssh_names_it(machine_a, wallet, capsys, tmp_path,
                                                                                     monkeypatch):
    _home, ssh = other_machine(tmp_path, monkeypatch)
    assert sealed() == {}
    code, out, err = genkey(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--deploy", "--host", "desk"],
                            PASSWORD)
    assert code == 0, err
    assert "using the archive made at 20261222T090000Z" in out
    assert "deploy for host desk: 1 key(s)" in out.splitlines() and f"written {SERVER_KEY}" in out.splitlines()
    assert "warning: deploy writes keys to this machine's disk" in err
    assert "test: ssh htb1" in out.splitlines()
    # the index came through the wallet byte for byte, and only desk's key reached the disk
    assert {p.name: p.read_bytes() for p in store_dir().glob("*.id.ukey")} == machine_a["index"]
    assert sorted(p.name for p in ssh.iterdir() if p.name.startswith("id_")) == [SERVER_KEY, SERVER_KEY + ".pub"]
    assert oct((ssh / SERVER_KEY).stat().st_mode & 0o777) == "0o600"
    # the marked part holds that host's block and nothing else
    config = ssh / "config"
    assert sorted(sshconfig.read_part(config)) == ["htb1"]
    text = config.read_text()
    assert text.startswith(sshconfig.MARK_BEGIN) and text.rstrip().endswith(sshconfig.MARK_END)
    assert f'IdentityFile "{ssh / SERVER_KEY}"' in text and "User me" in text and "Port 2222" in text
    assert "github" not in text
    assert_s15(out, err)
    assert ADDRESS not in out + err  # no printed line repeats an address (S16)


@pytest.mark.skipif(shutil.which("ssh") is None, reason="ssh is not installed")
def test_ssh_dash_g_names_the_deployed_key(machine_a, capsys, tmp_path, monkeypatch):
    _home, ssh = other_machine(tmp_path, monkeypatch)
    assert genkey(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--deploy", "--host", "desk"], PASSWORD)[0] == 0
    shown = subprocess.run(["ssh", "-F", str(ssh / "config"), "-G", "htb1"], capture_output=True, text=True, check=False,
                           env={"PATH": os.environ["PATH"]})
    assert shown.returncode == 0, shown.stderr
    fields = dict(line.split(" ", 1) for line in shown.stdout.splitlines() if " " in line)
    assert fields["identityfile"] == str(ssh / SERVER_KEY) and fields["identitiesonly"] == "yes"
    assert fields["user"] == "me" and fields["port"] == "2222" and fields["hostname"] == ADDRESS


def test_a_second_deploy_changes_nothing(machine_a, capsys, tmp_path, monkeypatch):
    home, _ssh = other_machine(tmp_path, monkeypatch)
    assert genkey(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--deploy", "--host", "desk"], PASSWORD)[0] == 0
    first = tree(home) | tree(store_dir())
    code, out, err = genkey(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--deploy", "--host", "desk"], PASSWORD)
    assert code == 0, err
    assert f"already there {SERVER_KEY}" in out.splitlines() and out.count("(same)") >= 2
    assert tree(home) | tree(store_dir()) == first  # keys, config, config.bak (none), index: every byte as it was
    code, out, _ = genkey(capsys, ["deploy", "--email", EMAIL, "--host", "desk"], PASSWORD)
    assert code == 0 and f"already there {SERVER_KEY}" in out.splitlines()
    assert tree(home) | tree(store_dir()) == first


def test_the_other_host_gets_the_other_key_and_both_blocks_live_in_the_one_part(machine_a, capsys, tmp_path, monkeypatch):
    _home, ssh = other_machine(tmp_path, monkeypatch)
    assert genkey(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--deploy", "--host", "desk"], PASSWORD)[0] == 0
    code, out, _ = genkey(capsys, ["deploy", "--email", EMAIL, "--host", "laptop"], PASSWORD)
    assert code == 0 and f"written {PROVIDER_KEY}" in out.splitlines() and "test: ssh github.com" in out.splitlines()
    assert sorted(sshconfig.read_part(ssh / "config")) == ["github.com", "htb1"]
    assert (ssh / "config.bak").exists()  # the file existed: its old self is kept
    assert sorted(p.name for p in ssh.iterdir() if p.name.startswith("id_") and not p.name.endswith(".pub")) == [PROVIDER_KEY, SERVER_KEY]


def test_a_host_of_the_same_alias_outside_the_marks_is_left_byte_for_byte(machine_a, capsys, tmp_path, monkeypatch):
    _home, ssh = other_machine(tmp_path, monkeypatch)
    ssh.mkdir(mode=0o700)
    mine = "Host htb1\n    HostName old.example.org\n    User someone\n\nHost *\n    ServerAliveInterval 30\n"
    (ssh / "config").write_text(mine)
    code, out, err = genkey(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--deploy", "--host", "desk"], PASSWORD)
    assert code == 0, err
    assert f"kept {SERVER_KEY}: Host htb1 exists outside genkey's part" in out.splitlines()
    assert (ssh / "config").read_text() == mine
    assert not (ssh / "config.bak").exists() or (ssh / "config.bak").read_text() == mine


def test_a_keys_file_with_no_index_deploys_with_no_record(wallet, capsys, tmp_path, monkeypatch, home_with_snap):
    """A key made before the index (the keys file only): deploy writes the file and says to run adopt."""
    clock(monkeypatch, T1)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        owner = KeyGen(EMAIL, PASSWORD)
    owner.universal_add(KeyGen.ssh_key("", "desk", "", "htb1"))
    assert list(store_dir().glob("*.id.ukey")) == []
    assert genkey(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)[0] == 0
    _home, ssh = other_machine(tmp_path, monkeypatch)
    code, out, err = genkey(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--deploy"], PASSWORD)
    assert code == 0, err
    assert "deploy for host" in out
    code, out, _ = genkey(capsys, ["deploy", "--email", EMAIL, "--name", SERVER_KEY], PASSWORD)
    assert code == 0 and f"no record {SERVER_KEY}: run genkey adopt on a machine that has it" in out.splitlines()
    assert (ssh / SERVER_KEY).exists() and not (ssh / "config").exists()


def test_adopt_then_deploy_on_another_machine(wallet, capsys, tmp_path, monkeypatch, home_with_snap):
    """adopt records the block of an old key from ~/.ssh/config; bck-up create then load --deploy rebuilds it elsewhere."""
    clock(monkeypatch, T1)
    home = Path(os.environ["HOME"])
    ssh = home / ".ssh"
    key = KeyGen.ssh_key("", "desk", "", "htb1")
    KeyGen.write_key(key, PASSPHRASE, ssh)
    assert genkey(capsys, ["make-universal", "--email", EMAIL, "--name", key.repo], PASSWORD, PASSPHRASE)[0] == 0
    block = f'Host htb1\n    HostName {ADDRESS}\n    User me\n    IdentityFile "{ssh / key.repo}"\n    IdentitiesOnly yes\n'
    (ssh / "config").write_text(block)
    before = (ssh / "config").read_bytes(), (ssh / key.repo).read_bytes()
    code, out, _ = genkey(capsys, ["adopt", "--email", EMAIL], PASSWORD)
    assert code == 0 and f"recorded {key.repo} (Host htb1)" in out.splitlines() and out.splitlines()[-1] == "adopt: 1 recorded"
    assert ((ssh / "config").read_bytes(), (ssh / key.repo).read_bytes()) == before  # adopt changes no block and no key
    assert ADDRESS not in out
    assert genkey(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)[0] == 0
    _home, ssh2 = other_machine(tmp_path, monkeypatch, "c")
    this = cli._deploy_module().short_host()
    code, out, err = genkey(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--deploy"], PASSWORD)
    assert code == 0, err
    assert f"deploy for host {this}: 1 key(s)" in out.splitlines() and f"written {key.repo}" in out.splitlines()
    assert 'IdentityFile "' + str(ssh2 / key.repo) + '"' in (ssh2 / "config").read_text()


def test_one_adopt_saves_the_index_once_so_its_bak_is_the_previous_file(wallet, capsys, home_with_snap):
    """The reproduced defect: two saves in one command made ``.bak`` the file just written."""
    ssh = Path(os.environ["HOME"]) / ".ssh"
    key = KeyGen.ssh_key("", "desk", "", "htb1")
    KeyGen.write_key(key, PASSPHRASE, ssh)
    assert genkey(capsys, ["make-universal", "--email", EMAIL, "--name", key.repo], PASSWORD, PASSPHRASE)[0] == 0

    def write_config(alias: str) -> None:
        (ssh / "config").write_text(f'Host {alias}\n    HostName {ADDRESS}\n    IdentityFile "{ssh / key.repo}"\n'
                                    "    IdentitiesOnly yes\n")

    write_config("htb1")
    assert genkey(capsys, ["adopt", "--email", EMAIL], PASSWORD)[0] == 0
    (index,) = store_dir().glob("*.id.ukey")
    first = index.read_bytes()
    assert not index.with_name(index.name + ".bak").exists()  # the first save had nothing to keep
    write_config("htb1-other")
    code, out, _ = genkey(capsys, ["adopt", "--email", EMAIL], PASSWORD)
    assert code == 0 and f"recorded {key.repo} (Host htb1-other)" in out.splitlines()
    second = index.read_bytes()
    assert second != first
    assert index.with_name(index.name + ".bak").read_bytes() == first  # the PREVIOUS file, not the one just written


@pytest.mark.skipif(shutil.which("ssh") is None, reason="ssh is not installed")
def test_g2_three_labels_one_server_are_recorded_and_deployed_like_any_key(wallet, capsys, tmp_path, monkeypatch,
                                                                           home_with_snap):
    """G2: three labels for one server give three keys and three aliases, each ``ssh -G`` names its own key only; the
    keys are recorded, travel in the wallet and are deployed on another host; without ``--level`` all is 2.2.0's."""
    clock(monkeypatch, T1)
    labels = ("a1", "b2", "c3")
    for label in labels:
        code, out, err = genkey(capsys, ["create", "--email", EMAIL, "--universal", "--server", "htb1", "--user", "me",
                                         "--address", ADDRESS, "--host", "laptop", "--level", label.upper(), "--no-agent"],
                                PASSWORD, PASSPHRASE)
        assert code == 0, err
        assert (f"This key is for label {label} of htb1: give it to the account meant for that label." in err
                and f"Then test:  ssh htb1-{label}\n" in err)
        assert ADDRESS not in out + err
    # a key made with no label, on the same server and host: 2.2.0's name, block and message
    code, out, err = genkey(capsys, ["create", "--email", EMAIL, "--universal", "--server", "htb1", "--user", "me",
                                     "--address", ADDRESS, "--host", "plain", "--no-agent"], PASSWORD, PASSPHRASE)
    assert code == 0, err
    assert "This key is for label" not in err and "Then test:  ssh me@htb1\n" in err
    names = {label: f"id_ed25519_htb1_laptop_{label}" for label in labels}
    ssh_a = Path(os.environ["HOME"]) / ".ssh"
    assert sorted(sshconfig.read_part(ssh_a / "config")) == ["htb1", *(f"htb1-{label}" for label in labels)]
    assert (ssh_a / "id_ed25519_htb1_plain").exists()
    assert genkey(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)[0] == 0

    # another host, a second temporary HOME with an empty store
    _home, ssh = other_machine(tmp_path, monkeypatch)
    assert sealed() == {}
    code, out, err = genkey(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--deploy", "--host", "laptop"],
                            PASSWORD)
    assert code == 0, err
    lines = out.splitlines()
    assert "deploy for host laptop: 3 key(s)" in lines
    for label in labels:
        assert f"written {names[label]}" in lines and f"test: ssh htb1-{label}" in lines
    assert sorted(p.name for p in ssh.iterdir() if p.name.startswith("id_") and not p.name.endswith(".pub")) == sorted(names.values())
    assert sorted(sshconfig.read_part(ssh / "config")) == [f"htb1-{label}" for label in labels]
    records = cli._index_module().UkeyIndex.open(KeyGen(EMAIL, PASSWORD)).hosts()
    assert {records[names[label]].level for label in labels} == set(labels)
    assert {records[names[label]].alias for label in labels} == {f"htb1-{label}" for label in labels}
    for label in labels:
        shown = subprocess.run(["ssh", "-F", str(ssh / "config"), "-G", f"htb1-{label}"], capture_output=True, text=True,
                               check=False, env={"PATH": os.environ["PATH"]})
        assert shown.returncode == 0, shown.stderr
        fields = [line.split(" ", 1) for line in shown.stdout.splitlines() if " " in line]
        assert [v for k, v in fields if k == "identityfile"] == [str(ssh / names[label])]  # its own key only
        assert dict(fields)["identitiesonly"] == "yes" and dict(fields)["user"] == "me"
    assert_s15(out, err)
    assert ADDRESS not in out + err
