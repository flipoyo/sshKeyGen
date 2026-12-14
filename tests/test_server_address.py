"""The server block with an address and a port (I4); without them it is 1.0.0's, byte for byte."""

import pytest

from sshKeyGen import KeyGen
from sshKeyGen.keygen import KeyGenError

ADDR = "192.0.2.10"


def test_default_block_is_unchanged():
    assert KeyGen.ssh_config("", "/k", server="htb1", user="me") == (
        'Host htb1\n    HostName htb1\n    User me\n    IdentityFile "/k"\n    IdentitiesOnly yes\n')
    assert KeyGen.ssh_config("", "/k", server="htb1") == (
        'Host htb1\n    HostName htb1\n    IdentityFile "/k"\n    IdentitiesOnly yes\n')


def test_address_port_and_user():
    block = KeyGen.ssh_config("", "/k", server="htb1", user="admin", address=ADDR, port=2222)
    assert block == (f'Host htb1\n    HostName {ADDR}\n    Port 2222\n    User admin\n'
                     '    IdentityFile "/k"\n    IdentitiesOnly yes\n')


def test_port_and_user_only_when_given():
    block = KeyGen.ssh_config("", "/k", server="htb1", address=ADDR)
    assert "Port" not in block and "User" not in block and f"HostName {ADDR}" in block


@pytest.mark.parametrize("bad", ["a b", "a\tb", "a\nb", 'a"b', "a'b", "-oProxyCommand=x", ""])
def test_bad_address_refused_before_any_write(bad, tmp_path):
    config = tmp_path / "ssh" / "config"
    if bad:
        with pytest.raises(KeyGenError):
            KeyGen.add_ssh_config("", "/k", config, server="htb1", address=bad)
        assert not config.parent.exists()


@pytest.mark.parametrize("bad", [0, -1, 65536, True, "22"])
def test_bad_port_refused_before_any_write(bad, tmp_path):
    config = tmp_path / "ssh" / "config"
    with pytest.raises(KeyGenError):
        KeyGen.add_ssh_config("", "/k", config, server="htb1", address=ADDR, port=bad)
    assert not config.parent.exists()


def test_port_limits_accepted():
    assert "Port 1\n" in KeyGen.ssh_config("", "/k", server="s", address=ADDR, port=1)
    assert "Port 65535\n" in KeyGen.ssh_config("", "/k", server="s", address=ADDR, port=65535)


def test_address_needs_a_server():
    with pytest.raises(KeyGenError):
        KeyGen.ssh_config("github", "/k", address=ADDR)


def test_add_writes_the_block(tmp_path):
    config = tmp_path / "ssh" / "config"
    path, written = KeyGen.add_ssh_config("", "/k", config, server="htb1", user="admin", address=ADDR, port=22)
    assert written and path == config
    assert config.read_text() == KeyGen.ssh_config("", "/k", server="htb1", user="admin", address=ADDR, port=22)
    assert oct(config.stat().st_mode & 0o777) == "0o600"


def test_existing_host_block_is_never_changed(tmp_path):
    config = tmp_path / "ssh" / "config"
    config.parent.mkdir()
    config.write_text("Host htb1\n    HostName old.example\n")
    _, written = KeyGen.add_ssh_config("", "/k", config, server="htb1", address=ADDR, port=22)
    assert not written
    assert config.read_text() == "Host htb1\n    HostName old.example\n"


def test_config_inside_a_work_tree_writes_nothing_and_prints_the_block(tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    config = repo / ".ssh" / "config"
    with pytest.raises(KeyGenError) as caught:
        KeyGen.add_ssh_config("", "/k", config, server="htb1", user="admin", address=ADDR, port=2222)
    assert KeyGen.ssh_config("", "/k", server="htb1", user="admin", address=ADDR, port=2222) in str(caught.value)
    assert not config.parent.exists()


def test_config_inside_a_work_tree_without_address_is_as_before(tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    _, written = KeyGen.add_ssh_config("", "/k", repo / ".ssh" / "config", server="htb1")
    assert written
