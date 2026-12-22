"""H5: the opaque label of --level. genkey checks its shape and knows no vocabulary."""

import pytest

from sshKeyGen import KeyGen, KeyGenError
from sshKeyGen.keygen import check_label, key_name, level_host

PUB = "ssh-ed25519 AAAAC3Nza me@x.org"


def test_check_label_folds_and_checks_shape():
    assert check_label("A1") == "a1"
    assert check_label("x" * 16) == "x" * 16
    for bad in ("", "x" * 17, "a-b", "a_b", "é", "a b"):
        with pytest.raises(KeyGenError, match="the level must be 1 to 16 lower case letters and digits"):
            check_label(bad)


def test_names_with_a_label():
    assert key_name(server="htb1", hostname="laptop", level="A1") == "id_ed25519_htb1_laptop_a1"
    assert key_name(server="htb1", level="a1") == "id_ed25519_htb1_a1"
    assert key_name(server="htb1", hostname="laptop", profile="pro", level="a1") == "id_ed25519_htb1_laptop_a1_pro"
    assert key_name(server="htb1", profile="pro", level="a1") == "id_ed25519_htb1_a1_pro"
    assert level_host("htb1", "A1") == "htb1-a1"


def test_without_a_label_nothing_changes():
    assert key_name(server="htb1", hostname="laptop", profile="pro") == "id_ed25519_htb1_laptop_pro"
    assert KeyGen.config_host("", "htb1") == "htb1"
    assert KeyGen.ssh_config("", "/k", server="htb1", user="me") == (
        'Host htb1\n    HostName htb1\n    User me\n    IdentityFile "/k"\n    IdentitiesOnly yes\n')
    assert KeyGen.registration_message("", PUB, "K.pub", server="htb1", user="me").endswith("Then test:  ssh me@htb1\n")


def test_block_with_a_label():
    block = KeyGen.ssh_config("", "/k", server="htb1", user="me", address="192.0.2.7", port=2222, level="A1")
    assert block == ('Host htb1-a1\n    HostName 192.0.2.7\n    Port 2222\n    User me\n'
                     '    IdentityFile "/k"\n    IdentitiesOnly yes\n')
    assert "HostName htb1\n" in KeyGen.ssh_config("", "/k", server="htb1", level="a1")
    assert KeyGen.config_host("", "htb1", level="A1") == "htb1-a1"


def test_message_with_a_label():
    text = KeyGen.registration_message("", PUB, "K.pub", server="htb1", user="me", level="A1")
    assert "This key is for label a1 of htb1: give it to the account meant for that label." in text
    assert text.endswith("Then test:  ssh htb1-a1\n")
    assert PUB in text


def test_refusals():
    goes = "--level goes with --server only"
    with pytest.raises(KeyGenError, match=goes):
        key_name(platform="github", level="a1")
    with pytest.raises(KeyGenError, match=goes):
        key_name(level="a1")
    with pytest.raises(KeyGenError, match=goes):
        KeyGen.ssh_config("github", "/k", repo="me/proj", level="a1")
    with pytest.raises(KeyGenError, match=goes):
        KeyGen.ssh_config("github", "/k", level="a1")
    with pytest.raises(KeyGenError, match=goes):
        KeyGen.config_host("github", repo="me/proj", level="a1")
    with pytest.raises(KeyGenError, match=goes):
        KeyGen.registration_message("github", PUB, level="a1")
    with pytest.raises(KeyGenError, match="the host or profile laptop is the same word as the level: choose another"):
        key_name(server="htb1", hostname="laptop", level="laptop")
    with pytest.raises(KeyGenError, match="the host or profile a1 is the same word as the level"):
        key_name(server="htb1", profile="a1", level="A1")
    with pytest.raises(KeyGenError, match="the level must be"):
        key_name(server="htb1", level="a-1")


def test_refusal_writes_nothing(tmp_path):
    config = tmp_path / ".ssh" / "config"
    with pytest.raises(KeyGenError):
        KeyGen.add_ssh_config("github", "/k", config, level="a1")
    with pytest.raises(KeyGenError):
        KeyGen.add_ssh_config("", "/k", config, server="htb1", level="A_1")
    assert not config.exists() and not config.parent.exists()


def test_one_key_per_label_gives_distinct_names_aliases_files(tmp_path):
    config = tmp_path / "config"
    seen = set()
    for label in ("a1", "b2", "c3"):
        key = KeyGen.ssh_key(server="htb1", hostname="laptop", level=label)
        _, written = KeyGen.add_ssh_config("", tmp_path / key.repo, config, server="htb1",
                                               user="me", address="192.0.2.7", level=label)
        assert written
        seen.add((key.repo, KeyGen.config_host("", "htb1", level=label), key.public))
    assert {n for n, _, _ in seen} == {f"id_ed25519_htb1_laptop_{x}" for x in ("a1", "b2", "c3")}
    assert len({n for n, _, _ in seen}) == 3 and len({a for _, a, _ in seen}) == 3
    assert len({k for _, _, k in seen}) == 3
    text = config.read_text()
    for label in ("a1", "b2", "c3"):
        assert KeyGen.ssh_config_has_host(text, f"htb1-{label}")
    assert not KeyGen.ssh_config_has_host(text, "htb1")
    assert text.count("IdentitiesOnly yes") == 3
    _, again = KeyGen.add_ssh_config("", tmp_path / "x", config, server="htb1", level="a1")
    assert not again
