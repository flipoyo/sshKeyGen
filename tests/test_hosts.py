from pathlib import Path

import pytest

from sshKeyGen.hosts import HostEntry, read_host
from sshKeyGen.keygen import KeyGenError

FIXTURE = Path(__file__).parent / "fixtures" / "hosts.toml"


def _file(tmp_path, body: str | bytes) -> Path:
    p = tmp_path / "hosts.toml"
    p.write_bytes(body.encode() if isinstance(body, str) else body)
    return p


def _one(tmp_path, **fields) -> Path:
    lines = "".join(f"{k} = {v}\n" for k, v in fields.items())
    return _file(tmp_path, f"[H]\n{lines}")


def test_with_port():
    e = read_host(FIXTURE, "htb1")
    assert e == HostEntry("HTB1", "192.0.2.10", 2222, "admin")


def test_without_port_and_family_ignored():
    e = read_host(FIXTURE, "MOLO1")
    assert (e.port, e.login, e.address) == (None, "ops_1", "192.0.2.20")


def test_ipv6():
    assert read_host(FIXTURE, "v6").address == "2001:db8::1"


def test_repr_hides_address():
    assert "192.0.2" not in repr(read_host(FIXTURE, "htb1"))


def test_frozen():
    with pytest.raises(AttributeError):
        read_host(FIXTURE, "htb1").login = "x"  # type: ignore[misc]


def test_missing_file(tmp_path):
    with pytest.raises(KeyGenError):
        read_host(tmp_path / "nope.toml", "htb1")


def test_encrypted_file(tmp_path):
    p = _file(tmp_path, b"\0GITCRYPT\0\x01\x02garbage")
    with pytest.raises(KeyGenError, match="crypt-unlock"):
        read_host(p, "htb1")


def test_unknown_name_lists_names_not_addresses():
    with pytest.raises(KeyGenError) as ei:
        read_host(FIXTURE, "nothere")
    msg = str(ei.value)
    assert "HTB1" in msg and "MOLO1" in msg
    assert "192.0.2" not in msg


def test_lookup_is_upper_only(tmp_path):
    p = _file(tmp_path, '[htb1]\naddress = "192.0.2.1"\nlogin = "a"\n')
    with pytest.raises(KeyGenError):
        read_host(p, "htb1")


@pytest.mark.parametrize(
    "addr",
    ["192.0.2.1 x", "192.0.2.1'x", "-oProxyCommand=x", "a;b", "a/b", "", "a" * 254, "hé.org"],
)
def test_bad_address(tmp_path, addr):
    p = _file(tmp_path, f'[H]\naddress = "{addr}"\nlogin = "a"\n')
    with pytest.raises(KeyGenError) as ei:
        read_host(p, "h")
    assert addr == "" or addr not in str(ei.value)


def test_address_253_ok(tmp_path):
    a = "a" * 253
    assert read_host(_file(tmp_path, f'[H]\naddress = "{a}"\nlogin = "a"\n'), "h").address == a


def test_address_not_a_string(tmp_path):
    with pytest.raises(KeyGenError):
        read_host(_one(tmp_path, address="5", login='"a"'), "h")


@pytest.mark.parametrize("port", ["0", "65536", "-1", '"22"', "22.5", "true"])
def test_bad_port(tmp_path, port):
    with pytest.raises(KeyGenError):
        read_host(_one(tmp_path, address='"192.0.2.1"', port=port, login='"a"'), "h")


@pytest.mark.parametrize("port", [1, 65535])
def test_port_bounds(tmp_path, port):
    assert read_host(_one(tmp_path, address='"192.0.2.1"', port=port, login='"a"'), "h").port == port


@pytest.mark.parametrize("login", ['"-x"', '"Root"', '"a b"', '""', '"' + "a" * 33 + '"', "5"])
def test_bad_login(tmp_path, login):
    with pytest.raises(KeyGenError):
        read_host(_one(tmp_path, address='"192.0.2.1"', login=login), "h")


def test_missing_login(tmp_path):
    with pytest.raises(KeyGenError):
        read_host(_one(tmp_path, address='"192.0.2.1"'), "h")


def test_invalid_toml_does_not_quote(tmp_path):
    p = _file(tmp_path, '[H]\naddress = "192.0.2.77\n')
    with pytest.raises(KeyGenError) as ei:
        read_host(p, "h")
    assert "192.0.2.77" not in str(ei.value)
