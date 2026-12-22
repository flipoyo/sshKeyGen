"""H2: genkey's marked part of the ssh config. Everything runs in tmp_path, never in the real ~/.ssh."""

import os
import stat

import pytest

from sshKeyGen.keygen import KeyGenError
from sshKeyGen.sshconfig import MARK_BEGIN, MARK_END, outside_part, read_part, write_part

A1 = "Host htb1-a1\n    HostName 192.0.2.10\n    User me\n    IdentityFile \"/k/a1\"\n    IdentitiesOnly yes\n"
B2 = "Host htb1-b2\n    HostName 192.0.2.11\n    IdentitiesOnly yes\n"


@pytest.fixture
def cfg(tmp_path):
    return tmp_path / "ssh" / "config"


def test_round_trip_sorted_and_created(cfg):
    assert read_part(cfg) == {}
    assert write_part(cfg, {"htb1-b2": B2, "htb1-a1": A1}) == cfg
    text = cfg.read_text()
    assert text == f"{MARK_BEGIN}\n{A1}\n{B2}{MARK_END}\n"
    assert read_part(cfg) == {"htb1-a1": A1, "htb1-b2": B2}
    assert stat.S_IMODE(cfg.stat().st_mode) == 0o600
    assert stat.S_IMODE(cfg.parent.stat().st_mode) == 0o700
    assert not cfg.with_name("config.bak").exists()


def test_empty_blocks_leave_empty_marks(cfg):
    write_part(cfg, {})
    assert cfg.read_text() == f"{MARK_BEGIN}\n{MARK_END}\n"
    assert read_part(cfg) == {}


def test_idempotent_second_write_changes_nothing(cfg):
    cfg.parent.mkdir()
    cfg.write_bytes(b"Host mine\n    User x\n")
    write_part(cfg, {"htb1-a1": A1})
    first = cfg.read_bytes()
    cfg.with_name("config.bak").write_bytes(b"marker")
    write_part(cfg, {"htb1-a1": A1})
    assert cfg.read_bytes() == first
    assert cfg.with_name("config.bak").read_bytes() == b"marker"


def test_outside_bytes_untouched_crlf_and_odd_spacing(cfg):
    before = b"  Host\t Mine  \r\n\tUser  x \r\n\r\nHost other\r\n  Port 22"
    after = b"\r\n# tail  \r\n\r\n\r\n"
    cfg.parent.mkdir()
    cfg.write_bytes(before)
    write_part(cfg, {"htb1-a1": A1})
    data = cfg.read_bytes()
    assert data.startswith(before + b"\n\n" + MARK_BEGIN.encode())
    cfg.write_bytes(data + after)
    write_part(cfg, {"htb1-b2": B2})
    out = cfg.read_bytes()
    assert out.startswith(before) and out.endswith(after)
    assert read_part(cfg) == {"htb1-b2": B2}
    assert b"htb1-a1" not in out
    assert cfg.with_name("config.bak").read_bytes() == data + after
    assert stat.S_IMODE(cfg.with_name("config.bak").stat().st_mode) == 0o600


def test_part_replaced_in_the_middle(cfg):
    cfg.parent.mkdir()
    cfg.write_text(f"Host a\n    User 1\n{MARK_BEGIN}\n{A1}{MARK_END}\nHost z\n    User 2\n")
    write_part(cfg, {"htb1-b2": B2})
    assert cfg.read_text() == f"Host a\n    User 1\n{MARK_BEGIN}\n{B2}{MARK_END}\nHost z\n    User 2\n"


def test_outside_part_exact_case_insensitive_and_blind_inside(cfg):
    cfg.parent.mkdir()
    own = f"Host Alpha beta\n    User x\n{MARK_BEGIN}\n{A1}{MARK_END}\n"
    cfg.write_text(own)
    assert outside_part(cfg, "alpha") and outside_part(cfg, "BETA")
    assert not outside_part(cfg, "alph")
    assert not outside_part(cfg, "htb1-a1")
    assert not outside_part(cfg.with_name("none"), "alpha")


def test_same_alias_outside_is_left_byte_for_byte(cfg):
    cfg.parent.mkdir()
    outside = b"Host htb1-a1\r\n    HostName 203.0.113.9\r\n"
    cfg.write_bytes(outside)
    assert outside_part(cfg, "HTB1-A1")
    write_part(cfg, {"htb1-a1": A1})
    assert cfg.read_bytes().startswith(outside)


def test_unclosed_part_refused_nothing_changed(cfg):
    cfg.parent.mkdir()
    cfg.write_text(f"Host a\n{MARK_BEGIN}\n{A1}")
    before = cfg.read_bytes()
    with pytest.raises(KeyGenError, match="unclosed genkey part: nothing changed"):
        write_part(cfg, {"x": B2})
    with pytest.raises(KeyGenError, match="unclosed"):
        read_part(cfg)
    assert cfg.read_bytes() == before and not cfg.with_name("config.bak").exists()


def test_inside_git_work_tree_writes_nothing(tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    path = repo / "ssh" / "config"
    assert write_part(path, {"htb1-a1": A1}) is None
    assert not path.parent.exists()
    path.parent.mkdir()
    path.write_text("Host a\n")
    assert write_part(path, {"htb1-a1": A1}) is None
    assert path.read_text() == "Host a\n" and not path.with_name("config.bak").exists()


def test_symlinked_config_is_written_through(tmp_path):
    real = tmp_path / "dotfiles" / "config"
    real.parent.mkdir()
    real.write_text("Host mine\n")
    link = tmp_path / "ssh" / "config"
    link.parent.mkdir()
    os.symlink(real, link)
    write_part(link, {"htb1-a1": A1})
    assert link.is_symlink()
    assert real.read_text() == f"Host mine\n\n{MARK_BEGIN}\n{A1}{MARK_END}\n"
    assert real.with_name("config.bak").read_text() == "Host mine\n"


def test_a_block_cannot_hold_a_mark(cfg):
    with pytest.raises(KeyGenError):
        write_part(cfg, {"x": f"Host x\n{MARK_END}\n"})
    assert not cfg.exists()
