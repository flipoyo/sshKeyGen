"""deploy, adopt and record (H3), against an in-memory index; the real ``index`` and ``sshconfig`` are used when present."""

import dataclasses
import socket
import sys
import types
from pathlib import Path

import pytest

from sshKeyGen import deploy as dp
from sshKeyGen.keygen import KeyGen, KeyGenError, SshKey

from .conftest import LOGIN, PASSWORD

# --- stand-ins for the modules other lanes write, used only when they are not in the tree ------------------------

try:
    from sshKeyGen.index import HostRecord
except ImportError:  # pragma: no cover - the merged tree has the real one
    @dataclasses.dataclass(frozen=True)
    class HostRecord:
        machine: str
        alias: str
        hostname: str = dataclasses.field(repr=False)
        port: int | None
        user: str
        kind: str
        level: str = ""

    sys.modules["sshKeyGen.index"] = types.SimpleNamespace(HostRecord=HostRecord)

try:
    from sshKeyGen import sshconfig  # noqa: F401
except ImportError:  # pragma: no cover
    _B, _E = "# >>> genkey >>>", "# <<< genkey <<<"

    def _split(path):
        text = path.read_text() if path.exists() else ""
        if _B not in text:
            return text, {}, ""
        head, rest = text.split(_B, 1)
        body, tail = rest.split(_E, 1)
        blocks, cur = {}, None
        for line in body.splitlines(keepends=True):
            if line.lower().startswith("host "):
                cur = line.split()[1]
                blocks[cur] = ""
            if cur:
                blocks[cur] += line
        return head, blocks, tail

    def read_part(path):
        return _split(path)[1]

    def write_part(path, blocks):
        head, _, tail = _split(path)
        if _B not in (path.read_text() if path.exists() else ""):
            head, tail = (head + "\n" if head else ""), "\n"
        path.parent.mkdir(mode=0o700, exist_ok=True)
        if path.exists():
            path.with_name("config.bak").write_text(path.read_text())
        body = "".join(blocks[a] for a in sorted(blocks))
        path.write_text(f"{head}{_B}\n{body}{_E}{tail}")
        return path

    def outside_part(path, alias):
        head, _, tail = _split(path)
        return any(ln.lower().split()[:2] == ["host", alias.lower()] for ln in (head + tail).splitlines())

    sys.modules["sshKeyGen.sshconfig"] = types.SimpleNamespace(
        read_part=read_part, write_part=write_part, outside_part=outside_part)
    import sshKeyGen
    sshKeyGen.sshconfig = sys.modules["sshKeyGen.sshconfig"]


class FakeIndex:
    def __init__(self, records=None):
        self._hosts = dict(records or {})
        self.saved = 0

    def hosts(self):
        return dict(self._hosts)

    def record(self, name, record):
        self._hosts[name] = record

    def forget(self, name):
        return self._hosts.pop(name, None) is not None

    def save(self, kg, path=None):
        self.saved += 1
        return Path("index")


NAME = "id_ed25519_htb1_laptop_a1"
SECOND = "id_ed25519_github_laptop"


def rec(**kw):
    base = {"machine": "laptop", "alias": "htb1-a1", "hostname": "192.0.2.7", "port": 2222, "user": "alice",
            "kind": "server", "level": "a1"}
    return HostRecord(**{**base, **kw})


@pytest.fixture
def kg():
    return KeyGen(LOGIN, PASSWORD)


@pytest.fixture
def ssh(tmp_path):
    return tmp_path / "dot_ssh"


def hold(kg, *names):
    keys = [SshKey.generate(n) for n in names]
    for key in keys:
        kg.universal_add(key)
    return keys


def run(kg, index, ssh, **kw):
    return dp.deploy(kg, index, host="laptop", ssh_dir=ssh, **kw)


def statuses(lines):
    return [(line.status, line.name) for line in lines]


# --- short_host and block_text -----------------------------------------------------------------------------------

def test_short_host_cuts_at_the_dot_lowers_and_filters(monkeypatch):
    monkeypatch.setattr(socket, "gethostname", lambda: "My Lap_Top.lab.example")
    assert dp.short_host() == "mylap_top"


def test_block_text_matches_ssh_config_of_keygen(tmp_path):
    path = tmp_path / NAME
    mine = dp.block_text(NAME, rec(), path)
    theirs = KeyGen.ssh_config("", path, server="htb1", user="alice", address="192.0.2.7", port=2222)
    assert mine == theirs.replace("Host htb1\n", "Host htb1-a1\n")


def test_block_text_omits_empty_lines(tmp_path):
    text = dp.block_text(NAME, rec(hostname="", port=None, user=""), tmp_path / NAME)
    assert text == f'Host htb1-a1\n    IdentityFile "{tmp_path / NAME}"\n    IdentitiesOnly yes\n'


# --- deploy ------------------------------------------------------------------------------------------------------

def test_deploy_writes_key_and_block(kg, ssh):
    (key,) = hold(kg, NAME)
    lines = run(kg, FakeIndex({NAME: rec()}), ssh)
    assert lines == [dp.DeployLine("written", NAME, "htb1-a1")]
    assert (ssh / NAME).stat().st_mode & 0o777 == 0o600
    assert (ssh / f"{NAME}.pub").stat().st_mode & 0o777 == 0o644
    assert (ssh / f"{NAME}.pub").read_text().startswith(key.public)
    assert KeyGen.read_key(ssh / NAME, kg.passphrase()).public == key.public
    config = (ssh / "config").read_text()
    assert "# >>> genkey >>>" in config and f'IdentityFile "{ssh / NAME}"' in config


def test_deploy_twice_changes_nothing(kg, ssh):
    hold(kg, NAME)
    index = FakeIndex({NAME: rec()})
    run(kg, index, ssh)
    before = {p: p.read_bytes() for p in ssh.iterdir()}
    again = run(kg, index, ssh)
    assert statuses(again) == [("already there", NAME)]
    assert {p: p.read_bytes() for p in ssh.iterdir()} == before


def test_deploy_picks_only_this_host_plus_names(kg, ssh):
    hold(kg, NAME, SECOND)
    index = FakeIndex({NAME: rec(), SECOND: rec(machine="desktop", alias="github.com", kind="provider", level="")})
    assert statuses(run(kg, index, ssh)) == [("written", NAME)]
    assert not (ssh / SECOND).exists()
    assert statuses(run(kg, index, ssh, names=[SECOND])) == [("written", SECOND), ("already there", NAME)]


def test_deploy_no_key_and_no_record(kg, ssh):
    hold(kg, NAME, SECOND)
    index = FakeIndex({NAME: rec()})
    lines = run(kg, index, ssh, names=[SECOND, "id_ed25519_ghost"])
    assert sorted(statuses(lines)) == sorted(
        [("written", NAME), ("no record", SECOND), ("no key", "id_ed25519_ghost")])
    assert (ssh / SECOND).exists()  # a key with no record gets its file (D2)
    assert "github" not in (ssh / "config").read_text()


def test_deploy_never_overwrites_a_different_key_file(kg, ssh):
    hold(kg, NAME)
    ssh.mkdir(mode=0o700)
    other = SshKey.generate("other")
    KeyGen.write_key(other, "passphrase 123", ssh_dir=ssh)
    (ssh / "other").rename(ssh / NAME)
    (ssh / "other.pub").rename(ssh / f"{NAME}.pub")
    before = (ssh / NAME).read_bytes()
    (line,) = run(kg, FakeIndex({NAME: rec()}), ssh)
    assert (line.status, line.detail) == ("kept", "another key file is in ~/.ssh")
    assert (ssh / NAME).read_bytes() == before
    assert not (ssh / "config").exists()


def test_deploy_leaves_a_same_alias_host_outside_the_marks(kg, ssh):
    hold(kg, NAME)
    ssh.mkdir(mode=0o700)
    mine = "Host htb1-a1\n    HostName 198.51.100.9\n"
    (ssh / "config").write_text(mine)
    (line,) = run(kg, FakeIndex({NAME: rec()}), ssh)
    assert (line.status, line.detail) == ("kept", "Host htb1-a1 exists outside genkey's part")
    assert (ssh / "config").read_text() == mine
    assert (ssh / NAME).exists()


def test_deploy_replaces_genkeys_earlier_block_and_keeps_the_rest(kg, ssh):
    hold(kg, NAME)
    ssh.mkdir(mode=0o700)
    (ssh / "config").write_text("Host mine\n    HostName 203.0.113.5\n")
    run(kg, FakeIndex({NAME: rec(port=22)}), ssh)
    run(kg, FakeIndex({NAME: rec(port=2200)}), ssh)
    config = (ssh / "config").read_text()
    assert config.startswith("Host mine\n    HostName 203.0.113.5\n")
    assert config.count("Host htb1-a1") == 1 and "Port 2200" in config and "Port 22\n" not in config


def test_dry_run_writes_nothing(kg, ssh):
    hold(kg, NAME)
    index = FakeIndex({NAME: rec()})
    assert statuses(run(kg, index, ssh, dry_run=True)) == [("written", NAME)]
    assert not ssh.exists()


def test_removed_key_leaves_index_and_marked_part(kg, ssh):
    hold(kg, NAME, SECOND)
    index = FakeIndex({NAME: rec(), SECOND: rec(alias="github.com", kind="provider", level="", machine="laptop")})
    run(kg, index, ssh)
    path = kg.universal_path()
    path.write_bytes(kg.universal_seal([SshKey.generate(SECOND)]))  # NAME is gone from the UniversalKey
    lines = run(kg, index, ssh)
    assert NAME not in index.hosts() and index.saved == 0  # in memory only: the caller saves
    assert "htb1-a1" not in (ssh / "config").read_text() and "Host github.com" in (ssh / "config").read_text()
    assert all(line.name != NAME for line in lines)


def test_removed_key_with_dry_run_changes_nothing(kg, ssh):
    hold(kg, NAME, SECOND)
    index = FakeIndex({NAME: rec(), SECOND: rec(alias="github.com", kind="provider", level="")})
    kg.universal_path().write_bytes(kg.universal_seal([SshKey.generate(SECOND)]))
    run(kg, index, ssh, dry_run=True)
    assert NAME in index.hosts() and index.saved == 0


def test_no_message_holds_an_address_or_uid(kg, ssh):
    hold(kg, NAME)
    lines = run(kg, FakeIndex({NAME: rec()}), ssh, names=["ghost"])
    text = " ".join(f"{ln.status} {ln.name} {ln.alias} {ln.detail}" for ln in lines)
    assert "192.0.2" not in text and LOGIN not in text and kg.uid not in text


def test_ssh_dir_in_a_git_work_tree_refuses_before_any_write(kg, tmp_path):
    hold(kg, NAME, SECOND)
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    index = FakeIndex({NAME: rec(), "gone": rec(alias="gone-a1")})
    before = index.hosts()
    with pytest.raises(KeyGenError) as refused:
        run(kg, index, repo / "ssh", names=[SECOND])
    assert str(refused.value) == (f"deploy: {repo / 'ssh'} sits inside a git work tree: nothing was written. "
                                  "Use --ssh-dir with a folder outside it")
    assert "192.0.2" not in str(refused.value) and "Host " not in str(refused.value)
    assert not (repo / "ssh").exists()
    assert index.hosts() == before and index.saved == 0


def test_dry_run_in_a_git_work_tree_still_returns_lines(kg, tmp_path):
    hold(kg, NAME)
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    lines = run(kg, FakeIndex({NAME: rec()}), repo / "ssh", dry_run=True)
    assert statuses(lines) == [("written", NAME)]
    assert not (repo / "ssh").exists()


def test_the_refusal_shows_the_home_folder_as_tilde(kg):
    hold(kg, NAME)
    home = Path.home()
    (home / ".git").mkdir()
    with pytest.raises(KeyGenError, match=r"deploy: ~/\.ssh sits inside a git work tree: nothing was written\."):
        run(kg, FakeIndex({NAME: rec()}), home / ".ssh")


# --- adopt and record --------------------------------------------------------------------------------------------

def config_with(ssh, key_path, alias="htb1-a1", extra=""):
    ssh.mkdir(mode=0o700, exist_ok=True)
    text = (f"Host unrelated\n    HostName 203.0.113.1\n\nHost {alias}\n    HostName 192.0.2.7\n    Port 2222\n"
            f"    User alice\n    IdentityFile \"{key_path}\"\n    IdentitiesOnly yes\n{extra}")
    (ssh / "config").write_text(text)
    return text


def test_adopt_records_the_block_naming_the_key(kg, ssh):
    hold(kg, NAME, SECOND)
    text = config_with(ssh, ssh / NAME)
    index = FakeIndex()
    lines = dp.adopt(kg, index, ssh_dir=ssh)
    assert sorted(statuses(lines)) == sorted([("recorded", NAME), ("no block", SECOND)])
    got = index.hosts()[NAME]
    assert (got.alias, got.hostname, got.port, got.user, got.kind, got.level) == \
        ("htb1-a1", "192.0.2.7", 2222, "alice", "server", "a1")
    assert got.machine == dp.short_host() and index.saved == 0  # in memory only: the caller saves
    assert (ssh / "config").read_text() == text and not (ssh / NAME).exists()


def test_adopt_expands_tilde_and_quotes(kg, ssh):
    hold(kg, SECOND)
    home_ssh = Path.home() / ".ssh"
    home_ssh.mkdir(mode=0o700)
    (home_ssh / "config").write_text(f"Host github.com\n    HostName github.com\n    User git\n    IdentityFile ~/.ssh/{SECOND}\n")
    index = FakeIndex()
    (line,) = dp.adopt(kg, index, names=[SECOND, "ghost"][:1])
    assert (line.status, line.alias) == ("recorded", "github.com")
    assert index.hosts()[SECOND].kind == "provider" and index.hosts()[SECOND].level == ""


def test_adopt_kinds_and_names(kg, ssh):
    name = "id_ed25519_github_laptop_adminsys"
    hold(kg, name, "id_ed25519_htb1_lab")
    ssh.mkdir(mode=0o700)
    (ssh / "config").write_text(
        f'Host github-adminsys\n    HostName github.com\n    User git\n    IdentityFile "{ssh / name}"\n\n'
        f'Host htb1-a1\n    HostName htb1\n    IdentityFile "{ssh / "id_ed25519_htb1_lab"}"\n')
    index = FakeIndex()
    lines = dp.adopt(kg, index, ssh_dir=ssh, names=[name, "id_ed25519_htb1_lab", "ghost"])
    assert ("no key", "ghost") in statuses(lines)
    assert index.hosts()[name].kind == "deploy"
    # the alias is not <server>-<label> from this name: no label
    assert index.hosts()["id_ed25519_htb1_lab"].level == ""


def test_adopt_keeps_an_existing_machine(kg, ssh):
    hold(kg, NAME)
    config_with(ssh, ssh / NAME)
    index = FakeIndex({NAME: rec(machine="other")})
    dp.adopt(kg, index, ssh_dir=ssh)
    assert index.hosts()[NAME].machine == "other"


def test_adopt_with_no_config_says_no_block(kg, ssh):
    hold(kg, NAME)
    index = FakeIndex()
    assert statuses(dp.adopt(kg, index, ssh_dir=ssh)) == [("no block", NAME)]
    assert index.saved == 0


def test_record_parses_a_block(kg):
    index = FakeIndex()
    dp.record(kg, index, NAME, 'Host htb1-a1\n    HostName 192.0.2.7\n    IdentityFile "x"\n', machine="desk")
    assert index.hosts()[NAME] == rec(machine="desk", port=None, user="")
    with pytest.raises(KeyGenError, match="no Host line"):
        dp.record(kg, index, NAME, "HostName 192.0.2.7\n")
