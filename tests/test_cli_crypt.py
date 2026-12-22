"""The crypt commands and the host options of genkey, with I1 to I4 patched (ticket GitCryptKeys, lane L4).

The store, git-crypt and the inventory are patched here, so these tests prove the parser and the
printing alone; tests/test_crypt_e2e.py runs the real modules.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from sshKeyGen import cli
from sshKeyGen.keygen import KeyGen, KeyGenError

PASSWORD = "correct horse battery staple 42"
EMAIL = "me@x.org"
REPO_NAME = "OWNER/adminSys"


class FakeStore:
    """I1 in a dict: what the real store keeps sealed, kept here in clear for the test."""

    def __init__(self, path: Path):
        self.path, self.keys = path, {}
        self.fail_add = False

    def install(self, monkeypatch) -> None:
        store = self
        monkeypatch.setattr(KeyGen, "crypt_path", lambda self: store.path, raising=False)
        monkeypatch.setattr(KeyGen, "crypt_names", lambda self: sorted(store.keys), raising=False)

        def get(self, name):
            if name not in store.keys:
                raise KeyGenError(f"the crypt store holds no {name}")
            return store.keys[name]

        def add(self, name, key):
            if store.fail_add:
                raise KeyGenError("the store refuses")
            if name in store.keys:
                raise KeyGenError(f"the crypt store already holds {name}")
            store.keys[name] = key
            store.path.parent.mkdir(parents=True, exist_ok=True)
            store.path.write_bytes(b"sealed")
            return store.path

        monkeypatch.setattr(KeyGen, "crypt_get", get, raising=False)
        monkeypatch.setattr(KeyGen, "crypt_add", add, raising=False)


class FakeGitCrypt:
    """I2 recorded: the calls it gets, and what it answers."""

    def __init__(self):
        self.calls, self.unlocked, self.key = [], False, b"\x00secret-key-bytes"
        self.report = None

    @staticmethod
    def timed_report():
        """A stand-in for ``UnlockReport`` (A5): the relock at 10:05:00, five minutes, by systemd timer."""
        import datetime
        import types

        return types.SimpleNamespace(relock_at=datetime.datetime(2026, 12, 22, 10, 5, 0), minutes=5,
                                     mechanism="systemd", replaced=False)

    def install(self, monkeypatch) -> None:
        fake = self
        target = cli.GitCrypt

        def method(name, result=None):
            def call(*args):
                fake.calls.append((name, *args))
                return result() if callable(result) else result

            monkeypatch.setattr(target, name, staticmethod(call), raising=False)

        method("repo_name", REPO_NAME)
        method("is_unlocked", lambda: fake.unlocked)
        method("init", fake.key)
        method("export", fake.key)
        method("unlock", None)
        method("unlock_timed", lambda: fake.timed_report())
        method("schedule_relock", lambda: fake.timed_report())
        method("lock_all", lambda: fake.report)


@pytest.fixture
def store(tmp_path, monkeypatch):
    fake = FakeStore(tmp_path / "ukeys" / "uid.crypt.ukey")
    fake.install(monkeypatch)
    return fake


@pytest.fixture
def git(monkeypatch):
    fake = FakeGitCrypt()
    fake.install(monkeypatch)
    return fake


def run(argv, *secrets):
    """cli.main in this process; secrets go through a pipe, as --password-fd does."""
    read, write = os.pipe()
    os.write(write, "".join(s + "\n" for s in secrets).encode())
    os.close(write)
    try:
        return cli.main([*argv, "--password-fd", str(read)])
    finally:
        os.close(read)


def test_crypt_init_stores_the_key_under_the_origin_name(store, git, capsys, tmp_path):
    assert run(["crypt-init", str(tmp_path), "--email", EMAIL], PASSWORD) == 0
    assert store.keys == {REPO_NAME: git.key}
    assert [call[0] for call in git.calls if call[0] in {"init", "export"}] == ["init"]
    out = capsys.readouterr()
    assert PASSWORD not in out.out + out.err and "secret-key-bytes" not in out.out + out.err


def test_crypt_init_defaults_to_the_current_folder_and_name_overrides(store, git, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert run(["crypt-init", "--email", EMAIL, "--name", "acme/other"], PASSWORD) == 0
    assert list(store.keys) == ["acme/other"]
    assert ("init", Path(".")) in git.calls


def test_crypt_init_refuses_a_held_name_before_git_crypt_runs(store, git, capsys, tmp_path):
    store.keys[REPO_NAME] = b"old"
    store.path.parent.mkdir(parents=True)
    store.path.write_bytes(b"sealed")
    assert run(["crypt-init", str(tmp_path), "--email", EMAIL], PASSWORD) == 1
    assert not any(call[0] == "init" for call in git.calls)
    assert store.keys[REPO_NAME] == b"old"
    assert "already holds" in capsys.readouterr().err


def test_crypt_init_says_where_the_key_is_when_storing_fails(store, git, capsys, tmp_path):
    store.fail_add = True
    assert run(["crypt-init", str(tmp_path), "--email", EMAIL, "--name", "a/b"], PASSWORD) == 1
    err = capsys.readouterr().err
    assert ".git/git-crypt" in err and "genkey crypt-add" in err and "--name a/b" in err and EMAIL in err
    assert "secret-key-bytes" not in err


def test_crypt_add_needs_an_unlocked_repository_and_stores_its_key(store, git, tmp_path):
    assert run(["crypt-add", str(tmp_path), "--email", EMAIL], PASSWORD) == 1
    assert store.keys == {}
    git.unlocked = True
    assert run(["crypt-add", str(tmp_path), "--email", EMAIL], PASSWORD) == 0
    assert store.keys == {REPO_NAME: git.key}
    assert any(call[0] == "export" for call in git.calls)


def test_a_second_crypt_add_is_refused_and_the_store_does_not_change(store, git, tmp_path, capsys):
    git.unlocked = True
    assert run(["crypt-add", str(tmp_path), "--email", EMAIL], PASSWORD) == 0
    before = store.path.read_bytes()
    assert run(["crypt-add", str(tmp_path), "--email", EMAIL], PASSWORD) == 1
    assert store.path.read_bytes() == before
    assert "already holds" in capsys.readouterr().err


def test_crypt_unlock_hands_the_stored_key_to_git_crypt_and_warns_first(store, git, capsys, tmp_path):
    store.keys[REPO_NAME] = b"stored-key"
    store.path.parent.mkdir(parents=True)
    store.path.write_bytes(b"sealed")
    assert run(["crypt-unlock", str(tmp_path), "--email", EMAIL], PASSWORD) == 0
    assert ("unlock_timed", tmp_path, b"stored-key", 5) in git.calls  # A7: relocks by default, after 5 minutes
    out = capsys.readouterr()
    assert out.err.startswith("warning: the git-crypt key stays in .git/git-crypt/ of this repository until it relocks at ")
    assert " or until genkey crypt-lock" in out.err and "stored-key" not in out.out + out.err
    assert out.out.splitlines() == [f"unlocked {REPO_NAME}", "relock: 10:05:00 (in 5 minutes, by systemd timer)"]


def test_crypt_unlock_of_an_unlocked_repository_asks_nothing(store, git, capsys, tmp_path):
    git.unlocked = True
    assert cli.main(["crypt-unlock", str(tmp_path), "--email", EMAIL, "--password-fd", "999"]) == 0
    assert "already unlocked" in capsys.readouterr().out
    assert not any(call[0] == "unlock" for call in git.calls)


def test_crypt_unlock_without_a_store_or_a_name_is_refused(store, git, capsys, tmp_path):
    assert run(["crypt-unlock", str(tmp_path), "--email", EMAIL], PASSWORD) == 1
    assert "no crypt store" in capsys.readouterr().err
    store.path.parent.mkdir(parents=True)
    store.path.write_bytes(b"sealed")
    assert run(["crypt-unlock", str(tmp_path), "--email", EMAIL], PASSWORD) == 1
    assert not any(call[0] == "unlock_timed" for call in git.calls)


def test_a_repository_with_no_origin_is_refused_before_the_password(store, monkeypatch, capsys, tmp_path):
    def no_origin(work_tree):
        raise KeyGenError("no origin remote: give --name OWNER/NAME")

    monkeypatch.setattr(cli.GitCrypt, "repo_name", staticmethod(no_origin), raising=False)
    assert cli.main(["crypt-init", str(tmp_path), "--email", EMAIL, "--password-fd", "999"]) == 1
    assert "no origin" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["noslash", "a/b/c", "/b", "a/", "a b/c", "-a/b"])
def test_a_bad_name_is_refused_up_front(name, capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["crypt-init", "--email", EMAIL, "--name", name])
    assert exit_info.value.code == 2


def test_crypt_lock_prints_the_report_and_asks_no_password(git, capsys, tmp_path):
    from sshKeyGen.gitcrypt import LockReport

    git.report = LockReport(
        locked=[tmp_path / "a"],
        skipped=[(tmp_path / "b", "uncommitted changes")],
        remaining=["the sealed files in ~/.cgs/.ukey", f"{tmp_path / 'b'} is still unlocked"],
    )
    assert cli.main(["crypt-lock", str(tmp_path)]) == 1  # one tree was skipped: its key is still on disk
    out = capsys.readouterr().out
    assert f"locked  : {tmp_path / 'a'}" in out
    assert f"skipped : {tmp_path / 'b'}: uncommitted changes" in out
    assert "Remaining on this machine:\n  the sealed files in ~/.cgs/.ukey" in out
    assert ("lock_all", tmp_path) in git.calls


def test_crypt_lock_exits_0_when_every_tree_was_locked(git, capsys, tmp_path):
    from sshKeyGen.gitcrypt import LockReport

    git.report = LockReport(locked=[tmp_path / "a"], skipped=[], remaining=["x"])
    assert cli.main(["crypt-lock", str(tmp_path)]) == 0


def test_list_prints_the_crypt_names_after_the_keys(store, monkeypatch, capsys):
    store.keys.update({"a/b": b"1", "c/d": b"2"})
    store.path.parent.mkdir(parents=True)
    store.path.write_bytes(b"sealed")
    monkeypatch.setattr(KeyGen, "universal_path", lambda self: store.path.with_name("none.ukey"))
    assert run(["list", "--email", EMAIL], PASSWORD) == 0
    assert capsys.readouterr().out == "a/b\tgit-crypt\nc/d\tgit-crypt\n"


def test_list_without_any_store_is_1_0_0s_refusal(store, capsys):
    assert run(["list", "--email", EMAIL], PASSWORD) == 1
    assert "no UniversalKey" in capsys.readouterr().err


# --- create --server with an address ---------------------------------------------------------------


def entry(**fields):
    from sshKeyGen.hosts import HostEntry

    return HostEntry(**{"name": "HTB1", "address": "192.0.2.10", "port": 2222, "login": "admin", **fields})


@pytest.fixture
def block(monkeypatch):
    """KeyGen.ssh_config recorded (the Host block create puts in genkey's marked part), answering as it does."""
    calls = []
    real = KeyGen.ssh_config

    def record(platform, key_path, server="", user="", repo="", **kwargs):
        calls.append({"server": server, "user": user, "repo": repo, **kwargs})
        return real(platform, key_path, server, user, repo, **kwargs)

    monkeypatch.setattr(KeyGen, "ssh_config", staticmethod(record))
    return calls


def create(*extra):
    return run(
        ["create", "--email", EMAIL, "--server", "htb1", "--host", "laptop", "--no-agent", *extra],
        "my own key passphrase",
        "my own key passphrase",
    )


def test_hosts_file_gives_address_port_and_login(monkeypatch, block, tmp_path):
    seen = []
    monkeypatch.setattr(cli, "read_host", lambda path, server: seen.append((path, server)) or entry())
    assert create("--hosts-file", "secrets/hosts.toml") == 0
    assert seen == [(Path("secrets/hosts.toml"), "htb1")]
    assert block == [{"server": "htb1", "user": "admin", "repo": "", "address": "192.0.2.10", "port": 2222}]


def test_user_wins_over_the_entrys_login(monkeypatch, block):
    monkeypatch.setattr(cli, "read_host", lambda path, server: entry(port=None))
    assert create("--hosts-file", "h.toml", "--user", "me") == 0
    assert block[0]["user"] == "me" and block[0]["port"] is None


def test_address_and_port_without_a_file(block):
    assert create("--address", "build.lab.org", "--port", "2200") == 0
    assert block[0]["address"] == "build.lab.org" and block[0]["port"] == 2200


def test_without_the_new_options_ssh_config_gets_1_0_0s_call(block):
    assert create() == 0
    assert block == [{"server": "htb1", "user": "", "repo": ""}]


@pytest.mark.parametrize(
    "extra",
    [
        ("--hosts-file", "h.toml", "--address", "192.0.2.10"),
        ("--hosts-file", "h.toml", "--port", "22"),
        ("--port", "22"),
        ("--address", "bad host"),
        ("--address", "-oProxyCommand=x"),
        ("--address", 'a"b'),
        ("--address", "a" * 254),
        ("--address", "192.0.2.10", "--port", "0"),
        ("--address", "192.0.2.10", "--port", "65536"),
    ],
)
def test_refusals_happen_before_anything_is_written(extra, monkeypatch, block, isolated, capsys):
    monkeypatch.setattr(cli, "read_host", lambda path, server: entry())
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["create", "--email", EMAIL, "--server", "htb1", "--host", "laptop", *extra])
    assert exit_info.value.code == 2
    assert not (isolated / ".ssh").exists() and block == []
    err = capsys.readouterr().err
    assert "bad host" not in err and "ProxyCommand" not in err


def test_the_address_options_go_with_server_only(capsys):
    with pytest.raises(SystemExit):
        cli.main(["create", "--email", EMAIL, "--git-provider", "github", "--address", "192.0.2.10"])
    assert "--server" in capsys.readouterr().err


def test_a_refused_inventory_writes_nothing(monkeypatch, block, isolated):
    def refuse(path, server):
        raise KeyGenError("the inventory is still encrypted: genkey crypt-unlock its repository first")

    monkeypatch.setattr(cli, "read_host", refuse)
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["create", "--email", EMAIL, "--server", "htb1", "--hosts-file", "h.toml"])
    assert exit_info.value.code == 2
    assert not (isolated / ".ssh").exists() and block == []


def test_an_existing_block_says_which_lines_to_set(isolated, capsys):
    (isolated / ".ssh").mkdir(mode=0o700)
    (isolated / ".ssh" / "config").write_text("Host htb1\n    HostName old.example.org\n")  # outside genkey's part
    assert create("--address", "192.0.2.10", "--port", "2200") == 0
    out = capsys.readouterr().out
    assert "already has a 'Host htb1' entry" in out and "HostName line to 192.0.2.10, its Port line to 2200" in out


def test_help_names_the_new_commands(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = capsys.readouterr().out
    for word in ("crypt-init", "crypt-add", "crypt-unlock", "crypt-lock", "--hosts-file", "--address", "--port"):
        assert word in out
