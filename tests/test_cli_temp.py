"""The ``genkey temp`` commands of the CLI (lane L3), against in-memory stand-ins for ``temp`` and ``tempagent``.

The real modules are tested by their own files and by ``test_e2e_temp.py``; here only what the CLI itself does is tested:
the arguments, the defaults, the printed lines, the refusals and the exit codes.
"""

import dataclasses
import datetime as dt
import json
import re
import subprocess
import types
from pathlib import Path

import pytest

from sshKeyGen import cli
from sshKeyGen.keygen import KeyGenError

NOW = dt.datetime(2026, 12, 23, 10, 0, 0, tzinfo=dt.UTC)
FP1, FP2 = "SHA256:aaaa", "SHA256:bbbb"


class TempError(KeyGenError):
    pass


@dataclasses.dataclass(frozen=True)
class Key:
    name: str
    owner: str
    repo: str
    provider: str
    created: dt.datetime
    expires: dt.datetime
    serial: str
    folder: Path
    state: str = "live"
    public: str = "ssh-ed25519 AAAA temp-ci-org1-repo1"
    fingerprint: str = FP1


def make_key(name="ci", owner="org1", repo="repo1", state="live", fp=FP1, folder=Path("/t/ci/org1/repo1"), provider="github"):
    return Key(name, owner, repo, provider, NOW, NOW + dt.timedelta(hours=12), "a1b2c3d4", folder, state, "ssh-ed25519 AAAA c", fp)


class FakeTemp:
    TempError = TempError

    def __init__(self):
        self.calls = []
        self.keys = []
        self.back = []
        self.notes = []
        self.list_notes = []
        self.bash = []

    @staticmethod
    def parse_lifetime(text):
        match = re.fullmatch(r"([1-9][0-9]*)([mhd])", text)
        if not match:
            raise TempError("the lifetime is 30m, 12h or 7d, from 1m to 30d")
        return dt.timedelta(**{{"m": "minutes", "h": "hours", "d": "days"}[match[2]]: int(match[1])})

    def create(self, directory, name, repos, lifetime, **kw):
        self.calls.append(("create", directory, name, list(repos), lifetime, kw["provider"], kw["owner"]))
        return [make_key(name=name, owner=kw["owner"] or r.split("/")[0], repo=r.split("/")[-1], provider=kw["provider"]) for r in repos]

    def plan_create(self, directory, name, repos, lifetime, **kw):
        self.calls.append(("plan", directory, name, list(repos), lifetime))
        return [f"mkdir -p -m 700 {directory}/{name}", "ssh-keygen -q -t ed25519"]

    def list_keys(self, directory, name=None, *, now, notes=None):
        self.calls.append(("list", directory, name))
        if notes is not None:
            notes.extend(self.list_notes)
        return [k for k in self.keys if name in (None, k.name)]

    def revoke(self, directory, name, repos=(), *, owner="", now, runner=None, dry_run=False, agent=None, notes=None):
        self.calls.append(("revoke", directory, name, list(repos), owner, dry_run))
        if name == "zz":
            raise TempError("the key folder of zz does not exist: nothing to serve")
        notes.extend(self.notes)
        return list(self.back)

    def expire(self, directory, *, now, runner=None, dry_run=False, agent=None, notes=None):
        self.calls.append(("expire", directory, dry_run))
        notes.extend(self.notes)
        return list(self.back)

    def plan_revoke(self, directory, name, repos=(), *, owner="", now):
        self.calls.append(("plan_revoke", directory, name))
        return list(self.bash)

    def plan_expire(self, directory, *, now):
        self.calls.append(("plan_expire", directory))
        return list(self.bash)


class FakeAgent:
    def __init__(self):
        self.states = {}
        self.holds = {}
        self.calls = []
        self.lines = ()
        self.started = True

    def socket_path(self, directory, name):
        if len(name) > 12:
            raise TempError("the socket path would be 120 bytes: the limit is 100; use a shorter --dir")
        return Path(directory) / f"{name}.sock"

    def probe(self, directory, name, **_):
        return self.states.get(name, "none")

    def held(self, directory, name, **_):
        return set(self.holds.get(name, ()))

    def serve(self, directory, name, keys, lifetime=None, *, now, runner=None, dry_run=False):
        self.calls.append(("serve", name, [k.repo for k in keys], lifetime, dry_run))
        lines = tuple(types.SimpleNamespace(status=s, key=k, seconds=sec) for s, k, sec in self.lines) or tuple(
            types.SimpleNamespace(status="added", key=k, seconds=43200) for k in keys)
        return types.SimpleNamespace(name=name, socket=Path(directory) / f"{name}.sock", started=self.started, lines=lines)

    def config_lines(self, directory, keys):
        return "\n\n".join(f"Host github-ci-org1-{k.repo}\n    HostName github.com\n    IdentityAgent \"{directory}/ci.sock\"" for k in keys)


@pytest.fixture
def fakes(monkeypatch, tmp_path):
    temp, agent = FakeTemp(), FakeAgent()
    monkeypatch.setattr(cli, "_temp_module", lambda: temp)
    monkeypatch.setattr(cli, "_tempagent_module", lambda: agent)
    monkeypatch.setattr(cli, "_temp_now", lambda: NOW)
    monkeypatch.delenv("GENKEY_TEMP_OWNER", raising=False)
    from sshKeyGen import secret

    monkeypatch.setattr(secret, "is_tmpfs", lambda path: False)
    folder = tmp_path / "t"
    folder.mkdir()
    (folder / "ci").mkdir()
    temp.dir = str(folder)
    return temp, agent


def run(capsys, *argv):
    code = cli.main(["temp", *argv])
    out = capsys.readouterr()
    return code, out.out, out.err


@pytest.mark.parametrize("argv", [
    [],
    ["create", "--repo", "org1/repo1", "--dir", "/t"],
    ["create", "--name", "ci", "--dir", "/t"],
    ["create", "--name", "ci", "--repo", "org1/repo1"],
    ["list"],
    ["revoke", "--dir", "/t"],
    ["revoke", "--name", "ci"],
    ["expire"],
    ["agent", "--dir", "/t"],
    ["agent", "--name", "ci"],
    ["frobnicate"],
])
def test_usage_errors_exit_2(fakes, capsys, argv):
    with pytest.raises(SystemExit) as stop:
        cli.main(["temp", *argv])
    assert stop.value.code == 2
    assert not fakes[0].calls


def test_create_prints_the_key_and_where_to_register_it(fakes, capsys):
    temp, _ = fakes
    code, out, err = run(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", temp.dir)
    assert code == 0
    lines = out.splitlines()
    assert lines[0] == "org1/repo1 on github: /t/ci/org1/repo1"
    assert lines[1] == "public key: ssh-ed25519 AAAA c"
    assert lines[2] == ("register it as a READ-ONLY deploy key at https://github.com/org1/repo1/settings/keys; "
                        "it ends 2026-12-23T22:00:00Z")
    assert err.startswith("advice: ") and "is not on a tmpfs" in err
    _kind, directory, name, repos, lifetime, provider, owner = temp.calls[0]
    assert (name, repos, lifetime, provider, owner) == ("ci", ["org1/repo1"], dt.timedelta(hours=12), "github", "")
    assert directory == Path(temp.dir)


def test_create_no_advice_on_a_tmpfs(fakes, capsys, monkeypatch):
    from sshKeyGen import secret

    monkeypatch.setattr(secret, "is_tmpfs", lambda path: True)
    code, _, err = run(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", fakes[0].dir)
    assert code == 0 and err == ""


def test_create_passes_the_owner_flag_and_leaves_the_environment_to_temp(fakes, capsys, monkeypatch):
    temp, _ = fakes
    monkeypatch.setenv("GENKEY_TEMP_OWNER", "org1")
    run(capsys, "create", "--name", "ci", "--repo", "repo1", "--dir", temp.dir)
    assert temp.calls[-1][-1] == ""  # temp.py reads GENKEY_TEMP_OWNER when the owner is empty
    run(capsys, "create", "--name", "ci", "--repo", "repo1", "--owner", "org2", "--dir", temp.dir, "--lifetime", "7d")
    assert temp.calls[-1][-1] == "org2" and temp.calls[-1][4] == dt.timedelta(days=7)


def test_create_two_repos_and_a_provider(fakes, capsys):
    temp, _ = fakes
    code, out, _ = run(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--repo", "org1/repo2",
                       "--provider", "codeberg", "--dir", temp.dir)
    assert code == 0 and out.count("public key:") == 2
    assert "https://codeberg.org/org1/repo2/settings/keys" in out
    assert temp.calls[0][3] == ["org1/repo1", "org1/repo2"]


def test_create_refusal_is_exit_1_and_prints_nothing_else(fakes, capsys):
    code, out, err = run(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", fakes[0].dir, "--lifetime", "forever")
    assert code == 1 and out == ""
    assert err.startswith("genkey: the lifetime is 30m, 12h or 7d")
    assert not any(c[0] == "create" for c in fakes[0].calls)


def test_create_dry_run_prints_the_plan_and_creates_nothing(fakes, capsys):
    temp, _ = fakes
    code, out, err = run(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", temp.dir, "--dry-run")
    assert code == 0 and err == ""
    assert out.splitlines()[0].startswith("mkdir -p -m 700 ")
    assert [c[0] for c in temp.calls] == ["plan"]


def test_list_table_and_agent_column(fakes, capsys):
    temp, agent = fakes
    temp.keys = [make_key(repo="repo2", fp=FP2), make_key(repo="repo1", fp=FP1),
                 make_key(repo="repo3", state="revoked", fp="")]
    agent.states["ci"] = "alive"
    agent.holds["ci"] = {FP1}
    code, out, _ = run(capsys, "list", "--dir", temp.dir)
    assert code == 0
    rows = [line.split("\t") for line in out.splitlines()]
    assert rows[0] == ["NAME", "REPOSITORY", "FINGERPRINT", "ENDS", "STATE", "AGENT", "KIND"]
    assert rows[1] == ["ci", "org1/repo1", FP1, "2026-12-23T22:00:00Z", "live", "serving", "ssh"]
    assert rows[2][1] == "org1/repo2" and rows[2][-2] == "idle"
    assert rows[3][-3:] == ["revoked", "-", "ssh"]


def test_list_without_agent_and_empty(fakes, capsys):
    temp, _ = fakes
    code, out, _ = run(capsys, "list", "--dir", temp.dir)
    assert (code, out) == (0, "no temporary key here\n")
    temp.keys = [make_key()]
    assert run(capsys, "list", "--dir", temp.dir)[1].splitlines()[1].endswith("live\tno agent\tssh")


def test_list_json_is_stable_and_sorted(fakes, capsys):
    temp, agent = fakes
    temp.keys = [make_key(name="ci", repo="repo2", fp=FP2), make_key(name="ci", repo="repo1", fp=FP1)]
    agent.states["ci"] = "alive"
    agent.holds["ci"] = {FP1}
    _, out1, _ = run(capsys, "list", "--dir", temp.dir, "--json")
    _, out2, _ = run(capsys, "list", "--dir", temp.dir, "--json")
    assert out1 == out2
    rows = json.loads(out1)
    assert [r["repo"] for r in rows] == ["org1/repo1", "org1/repo2"]
    assert set(rows[0]) == {"name", "repo", "provider", "fingerprint", "created", "expires", "serial", "state", "agent", "kind"}
    assert [r["agent"] for r in rows] == ["serving", "idle"]
    assert list(rows[0]) == sorted(rows[0])
    temp.keys = []
    assert run(capsys, "list", "--dir", temp.dir, "--json")[1].strip() == "[]"


def test_list_name_filter(fakes, capsys):
    temp, _ = fakes
    run(capsys, "list", "--name", "ci", "--dir", temp.dir)
    assert temp.calls[-1][2] == "ci"


def test_revoke_prints_what_temp_reports_then_the_warning(fakes, capsys):
    temp, _ = fakes
    temp.back = [make_key(fp="")]
    temp.notes = ["taken out of the agent of ci", "stopped the agent of ci: no key is left"]
    code, out, _ = run(capsys, "revoke", "--name", "ci", "--repo", "repo1", "--owner", "org1", "--dir", temp.dir)
    assert code == 0
    assert out.splitlines() == ["revoked org1/repo1 of ci", "taken out of the agent of ci",
                                "stopped the agent of ci: no key is left",
                                "warning: the public key stays registered at github until you remove it there"]
    assert temp.calls[-1] == ("revoke", Path(temp.dir), "ci", ["repo1"], "org1", False)


def test_revoke_with_no_agent_does_not_mention_one(fakes, capsys):
    temp, _ = fakes
    temp.back = [make_key(fp="")]
    out = run(capsys, "revoke", "--name", "ci", "--dir", temp.dir)[1]
    assert out.splitlines() == ["revoked org1/repo1 of ci",
                                "warning: the public key stays registered at github until you remove it there"]
    assert temp.calls[-1][4] == ""  # no owner: temp.py reads GENKEY_TEMP_OWNER itself


def test_revoke_nothing_and_a_refusal(fakes, capsys):
    temp, _ = fakes
    assert run(capsys, "revoke", "--name", "ci", "--dir", temp.dir)[:2] == (0, "no temporary key to revoke\n")
    code, _out, err = run(capsys, "revoke", "--name", "zz", "--dir", temp.dir)
    assert code == 1 and err == "genkey: the key folder of zz does not exist: nothing to serve\n"


def test_revoke_dry_run_prints_the_bash_of_temp(fakes, capsys):
    temp, _ = fakes
    temp.bash = ["SSH_AUTH_SOCK=/t/ci.sock ssh-add -d /t/ci/org1/repo1/key.pub", "rm -f /t/ci/org1/repo1/key /t/ci/org1/repo1/key.pub"]
    code, out, _ = run(capsys, "revoke", "--name", "ci", "--dir", temp.dir, "--dry-run")
    assert code == 0 and out.splitlines() == temp.bash
    assert [c[0] for c in temp.calls] == ["plan_revoke"]


def test_expire(fakes, capsys):
    temp, _ = fakes
    temp.keys = [make_key()]
    temp.back = [make_key(state="expired", fp="")]
    temp.notes = ["stopped the agent of ci: no key is left"]
    code, out, _ = run(capsys, "expire", "--dir", temp.dir)
    assert code == 0
    assert out.splitlines()[0] == "expired org1/repo1 of ci (ended 2026-12-23T22:00:00Z)"
    assert out.splitlines()[-1].startswith("warning: the public key stays registered at github")
    temp.back = []
    assert run(capsys, "expire", "--dir", temp.dir)[1] == "no temporary key has expired\n"
    temp.bash = ["rm -f x"]
    assert run(capsys, "expire", "--dir", temp.dir, "--dry-run")[1] == "rm -f x\n"


def test_agent_prints_socket_lines_and_config(fakes, capsys):
    temp, agent = fakes
    temp.keys = [make_key(repo="repo1")]
    code, out, _ = run(capsys, "agent", "--name", "ci", "--dir", temp.dir)
    assert code == 0
    lines = out.splitlines()
    assert lines[0] == f"SSH_AUTH_SOCK={temp.dir}/ci.sock"
    assert lines[1] == "agent of ci: started"
    assert lines[2] == "added org1/repo1 until 2026-12-23T22:00:00Z (43200 seconds)"
    assert "Host github-ci-org1-repo1" in out
    assert agent.calls == [("serve", "ci", ["repo1"], None, False)]  # no --lifetime: none


def test_agent_lifetime_reused_and_held_and_expired(fakes, capsys):
    temp, agent = fakes
    temp.keys = [make_key(repo="repo1"), make_key(repo="repo2", state="expired")]
    agent.started = False
    agent.lines = [("already held", temp.keys[0], 0), ("expired", temp.keys[1], 0)]
    code, out, _ = run(capsys, "agent", "--name", "ci", "--lifetime", "30m", "--dir", temp.dir)
    assert code == 0
    assert "agent of ci: reused" in out and "already held org1/repo1" in out and "expired org1/repo2: not added" in out
    assert "Host github-ci-org1-repo1" in out and "repo2" not in out.split("Host ", 1)[1]
    assert agent.calls[0][3] == dt.timedelta(minutes=30)


def test_agent_ssh_config_file(fakes, capsys, tmp_path):
    temp, _ = fakes
    temp.keys = [make_key()]
    target = tmp_path / "ci.conf"
    code, out, _ = run(capsys, "agent", "--name", "ci", "--dir", temp.dir, "--ssh-config", str(target))
    assert code == 0 and f"ssh_config lines written to {target}" in out and "Host github" not in out
    assert "Host github-ci-org1-repo1" in target.read_text()
    assert target.stat().st_mode & 0o777 == 0o600


def test_agent_ssh_config_never_follows_a_link(fakes, capsys, tmp_path):
    temp, agent = fakes
    temp.keys = [make_key()]
    victim = tmp_path / "victim"
    victim.write_text("keep")
    (tmp_path / ".ci.conf.genkey-tmp").symlink_to(victim)  # planted at the temp name
    target = tmp_path / "ci.conf"
    code, _, err = run(capsys, "agent", "--name", "ci", "--dir", temp.dir, "--ssh-config", str(target))
    assert code == 0, err
    assert victim.read_text() == "keep" and not (tmp_path / ".ci.conf.genkey-tmp").exists()
    assert "Host github-ci-org1-repo1" in target.read_text() and not target.is_symlink()
    link = tmp_path / "link.conf"
    link.symlink_to(victim)
    agent.calls.clear()
    code, _, err = run(capsys, "agent", "--name", "ci", "--dir", temp.dir, "--ssh-config", str(link))
    assert code == 1 and "is a symbolic link: nothing was written" in err
    assert victim.read_text() == "keep" and not agent.calls


def test_agent_refuses_the_users_ssh_config_and_a_git_work_tree(fakes, capsys, tmp_path):
    temp, agent = fakes
    temp.keys = [make_key()]
    (Path.home() / ".ssh").mkdir()
    code, _, err = run(capsys, "agent", "--name", "ci", "--dir", temp.dir, "--ssh-config", str(Path.home() / ".ssh" / "config"))
    assert code == 1 and "~/.ssh/config: genkey never writes there" in err
    tree = tmp_path / "work"
    (tree / ".git").mkdir(parents=True)
    code, _, err = run(capsys, "agent", "--name", "ci", "--dir", temp.dir, "--ssh-config", str(tree / "ssh.conf"))
    assert code == 1 and "sits inside a git work tree" in err
    assert not agent.calls and not (tree / "ssh.conf").exists()


def test_agent_refusals_come_before_anything_starts(fakes, capsys):
    temp, agent = fakes
    temp.keys = [make_key()]
    code, _, err = run(capsys, "agent", "--name", "ci", "--name", "x" * 13, "--dir", temp.dir)
    assert code == 1 and "socket path" in err and not agent.calls
    code, _, err = run(capsys, "agent", "--name", "ci", "--name", "zz", "--dir", temp.dir)
    assert code == 1 and "the key folder of zz does not exist" in err and not agent.calls
    temp.keys = []
    code, _, err = run(capsys, "agent", "--name", "ci", "--dir", temp.dir)
    assert code == 1 and "the name ci has no live key" in err and not agent.calls


def test_agent_dry_run_prints_bash_and_starts_nothing(fakes, capsys):
    temp, agent = fakes
    temp.keys = [make_key()]
    code, out, _ = run(capsys, "agent", "--name", "ci", "--dir", temp.dir, "--dry-run")
    assert code == 0
    lines = out.splitlines()
    assert lines[0] == f"ssh-agent -a {temp.dir}/ci.sock"
    assert lines[1] == f"SSH_AUTH_SOCK={temp.dir}/ci.sock ssh-add -t 43200 /t/ci/org1/repo1/key"
    assert agent.calls[0][-1] is True


def test_two_names_one_agent_each(fakes, capsys):
    temp, agent = fakes
    (Path(temp.dir) / "ops").mkdir()
    temp.keys = [make_key(name="ci"), make_key(name="ops", repo="repo9")]
    code, out, _ = run(capsys, "agent", "--name", "ci", "--name", "ops", "--dir", temp.dir)
    assert code == 0 and [c[1] for c in agent.calls] == ["ci", "ops"]
    assert out.count("SSH_AUTH_SOCK=") == 2


def test_nothing_printed_holds_an_email_or_a_password(fakes, capsys):
    temp = fakes[0]
    temp.keys = [make_key()]
    temp.back = [make_key()]
    for argv in (["create", "--name", "ci", "--repo", "org1/repo1", "--dir", temp.dir], ["list", "--dir", temp.dir],
                 ["agent", "--name", "ci", "--dir", temp.dir], ["revoke", "--name", "ci", "--dir", temp.dir]):
        _, out, err = run(capsys, *argv)
        assert "@" not in out + err and "password" not in (out + err).lower()


def test_no_password_is_asked(fakes, capsys, monkeypatch):
    import getpass

    monkeypatch.setattr(getpass, "getpass", lambda *a, **k: pytest.fail("a password was asked"))
    run(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", fakes[0].dir)
    run(capsys, "list", "--dir", fakes[0].dir)


def test_the_caller_agent_is_never_read(fakes, capsys, monkeypatch):
    monkeypatch.setenv("SSH_AUTH_SOCK", "/nonexistent/owner-agent")
    seen = []
    real_run = subprocess.run
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: seen.append(a) or real_run(*a, **k))
    fakes[0].keys = [make_key()]
    run(capsys, "list", "--dir", fakes[0].dir)
    run(capsys, "agent", "--name", "ci", "--dir", fakes[0].dir)
    assert seen == []


def test_help_names_the_temp_commands(capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(["temp", "--help"])
    assert stop.value.code == 0
    out = capsys.readouterr().out
    for word in ("create", "list", "revoke", "expire", "agent"):
        assert word in out
    with pytest.raises(SystemExit):
        cli.main(["temp", "create", "--help"])
    text = capsys.readouterr().out
    for flag in ("--name", "--repo", "--owner", "--provider", "--lifetime", "--dir", "--dry-run"):
        assert flag in text
    assert "GENKEY_TEMP_OWNER" in text


def test_list_prints_the_skipped_folders_on_stderr(fakes, capsys):
    temp, _ = fakes
    temp.list_notes = ["skipped ci/org1/repo9: meta.toml cannot be read"]
    code, out, err = run(capsys, "list", "--dir", temp.dir)
    assert code == 0 and out == "no temporary key here\n" and err == "skipped ci/org1/repo9: meta.toml cannot be read\n"
