"""temp.py (L1): the layout, the refusals, the dry run, list, revoke and expire, with a fake runner and a fixed clock."""

import os
import re
import shutil
import stat
import subprocess
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sshKeyGen import temp
from sshKeyGen.keygen import KeyGenError, fingerprint
from sshKeyGen.temp import TempError

NOW = datetime(2026, 12, 23, 10, 0, 0, tzinfo=UTC)
PUBLIC = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGZha2VmYWtlZmFrZWZha2VmYWtlZmFrZWZha2VmYWtlZmFr"


def clock(moment=NOW):
    return lambda: moment


@pytest.fixture(autouse=True)
def no_owner_env(monkeypatch):
    monkeypatch.delenv("GENKEY_TEMP_OWNER", raising=False)
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)


@pytest.fixture
def base(tmp_path):
    folder = tmp_path / "keys"
    folder.mkdir(mode=0o700)
    return folder


class FakeRunner:
    """Stands in for ssh-keygen: writes a private file and a public file, in the default (loose) modes."""

    def __init__(self, fail=""):
        self.calls = []
        self.fail = fail

    def __call__(self, argv, **kwargs):
        self.calls.append(list(argv))
        assert argv[0] == "ssh-keygen"
        assert "SSH_AUTH_SOCK" not in kwargs.get("env", {})
        if self.fail:
            return subprocess.CompletedProcess(argv, 1, "", self.fail + "\nsecond line")
        target = Path(argv[argv.index("-f") + 1])
        target.write_text("PRIVATE\n")
        Path(str(target) + ".pub").write_text(PUBLIC + " " + argv[argv.index("-C") + 1] + "\n")
        return subprocess.CompletedProcess(argv, 0, "", "")


class FakeAgent:
    """Stands in for tempagent: records the order and checks the key files still exist when a key is taken out."""

    def __init__(self, outcome="removed", empty=True):
        self.events = []
        self.outcome = outcome
        self.empty = empty

    def take_out(self, directory, name, key, *, runner=None):
        assert (key.folder / "key").exists() and (key.folder / "key.pub").exists()
        self.events.append(("take_out", name, key.owner, key.repo))
        return self.outcome

    def stop_if_empty(self, directory, name, *, runner=None):
        self.events.append(("stop_if_empty", name))
        return self.empty


def make(base, name="ci", repos=("org1/repo1",), lifetime=temp.LIFETIME_DEFAULT, runner=None, **kw):
    return temp.create(base, name, repos, lifetime, now=clock(), runner=runner or FakeRunner(), **kw)


def tree(path):
    return sorted(str(p.relative_to(path)) for p in path.rglob("*"))


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


# ------------------------------------------------------------------ lifetime, alias, repositories


@pytest.mark.parametrize("text,expected", [("30m", timedelta(minutes=30)), ("12h", timedelta(hours=12)),
                                           ("7d", timedelta(days=7)), ("1m", timedelta(minutes=1)),
                                           ("30d", timedelta(days=30)), ("720h", timedelta(days=30))])
def test_lifetime_ok(text, expected):
    assert temp.parse_lifetime(text) == expected


@pytest.mark.parametrize("text", ["", "0m", "0d", "31d", "721h", "43201m", "12", "h", "-1h", "1.5h", "1 h", "12H", "07d"])
def test_lifetime_refused(text):
    with pytest.raises(TempError, match="30m, 12h or 7d, from 1m to 30d"):
        temp.parse_lifetime(text)


def test_alias_is_lower_case():
    assert temp.alias("github", "ci", "org1", "repo1") == "github-ci-org1-repo1"
    assert temp.alias("GitHub", "ci", "Org1", "Repo1") == "github-ci-org1-repo1"


def test_resolve_repos():
    assert temp.resolve_repos(["repo1", "org2/repo2"], "org1") == [("org1", "repo1"), ("org2", "repo2")]


def test_resolve_bare_without_owner():
    with pytest.raises(TempError, match="the repository repo1 has no owner: give --owner OWNER or write OWNER/NAME"):
        temp.resolve_repos(["repo1"], "")


def test_resolve_refuses_duplicate_and_bad_names():
    with pytest.raises(TempError, match="given twice"):
        temp.resolve_repos(["org1/repo1", "repo1"], "org1")
    with pytest.raises(KeyGenError):
        temp.resolve_repos(["org1/repo1/x"], "org1")
    with pytest.raises(KeyGenError):
        temp.resolve_repos(["-bad/repo1"], "org1")


# ------------------------------------------------------------------ check_dir


def test_check_dir_ok_and_creates_last_folder(tmp_path):
    new = tmp_path / "new"
    assert temp.check_dir(new, create=False) == new and not new.exists()
    assert temp.check_dir(new, create=True) == new
    assert mode(new) == 0o700


def test_check_dir_missing_parent(tmp_path):
    with pytest.raises(TempError, match="does not exist: nothing was written"):
        temp.check_dir(tmp_path / "a" / "b", create=True)


def test_check_dir_readable_by_others(tmp_path):
    loose = tmp_path / "loose"
    loose.mkdir()
    loose.chmod(0o755)
    with pytest.raises(TempError, match="is readable by others: chmod 700 it"):
        temp.check_dir(loose, create=False)


def test_check_dir_in_git_work_tree(tmp_path):
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    with pytest.raises(TempError, match="sits inside a git work tree: nothing was written"):
        temp.check_dir(tmp_path / "repo" / "keys", create=True)
    assert not (tmp_path / "repo" / "keys").exists()


def test_check_dir_is_a_file(tmp_path):
    (tmp_path / "f").write_text("x")
    with pytest.raises(TempError, match="is not a folder"):
        temp.check_dir(tmp_path / "f", create=False)


# ------------------------------------------------------------------ create


def test_create_layout_modes_and_meta(base):
    runner = FakeRunner()
    keys = make(base, repos=("org1/repo1", "org1/repo2"), runner=runner)
    assert [k.repo for k in keys] == ["repo1", "repo2"]
    folder = base / "ci" / "org1" / "repo1"
    assert mode(base / "ci") == mode(base / "ci" / "org1") == mode(folder) == 0o700
    assert mode(folder / "key") == 0o600 and mode(folder / "meta.toml") == 0o600 and mode(folder / "key.pub") == 0o644
    meta = tomllib.loads((folder / "meta.toml").read_text())
    assert meta["name"] == "ci" and meta["repo"] == "org1/repo1" and meta["provider"] == "github"
    assert meta["created"] == "2026-12-23T10:00:00Z" and meta["expires"] == "2026-12-23T22:00:00Z"
    assert re.fullmatch(r"[0-9a-f]{8}", meta["serial"])
    assert "revoked" not in meta and "expired" not in meta
    key = keys[0]
    assert key.state == "live" and key.public == PUBLIC + " temp-ci-org1-repo1"
    assert key.fingerprint == fingerprint(key.public) and key.folder == folder and key.serial == meta["serial"]
    assert runner.calls[0] == ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "temp-ci-org1-repo1",
                               "-f", str(folder / "key")]
    assert keys[0].serial != keys[1].serial


def test_create_end_date_is_now_plus_lifetime(base):
    key = make(base, lifetime=timedelta(days=7))[0]
    assert key.created == NOW and key.expires == NOW + timedelta(days=7)


def test_create_makes_missing_last_folder(tmp_path):
    new = tmp_path / "fresh"
    make(new)
    assert mode(new) == 0o700 and (new / "ci" / "org1" / "repo1" / "key").exists()


def test_create_bare_name_with_owner_and_env(base, monkeypatch):
    assert make(base, repos=("repo1",), owner="org1")[0].owner == "org1"
    shutil.rmtree(base / "ci")
    monkeypatch.setenv("GENKEY_TEMP_OWNER", "org2")
    assert make(base, repos=("repo1",))[0].owner == "org2"


def test_create_provider_other_than_default(base):
    key = make(base, provider="gitlab")[0]
    assert key.provider == "gitlab"
    assert tomllib.loads((key.folder / "meta.toml").read_text())["provider"] == "gitlab"


@pytest.mark.parametrize("kwargs,match", [
    ({"name": "Bad Name"}, "level must be"),
    ({"name": "x" * 17}, "level must be"),
    ({"name": ""}, "level must be"),
    ({"provider": "nowhere"}, "the provider is one of"),
    ({"repos": ("repo1",)}, "has no owner"),
    ({"repos": ("org1/repo1", "org1/repo1")}, "given twice"),
    ({"repos": ("org1/Repo1", "org1/repo1")}, "give one alias"),
    ({"repos": ()}, "at least one repository"),
    ({"lifetime": timedelta(days=31)}, "from 1m to 30d"),
    ({"lifetime": timedelta(0)}, "from 1m to 30d"),
    ({"lifetime": timedelta(seconds=59)}, "from 1m to 30d"),
])
def test_create_refusals_write_nothing(base, kwargs, match):
    runner = FakeRunner()
    args = {"name": "ci", "repos": ("org1/repo1",)} | kwargs
    with pytest.raises(KeyGenError, match=match):
        temp.create(base, args.pop("name"), args.pop("repos"), now=clock(), runner=runner, **args)
    assert tree(base) == [] and runner.calls == []


def test_create_refuses_dir_in_git_work_tree(tmp_path):
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    runner = FakeRunner()
    with pytest.raises(TempError, match="git work tree"):
        temp.create(tmp_path / "repo" / "keys", "ci", ["org1/repo1"], now=clock(), runner=runner)
    assert tree(tmp_path / "repo" / ".git") == [] and runner.calls == []


def test_create_refuses_dir_readable_by_others(tmp_path):
    loose = tmp_path / "loose"
    loose.mkdir()
    loose.chmod(0o750)
    with pytest.raises(TempError, match="readable by others"):
        make(loose)
    assert tree(loose) == []


def test_create_refuses_missing_parent(tmp_path):
    with pytest.raises(TempError, match="does not exist"):
        make(tmp_path / "a" / "b")
    assert not (tmp_path / "a").exists()


def test_create_refuses_long_socket_path(tmp_path):
    deep = tmp_path / ("d" * 60) / ("e" * 60)
    deep.mkdir(parents=True, mode=0o700)
    runner = FakeRunner()
    with pytest.raises(TempError, match=r"the socket path would be \d+ bytes: the limit is 100; use a shorter --dir"):
        temp.create(deep, "ci", ["org1/repo1"], now=clock(), runner=runner)
    assert tree(deep) == [] and runner.calls == []


def test_create_refuses_live_key_then_accepts_after_revoke(base):
    make(base)
    runner = FakeRunner()
    with pytest.raises(TempError, match="a key for org1/repo1 already exists under ci: revoke it first"):
        make(base, runner=runner)
    assert runner.calls == []
    temp.revoke(base, "ci", now=clock(), agent=FakeAgent())
    again = make(base)[0]  # a tombstone is replaced
    meta = tomllib.loads((again.folder / "meta.toml").read_text())
    assert "revoked" not in meta and meta["serial"] == again.serial


def test_create_refuses_key_past_its_date_not_yet_taken_back(base):
    make(base, lifetime=timedelta(minutes=1))
    with pytest.raises(TempError, match="already exists"):
        temp.create(base, "ci", ["org1/repo1"], now=clock(NOW + timedelta(hours=1)), runner=FakeRunner())


def test_create_same_repo_under_two_names(base):
    make(base, name="ci")
    make(base, name="web")
    assert (base / "web" / "org1" / "repo1" / "key").exists()


def test_create_ssh_keygen_failure_removes_what_it_made(base):
    runner = FakeRunner(fail="boom")
    with pytest.raises(TempError, match="^ssh-keygen failed: boom$"):
        make(base, repos=("org1/repo1", "org1/repo2"), runner=runner)
    assert tree(base) == []


def test_create_failure_on_second_key_removes_the_first_too(base):
    first = FakeRunner()

    def runner(argv, **kw):
        if "repo2" in argv[argv.index("-C") + 1]:
            return subprocess.CompletedProcess(argv, 1, "", "no space")
        return first(argv, **kw)

    with pytest.raises(TempError, match="ssh-keygen failed: no space"):
        make(base, repos=("org1/repo1", "org1/repo2"), runner=runner)
    assert tree(base) == []


def test_create_failure_keeps_an_older_tombstone(base):
    make(base)
    temp.revoke(base, "ci", now=clock(), agent=FakeAgent())
    with pytest.raises(TempError, match="ssh-keygen failed"):
        make(base, runner=FakeRunner(fail="boom"))
    assert "revoked" in tomllib.loads((base / "ci" / "org1" / "repo1" / "meta.toml").read_text())


def test_create_ssh_keygen_missing(base):
    def runner(argv, **kw):
        raise FileNotFoundError("ssh-keygen")

    with pytest.raises(TempError, match="ssh-keygen failed"):
        make(base, runner=runner)
    assert tree(base) == []


def test_create_dry_run_writes_nothing(base):
    runner = FakeRunner()
    keys = make(base, dry_run=True, runner=runner)
    assert [(k.owner, k.repo, k.expires) for k in keys] == [("org1", "repo1", NOW + timedelta(hours=12))]
    assert tree(base) == [] and runner.calls == []


def test_create_dry_run_makes_no_folder(tmp_path):
    make(tmp_path / "fresh", dry_run=True)
    assert not (tmp_path / "fresh").exists()


# ------------------------------------------------------------------ the dry-run bash


def test_plan_create_is_plain_bash(base, monkeypatch):
    monkeypatch.setattr(temp.secrets, "token_hex", lambda n: "a1b2c3d4")
    lines = temp.plan_create(base, "ci", ["org1/repo1"], now=clock())
    folder = base / "ci" / "org1" / "repo1"
    assert lines == [
        f"mkdir -p -m 700 {base}", f"mkdir -p -m 700 {base}/ci", f"mkdir -p -m 700 {base}/ci/org1",
        f"mkdir -p -m 700 {folder}",
        f"ssh-keygen -q -t ed25519 -N '' -C temp-ci-org1-repo1 -f {folder}/key",
        f"cat > {folder}/meta.toml <<'EOF'",
        'name = "ci"', 'repo = "org1/repo1"', 'provider = "github"', 'created = "2026-12-23T10:00:00Z"',
        'expires = "2026-12-23T22:00:00Z"', 'serial = "a1b2c3d4"', "EOF",
        f"chmod 600 {folder}/key {folder}/meta.toml",
    ]
    assert tree(base) == []


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="ssh-keygen is not installed")
def test_plan_create_bash_run_by_hand_gives_the_same_layout(base, tmp_path):
    bash = "\n".join(temp.plan_create(base, "ci", ["org1/repo1", "org1/repo2"], now=clock()))
    subprocess.run(["bash", "-e", "-c", bash], check=True, env={"PATH": os.environ["PATH"], "HOME": str(tmp_path)})
    listed = temp.list_keys(base, now=clock())
    assert [(k.owner, k.repo, k.state) for k in listed] == [("org1", "repo1", "live"), ("org1", "repo2", "live")]
    for key in listed:
        assert mode(key.folder / "key") == 0o600 and mode(key.folder / "meta.toml") == 0o600
        assert key.fingerprint.startswith("SHA256:")
    assert mode(base / "ci" / "org1") == 0o700 and listed[0].expires == NOW + timedelta(hours=12)


def test_plan_create_runs_every_refusal(base):
    with pytest.raises(TempError, match="has no owner"):
        temp.plan_create(base, "ci", ["repo1"], now=clock())
    with pytest.raises(TempError, match="from 1m to 30d"):
        temp.plan_create(base, "ci", ["org1/repo1"], timedelta(days=40), now=clock())


# ------------------------------------------------------------------ real ssh-keygen


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="ssh-keygen is not installed")
def test_create_with_real_ssh_keygen(base):
    key = temp.create(base, "ci", ["org1/repo1"], now=clock())[0]
    assert mode(key.folder / "key") == 0o600 and mode(key.folder / "key.pub") == 0o644
    shown = subprocess.run(["ssh-keygen", "-l", "-f", str(key.folder / "key.pub")], capture_output=True, text=True,
                           check=True).stdout
    assert key.fingerprint in shown and "temp-ci-org1-repo1" in shown and "ED25519" in shown
    # no passphrase: the private key can be read to give its public half
    derived = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", str(key.folder / "key")], capture_output=True,
                             text=True, check=True).stdout
    assert derived.split()[:2] == key.public.split()[:2]


# ------------------------------------------------------------------ list


def test_list_sorted_and_states(base):
    make(base, name="web", repos=("org1/repo2",), lifetime=timedelta(minutes=5))
    make(base, name="ci", repos=("org1/repo2", "org1/repo1"))
    keys = temp.list_keys(base, now=clock())
    assert [(k.name, k.repo, k.state) for k in keys] == [("ci", "repo1", "live"), ("ci", "repo2", "live"),
                                                         ("web", "repo2", "live")]
    later = temp.list_keys(base, now=clock(NOW + timedelta(minutes=5)))
    assert [(k.name, k.state) for k in later if k.name == "web"] == [("web", "expired")]  # end date not after now
    assert [k.state for k in later if k.name == "ci"] == ["live", "live"]


def test_list_by_name_and_empty(base):
    make(base, name="web")
    make(base, name="ci")
    assert [k.name for k in temp.list_keys(base, "web", now=clock())] == ["web"]
    assert temp.list_keys(base, "none", now=clock()) == []
    assert temp.list_keys(base / "absent", now=clock()) == []


def test_list_skips_a_bad_meta_and_says_so(base):
    make(base)
    bad = base / "ci" / "org1" / "repoX"
    bad.mkdir(mode=0o700)
    (bad / "meta.toml").write_text("this is [not toml")
    wrong = base / "ci" / "org1" / "repoY"
    wrong.mkdir(mode=0o700)
    (wrong / "meta.toml").write_text('name = "ci"\nrepo = "org1/other"\ncreated = "2026-12-23T10:00:00Z"\n'
                                     'expires = "2026-12-23T22:00:00Z"\n')
    notes = []
    keys = temp.list_keys(base, now=clock(), notes=notes)
    assert [k.repo for k in keys] == ["repo1"]
    assert sorted(notes) == ["skipped ci/org1/repoX: meta.toml is not readable",
                             "skipped ci/org1/repoY: meta.toml names another key"]


def test_list_a_hand_made_key(base):
    folder = base / "hand" / "org9" / "repo9"
    folder.mkdir(parents=True, mode=0o700)
    (folder / "key").write_text("PRIVATE\n")
    (folder / "key.pub").write_text(PUBLIC + " by-hand\n")
    (folder / "meta.toml").write_text('name = "hand"\nrepo = "org9/repo9"\nprovider = "gitlab"\n'
                                      'created = "2026-12-23T09:00:00Z"\nexpires = "2026-12-23T23:00:00Z"\n'
                                      'unknown = "ignored"\n')
    (base / "hand.sock").write_text("")  # a socket or pid file beside the folders is not a key
    (base / "hand.pid").write_text("1\n")
    key = temp.list_keys(base, now=clock())[0]
    assert (key.name, key.owner, key.repo, key.provider, key.serial, key.state) == ("hand", "org9", "repo9", "gitlab", "", "live")
    assert key.expires == datetime(2026, 12, 23, 23, tzinfo=UTC) and key.fingerprint == fingerprint(key.public)


def test_list_a_native_toml_date(base):
    folder = base / "hand" / "org9" / "repo9"
    folder.mkdir(parents=True, mode=0o700)
    (folder / "meta.toml").write_text('name = "hand"\nrepo = "org9/repo9"\ncreated = 2026-12-23T09:00:00Z\n'
                                      'expires = 2026-12-23T23:00:00Z\n')
    key = temp.list_keys(base, now=clock())[0]
    assert key.public == "" and key.fingerprint == "" and key.provider == "github"


# ------------------------------------------------------------------ revoke


def test_revoke_takes_out_of_the_agent_then_removes_files_and_keeps_meta(base):
    keys = make(base, repos=("org1/repo1", "org1/repo2"))
    agent, notes = FakeAgent(), []
    done = temp.revoke(base, "ci", now=clock(NOW + timedelta(hours=1)), runner=FakeRunner(), agent=agent, notes=notes)
    assert [(k.repo, k.state) for k in done] == [("repo1", "revoked"), ("repo2", "revoked")]
    assert agent.events == [("take_out", "ci", "org1", "repo1"), ("take_out", "ci", "org1", "repo2"),
                            ("stop_if_empty", "ci")]
    assert notes == ["taken out of the agent of ci", "taken out of the agent of ci",
                     "stopped the agent of ci: no key is left"]
    for key in keys:
        assert not (key.folder / "key").exists() and not (key.folder / "key.pub").exists()
        text = (key.folder / "meta.toml").read_text()
        assert 'revoked = "2026-12-23T11:00:00Z"' in text and "PRIVATE" not in text and "ssh-ed25519" not in text
        assert tomllib.loads(text)["serial"] == key.serial
    listed = temp.list_keys(base, now=clock())
    assert [k.state for k in listed] == ["revoked", "revoked"] and listed[0].public == ""


def test_revoke_one_repository_only(base):
    make(base, repos=("org1/repo1", "org1/repo2"))
    agent = FakeAgent(empty=False)
    notes = []
    done = temp.revoke(base, "ci", ["repo2"], owner="org1", now=clock(), agent=agent, notes=notes)
    assert [k.repo for k in done] == ["repo2"]
    assert [k.state for k in temp.list_keys(base, now=clock())] == ["live", "revoked"]
    assert notes == ["taken out of the agent of ci"]


def test_revoke_notes_for_other_outcomes(base):
    make(base)
    notes = []
    temp.revoke(base, "ci", now=clock(), agent=FakeAgent(outcome="not held", empty=False), notes=notes)
    assert notes == []
    make(base)
    temp.revoke(base, "ci", now=clock(), agent=FakeAgent(outcome="agent stopped", empty=False), notes=notes)
    assert notes == ["stopped the agent of ci: a key could not be taken out of it"]


def test_revoke_only_one_name(base):
    make(base, name="ci")
    make(base, name="web")
    temp.revoke(base, "ci", now=clock(), agent=FakeAgent())
    assert {(k.name, k.state) for k in temp.list_keys(base, now=clock())} == {("ci", "revoked"), ("web", "live")}


def test_revoke_skips_a_key_already_taken_back(base):
    make(base)
    temp.revoke(base, "ci", now=clock(), agent=FakeAgent())
    agent = FakeAgent()
    assert temp.revoke(base, "ci", now=clock(), agent=agent) == []
    assert agent.events == []
    with pytest.raises(TempError, match="the name ci has no live key for org1/repo1"):
        temp.revoke(base, "ci", ["org1/repo1"], now=clock(), agent=agent)


def test_revoke_refusals(base):
    make(base)
    with pytest.raises(TempError, match="the key folder of web does not exist: nothing to serve"):
        temp.revoke(base, "web", now=clock(), agent=FakeAgent())
    with pytest.raises(TempError, match="has no live key for org1/other"):
        temp.revoke(base, "ci", ["org1/other"], now=clock(), agent=FakeAgent())
    with pytest.raises(TempError, match="has no owner"):
        temp.revoke(base, "ci", ["repo1"], now=clock(), agent=FakeAgent())
    with pytest.raises(KeyGenError):
        temp.revoke(base, "BAD NAME", now=clock(), agent=FakeAgent())
    assert (base / "ci" / "org1" / "repo1" / "key").exists()


def test_revoke_a_key_past_its_date_not_yet_taken_back(base):
    make(base, lifetime=timedelta(minutes=1))
    done = temp.revoke(base, "ci", now=clock(NOW + timedelta(hours=2)), agent=FakeAgent())
    assert [k.state for k in done] == ["revoked"]


def test_revoke_keeps_the_files_when_the_agent_step_fails(base):
    key = make(base)[0]

    class Broken(FakeAgent):
        def take_out(self, *a, **k):
            raise OSError("agent step failed")

    with pytest.raises(OSError):
        temp.revoke(base, "ci", now=clock(), agent=Broken())
    assert (key.folder / "key").exists() and "revoked" not in (key.folder / "meta.toml").read_text()


def test_revoke_dry_run_changes_nothing_and_prints_bash(base):
    key = make(base)[0]
    before = tree(base)
    agent = FakeAgent()
    done = temp.revoke(base, "ci", now=clock(), agent=agent, dry_run=True)
    assert [k.repo for k in done] == ["repo1"] and tree(base) == before and agent.events == []
    assert "revoked" not in (key.folder / "meta.toml").read_text()
    assert temp.plan_revoke(base, "ci", now=clock()) == [
        f"SSH_AUTH_SOCK={base}/ci.sock ssh-add -d {key.folder}/key.pub",
        f"rm -f {key.folder}/key {key.folder}/key.pub"]


def test_revoke_default_agent_is_tempagent(base, monkeypatch):
    import sys
    import types

    key = make(base)[0]
    fake = FakeAgent()
    module = types.ModuleType("sshKeyGen.tempagent")
    module.take_out, module.stop_if_empty = fake.take_out, fake.stop_if_empty
    monkeypatch.setitem(sys.modules, "sshKeyGen.tempagent", module)
    monkeypatch.setattr("sshKeyGen.tempagent", module, raising=False)
    temp.revoke(base, "ci", now=clock())
    assert fake.events[0] == ("take_out", "ci", "org1", "repo1") and not (key.folder / "key").exists()


# ------------------------------------------------------------------ expire


def test_expire_takes_exactly_the_keys_whose_end_is_not_after_now(base):
    make(base, name="ci", repos=("org1/old",), lifetime=timedelta(minutes=10))
    make(base, name="ci", repos=("org1/edge",), lifetime=timedelta(minutes=20))
    make(base, name="web", repos=("org1/new",), lifetime=timedelta(minutes=21))
    agent, notes = FakeAgent(empty=False), []
    at = NOW + timedelta(minutes=20)
    done = temp.expire(base, now=clock(at), agent=agent, notes=notes)
    assert [(k.name, k.repo, k.state) for k in done] == [("ci", "edge", "expired"), ("ci", "old", "expired")]
    states = {(k.name, k.repo): k.state for k in temp.list_keys(base, now=clock(at))}
    assert states == {("ci", "edge"): "expired", ("ci", "old"): "expired", ("web", "new"): "live"}
    assert (base / "web" / "org1" / "new" / "key").exists()
    text = (base / "ci" / "org1" / "edge" / "meta.toml").read_text()
    assert 'expired = "2026-12-23T10:20:00Z"' in text and "PRIVATE" not in text
    assert not (base / "ci" / "org1" / "edge" / "key").exists()
    assert ("stop_if_empty", "ci") in agent.events and ("stop_if_empty", "web") not in agent.events


def test_expire_nothing_to_take_back(base):
    make(base)
    agent = FakeAgent()
    assert temp.expire(base, now=clock(), agent=agent) == []
    assert agent.events == []


def test_expire_twice_is_a_noop(base):
    make(base, lifetime=timedelta(minutes=1))
    later = clock(NOW + timedelta(hours=1))
    assert len(temp.expire(base, now=later, agent=FakeAgent())) == 1
    assert temp.expire(base, now=later, agent=FakeAgent()) == []


def test_expire_leaves_a_revoked_key_alone(base):
    make(base, lifetime=timedelta(minutes=1))
    temp.revoke(base, "ci", now=clock(), agent=FakeAgent())
    assert temp.expire(base, now=clock(NOW + timedelta(days=1)), agent=FakeAgent()) == []
    assert "revoked" in (base / "ci" / "org1" / "repo1" / "meta.toml").read_text()
    assert "expired" not in tomllib.loads((base / "ci" / "org1" / "repo1" / "meta.toml").read_text())


def test_expire_dry_run(base):
    key = make(base, lifetime=timedelta(minutes=1))[0]
    agent = FakeAgent()
    at = clock(NOW + timedelta(hours=1))
    assert [k.repo for k in temp.expire(base, now=at, agent=agent, dry_run=True)] == ["repo1"]
    assert (key.folder / "key").exists() and agent.events == []
    assert temp.plan_expire(base, now=at) == [f"SSH_AUTH_SOCK={base}/ci.sock ssh-add -d {key.folder}/key.pub",
                                              f"rm -f {key.folder}/key {key.folder}/key.pub"]


def test_expire_missing_folder(tmp_path):
    with pytest.raises(TempError, match="does not exist"):
        temp.expire(tmp_path / "absent", now=clock(), agent=FakeAgent())


def test_expire_a_hand_made_key(base):
    folder = base / "hand" / "org9" / "repo9"
    folder.mkdir(parents=True, mode=0o700)
    (folder / "key").write_text("PRIVATE\n")
    (folder / "key.pub").write_text(PUBLIC + " by-hand\n")
    (folder / "meta.toml").write_text('name = "hand"\nrepo = "org9/repo9"\ncreated = "2026-12-23T09:00:00Z"\n'
                                      'expires = "2026-12-23T09:30:00Z"\n')
    assert [k.repo for k in temp.expire(base, now=clock(), agent=FakeAgent())] == ["repo9"]
    assert not (folder / "key").exists() and 'expired = "2026-12-23T10:00:00Z"' in (folder / "meta.toml").read_text()


# ------------------------------------------------------------------ the caller's agent, the vocabulary


def test_the_callers_agent_is_never_read(base, monkeypatch):
    monkeypatch.setenv("SSH_AUTH_SOCK", "/nonexistent/owner.sock")
    seen = []

    def runner(argv, **kw):
        seen.append(kw)
        return FakeRunner()(argv, **kw)

    make(base, runner=runner)
    assert all("env" not in kw or "SSH_AUTH_SOCK" not in kw["env"] for kw in seen)


def test_module_and_tests_hold_no_banned_word():
    """S24: none of the four banned words (built below, case-insensitive) is in the module or in this file.
    ``User git`` in ssh_config text is no such word: the word ``user`` alone is allowed."""
    banned = re.compile("|".join(("pro" + "file", "tw" + "in", "acc" + "ount", "log" + "in")), re.IGNORECASE)
    here = Path(__file__).resolve()
    for path in (here.parents[1] / "src" / "sshKeyGen" / "temp.py", here):
        hits = [line for line in path.read_text().splitlines() if banned.search(line)]
        assert hits == [], (path.name, hits)
