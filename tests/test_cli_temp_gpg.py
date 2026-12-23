"""The gpg side of ``genkey temp`` in the CLI (lane L3), against in-memory stand-ins for ``temp`` and ``tempgpg``.

The real modules have their own tests and ``test_e2e_temp_gpg.py``; here only what the CLI does is tested: the arguments, the
kind, the printed lines, the relock cap at the end date of the key, the refusals and the exit codes.
"""

import dataclasses
import datetime as dt
import json
import subprocess
from pathlib import Path

import pytest

from sshKeyGen import cli

from .test_cli_temp import NOW, FakeAgent, FakeTemp, TempError, make_key

FP = "0123456789ABCDEF0123456789ABCDEF01234567"
FP2 = "89ABCDEF0123456789ABCDEF0123456789ABCDEF"
ARMOR = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----"


@dataclasses.dataclass(frozen=True)
class GKey:
    name: str
    owner: str
    repo: str
    provider: str
    created: dt.datetime
    expires: dt.datetime
    serial: str
    folder: Path
    state: str = "live"
    public: str = ARMOR
    fingerprint: str = FP
    kind: str = "gpg"


def gkey(name="ci", repo="repo1", state="live", ends=dt.timedelta(hours=12), fp=FP, owner="org1"):
    return GKey(name, owner, repo, "github", NOW, NOW + ends, "a1b2c3d4", Path(f"/t/{name}/{owner}/{repo}"), state, ARMOR, fp)


class FakeGpgTemp(FakeTemp):
    def check_kind(self, kind):
        if kind not in ("ssh", "gpg"):
            raise TempError("the kind is ssh or gpg")
        return kind

    @staticmethod
    def resolve_repos(repos, owner):
        out = []
        for item in repos:
            if "/" not in item and not owner:
                raise TempError(f"the repository {item} has no owner: give --owner OWNER or write OWNER/NAME")
            out.append(tuple(item.split("/")) if "/" in item else (owner, item))
        return out

    def create(self, directory, name, repos, lifetime, **kw):
        self.calls.append(("create", name, list(repos), kw.get("kind", "ssh")))
        if kw.get("kind", "ssh") == "ssh":
            return [make_key(name=name, repo=r.split("/")[-1]) for r in repos]
        return [gkey(name, r.split("/")[-1], fp=FP) for r in repos]

    def plan_create(self, directory, name, repos, lifetime, **kw):
        self.calls.append(("plan", name, kw.get("kind", "ssh")))
        return ["gpg --quick-generate-key"]

    def revoke(self, directory, name, repos=(), *, owner="", now, runner=None, dry_run=False, agent=None, notes=None, kind=""):
        self.calls.append(("revoke", name, kind))
        notes.extend(self.notes)
        return list(self.back)

    def plan_revoke(self, directory, name, repos=(), *, owner="", now, kind=""):
        self.calls.append(("plan_revoke", name, kind))
        return list(self.bash)


class FakeTempGpg:
    def __init__(self):
        self.calls = []
        self.status = 0

    def unlock(self, work_tree, key, *, now, runner=None):
        self.calls.append(("unlock", Path(work_tree), key.fingerprint))

    def run(self, work_tree, key, argv, *, now, remain=None, runner=None):
        self.calls.append(("run", Path(work_tree), list(argv), remain))
        return self.status


@pytest.fixture
def fakes(monkeypatch, tmp_path):
    temp, agent, gpg_mod = FakeGpgTemp(), FakeAgent(), FakeTempGpg()
    monkeypatch.setattr(cli, "_temp_module", lambda: temp)
    monkeypatch.setattr(cli, "_tempagent_module", lambda: agent)
    monkeypatch.setattr(cli, "_tempgpg_module", lambda: gpg_mod)
    monkeypatch.setattr(cli, "_temp_now", lambda: NOW)
    monkeypatch.setattr(cli, "_now", lambda: dt.datetime(2026, 12, 23, 12, 0, 0))
    monkeypatch.delenv("GENKEY_TEMP_OWNER", raising=False)
    from sshKeyGen import secret

    monkeypatch.setattr(secret, "is_tmpfs", lambda path: False)
    keys = tmp_path / "t"
    keys.mkdir()
    temp.dir = str(keys)
    tree = tmp_path / "tree"
    tree.mkdir()
    subprocess.run(["git", "init", "-q", str(tree)], check=True)
    subprocess.run(["git", "-C", str(tree), "remote", "add", "origin", "https://example.invalid/org1/repo1.git"], check=True)
    temp.tree = str(tree)
    temp.agent = agent
    temp.keys = [gkey()]
    return temp, gpg_mod


def run(capsys, *argv):
    code = cli.main(["temp", *argv])
    out = capsys.readouterr()
    return code, out.out, out.err


def unlock(capsys, fakes, *extra, tree=True):
    temp, _ = fakes
    args = ["unlock", *([temp.tree] if tree else []), "--name", "ci", "--dir", temp.dir, *extra]
    return run(capsys, *args)


# ---- create --kind

def test_create_gpg_prints_the_fingerprint_the_armored_key_and_the_admin_line(fakes, capsys):
    temp, _ = fakes
    code, out, err = run(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--kind", "gpg", "--dir", temp.dir)
    assert code == 0
    assert out.splitlines() == [
        "org1/repo1 on github: /t/ci/org1/repo1  (gpg key)",
        f"fingerprint {FP}",
        "public key (give it to whoever adds it to the repository):",
        *ARMOR.splitlines(),
        ("it ends 2026-12-23T22:00:00Z; to add it, on the repository: "
         "genkey crypt-add-user REPO --public-key /t/ci/org1/repo1/gpg/public.gpg"),
    ]
    assert err.count("is not on a tmpfs") == 1
    assert temp.calls[0] == ("create", "ci", ["org1/repo1"], "gpg")


def test_the_advice_is_said_once_for_several_gpg_keys(fakes, capsys):
    temp, _ = fakes
    _, _, err = run(capsys, "create", "--name", "ci", "--repo", "org1/a", "--repo", "org1/b", "--kind", "gpg", "--dir", temp.dir)
    assert err.count("advice:") == 1


def test_create_without_kind_is_the_ssh_command_line_it_was(fakes, capsys):
    temp, _ = fakes
    code, out, _ = run(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", temp.dir)
    assert code == 0 and out.startswith("org1/repo1 on github") and "(gpg key)" not in out
    assert temp.calls[0][-1] == "ssh"  # the stand-in saw no kind


def test_create_kind_neither_ssh_nor_gpg_is_refused(fakes, capsys):
    temp, _ = fakes
    code, out, err = run(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--kind", "pgp", "--dir", temp.dir)
    assert code == 1 and "the kind is ssh or gpg" in err and out == "" and not temp.calls


def test_create_gpg_dry_run_prints_the_plan_and_makes_nothing(fakes, capsys):
    temp, _ = fakes
    code, out, _ = run(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--kind", "gpg", "--dir", temp.dir, "--dry-run")
    assert code == 0 and out == "gpg --quick-generate-key\n"
    assert temp.calls == [("plan", "ci", "gpg")]


# ---- list, revoke, expire, agent

def test_list_has_the_kind_column_last_and_a_gpg_key_has_no_agent(fakes, capsys):
    temp, _ = fakes
    ssh = make_key(repo="repo1", state="live")
    temp.keys = [gkey(), ssh]
    code, out, _ = run(capsys, "list", "--dir", temp.dir)
    rows = [line.split("\t") for line in out.splitlines()]
    assert code == 0 and rows[0] == ["NAME", "REPOSITORY", "FINGERPRINT", "ENDS", "STATE", "AGENT", "KIND"]
    by_kind = {row[-1]: row for row in rows[1:]}
    assert by_kind["gpg"][2] == FP and by_kind["gpg"][5] == "-"
    assert by_kind["ssh"][5] == "no agent"


def test_list_json_has_the_kind_and_sorts_by_name_repository_and_kind(fakes, capsys):
    temp, _ = fakes
    temp.keys = [gkey(), make_key(repo="repo1")]
    _, out, _ = run(capsys, "list", "--dir", temp.dir, "--json")
    rows = json.loads(out)
    assert [r["kind"] for r in rows] == ["gpg", "ssh"] and rows[0]["agent"] == "-" and rows[0]["fingerprint"] == FP


def test_revoke_a_gpg_key_says_it_is_still_a_user_and_gives_the_command(fakes, capsys):
    temp, _ = fakes
    temp.back = [gkey(state="revoked")]
    code, out, _ = run(capsys, "revoke", "--name", "ci", "--dir", temp.dir)
    assert code == 0
    assert out.splitlines() == [
        "revoked org1/repo1 of ci (gpg key)",
        (f"warning: {FP} is still a user of org1/repo1 until the repository's admin runs genkey crypt-remove-user REPO --gpg {FP}: "
         "a copy of its secret still unlocks until then, it keeps what it already read and the old history stays readable"),
    ]
    assert temp.calls == [("revoke", "ci", "")]  # no --kind: both kinds, nothing passed


def test_revoke_passes_the_kind_and_refuses_a_bad_one(fakes, capsys):
    temp, _ = fakes
    run(capsys, "revoke", "--name", "ci", "--kind", "gpg", "--dir", temp.dir)
    assert temp.calls == [("revoke", "ci", "gpg")]
    code, _, err = run(capsys, "revoke", "--name", "ci", "--kind", "x", "--dir", temp.dir)
    assert code == 1 and "the kind is ssh or gpg" in err


def test_revoke_of_both_kinds_ends_with_the_ssh_warning_once(fakes, capsys):
    temp, _ = fakes
    temp.back = [make_key(state="revoked"), gkey(state="revoked")]
    _, out, _ = run(capsys, "revoke", "--name", "ci", "--dir", temp.dir)
    lines = out.splitlines()
    assert lines[0] == "revoked org1/repo1 of ci" and lines[1] == "revoked org1/repo1 of ci (gpg key)"
    assert lines[2].startswith("warning: " + FP) and lines[-1] == "warning: the public key stays registered at github until you remove it there"
    assert sum(line.startswith("warning:") for line in lines) == 2


def test_expire_of_a_gpg_key(fakes, capsys):
    temp, _ = fakes
    temp.back = [gkey(state="expired")]
    code, out, _ = run(capsys, "expire", "--dir", temp.dir)
    assert code == 0
    assert out.splitlines()[0] == "expired org1/repo1 of ci (gpg key) (ended 2026-12-23T22:00:00Z)"
    assert f"genkey crypt-remove-user REPO --gpg {FP}" in out and "public key stays registered" not in out


def test_agent_with_only_gpg_keys_has_no_live_ssh_key(fakes, capsys):
    temp = fakes[0]
    agent = temp.agent
    (Path(temp.dir) / "ci").mkdir()
    code, _, err = run(capsys, "agent", "--name", "ci", "--dir", temp.dir)
    assert code == 1 and "the name ci has no live ssh key" in err and not agent.calls


def test_agent_serves_only_the_ssh_keys_of_a_name_that_has_both(fakes, capsys):
    temp = fakes[0]
    agent = temp.agent
    (Path(temp.dir) / "ci").mkdir()
    temp.keys = [gkey(), make_key(repo="repo2")]
    code, _, err = run(capsys, "agent", "--name", "ci", "--dir", temp.dir)
    assert code == 0, err
    assert agent.calls[0][2] == ["repo2"]


# ---- unlock

def test_unlock_says_the_warning_first_then_the_lines(fakes, capsys):
    code, out, err = unlock(capsys, fakes)
    assert code == 0
    assert err == ("warning: the git-crypt key stays in .git/git-crypt/ of this repository until it relocks at 12:05:00 "
                   "or until genkey crypt-lock\n")
    lines = out.splitlines()
    assert lines[0] == "unlocked org1/repo1 with the temporary key of ci"
    assert lines[1].startswith("relock: ") and "(in 5 minutes, by systemd timer)" in lines[1]
    assert len(lines) == 2
    assert fakes[1].calls == [("unlock", Path(fakes[0].tree), FP)]


def test_unlock_takes_remain_and_the_work_tree_defaults_to_the_current_folder(fakes, capsys, monkeypatch):
    temp, gpg_mod = fakes
    monkeypatch.chdir(temp.tree)
    code, out, _ = unlock(capsys, fakes, "--remain", "30", tree=False)
    assert code == 0 and "(in 30 minutes" in out
    assert gpg_mod.calls[0][1] == Path(".")


@pytest.mark.parametrize("remain", ["0", "1441", "x", "-3"])
def test_unlock_remain_outside_one_to_1440_is_a_usage_error(fakes, capsys, remain):
    with pytest.raises(SystemExit) as stop:
        unlock(capsys, fakes, "--remain", remain)
    assert stop.value.code == 2 and not fakes[1].calls


def test_unlock_is_capped_at_the_end_of_the_key_and_says_so(fakes, capsys):
    temp, gpg_mod = fakes
    temp.keys = [gkey(ends=dt.timedelta(minutes=10, seconds=40))]
    code, out, err = unlock(capsys, fakes, "--remain", "60")
    lines = out.splitlines()
    assert code == 0 and "(in 10 minutes" in lines[1]
    assert lines[2].startswith("relock capped at the end date of the key: ") and len(lines) == 3
    assert "12:10:00" in err
    assert gpg_mod.calls


def test_a_default_remain_shortened_by_the_end_is_capped_too(fakes, capsys):
    fakes[0].keys = [gkey(ends=dt.timedelta(minutes=3))]
    _, out, _ = unlock(capsys, fakes)
    assert "(in 3 minutes" in out and "relock capped at the end date of the key" in out


def test_a_key_that_fits_is_not_said_to_be_capped(fakes, capsys):
    fakes[0].keys = [gkey(ends=dt.timedelta(minutes=5))]
    _, out, _ = unlock(capsys, fakes)
    assert "capped" not in out and "(in 5 minutes" in out


def test_under_a_minute_left_is_refused_by_both_verbs(fakes, capsys):
    temp, gpg_mod = fakes
    temp.keys = [gkey(ends=dt.timedelta(seconds=59))]
    for argv in (["unlock", temp.tree], ["run", temp.tree]):
        extra = ["--", "true"] if argv[0] == "run" else []
        code, out, err = run(capsys, *argv, "--name", "ci", "--dir", temp.dir, *extra)
        assert code == 1 and out == ""
        assert "ci key of org1/repo1 ends in less than a minute: nothing unlocked" in err
    assert not gpg_mod.calls


def test_an_ended_key_is_refused_before_anything(fakes, capsys):
    temp, gpg_mod = fakes
    temp.keys = [gkey(state="expired", ends=dt.timedelta(hours=-1))]
    code, out, err = unlock(capsys, fakes)
    assert code == 1 and "org1/repo1 key of ci ended 2026-12-23T09:00:00Z: nothing unlocked" in err and out == ""
    assert not gpg_mod.calls


@pytest.mark.parametrize("keys", [[], ["revoked"], ["other-repo"], ["ssh-only"]])
def test_no_live_gpg_key_for_the_repository(fakes, capsys, keys):
    temp, gpg_mod = fakes
    temp.keys = {"revoked": [gkey(state="revoked")], "other-repo": [gkey(repo="other")], "ssh-only": [make_key()], }.get(
        keys[0], []) if keys else []
    code, _, err = unlock(capsys, fakes)
    assert code == 1 and "the name ci has no live gpg key for org1/repo1" in err and not gpg_mod.calls


def test_repo_names_the_key_instead_of_the_origin(fakes, capsys):
    temp, gpg_mod = fakes
    temp.keys = [gkey(repo="other")]
    code, _, _ = unlock(capsys, fakes, "--repo", "org1/other")
    assert code == 0
    code, _, _ = unlock(capsys, fakes, "--repo", "other", "--owner", "org1")
    assert code == 0 and len(gpg_mod.calls) == 2


def test_a_bare_repository_name_with_no_owner_is_refused(fakes, capsys):
    code, _, err = unlock(capsys, fakes, "--repo", "other")
    assert code == 1 and "the repository other has no owner: give --owner OWNER or write OWNER/NAME" in err


def test_the_owner_comes_from_the_environment_too(fakes, capsys, monkeypatch):
    monkeypatch.setenv("GENKEY_TEMP_OWNER", "org1")
    fakes[0].keys = [gkey(repo="other")]
    assert unlock(capsys, fakes, "--repo", "other")[0] == 0


def test_a_folder_that_is_no_work_tree_is_refused(fakes, capsys, tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    code, _, err = run(capsys, "unlock", str(plain), "--name", "ci", "--dir", fakes[0].dir)
    assert code == 1 and f"{plain} is not a git work tree" in err and not fakes[1].calls


def test_a_repository_without_origin_asks_for_repo(fakes, capsys, tmp_path):
    bare = tmp_path / "noorigin"
    bare.mkdir()
    subprocess.run(["git", "init", "-q", str(bare)], check=True)
    code, _, err = run(capsys, "unlock", str(bare), "--name", "ci", "--dir", fakes[0].dir)
    assert code == 1 and "no origin remote: give --repo OWNER/NAME" in err


def test_unlock_dry_run_prints_plain_bash_and_changes_nothing(fakes, capsys):
    temp, gpg_mod = fakes
    code, out, err = unlock(capsys, fakes, "--dry-run", "--remain", "7")
    assert code == 0 and err == "" and not gpg_mod.calls
    assert "mktemp -d -p /dev/shm genkey-gpg-XXXXXX" in out
    assert "gpg --batch --import < /t/ci/org1/repo1/gpg/secret.gpg" in out
    assert f"cd {temp.tree} && GNUPGHOME=\"$GNUPGHOME\" git-crypt unlock" in out
    assert "gpgconf --kill gpg-agent; rm -rf \"$GNUPGHOME\"" in out
    assert "# in 7 minutes: cd " in out


def test_no_master_password_is_asked(fakes, capsys, monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda *_: pytest.fail("a password was asked"))
    assert unlock(capsys, fakes)[0] == 0


# ---- run

def test_run_without_a_command_is_a_usage_error(fakes, capsys):
    temp, gpg_mod = fakes
    for tail in ([], ["--"]):
        with pytest.raises(SystemExit) as stop:
            cli.main(["temp", "run", temp.tree, "--name", "ci", "--dir", temp.dir, *tail])
        assert stop.value.code == 2
    assert not gpg_mod.calls


def test_run_passes_the_command_untouched_and_exits_with_its_status(fakes, capsys):
    temp, gpg_mod = fakes
    gpg_mod.status = 7
    code, out, _ = run(capsys, "run", temp.tree, "--name", "ci", "--dir", temp.dir, "--", "make", "-j", "--name", "x")
    assert code == 7 and out == ""
    assert gpg_mod.calls == [("run", Path(temp.tree), ["make", "-j", "--name", "x"], None)]


def test_run_dry_run_prints_the_command_and_the_lock(fakes, capsys):
    temp, gpg_mod = fakes
    code, out, _ = run(capsys, "run", temp.tree, "--name", "ci", "--dir", temp.dir, "--dry-run", "--", "ls", "a b")
    lines = out.splitlines()
    assert code == 0 and not gpg_mod.calls
    assert lines[-2] == f"cd {temp.tree} && ls 'a b'" and lines[-1] == f"cd {temp.tree} && git-crypt lock"


def test_run_refuses_an_ended_key(fakes, capsys):
    temp, gpg_mod = fakes
    temp.keys = [gkey(state="expired", ends=dt.timedelta(hours=-1))]
    code, _, err = run(capsys, "run", temp.tree, "--name", "ci", "--dir", temp.dir, "--", "true")
    assert code == 1 and "ended" in err and not gpg_mod.calls
