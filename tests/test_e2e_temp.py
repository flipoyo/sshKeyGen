"""``genkey temp`` end to end, with the REAL ssh-keygen, ssh-agent, ssh-add and ``ssh -G`` in a short temporary folder.

Every test has its own agent(s), started by genkey for a name; ``killed_agents`` kills each by its pid at the end, so none is left.
The caller's ``SSH_AUTH_SOCK`` is unset (tests/conftest.py) and never read. A fixed clock (``cli._temp_now``) gives every date.
These tests need the real ``sshKeyGen.temp`` and ``sshKeyGen.tempagent`` of lanes L1 and L2: they skip while those are a stub.
"""

import datetime as dt
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from sshKeyGen import cli, temp, tempagent

pytestmark = pytest.mark.skipif(
    getattr(temp, "_STUB", False) or getattr(tempagent, "_STUB", False) or not all(
        shutil.which(tool) for tool in ("ssh-keygen", "ssh-agent", "ssh-add", "ssh")),
    reason="needs the real temp.py and tempagent.py (the lead merges lanes L1 and L2) and the OpenSSH tools")

ROOT = Path(__file__).resolve().parents[1]
START = dt.datetime(2026, 12, 23, 10, 0, 0, tzinfo=dt.UTC)


class Clock:
    def __init__(self):
        self.moment = START

    def __call__(self):
        return self.moment

    def advance(self, **kw):
        self.moment += dt.timedelta(**kw)


@pytest.fixture
def clock(monkeypatch):
    clock = Clock()
    monkeypatch.setattr(cli, "_temp_now", clock)
    return clock


@pytest.fixture
def base():
    """A SHORT folder (a unix socket path over 100 bytes is refused), mode 0700, removed at the end."""
    folder = Path(tempfile.mkdtemp(prefix="gkt-", dir="/tmp"))
    yield folder
    shutil.rmtree(folder, ignore_errors=True)


@pytest.fixture(autouse=True)
def killed_agents(base):
    """Every agent genkey started under ``base`` is killed by the pid in its pid file, whatever the test did."""
    yield
    for pid_file in base.glob("*.pid"):
        try:
            pid = int(pid_file.read_text().strip())
            if "ssh-agent" in Path(f"/proc/{pid}/cmdline").read_text():
                os.kill(pid, signal.SIGTERM)
        except (OSError, ValueError):
            pass


def genkey(capsys, *argv):
    code = cli.main(["temp", *argv])
    out = capsys.readouterr()
    return code, out.out, out.err


def agent_lines(base, name):
    result = subprocess.run(["ssh-add", "-l"], env={"PATH": os.environ["PATH"], "SSH_AUTH_SOCK": str(base / f"{name}.sock")},
                            capture_output=True, text=True, check=False)
    return result.returncode, result.stdout.strip().splitlines()


def public_of(base, name, owner, repo):
    return (base / name / owner / repo / "key.pub").read_text().split()[1]


def ssh_g(config, alias):
    result = subprocess.run(["ssh", "-F", str(config), "-G", alias], capture_output=True, text=True, check=True,
                            env={"PATH": os.environ["PATH"], "HOME": os.environ["HOME"]})
    return dict(line.split(" ", 1) for line in result.stdout.splitlines() if " " in line)


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_create_makes_one_key_per_repository_with_the_right_modes(base, clock, capsys):
    code, out, err = genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--repo", "org1/repo2", "--dir", str(base))
    assert code == 0, err
    for repo in ("repo1", "repo2"):
        folder = base / "ci" / "org1" / repo
        assert mode(folder / "key") == 0o600 and mode(folder / "meta.toml") == 0o600
        for level in (base / "ci", base / "ci" / "org1", folder):
            assert mode(level) == 0o700
        pub = (folder / "key.pub").read_text()
        assert pub.split()[0] == "ssh-ed25519" and pub.split()[-1] == f"temp-ci-org1-{repo}"
        assert f"public key: {pub.strip()}" in out
        meta = (folder / "meta.toml").read_text()
        assert 'repo = "org1/' + repo + '"' in meta and 'expires = "2026-12-23T22:00:00Z"' in meta
        # no passphrase: ssh-keygen reads the private key with an empty one
        assert subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", str(folder / "key")], check=False, capture_output=True).returncode == 0
    assert public_of(base, "ci", "org1", "repo1") != public_of(base, "ci", "org1", "repo2")
    assert out.count("READ-ONLY deploy key at https://github.com/org1/") == 2
    assert "ends 2026-12-23T22:00:00Z" in out
    assert mode(base) == 0o700


def test_a_new_dir_is_made_0700_and_a_world_readable_one_refused(base, clock, capsys):
    new = base / "fresh"
    assert genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", str(new))[0] == 0
    assert mode(new) == 0o700
    loose = base / "loose"
    loose.mkdir()
    loose.chmod(0o755)
    code, _, err = genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", str(loose))
    assert code == 1 and "is readable by others" in err and not any(loose.iterdir())


def test_a_bare_repository_needs_an_owner(base, clock, capsys, monkeypatch):
    monkeypatch.delenv("GENKEY_TEMP_OWNER", raising=False)
    code, _, err = genkey(capsys, "create", "--name", "ci", "--repo", "repo1", "--dir", str(base))
    assert code == 1 and "has no owner" in err and not (base / "ci").exists()
    monkeypatch.setenv("GENKEY_TEMP_OWNER", "org1")
    code, out, err = genkey(capsys, "create", "--name", "ci", "--repo", "repo1", "--dir", str(base))
    assert code == 0, err
    assert (base / "ci" / "org1" / "repo1" / "key").is_file() and "org1/repo1 on github" in out


def test_a_dir_inside_a_git_work_tree_is_refused(base, clock, capsys):
    tree = base / "work"
    (tree / ".git").mkdir(parents=True)
    code, _, err = genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", str(tree / "keys"))
    assert code == 1 and "git work tree" in err and not (tree / "keys").exists()


def test_a_live_name_is_not_made_twice_and_every_refusal_writes_nothing(base, clock, capsys):
    assert genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", str(base))[0] == 0
    before = public_of(base, "ci", "org1", "repo1")
    code, _, err = genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--repo", "org1/repo2", "--dir", str(base))
    assert code == 1 and "already exists under ci" in err
    assert public_of(base, "ci", "org1", "repo1") == before and not (base / "ci" / "org1" / "repo2").exists()
    for lifetime in ("0m", "31d", "12", "1h30m"):
        assert genkey(capsys, "create", "--name", "x1", "--repo", "org1/r", "--dir", str(base), "--lifetime", lifetime)[0] == 1
    assert not (base / "x1").exists()


def test_list_shows_live_then_expired_then_revoked(base, clock, capsys):
    genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--repo", "org1/repo2", "--lifetime", "2h", "--dir", str(base))
    code, out, _ = genkey(capsys, "list", "--dir", str(base))
    rows = [line.split("\t") for line in out.splitlines()]
    assert code == 0 and rows[0] == ["NAME", "REPOSITORY", "FINGERPRINT", "ENDS", "STATE", "AGENT", "KIND"]
    assert [r[1] for r in rows[1:]] == ["org1/repo1", "org1/repo2"]
    assert all(r[4] == "live" and r[5] == "no agent" and r[6] == "ssh" and r[2].startswith("SHA256:") for r in rows[1:])
    fingerprint = subprocess.run(["ssh-keygen", "-lf", str(base / "ci/org1/repo1/key.pub")], check=False, capture_output=True, text=True).stdout.split()[1]
    assert rows[1][2] == fingerprint
    assert genkey(capsys, "revoke", "--name", "ci", "--repo", "repo1", "--owner", "org1", "--dir", str(base))[0] == 0
    clock.advance(hours=3)
    rows = [line.split("\t") for line in genkey(capsys, "list", "--dir", str(base))[1].splitlines()[1:]]
    assert [(r[1], r[4], r[5]) for r in rows] == [("org1/repo1", "revoked", "-"), ("org1/repo2", "expired", "-")]
    assert genkey(capsys, "list", "--name", "other", "--dir", str(base))[1] == "no temporary key here\n"


def test_list_json_is_sorted_and_stable(base, clock, capsys):
    genkey(capsys, "create", "--name", "ops", "--repo", "org1/zeta", "--dir", str(base))
    genkey(capsys, "create", "--name", "ci", "--repo", "org1/beta", "--repo", "org1/alpha", "--dir", str(base))
    first = genkey(capsys, "list", "--dir", str(base), "--json")[1]
    assert first == genkey(capsys, "list", "--dir", str(base), "--json")[1]
    rows = json.loads(first)
    assert [(r["name"], r["repo"]) for r in rows] == [("ci", "org1/alpha"), ("ci", "org1/beta"), ("ops", "org1/zeta")]
    assert all(r["state"] == "live" and r["agent"] == "no agent" and r["expires"] == "2026-12-23T22:00:00Z" for r in rows)


def test_agent_holds_exactly_the_live_keys_of_the_names_asked(base, clock, capsys, tmp_path):
    genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--repo", "org1/repo2", "--dir", str(base))
    genkey(capsys, "create", "--name", "ops", "--repo", "org1/repo3", "--dir", str(base))
    genkey(capsys, "revoke", "--name", "ci", "--repo", "repo2", "--owner", "org1", "--dir", str(base))
    config = tmp_path / "temp.conf"
    code, out, err = genkey(capsys, "agent", "--name", "ci", "--dir", str(base), "--ssh-config", str(config))
    assert code == 0, err
    assert f"SSH_AUTH_SOCK={base}/ci.sock" in out and "agent of ci: started" in out
    assert re.search(r"added org1/repo1 until 2026-12-23T22:00:00Z \(43200 seconds\)", out)
    status, held = agent_lines(base, "ci")
    assert status == 0 and len(held) == 1
    assert held[0].split()[1] == subprocess.run(["ssh-keygen", "-lf", str(base / "ci/org1/repo1/key.pub")],
                                                check=False, capture_output=True, text=True).stdout.split()[1]
    assert not (base / "ops.sock").exists()  # a name not asked has no agent
    assert mode(base / "ci.pid") == 0o600
    # a second run reuses the agent and holds the key once
    code, out, _ = genkey(capsys, "agent", "--name", "ci", "--dir", str(base), "--ssh-config", str(config))
    assert code == 0 and "agent of ci: reused" in out and "already held org1/repo1" in out
    assert len(agent_lines(base, "ci")[1]) == 1


def test_agent_lifetime_is_the_shorter_of_lifetime_and_end(base, clock, capsys):
    genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", str(base))
    code, out, _ = genkey(capsys, "agent", "--name", "ci", "--lifetime", "30m", "--dir", str(base))
    assert code == 0 and "(1800 seconds)" in out
    code, out, _ = genkey(capsys, "agent", "--name", "ci", "--lifetime", "7d", "--dir", str(base))
    assert code == 0 and "already held" in out


def test_ssh_g_names_that_repository_key_only(base, clock, capsys, tmp_path):
    genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--repo", "org1/repo2", "--dir", str(base))
    config = tmp_path / "temp.conf"
    assert genkey(capsys, "agent", "--name", "ci", "--dir", str(base), "--ssh-config", str(config))[0] == 0
    text = config.read_text()
    for repo in ("repo1", "repo2"):
        info = ssh_g(config, f"github-ci-org1-{repo}")
        assert info["identityfile"] == str(base / "ci" / "org1" / repo / "key.pub")
        assert info["identitiesonly"] == "yes" and info["identityagent"] == str(base / "ci.sock")
        assert info["hostname"] == "github.com"
    assert text.count("IdentityFile") == 2 and "IdentityAgent" in text
    assert "github-ci-org1-repo1" in text and str(Path.home() / ".ssh") not in text
    assert not (Path.home() / ".ssh").exists()  # never written to ~/.ssh/config


def test_agent_prints_the_config_lines_by_default(base, clock, capsys):
    genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", str(base))
    code, out, _ = genkey(capsys, "agent", "--name", "ci", "--dir", str(base))
    assert code == 0 and f'    IdentityFile "{base}/ci/org1/repo1/key.pub"' in out and f'    IdentityAgent "{base}/ci.sock"' in out


def test_revoke_takes_the_key_out_of_the_agent_and_stops_it(base, clock, capsys):
    genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--repo", "org1/repo2", "--dir", str(base))
    genkey(capsys, "agent", "--name", "ci", "--dir", str(base))
    assert len(agent_lines(base, "ci")[1]) == 2
    code, out, _ = genkey(capsys, "revoke", "--name", "ci", "--repo", "repo1", "--owner", "org1", "--dir", str(base))
    assert code == 0
    assert out.splitlines()[:2] == ["revoked org1/repo1 of ci", "taken out of the agent of ci"]
    assert out.splitlines()[-1] == "warning: the public key stays registered at github until you remove it there"
    assert len(agent_lines(base, "ci")[1]) == 1
    assert not (base / "ci/org1/repo1/key").exists() and not (base / "ci/org1/repo1/key.pub").exists()
    assert "revoked = " in (base / "ci/org1/repo1/meta.toml").read_text()  # the reminder stays
    code, out, _ = genkey(capsys, "revoke", "--name", "ci", "--dir", str(base))
    assert "stopped the agent of ci: no key is left" in out
    assert not (base / "ci.sock").exists() and agent_lines(base, "ci")[0] == 2  # the agent is gone
    assert genkey(capsys, "revoke", "--name", "ci", "--dir", str(base))[1] == "no temporary key to revoke\n"


def test_expire_takes_back_only_the_keys_that_ended(base, clock, capsys):
    genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--lifetime", "1h", "--dir", str(base))
    genkey(capsys, "create", "--name", "ops", "--repo", "org1/repo2", "--lifetime", "5h", "--dir", str(base))
    genkey(capsys, "agent", "--name", "ci", "--name", "ops", "--dir", str(base))
    clock.advance(hours=2)
    code, out, _ = genkey(capsys, "expire", "--dir", str(base))
    assert code == 0 and "expired org1/repo1 of ci (ended 2026-12-23T11:00:00Z)" in out
    assert "stopped the agent of ci" in out and "org1/repo2" not in out
    assert out.splitlines()[-1].startswith("warning: the public key stays registered at github")
    assert agent_lines(base, "ci")[0] == 2 and agent_lines(base, "ops")[0] == 0
    assert (base / "ops/org1/repo2/key").exists()
    assert genkey(capsys, "expire", "--dir", str(base))[1] == "no temporary key has expired\n"


def test_a_hand_made_key_in_the_layout_is_listed_and_served(base, clock, capsys):
    folder = base / "hand" / "org1" / "repo9"
    folder.mkdir(parents=True)
    for level in (base / "hand", base / "hand" / "org1", folder):
        level.chmod(0o700)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "by-hand", "-f", str(folder / "key")], check=True)
    (folder / "meta.toml").write_text('name = "hand"\nrepo = "org1/repo9"\nprovider = "github"\n'
                                      'created = "2026-12-23T09:00:00Z"\nexpires = "2026-12-23T20:00:00Z"\nsomething = "unknown"\n')
    out = genkey(capsys, "list", "--dir", str(base))[1]
    assert "hand\torg1/repo9\tSHA256:" in out and "\tlive\t" in out
    code, out, err = genkey(capsys, "agent", "--name", "hand", "--dir", str(base))
    assert code == 0, err
    assert "until 2026-12-23T20:00:00Z (36000 seconds)" in out and len(agent_lines(base, "hand")[1]) == 1
    assert genkey(capsys, "list", "--dir", str(base))[1].splitlines()[1].endswith("live\tserving\tssh")


def test_a_stale_socket_is_replaced(base, clock, capsys):
    genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", str(base))
    genkey(capsys, "agent", "--name", "ci", "--dir", str(base))
    pid = int((base / "ci.pid").read_text())
    os.kill(pid, signal.SIGKILL)
    for _ in range(50):
        if not Path(f"/proc/{pid}").exists():
            break
        time.sleep(0.05)
    assert (base / "ci.sock").exists()  # the dead agent left its socket
    code, out, err = genkey(capsys, "agent", "--name", "ci", "--dir", str(base))
    assert code == 0, err
    assert "agent of ci: started" in out and len(agent_lines(base, "ci")[1]) == 1


def test_agent_refuses_a_long_socket_path_and_a_missing_name(base, clock, capsys):
    deep = base / ("d" * 90)
    deep.mkdir(mode=0o700)
    code, _, err = genkey(capsys, "agent", "--name", "ci", "--dir", str(deep))
    assert code == 1 and err.startswith("genkey: ") and not list(deep.iterdir())
    code, _, err = genkey(capsys, "agent", "--name", "nope", "--dir", str(base))
    assert code == 1 and "does not exist" in err and not (base / "nope.sock").exists()


def test_the_ssh_config_is_never_the_users_or_in_a_work_tree(base, clock, capsys, tmp_path):
    genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", str(base))
    (Path.home() / ".ssh").mkdir()
    code, _, err = genkey(capsys, "agent", "--name", "ci", "--dir", str(base), "--ssh-config", "~/.ssh/config")
    assert code == 1 and "genkey never writes there" in err and not (base / "ci.sock").exists()
    (tmp_path / "w" / ".git").mkdir(parents=True)
    code, _, err = genkey(capsys, "agent", "--name", "ci", "--dir", str(base), "--ssh-config", str(tmp_path / "w" / "c"))
    assert code == 1 and "git work tree" in err and not (base / "ci.sock").exists()


def layout(root):
    out = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_file() and path.name == "meta.toml":
            out[rel] = (mode(path), re.sub(r'serial = "[0-9a-f]+"', "serial", path.read_text()))
        elif path.is_file():
            out[rel] = (mode(path), path.suffix)
        elif path.is_dir():
            out[rel] = (mode(path), "dir")
    return out


def test_the_dry_run_bash_gives_the_same_layout(base, clock, capsys, tmp_path):
    real, scratch = base / "real", tmp_path / "scratch"
    scratch.mkdir(mode=0o700)
    assert genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--repo", "org1/repo2", "--lifetime", "3h", "--dir", str(real))[0] == 0
    code, bash, err = genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--repo", "org1/repo2", "--lifetime", "3h",
                             "--dir", str(scratch / "dry"), "--dry-run")
    assert code == 0 and err == "" and not (scratch / "dry").exists()  # nothing written by the dry run itself
    assert "ssh-keygen -q -t ed25519 -N ''" in bash and "mkdir -p -m 700" in bash and "<<'EOF'" in bash
    # the plan only writes below the folder it was given; create it as genkey would (0700) and run the printed bash
    (scratch / "dry").mkdir(mode=0o700)
    done = subprocess.run(["bash", "-eu", "-c", bash], check=False, capture_output=True, text=True, cwd=scratch, env={"PATH": os.environ["PATH"]})
    assert done.returncode == 0, done.stderr
    expected = layout(real)
    got = layout(scratch / "dry")
    real_tree = {k: v for k, v in expected.items() if not k.endswith((".sock", ".pid"))}
    got_tree = dict(got)
    real_meta = {k: v[1].replace(str(real), "D") for k, v in real_tree.items() if k.endswith("meta.toml")}
    got_meta = {k: v[1].replace(str(scratch / "dry"), "D") for k, v in got_tree.items() if k.endswith("meta.toml")}
    assert real_tree.keys() == got_tree.keys()
    assert {k: v[0] for k, v in real_tree.items()} == {k: v[0] for k, v in got_tree.items()}
    assert real_meta == got_meta


def test_the_dry_run_of_agent_revoke_and_expire_writes_and_starts_nothing(base, clock, capsys):
    genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--lifetime", "1h", "--dir", str(base))
    code, out, _ = genkey(capsys, "agent", "--name", "ci", "--dir", str(base), "--dry-run")
    assert code == 0 and out.splitlines()[0] == f"ssh-agent -a {base}/ci.sock"
    assert f"ssh-add -t 3600 {base}/ci/org1/repo1/key" in out and not (base / "ci.sock").exists()
    genkey(capsys, "agent", "--name", "ci", "--dir", str(base))
    code, out, _ = genkey(capsys, "revoke", "--name", "ci", "--dir", str(base), "--dry-run")
    assert code == 0 and f"ssh-add -d {base}/ci/org1/repo1/key.pub" in out and f"rm -f {base}/ci/org1/repo1/key " in out
    assert len(agent_lines(base, "ci")[1]) == 1 and (base / "ci/org1/repo1/key").exists()
    clock.advance(hours=2)
    code, out, _ = genkey(capsys, "expire", "--dir", str(base), "--dry-run")
    assert code == 0 and "rm -f" in out and (base / "ci/org1/repo1/key").exists() and len(agent_lines(base, "ci")[1]) == 1


def test_the_bash_of_a_dry_run_revoke_does_the_same_as_revoke(base, clock, capsys):
    genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", str(base))
    genkey(capsys, "agent", "--name", "ci", "--dir", str(base))
    bash = genkey(capsys, "revoke", "--name", "ci", "--dir", str(base), "--dry-run")[1]
    done = subprocess.run(["bash", "-eu", "-c", bash], check=False, capture_output=True, text=True, env={"PATH": os.environ["PATH"]})
    assert done.returncode == 0, done.stderr
    assert agent_lines(base, "ci")[1] == [] or agent_lines(base, "ci")[0] == 1
    assert not (base / "ci/org1/repo1/key").exists()


def test_the_output_pairs_no_email_with_a_uid_and_holds_no_secret(base, clock, capsys):
    seen = []
    for argv in (["create", "--name", "ci", "--repo", "org1/repo1", "--dir", str(base)], ["list", "--dir", str(base)],
                 ["agent", "--name", "ci", "--dir", str(base)], ["list", "--dir", str(base), "--json"],
                 ["revoke", "--name", "ci", "--dir", str(base)]):
        _, out, err = genkey(capsys, *argv)
        seen.append(out + err)
    text = "\n".join(seen)
    assert "@" not in text and not re.search(r"\b[0-9a-f]{64}\b", text)
    assert "PRIVATE KEY" not in text and "password" not in text.lower()


def test_no_word_of_a_profile_a_twin_an_account_or_a_login_in_the_sources():
    """S24. ``User git`` is the ssh_config line every git provider needs (the one word of the rule it contains is
    the keyword ``User``, not a login), so the grep removes that exact line text and then searches for the four words."""
    files = [ROOT / "src/sshKeyGen/temp.py", ROOT / "src/sshKeyGen/tempagent.py", ROOT / "docs/temp-keys.md"]
    files += sorted((ROOT / "TUTOS").glob("*temp*.md"))
    present = [f for f in files if f.exists()]
    assert {f.name for f in present} >= {"temp.py", "tempagent.py"}
    for path in present:
        text = re.sub(r"(?m)^\s*User git\s*$", "", path.read_text())
        found = re.findall(r"(?i)\b(profiles?|twins?|accounts?|logins?)\b", text)
        assert not found, f"{path.name}: {sorted(set(found))}"


def test_no_agent_is_left_behind(base, clock, capsys):
    genkey(capsys, "create", "--name", "ci", "--repo", "org1/repo1", "--dir", str(base))
    genkey(capsys, "agent", "--name", "ci", "--dir", str(base))
    pid = int((base / "ci.pid").read_text())
    assert "ssh-agent" in Path(f"/proc/{pid}/cmdline").read_text()
    genkey(capsys, "revoke", "--name", "ci", "--dir", str(base))
    for _ in range(50):
        if not Path(f"/proc/{pid}").exists() or "ssh-agent" not in Path(f"/proc/{pid}/cmdline").read_text(errors="replace"):
            break
        time.sleep(0.05)
    assert not Path(f"/proc/{pid}").exists() or Path(f"/proc/{pid}/cmdline").read_text() == ""
