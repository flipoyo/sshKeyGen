"""tempagent.py against the real ssh-agent, ssh-keygen, ssh-add and ``ssh -G`` (no network).

Every agent a test starts is its own, in a short folder under /tmp, and is killed by its pid at the end.
The caller's SSH_AUTH_SOCK is unset by the conftest and never read here.
"""

import os
import shutil
import signal
import socket
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sshKeyGen import tempagent
from sshKeyGen.keygen import KeyGenError, fingerprint

try:
    from sshKeyGen.temp import TempKey
except ImportError:  # the other lane's module is not in this tree

    @dataclass(frozen=True)
    class TempKey:  # type: ignore[no-redef]
        name: str
        owner: str
        repo: str
        provider: str
        created: datetime
        expires: datetime
        serial: str
        folder: Path
        state: str
        public: str = ""
        fingerprint: str = ""


for _tool in ("ssh-agent", "ssh-add", "ssh-keygen", "ssh"):
    if shutil.which(_tool) is None:
        pytest.skip(f"{_tool} is not installed", allow_module_level=True)

NOW = datetime(2026, 12, 23, 10, 0, 0, tzinfo=UTC)


def now():
    return NOW


def _kill_agents(root: Path) -> None:
    for pidfile in root.glob("*.pid"):
        try:
            pid = int(pidfile.read_text().strip())
            cmd = Path(f"/proc/{pid}/cmdline").read_bytes()
        except (OSError, ValueError):
            continue
        if b"ssh-agent" in cmd and str(root).encode() in cmd:
            os.kill(pid, signal.SIGKILL)


@pytest.fixture
def root():
    base = os.environ.get("XDG_RUNTIME_DIR")
    parent = base if base and os.path.isdir(base) else "/tmp"
    path = Path(tempfile.mkdtemp(prefix="tk", dir=parent))
    try:
        yield path
    finally:
        _kill_agents(path)
        shutil.rmtree(path, ignore_errors=True)
        assert subprocess.run(["pgrep", "-f", f"ssh-agent -a {path}"], capture_output=True, check=False).returncode == 1


def make_key(root, name="ci", owner="org1", repo="repo1", provider="github", hours=12, state="live"):
    folder = root / name / owner / repo
    folder.mkdir(parents=True, mode=0o700)
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"temp-{name}-{owner}-{repo}", "-f", str(folder / "key")],
        check=True,
    )
    public = (folder / "key.pub").read_text().strip()
    return TempKey(
        name=name,
        owner=owner,
        repo=repo,
        provider=provider,
        created=NOW,
        expires=NOW + timedelta(hours=hours),
        serial="a1b2c3d4",
        folder=folder,
        state=state,
        public=public,
        fingerprint=fingerprint(public),
    )


def listing(root, name="ci"):
    r = subprocess.run(
        ["ssh-add", "-l"],
        env={**os.environ, "SSH_AUTH_SOCK": str(root / f"{name}.sock")},
        capture_output=True,
        text=True,
        check=False,
    )
    return r.returncode, r.stdout


def test_serve_starts_agent_and_adds_live_key(root):
    key = make_key(root)
    report = tempagent.serve(root, "ci", [key], now=now)
    assert report.started and report.socket == root / "ci.sock"
    assert [(x.status, x.seconds) for x in report.lines] == [("added", 12 * 3600)]
    assert (root / "ci.pid").stat().st_mode & 0o777 == 0o600
    assert tempagent.probe(root, "ci") == "alive"
    assert tempagent.held(root, "ci") == {key.fingerprint}
    assert key.fingerprint in listing(root)[1]


def test_lifetime_shorter_than_end_date_is_used(root):
    key = make_key(root)
    report = tempagent.serve(root, "ci", [key], timedelta(minutes=5), now=now)
    assert report.lines[0].seconds == 300


def test_reuse_adds_only_missing_keys(root):
    one = make_key(root, repo="repo1")
    tempagent.serve(root, "ci", [one], now=now)
    pid = (root / "ci.pid").read_text()
    two = make_key(root, repo="repo2")
    report = tempagent.serve(root, "ci", [one, two], now=now)
    assert not report.started
    assert [x.status for x in report.lines] == ["already held", "added"]
    assert (root / "ci.pid").read_text() == pid
    assert tempagent.held(root, "ci") == {one.fingerprint, two.fingerprint}


def test_expired_key_is_not_added(root):
    key = make_key(root, hours=-1)
    dead = make_key(root, repo="repo2", state="revoked")
    report = tempagent.serve(root, "ci", [key, dead], now=now)
    assert [x.status for x in report.lines] == ["expired", "expired"]
    assert not report.started and tempagent.held(root, "ci") == set()


def test_all_expired_starts_no_agent(root):
    key = make_key(root, hours=-1)
    report = tempagent.serve(root, "ci", [key], now=now)
    assert not report.started and [x.status for x in report.lines] == ["expired"]
    assert not (root / "ci.sock").exists() and not (root / "ci.pid").exists()
    assert subprocess.run(["pgrep", "-f", f"ssh-agent -a {root}"], capture_output=True, check=False).returncode == 1


def test_expired_key_with_live_agent_is_reused_not_added(root):
    live = make_key(root, repo="repo1")
    old = make_key(root, repo="repo2", hours=-1)
    tempagent.serve(root, "ci", [live], now=now)
    report = tempagent.serve(root, "ci", [live, old], now=now)
    assert not report.started and [x.status for x in report.lines] == ["already held", "expired"]
    assert tempagent.held(root, "ci") == {live.fingerprint}


def test_stale_socket_is_replaced(root):
    key = make_key(root)
    sock = root / "ci.sock"
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(sock))
    srv.close()  # the file stays, nobody answers
    assert sock.exists() and tempagent.probe(root, "ci") == "stale"
    report = tempagent.serve(root, "ci", [key], now=now)
    assert report.started and tempagent.probe(root, "ci") == "alive"
    assert tempagent.held(root, "ci") == {key.fingerprint}


def test_file_that_is_not_a_socket_is_refused(root):
    key = make_key(root)
    (root / "ci.sock").write_text("x")
    with pytest.raises(KeyGenError, match="not a socket"):
        tempagent.serve(root, "ci", [key], now=now)
    assert (root / "ci.sock").read_text() == "x" and not (root / "ci.pid").exists()


def test_long_socket_path_refused_before_any_process(root):
    deep = root / ("d" * 90)
    deep.mkdir()
    with pytest.raises(KeyGenError, match="limit is 100"):
        tempagent.serve(deep, "ci", [], now=now)
    assert not list(deep.iterdir())
    assert subprocess.run(["pgrep", "-f", f"ssh-agent -a {deep}"], capture_output=True, check=False).returncode == 1


def test_take_out_then_not_held_then_no_agent(root):
    one, two = make_key(root, repo="repo1"), make_key(root, repo="repo2")
    assert tempagent.take_out(root, "ci", one) == "no agent"
    tempagent.serve(root, "ci", [one, two], now=now)
    assert tempagent.take_out(root, "ci", one) == "removed"
    assert tempagent.take_out(root, "ci", one) == "not held"
    assert tempagent.held(root, "ci") == {two.fingerprint}
    assert tempagent.stop_if_empty(root, "ci") is False
    assert tempagent.take_out(root, "ci", two) == "removed"
    assert tempagent.stop_if_empty(root, "ci") is True
    assert not (root / "ci.sock").exists() and not (root / "ci.pid").exists()
    assert tempagent.probe(root, "ci") == "none"
    assert tempagent.take_out(root, "ci", two) == "no agent"
    assert tempagent.stop_if_empty(root, "ci") is False


def test_take_out_on_stale_socket_cleans_it(root):
    key = make_key(root)
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(root / "ci.sock"))
    srv.close()
    assert tempagent.take_out(root, "ci", key) == "no agent"
    assert not (root / "ci.sock").exists()


def test_pid_not_signalled_when_cmdline_differs(root):
    key = make_key(root)
    tempagent.serve(root, "ci", [key], now=now)
    real = (root / "ci.pid").read_text()
    sleeper = subprocess.Popen(["sleep", "30"])
    try:
        (root / "ci.pid").write_text(f"{sleeper.pid}\n")
        tempagent.take_out(root, "ci", key)
        assert tempagent.stop_if_empty(root, "ci") is False
        assert sleeper.poll() is None
    finally:
        sleeper.kill()
        sleeper.wait()
        (root / "ci.pid").write_text(real)


def test_hand_made_key_is_served(root):
    key = make_key(root, name="hand", repo="mine")
    tempagent.serve(root, "hand", [key], now=now)
    assert tempagent.held(root, "hand") == {key.fingerprint}


def test_caller_agent_is_never_used(root, monkeypatch):
    monkeypatch.setenv("SSH_AUTH_SOCK", str(root / "nowhere.sock"))
    key = make_key(root)
    tempagent.serve(root, "ci", [key], now=now)
    assert tempagent.held(root, "ci") == {key.fingerprint}


def test_dry_run_starts_nothing(root):
    key = make_key(root)
    report = tempagent.serve(root, "ci", [key], now=now, dry_run=True)
    assert report.started and report.lines[0].status == "added"
    assert not (root / "ci.sock").exists()


def test_config_lines_text_and_ssh_G(root, tmp_path):
    one, two = make_key(root, repo="repo1"), make_key(root, repo="repo2")
    text = tempagent.config_lines(root, [two, one])
    block = (
        "Host github-ci-org1-repo1\n    HostName github.com\n    User git\n"
        f'    IdentityFile "{root}/ci/org1/repo1/key.pub"\n    IdentitiesOnly yes\n'
        f'    IdentityAgent "{root}/ci.sock"\n'
    )
    assert text.startswith(block + "\nHost github-ci-org1-repo2\n")
    assert text.count("Host ") == 2
    cfg = tmp_path / "config"
    cfg.write_text(text)
    for repo in ("repo1", "repo2"):
        out = subprocess.run(
            ["ssh", "-F", str(cfg), "-G", f"github-ci-org1-{repo}"], capture_output=True, text=True, check=False
        ).stdout
        assert f"identityfile {root}/ci/org1/{repo}/key.pub" in out
        assert f"identityagent {root}/ci.sock" in out
        assert "identitiesonly yes" in out
        assert "hostname github.com" in out
