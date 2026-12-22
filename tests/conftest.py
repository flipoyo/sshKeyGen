"""Every test runs in a temporary HOME with its own ssh-agent: the suite never touches the real one."""

import os
import shutil
import subprocess
import tempfile

import pytest

PASSWORD = "correct horse battery staple 42"  # 16+ characters, not on the common list
LOGIN = "me@x.org"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("ATCGS_KDF_PROFILE", "test")
    monkeypatch.setenv("SSHKEYGEN_ALLOW_TEST_PROFILE", "1")
    monkeypatch.setenv("ATCGS_UKEYS", str(tmp_path / "ukeys"))
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    monkeypatch.delenv("SSH_AGENT_PID", raising=False)
    return home


@pytest.fixture(autouse=True)
def private_temp_folder(tmp_path, monkeypatch):
    """The system temp folder of a test is its own: a parallel run or worktree cannot add a ``genkey-*`` folder to it."""
    folder = tmp_path / "systmp"
    folder.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(folder))  # restored by monkeypatch
    return folder


@pytest.fixture(autouse=True)
def harmless_relock_scheduler(request, monkeypatch):
    """No test starts a real ``systemd-run`` timer, ``systemctl`` call or detached helper.

    ``crypt-unlock`` and ``crypt-run`` schedule a relock through ``GitCrypt.schedule_relock`` and end it with
    ``GitCrypt.cancel_relock``; both are replaced by fakes here. ``tests/test_crypt_relock.py`` is exempt: it
    passes its own fakes through the injected seams (``runner``, ``which``, ``spawn``) and never reaches a real tool.
    """
    if request.module.__name__.rsplit(".", 1)[-1] == "test_crypt_relock":
        return
    import datetime

    from sshKeyGen.gitcrypt import GitCrypt, UnlockReport

    def schedule_relock(work_tree, remain_minutes, **_seams):
        at = datetime.datetime.now() + datetime.timedelta(minutes=remain_minutes)
        return UnlockReport(work_tree, at, remain_minutes, "systemd", False)

    monkeypatch.setattr(GitCrypt, "schedule_relock", staticmethod(schedule_relock))
    monkeypatch.setattr(GitCrypt, "cancel_relock", staticmethod(lambda work_tree, **_seams: False))


@pytest.fixture
def agent(monkeypatch):
    """A private ssh-agent, killed at the end of the test."""
    if not shutil.which("ssh-agent"):
        pytest.skip("ssh-agent not available")
    sockdir = tempfile.mkdtemp(prefix="genkey-", dir="/tmp")  # short: a socket path is limited to ~100 bytes
    sock = os.path.join(sockdir, "agent")
    out = subprocess.run(["ssh-agent", "-a", sock, "-s"], capture_output=True, text=True, check=True).stdout
    pid = next(p for p in out.split(";") if "SSH_AGENT_PID=" in p).split("=")[1]
    monkeypatch.setenv("SSH_AUTH_SOCK", sock)
    yield sock
    subprocess.run(["kill", pid], check=False)
    shutil.rmtree(sockdir, ignore_errors=True)


@pytest.fixture
def kg():
    import warnings

    from sshKeyGen import KeyGen

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        return KeyGen(LOGIN, PASSWORD)


def agent_keys(sock):
    result = subprocess.run(["ssh-add", "-l"], env={**os.environ, "SSH_AUTH_SOCK": sock},
                            capture_output=True, text=True, check=False)
    return [] if result.returncode != 0 else result.stdout.strip().splitlines()
