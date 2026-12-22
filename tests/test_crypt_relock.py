"""A5: the relock of a repository (timer, helper, run). Every seam is a fake: no real systemd, no real process."""

import hashlib
import signal
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from sshKeyGen import gitcrypt
from sshKeyGen.gitcrypt import DEFAULT_REMAIN, MAX_REMAIN, GitCrypt, GitCryptError, LockReport, UnlockReport

NOW = datetime(2026, 12, 22, 10, 0, 0)
SECRET = b"KEYBYTES-never-in-an-argument"


def clock():
    return NOW


@pytest.fixture
def tree(tmp_path):
    path = tmp_path / "repo"
    path.mkdir()
    subprocess.run(["git", "init", "-q", str(path)], check=True, capture_output=True)
    return path.resolve()


class FakeSystem:
    """A fake runner for systemctl and systemd-run; records every call."""

    def __init__(self, manager=True, active=False, run_rc=0):
        self.calls = []
        self.manager, self.active, self.run_rc = manager, active, run_rc

    def __call__(self, args, **kw):
        self.calls.append(list(args))
        rc, err = 0, b""
        if args[:3] == ["systemctl", "--user", "show"]:
            rc = 0 if self.manager else 1
        elif args[:3] == ["systemctl", "--user", "is-active"]:
            rc = 0 if self.active else 3
        elif args[0] == "systemd-run":
            rc, err = self.run_rc, (b"boom" if self.run_rc else b"")
        return SimpleNamespace(returncode=rc, stdout=b"", stderr=err)

    def of(self, name):
        return [c for c in self.calls if c[0] == name]


def with_systemd(name):
    return f"/usr/bin/{name}"


def without(name):
    return None


def unit_of(tree):
    return "genkey-relock-" + hashlib.sha256(str(tree).encode()).hexdigest()[:12]


def test_constants_and_report():
    assert (DEFAULT_REMAIN, MAX_REMAIN) == (5, 1440)
    rep = UnlockReport(Path("/x"), NOW, 5, "systemd", False)
    with pytest.raises(AttributeError):
        rep.minutes = 6  # frozen


def test_systemd_timer_command(tree, monkeypatch):
    monkeypatch.setenv("PATH", "/env/pixi/bin:/usr/bin")
    run = FakeSystem()
    rep = GitCrypt.schedule_relock(tree, 7, runner=run, which=with_systemd, clock=clock)
    assert (rep.mechanism, rep.minutes, rep.replaced, rep.repo) == ("systemd", 7, False, tree)
    assert rep.relock_at == NOW + timedelta(minutes=7)
    (call,) = run.of("systemd-run")
    unit = unit_of(tree)
    assert call == [
        "systemd-run", "--user", "--quiet", "--collect", "--on-active=7m", f"--unit={unit}",
        "--setenv=PATH=/env/pixi/bin:/usr/bin", "--",
        sys.executable, "-m", "sshKeyGen", "crypt-lock", str(tree),
    ]
    assert "--force" not in call
    assert len(unit) == len("genkey-relock-") + 12


def test_second_remain_replaces_the_timer(tree):
    run = FakeSystem(active=True)
    rep = GitCrypt.schedule_relock(tree, 20, runner=run, which=with_systemd, clock=clock)
    assert rep.replaced is True
    unit = unit_of(tree)
    stops = [c for c in run.calls if c[:3] == ["systemctl", "--user", "stop"]]
    assert stops == [["systemctl", "--user", "stop", f"{unit}.timer", f"{unit}.service"]]
    # the stop comes before the new unit
    assert run.calls.index(stops[0]) < run.calls.index(run.of("systemd-run")[0])


@pytest.mark.parametrize("bad", [0, -1, MAX_REMAIN + 1, 2.5, True])
def test_remain_range(tree, bad):
    run = FakeSystem()
    with pytest.raises(GitCryptError):
        GitCrypt.schedule_relock(tree, bad, runner=run, which=with_systemd, clock=clock)
    assert run.calls == []


def test_systemd_run_missing_or_no_manager_uses_the_helper(tree):
    for which, run in ((without, FakeSystem()), (with_systemd, FakeSystem(manager=False))):
        spawned = []

        def spawn(args, _sink=spawned, **kw):
            _sink.append((list(args), kw))
            return SimpleNamespace(pid=4321)

        rep = GitCrypt.schedule_relock(tree, 5, runner=run, which=which, clock=clock, spawn=spawn,
                                       kill=lambda *a: None, read_cmdline=lambda pid: None)
        assert rep.mechanism == "helper"
        assert run.of("systemd-run") == []
        (args, kw), = spawned
        assert args[:3] == [sys.executable, "-c", gitcrypt.HELPER_CODE]
        assert "genkey-relock" in args and str(tree) in args
        assert kw["start_new_session"] is True
        assert kw["stdin"] == kw["stdout"] == kw["stderr"] == subprocess.DEVNULL
        pidfile = tree / ".git" / "genkey-relock.pid"
        assert pidfile.read_text().strip() == "4321"
        assert pidfile.stat().st_mode & 0o777 == 0o600
        assert "--force" not in " ".join(args)
        pidfile.unlink()


def test_helper_code_never_forces_and_runs_crypt_lock():
    assert "crypt-lock" in gitcrypt.HELPER_CODE
    assert "--force" not in gitcrypt.HELPER_CODE
    compile(gitcrypt.HELPER_CODE, "<helper>", "exec")


def test_helper_replacement_kills_only_a_helper(tree):
    pidfile = tree / ".git" / "genkey-relock.pid"
    killed = []
    spawn = lambda args, **kw: SimpleNamespace(pid=555)
    good = f"python\0-c\0code\0genkey-relock\0123\0{tree}\0".encode()
    for pid, cmd, expect in ((100, good, True), (101, b"vim\0file\0", False), (102, None, False)):
        pidfile.write_text(f"{pid}\n")
        killed.clear()
        rep = GitCrypt.schedule_relock(
            tree, 5, runner=FakeSystem(), which=without, clock=clock, spawn=spawn,
            kill=lambda p, s: killed.append((p, s)), read_cmdline=lambda p, cmd=cmd: cmd,
        )
        assert rep.replaced is expect
        assert killed == ([(pid, signal.SIGTERM)] if expect else [])
        assert pidfile.read_text().strip() == "555"


def test_cancel_relock(tree):
    run = FakeSystem(active=True)
    assert GitCrypt.cancel_relock(tree, runner=run, which=with_systemd, read_cmdline=lambda p: None) is True
    assert any(c[:3] == ["systemctl", "--user", "stop"] for c in run.calls)
    assert GitCrypt.cancel_relock(tree, runner=FakeSystem(), which=without, read_cmdline=lambda p: None) is False


def test_systemd_run_failure_is_an_error_without_secret(tree):
    with pytest.raises(GitCryptError) as err:
        GitCrypt.schedule_relock(tree, 5, runner=FakeSystem(run_rc=1), which=with_systemd, clock=clock)
    assert "boom" in str(err.value)


def test_spawn_failure_is_an_error(tree):
    def spawn(*a, **k):
        raise OSError(13, "denied")

    with pytest.raises(GitCryptError):
        GitCrypt.schedule_relock(tree, 5, runner=FakeSystem(), which=without, clock=clock, spawn=spawn)


def test_unlock_timed_unlocks_then_schedules(tree, monkeypatch):
    seen = []
    monkeypatch.setattr(GitCrypt, "unlock", staticmethod(lambda t, k: seen.append((t, k))))
    run = FakeSystem()
    rep = GitCrypt.unlock_timed(tree, SECRET, 9, runner=run, which=with_systemd, clock=clock)
    assert seen == [(tree, SECRET)]
    assert rep.minutes == 9
    flat = " ".join(" ".join(c) for c in run.calls)
    assert SECRET.decode() not in flat


def test_unlock_timed_default_is_five_minutes(tree, monkeypatch):
    monkeypatch.setattr(GitCrypt, "unlock", staticmethod(lambda t, k: None))
    rep = GitCrypt.unlock_timed(tree, SECRET, runner=FakeSystem(), which=with_systemd, clock=clock)
    assert rep.minutes == 5 and rep.relock_at == NOW + timedelta(minutes=5)


def test_unlock_timed_bad_minutes_unlocks_nothing(tree, monkeypatch):
    seen = []
    monkeypatch.setattr(GitCrypt, "unlock", staticmethod(lambda t, k: seen.append(1)))
    with pytest.raises(GitCryptError):
        GitCrypt.unlock_timed(tree, SECRET, 0, runner=FakeSystem(), which=with_systemd, clock=clock)
    assert seen == []


def test_unlock_timed_relocks_at_once_when_scheduling_fails(tree, monkeypatch):
    locked = []
    monkeypatch.setattr(GitCrypt, "unlock", staticmethod(lambda t, k: None))
    monkeypatch.setattr(GitCrypt, "lock_all", staticmethod(lambda d: locked.append(d) or LockReport([d], [], [])))
    with pytest.raises(GitCryptError):
        GitCrypt.unlock_timed(tree, SECRET, 5, runner=FakeSystem(run_rc=1), which=with_systemd, clock=clock)
    assert locked == [tree]


def test_unlock_timed_names_a_relock_that_was_skipped(tree, monkeypatch):
    monkeypatch.setattr(GitCrypt, "unlock", staticmethod(lambda t, k: None))
    monkeypatch.setattr(GitCrypt, "lock_all", staticmethod(lambda d: LockReport([], [(d, "uncommitted")], [])))
    with pytest.raises(GitCryptError) as err:
        GitCrypt.unlock_timed(tree, SECRET, 5, runner=FakeSystem(run_rc=1), which=with_systemd, clock=clock)
    assert "genkey crypt-lock" in str(err.value)


# --- run -------------------------------------------------------------------------------


class RunFixture:
    def __init__(self, monkeypatch, tree, unlocked=False, skipped=False):
        self.events = []
        self.unlocked = unlocked
        monkeypatch.setattr(GitCrypt, "is_unlocked", staticmethod(lambda t: self.unlocked))
        monkeypatch.setattr(GitCrypt, "repo_name", staticmethod(lambda t: "OWNER/NAME"))
        monkeypatch.setattr(GitCrypt, "unlock", staticmethod(lambda t, k: self.events.append("unlock")))

        def lock_all(d):
            self.events.append("lock")
            return LockReport([], [(d, "uncommitted changes")], []) if skipped else LockReport([d], [], [])

        monkeypatch.setattr(GitCrypt, "lock_all", staticmethod(lock_all))


def runner_returning(fx, rc=0, exc=None):
    def runner(args, **kw):
        fx.events.append("cmd")
        assert set(kw) <= {"check"}  # no env, cwd, stdin, stdout or stderr is changed
        if exc:
            raise exc
        return SimpleNamespace(returncode=rc)

    return runner


@pytest.mark.parametrize("rc,expect", [(0, 0), (3, 3), (-signal.SIGKILL, 128 + 9)])
def test_run_status_and_order(tree, monkeypatch, rc, expect):
    fx = RunFixture(monkeypatch, tree)
    assert GitCrypt.run(tree, SECRET, ["prog", "a"], runner=runner_returning(fx, rc)) == expect
    assert fx.events == ["unlock", "cmd", "lock"]


def test_run_relocks_when_the_command_raises(tree, monkeypatch):
    fx = RunFixture(monkeypatch, tree)
    with pytest.raises(RuntimeError):
        GitCrypt.run(tree, SECRET, ["prog"], runner=runner_returning(fx, exc=RuntimeError("x")))
    assert fx.events == ["unlock", "cmd", "lock"]


def test_run_command_not_found(tree, monkeypatch, capsys):
    fx = RunFixture(monkeypatch, tree)
    assert GitCrypt.run(tree, SECRET, ["nope"], runner=runner_returning(fx, exc=FileNotFoundError())) == 127
    assert fx.events == ["unlock", "cmd", "lock"]
    assert "command not found: nope" in capsys.readouterr().err


def test_run_sigint_and_sigterm_relock(tree, monkeypatch):
    fx = RunFixture(monkeypatch, tree)
    assert GitCrypt.run(tree, SECRET, ["p"], runner=runner_returning(fx, exc=KeyboardInterrupt())) == 130
    assert fx.events[-1] == "lock"
    fx2 = RunFixture(monkeypatch, tree)

    def runner(args, **kw):
        signal.raise_signal(signal.SIGTERM)  # our own process, the handler of run is installed

    assert GitCrypt.run(tree, SECRET, ["p"], runner=runner) == 143
    assert fx2.events == ["unlock", "lock"]
    assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL or callable(signal.getsignal(signal.SIGTERM))


def test_run_leaves_an_unlocked_repository_as_found(tree, monkeypatch, capsys):
    fx = RunFixture(monkeypatch, tree, unlocked=True)
    assert GitCrypt.run(tree, SECRET, ["p"], runner=runner_returning(fx, 4)) == 4
    assert fx.events == ["cmd"]
    assert "note: OWNER/NAME was already unlocked: left unlocked" in capsys.readouterr().err


def test_run_warns_when_the_relock_is_skipped(tree, monkeypatch, capsys):
    fx = RunFixture(monkeypatch, tree, skipped=True)
    assert GitCrypt.run(tree, SECRET, ["p"], runner=runner_returning(fx, 7)) == 7
    err = capsys.readouterr().err
    assert "warning: OWNER/NAME could not be relocked: uncommitted changes; run genkey crypt-lock" in err


def test_run_without_command_is_refused(tree, monkeypatch):
    RunFixture(monkeypatch, tree)
    with pytest.raises(GitCryptError):
        GitCrypt.run(tree, SECRET, [])


def test_key_is_in_no_message(tree, monkeypatch, capsys):
    fx = RunFixture(monkeypatch, tree, skipped=True)
    GitCrypt.run(tree, SECRET, ["nope"], runner=runner_returning(fx, exc=FileNotFoundError()))
    out = capsys.readouterr()
    assert SECRET.decode() not in out.out + out.err


def test_systemd_run_carries_path_and_no_secret(tree, monkeypatch):
    monkeypatch.setenv("PATH", "/env/pixi/bin:/usr/bin")
    monkeypatch.setattr(GitCrypt, "unlock", staticmethod(lambda t, k: None))
    run = FakeSystem()
    GitCrypt.unlock_timed(tree, SECRET, 5, runner=run, which=with_systemd, clock=clock)
    (call,) = run.of("systemd-run")
    assert "--setenv=PATH=/env/pixi/bin:/usr/bin" in call
    assert call.index("--setenv=PATH=/env/pixi/bin:/usr/bin") < call.index("--")
    joined = " ".join(call)
    assert SECRET.decode() not in joined and "--force" not in joined and "password" not in joined.lower()
    assert [a for a in call if a.startswith("--setenv")] == ["--setenv=PATH=/env/pixi/bin:/usr/bin"]


def test_helper_keeps_the_callers_environment(tree, monkeypatch):
    monkeypatch.setenv("PATH", "/env/pixi/bin:/usr/bin")
    seen = {}

    def spawn(args, **kw):
        seen.update(kw)
        return SimpleNamespace(pid=77)

    GitCrypt.schedule_relock(tree, 5, runner=FakeSystem(), which=without, clock=clock, spawn=spawn)
    assert "env" not in seen  # not passed: the child inherits the caller's PATH
    assert "cwd" not in seen
