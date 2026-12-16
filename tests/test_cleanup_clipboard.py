"""Clipboard places 1 and 2: fake runner, fake files, nothing real is touched."""

import subprocess

from sshKeyGen.cleanup import clipboard
from sshKeyGen.cleanup.clipboard import clean, is_secret_like
from sshKeyGen.cleanup.report import LocalEnv, Seams

SECRET = "ghp_" + "a" * 24
PLAIN = "hello world"


class Fake:
    """Records every call; answers from a table keyed by the argv prefix."""

    def __init__(self, answers=None):
        self.calls = []
        self.answers = {("xsel",): b"", ("wl-copy",): b"", ("xclip",): b"", **(answers or {})}

    def __call__(self, argv, input=None):
        self.calls.append((list(argv), input))
        for k in sorted(self.answers, key=len, reverse=True):
            if tuple(argv[: len(k)]) == k:
                out = self.answers[k]
                if callable(out):
                    out = out(argv, input)
                return subprocess.CompletedProcess(argv, 0, out, b"")
        return subprocess.CompletedProcess(argv, 127, b"", b"")

    def argvs(self):
        return [c[0] for c in self.calls]


def mk(tmp_path, run, **kw):
    env = {"os_family": "debian", "session": "x11", "desktop": "", "clipboard_tools": ["xsel"],
               "managers_running": [], "managers_on_disk": {}, "trashes": [], "histories": [], "agent": False}
    env.update(kw)
    seams = Seams(run, tmp_path, tmp_path / "proc", {}, tmp_path / "tmp", 1000)
    return LocalEnv(**env), seams


def by(items, target):
    return next(i for i in items if i.target == target)


def test_secret_like():
    assert is_secret_like("-----BEGIN OPENSSH PRIVATE KEY-----\nabc")
    assert is_secret_like("x " + SECRET)
    assert is_secret_like("glpat-" + "b" * 20)
    assert is_secret_like("AKIA" + "A" * 16)
    assert is_secret_like("correcthorsebatterystaple")
    assert not is_secret_like(PLAIN)
    assert not is_secret_like("short")
    assert not is_secret_like("-----BEGIN CERTIFICATE-----")


def test_selections_x11_xsel(tmp_path):
    run = Fake()
    env, seams = mk(tmp_path, run)
    items, n = clean(env, False, False, seams=seams)
    assert n == 3
    assert [i.status for i in items[:3]] == ["cleaned"] * 3
    assert ["xsel", "--secondary", "--clear"] in run.argvs()
    assert by(items, "any manager").status == "not-found"


def test_selections_dry_run_changes_nothing(tmp_path):
    run = Fake()
    env, seams = mk(tmp_path, run)
    items, n = clean(env, True, False, seams=seams)
    assert n == 3 and items[0].status == "would-clean"
    assert run.calls == []


def test_selections_xclip_and_wayland(tmp_path):
    run = Fake({("xclip",): b""})
    env, seams = mk(tmp_path, run, clipboard_tools=["xclip"])
    clean(env, False, False, seams=seams)
    assert (["xclip", "-selection", "primary", "-i"], b"") in run.calls
    run = Fake({("wl-copy",): b""})
    env, seams = mk(tmp_path, run, session="wayland", clipboard_tools=["wl-copy"])
    _items, n = clean(env, False, False, seams=seams)
    assert n == 2 and ["wl-copy", "--primary", "--clear"] in run.argvs()


def test_no_tool_gives_hint_for_family(tmp_path):
    env, seams = mk(tmp_path, Fake(), clipboard_tools=[], os_family="rhel")
    items, n = clean(env, False, False, seams=seams)
    assert n == 0 and items[0].status == "could-not" and items[0].detail == "dnf install xsel"
    env, seams = mk(tmp_path, Fake(), clipboard_tools=[], session="wayland")
    items, _ = clean(env, False, False, seams=seams)
    assert items[0].detail == "apt install wl-clipboard"


def test_tool_failure_is_could_not(tmp_path):
    dead = lambda argv, input=None: subprocess.CompletedProcess(argv, 127, b"", b"")
    env, seams = mk(tmp_path, dead, clipboard_tools=["xsel"])
    items, n = clean(env, False, False, seams=seams)
    assert n == 0 and items[0].status == "could-not"


def test_tty_has_no_clipboard(tmp_path):
    env, seams = mk(tmp_path, Fake(), session="ssh", clipboard_tools=[])
    items, n = clean(env, False, False, seams=seams)
    assert items[0].status == "not-found" and items[0].detail == "no clipboard in this session"
    assert n == 0


def test_cliphist_selective_text_never_in_argv(tmp_path):
    rows = b"1\t" + SECRET.encode() + b"\n2\thello world\n"
    texts = {b"1\t" + SECRET.encode(): SECRET.encode(), b"2\thello world": PLAIN.encode()}
    run = Fake({
        ("cliphist", "list"): rows,
        ("cliphist", "decode"): lambda a, i: texts[i],
        ("cliphist", "delete"): b"",
    })
    env, seams = mk(tmp_path, run, session="wayland", clipboard_tools=["wl-copy", "cliphist"],
                    managers_running=["cliphist"])
    items, n = clean(env, False, False, seams=seams)
    it = by(items, "cliphist")
    assert it.status == "cleaned" and it.detail == "running, 1 entries"
    assert n == 2 + 1
    deletes = [c for c in run.calls if c[0][:2] == ["cliphist", "delete"]]
    assert len(deletes) == 1 and deletes[0][1].startswith(b"1\t")
    for argv in run.argvs():
        assert SECRET not in " ".join(argv)
    assert SECRET not in repr(items)


def test_cliphist_full_and_dry_run(tmp_path):
    run = Fake({("cliphist", "list"): b"1\ta\n2\tb\n", ("cliphist", "wipe"): b""})
    env, seams = mk(tmp_path, run, clipboard_tools=["xsel", "cliphist"], managers_running=["cliphist"])
    items, n = clean(env, True, True, seams=seams)
    assert by(items, "cliphist").status == "would-clean" and n == 3 + 2
    assert ["cliphist", "wipe"] not in run.argvs()
    items, n = clean(env, False, True, seams=seams)
    assert ["cliphist", "wipe"] in run.argvs() and by(items, "cliphist").status == "cleaned"


def test_copyq_selective_removes_highest_first(tmp_path):
    def read(argv, _):
        return {"0": SECRET, "1": PLAIN, "2": "x" * 20}[argv[2]].encode()
    run = Fake({("copyq", "count"): b"3\n", ("copyq", "read"): read, ("copyq", "remove"): b""})
    env, seams = mk(tmp_path, run, clipboard_tools=["xsel", "copyq"], managers_running=["copyq"])
    items, n = clean(env, False, False, seams=seams)
    removes = [a for a in run.argvs() if a[:2] == ["copyq", "remove"]]
    assert removes == [["copyq", "remove", "2"], ["copyq", "remove", "0"]]
    assert by(items, "copyq").detail == "running, 2 entries" and n == 5


def test_gpaste_selective_and_full(tmp_path):
    hist = b"0: " + SECRET.encode() + b"\n1: hello\n"
    get = lambda a, i: SECRET.encode() if a[2] == "0" else PLAIN.encode()
    run = Fake({("gpaste-client", "history"): hist, ("gpaste-client", "get"): get,
                ("gpaste-client", "delete"): b"", ("gpaste-client", "empty"): b""})
    env, seams = mk(tmp_path, run, clipboard_tools=["xsel", "gpaste-client"], managers_running=["gpaste"])
    items, _ = clean(env, False, False, seams=seams)
    assert ["gpaste-client", "delete", "0"] in run.argvs() and by(items, "gpaste").status == "cleaned"
    items, _n = clean(env, False, True, seams=seams)
    assert ["gpaste-client", "empty"] in run.argvs() and by(items, "gpaste").detail == "running, 2 entries"


def test_manager_that_cannot_remove_one(tmp_path):
    run = Fake({("greenclip", "print"): b"a\nb\n", ("greenclip", "clear"): b""})
    env, seams = mk(tmp_path, run, clipboard_tools=["xsel", "greenclip"],
                    managers_running=["greenclip", "klipper", "clipit"])
    items, _ = clean(env, False, False, seams=seams)
    for name in ("greenclip", "klipper", "clipit"):
        it = by(items, name)
        assert it.status == "could-not" and it.detail == "could not clean selectively: use --full"
    assert ["greenclip", "clear"] not in run.argvs()
    items, _n = clean(env, False, True, seams=seams)
    assert ["greenclip", "clear"] in run.argvs() and by(items, "greenclip").status == "cleaned"
    assert by(items, "clipit").status == "could-not"


def test_klipper_full_qdbus(tmp_path):
    items_left = [b"one\n", b"two\n"]

    def get(argv, _):
        i = int(argv[-1])
        return items_left[i] if i < 2 else b"\n"
    run = Fake({("qdbus", "org.kde.klipper", "/klipper", "org.kde.klipper.klipper.getClipboardHistoryItem"): get,
                ("qdbus", "org.kde.klipper", "/klipper", "org.kde.klipper.klipper.clearClipboardHistory"): b""})
    env, seams = mk(tmp_path, run, clipboard_tools=["xsel", "qdbus"], managers_running=["klipper"])
    items, n = clean(env, False, True, seams=seams)
    assert by(items, "klipper").detail == "running, 2 entries" and n == 5


def test_running_without_client(tmp_path):
    env, seams = mk(tmp_path, Fake(), managers_running=["copyq"])
    items, _ = clean(env, False, True, seams=seams)
    assert by(items, "copyq").status == "could-not"


def test_not_running_on_disk(tmp_path):
    f = tmp_path / "history.xml"
    f.write_text("<item>a</item><item>b</item>")
    d = tmp_path / "copyq"
    d.mkdir()
    (d / "x.dat").write_text("1")
    env, seams = mk(tmp_path, Fake(), managers_on_disk={"gpaste": f, "copyq": d})
    items, n = clean(env, False, False, seams=seams)
    assert by(items, "gpaste").status == "could-not"
    assert by(items, "gpaste").detail == "on disk only, 2 entries: use --full"
    assert f.exists() and n == 3
    items, n = clean(env, True, True, seams=seams)
    assert by(items, "gpaste").status == "would-clean" and f.exists() and d.exists()
    items, n = clean(env, False, True, seams=seams)
    assert by(items, "gpaste").status == "cleaned" and not f.exists() and not d.exists()
    assert n == 3 + 2 + 1


def test_on_disk_symlink_untouched(tmp_path):
    target = tmp_path / "real"
    target.write_text("x")
    link = tmp_path / "link"
    link.symlink_to(target)
    env, seams = mk(tmp_path, Fake(), managers_on_disk={"clipit": link})
    items, _ = clean(env, False, True, seams=seams)
    assert by(items, "clipit").status == "could-not" and target.exists() and link.is_symlink()


def test_public_names_documented():
    assert clipboard.clean.__doc__ and clipboard.is_secret_like.__doc__ and clipboard.__doc__
