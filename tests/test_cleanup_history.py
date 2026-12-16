"""Place 8 of local-memory-clean-up: shell history lines (lane L4). Temporary home, fake environ."""

import os
import stat
from pathlib import Path

from sshKeyGen.cleanup.history import HistoryHit, empty_all, find, remove
from sshKeyGen.cleanup.report import LocalEnv, Seams

PW = "Sup3rS3cretPw"
TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1"
AKIA = "AKIA" + "ABCDEFGHIJKLMNOP"
DBPW = "dbPassw0rd"
KEYPATH = "/home/u/safe/crypt.key"
SECRETS = [PW, TOKEN, AKIA, DBPW, KEYPATH, "BEGINSECRETBODY"]

BASH = (
    "ls -la\n"
    f"curl --password={PW} http://x\n"
    "genkey --password-fd 0 create\n"
    f"export T={TOKEN}\n"
    f"mysql -u root -p{DBPW} db\n"
    "echo hello\n"
    f"git-crypt unlock {KEYPATH}\n"
    f"echo PRIVATE KEY BEGINSECRETBODY\n"
    "echo done\n"
)


def make(tmp_path, files: dict[str, str | bytes], environ=None):
    home = tmp_path / "h"
    home.mkdir(exist_ok=True)
    paths = []
    for name, content in files.items():
        p = home / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content if isinstance(content, bytes) else content.encode())
        paths.append(p)
    env = LocalEnv("debian", "tty", "", [], [], {}, [], paths, False)
    seams = Seams(run=lambda *a, **k: None, home=home, proc_root=tmp_path / "proc",
                  environ=environ or {}, tmp=tmp_path / "tmp", uid=os.getuid())
    return env, seams, paths


def test_find_bash(tmp_path):
    env, seams, [_p] = make(tmp_path, {".bash_history": BASH})
    hits = find(env, seams=seams)
    assert [h.line_no for h in hits] == [2, 4, 5, 7, 8]
    assert all(len(h.masked) <= 80 for h in hits)
    assert hits[0].masked == "curl --password=**** http://x"
    assert hits[2].masked == "mysql -u root -p**** db"
    assert hits[3].masked == "git-crypt unlock ****"
    assert hits[4].masked == "****"


def test_password_fd_is_not_a_hit(tmp_path):
    env, seams, _ = make(tmp_path, {".bash_history": "genkey --password-fd 0 create\nprintf x | genkey --password-fd 3\n"})
    assert find(env, seams=seams) == []


def test_no_secret_in_any_output(tmp_path):
    env, seams, _ = make(tmp_path, {".bash_history": BASH})
    hits = find(env, seams=seams)
    out = [repr(h) for h in hits] + [h.masked for h in hits] + [str(h) for h in hits]
    for item in remove(hits, seams=seams) + empty_all(env, True, seams=seams):
        out.append(repr(item))
    for s in SECRETS:
        assert not any(s in o for o in out), s


def test_remove_keeps_other_lines_and_mode(tmp_path):
    raw = b"ls\n\xff\xfe binary \n" + f"x --password {PW}\n".encode() + b"last-no-newline"
    env, seams, [p] = make(tmp_path, {".bash_history": raw})
    p.chmod(0o600)
    items = remove(find(env, seams=seams), seams=seams)
    assert [(i.place, i.target, i.status, i.detail) for i in items] == [("history", "~/.bash_history:3", "cleaned", "1 line")]
    assert p.read_bytes() == b"ls\n\xff\xfe binary \nlast-no-newline"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert [f.name for f in p.parent.iterdir()] == [".bash_history"]


def test_remove_changed_line_is_could_not(tmp_path):
    env, seams, [p] = make(tmp_path, {".bash_history": f"a\nb --password={PW}\n"})
    hits = find(env, seams=seams)
    p.write_text("a\nchanged\n")
    items = remove(hits, seams=seams)
    assert items[0].status == "could-not"
    assert p.read_text() == "a\nchanged\n"


def test_continuation_and_timestamp(tmp_path):
    content = f"#1700000000\ncurl \\\n  --password={PW} \\\n  url\n#1700000001\nls\n"
    env, seams, [p] = make(tmp_path, {".bash_history": content})
    hits = find(env, seams=seams)
    assert len(hits) == 1 and hits[0].line_no == 1
    remove(hits, seams=seams)
    assert p.read_text() == "#1700000001\nls\n"


def test_zsh_extended(tmp_path):
    content = f": 1700000000:0;ls\n: 1700000001:0;echo a\\\nsshpass -p{DBPW} ssh h\n: 1700000002:0;pwd\n"
    env, seams, [p] = make(tmp_path, {".zsh_history": content})
    hits = find(env, seams=seams)
    assert [h.line_no for h in hits] == [2]
    assert DBPW not in hits[0].masked
    remove(hits, seams=seams)
    assert p.read_text() == ": 1700000000:0;ls\n: 1700000002:0;pwd\n"


def test_fish_entries(tmp_path):
    content = (
        "- cmd: ls\n  when: 1\n"
        f"- cmd: curl --password={PW} u\n  when: 2\n  paths:\n    - /tmp/x\n"
        "- cmd: pwd\n  when: 3\n"
    )
    env, seams, [p] = make(tmp_path, {".local/share/fish/fish_history": content})
    hits = find(env, seams=seams)
    assert [h.line_no for h in hits] == [3]
    remove(hits, seams=seams)
    assert p.read_text() == "- cmd: ls\n  when: 1\n- cmd: pwd\n  when: 3\n"


def test_python_history_and_histfile(tmp_path):
    env, seams, _ = make(tmp_path, {".python_history": f"x = 'password={PW}'\n", "custom/h": f"echo {TOKEN}\n"},
                         environ={"HISTFILE": "custom/h"})
    env = LocalEnv("debian", "tty", "", [], [], {}, [], env.histories[:1], False)
    hits = find(env, seams=seams)
    assert sorted(h.path.name for h in hits) == ["h", ".python_history"] or len(hits) == 2


def test_symlink_never_followed(tmp_path):
    env, seams, [p] = make(tmp_path, {"real": f"a --password={PW}\n"})
    link = p.parent / ".bash_history"
    link.symlink_to(p)
    env = LocalEnv("debian", "tty", "", [], [], {}, [], [link], False)
    assert find(env, seams=seams) == []
    assert empty_all(env, False, seams=seams)[0].status == "could-not"
    assert p.read_text() == f"a --password={PW}\n"


def test_empty_all(tmp_path):
    env, seams, paths = make(tmp_path, {".bash_history": BASH, ".zsh_history": "a\nb\n"})
    paths[0].chmod(0o640)
    plan = empty_all(env, True, seams=seams)
    assert [i.status for i in plan] == ["would-clean"] * 2
    assert paths[0].read_text() == BASH
    done = empty_all(env, False, seams=seams)
    assert [(i.target, i.status, i.detail) for i in done] == [
        ("~/.bash_history", "cleaned", "emptied"), ("~/.zsh_history", "cleaned", "emptied")]
    assert all(p.stat().st_size == 0 for p in paths)
    assert stat.S_IMODE(paths[0].stat().st_mode) == 0o640


def test_dry_run_changes_nothing(tmp_path):
    env, seams, paths = make(tmp_path, {".bash_history": BASH})
    before = (paths[0].read_bytes(), paths[0].stat().st_mtime_ns)
    find(env, seams=seams)
    empty_all(env, True, seams=seams)
    assert (paths[0].read_bytes(), paths[0].stat().st_mtime_ns) == before


def test_hit_repr_hides_text():
    hit = HistoryHit(Path("/x"), 1, "a ****", "a SECRETVALUE")
    assert "SECRETVALUE" not in repr(hit)
