"""LocalMemoryCleanUpCheck D1 and D3: only ssh keys, git-crypt keys and sealed-file copies are removed by
default; another private key is kept and not counted; a clipboard history outside home is kept.

Everything runs in a temporary home with a fake runner, a fake /proc and fake tools: never a real path.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from sshKeyGen import cleanup
from sshKeyGen.cleanup import files
from sshKeyGen.cleanup.clipboard import clean
from sshKeyGen.cleanup.explore import explore
from sshKeyGen.cleanup.files import OTHER_KEY, OTHER_KEY_DETAIL, key_kind, out_of_place, trash
from sshKeyGen.cleanup.report import LocalEnv, Seams

OPENSSH = b"-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETBODY\n-----END OPENSSH PRIVATE KEY-----\n"
RSA = b"-----BEGIN RSA PRIVATE KEY-----\nRSABODY\n-----END RSA PRIVATE KEY-----\n"
EC = b"-----BEGIN EC PRIVATE KEY-----\nECBODY\n-----END EC PRIVATE KEY-----\n"
DSA = b"-----BEGIN DSA PRIVATE KEY-----\nDSABODY\n-----END DSA PRIVATE KEY-----\n"
TLS = b"-----BEGIN PRIVATE KEY-----\nTLSBODY\n-----END PRIVATE KEY-----\n"
ENC = b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nENCBODY\n-----END ENCRYPTED PRIVATE KEY-----\n"
PGP = b"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nPGPBODY\n-----END PGP PRIVATE KEY BLOCK-----\n"
GCKEY = b"\x00GITCRYPTKEY" + b"x" * 40


class Runner:
    """git ls-files answers "not tracked" for every file."""

    def __call__(self, argv, input=None):
        return subprocess.CompletedProcess(argv, 1, b"", b"")


@pytest.fixture
def box(tmp_path):
    home = tmp_path / "fakehome"
    home.mkdir()
    tmp = tmp_path / "faketmp"
    tmp.mkdir()
    s = Seams(Runner(), home, tmp_path / "proc", {}, tmp, os.getuid())
    env = LocalEnv("debian", "tty", "", [], [], {}, [home / ".local/share/Trash"], [], False)
    return home, s, env


def put(path: Path, data: bytes = OPENSSH) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _tree(home: Path) -> tuple[dict[Path, bytes], dict[Path, bytes]]:
    """Five keys that are removed and six other private keys that stay."""
    removed = {
        put(home / "a/k", OPENSSH): OPENSSH,
        put(home / "b/id_rsa", RSA): RSA,
        put(home / "c/deploy", RSA): RSA,
        put(home / "d/gc.key", GCKEY): GCKEY,
        put(home / "e/copy.bin", b"CGSG\x01rest"): b"CGSG\x01rest",
    }
    put(home / "c/deploy.pub", b"ssh-rsa AAAA deploy")
    kept = {
        put(home / "venv/lib/test/keycert.pem", TLS): TLS,
        put(home / "pgp/secret.asc", PGP): PGP,
        put(home / "srv/server.key", RSA): RSA,
        put(home / "srv/ec.key", EC): EC,
        put(home / "srv/dsa.key", DSA): DSA,
        put(home / "srv/enc.pem", ENC): ENC,
    }
    return removed, kept


def _options(**kw):
    return cleanup.CleanOptions(history=False, **kw)


def _no_clipboard(monkeypatch):
    monkeypatch.setattr(cleanup.clipboard, "clean", lambda env_, d, f, *, seams=None: ([], 0))


def test_key_kind_narrow(tmp_path):
    assert key_kind(put(tmp_path / "k", OPENSSH)) == "ssh private key"
    assert key_kind(put(tmp_path / "id_rsa", RSA)) == "ssh private key"
    assert key_kind(put(tmp_path / "id_ecdsa", EC)) == "ssh private key"
    assert key_kind(put(tmp_path / "id_dsa", DSA)) == "ssh private key"
    assert key_kind(put(tmp_path / "deploy", RSA)) == OTHER_KEY
    put(tmp_path / "deploy.pub", b"ssh-rsa AAAA")
    assert key_kind(tmp_path / "deploy") == "ssh private key"
    assert key_kind(put(tmp_path / "server.key", RSA)) == OTHER_KEY
    assert key_kind(put(tmp_path / "ec.key", EC)) == OTHER_KEY
    assert key_kind(put(tmp_path / "tls.pem", TLS)) == OTHER_KEY
    assert key_kind(put(tmp_path / "enc.pem", ENC)) == OTHER_KEY
    assert key_kind(put(tmp_path / "sec.asc", PGP)) == OTHER_KEY
    assert key_kind(put(tmp_path / "x.key", b"-----BEGIN X PRIVATE KEY-----\nX")) == OTHER_KEY
    assert key_kind(put(tmp_path / "gc", GCKEY)) == "git-crypt key"
    assert key_kind(put(tmp_path / "s", b"CGSG\x01")) == "sealed file"
    assert key_kind(put(tmp_path / "u.crypt.ukey", b"zz")) == "store-named file"


def test_other_keys_kept_and_not_counted(box, monkeypatch):
    home, s, env = box
    removed, kept = _tree(home)
    _no_clipboard(monkeypatch)
    plan = cleanup.plan(env, _options(), seams=s)
    assert plan.hidden_keys == 5
    others = [i for i in plan.items if i.kind == OTHER_KEY]
    assert len(others) == 6
    assert all(i.status == "kept" and not i.key and i.detail == OTHER_KEY_DETAIL for i in others)
    assert {i.status for i in plan.items if i.key} == {"would-clean"}
    shown = "\n".join(plan.lines(show_paths=True))
    assert "key file: ~/srv/server.key: kept: " + OTHER_KEY_DETAIL in shown
    hidden = "\n".join(plan.lines())
    assert "server.key" not in hidden and "keycert" not in hidden and "secret.asc" not in hidden
    assert hidden.count("key file: kept: " + OTHER_KEY_DETAIL) == 6
    report = cleanup.clean_up(env, _options(), seams=s)
    assert report.hidden_keys == 5 and report.exit_code == 0
    assert not [p for p in removed if p.exists()]
    assert all(p.read_bytes() == data for p, data in kept.items())
    assert (home / "c/deploy.pub").exists()
    assert "server.key" not in "\n".join(report.lines())


def test_other_keys_kept_with_full(box, monkeypatch):
    home, s, env = box
    _removed, kept = _tree(home)
    _no_clipboard(monkeypatch)
    report = cleanup.clean_up(env, _options(full=True), seams=s)
    assert report.hidden_keys == 5
    assert all(p.read_bytes() == data for p, data in kept.items())


def test_other_keys_in_trash_kept(box):
    home, s, env = box
    t = home / ".local/share/Trash"
    server = put(t / "files/server.key", RSA)
    put(t / "info/server.key.trashinfo", b"[Trash Info]")
    tls = put(t / "files/tls.pem", TLS)
    pgp = put(t / "files/dir/pgp.asc", PGP)
    put(t / "info/dir.trashinfo", b"[Trash Info]")
    ssh = put(t / "files/id_ecdsa", EC)
    junk = put(t / "files/junk.txt", b"junk")
    put(t / "info/junk.txt.trashinfo", b"[Trash Info]")
    plan = trash(env, True, True, seams=s)
    kept = [i for i in plan if i.kind == OTHER_KEY]
    assert {i.target for i in kept} == {str(server), str(tls), str(pgp)}
    assert all(i.status == "kept" and not i.key and i.detail == OTHER_KEY_DETAIL for i in kept)
    assert [i.target for i in plan if i.key] == [str(ssh)]
    assert plan[-1].detail == "2 entries"  # id_ecdsa and junk.txt: the three entries holding other keys stay
    items = trash(env, False, False, seams=s)
    assert not ssh.exists() and junk.exists() and server.exists() and tls.exists() and pgp.exists()
    items = trash(env, False, True, seams=s)
    assert items[-1].status == "cleaned" and not junk.exists()
    assert server.read_bytes() == RSA and tls.read_bytes() == TLS and pgp.read_bytes() == PGP
    assert (t / "info/server.key.trashinfo").exists() and (t / "info/dir.trashinfo").exists()
    assert not (t / "info/junk.txt.trashinfo").exists()


def test_file_option_removes_another_private_key(box):
    home, s, env = box
    tls = put(home / "venv/lib/test/keycert.pem", TLS)
    keep = put(home / "srv/server.key", RSA)
    items = out_of_place(env, [tls], False, seams=s)
    mine = [i for i in items if i.target == str(tls) or i.target == "~/venv/lib/test/keycert.pem"]
    assert len(mine) == 1 and mine[0].status == "cleaned" and mine[0].key and mine[0].kind == OTHER_KEY
    assert not tls.exists() and keep.exists()
    assert mine[0].line() == "key file: other private key: cleaned"


def test_file_option_other_key_keeps_protections(box):
    home, s, env = box
    proper = put(home / ".ssh/server.pem", TLS)
    wallet = put(home / ".password-store/tls.pem", TLS)
    link = home / "tls-link.pem"
    link.symlink_to(put(home / "real/tls.pem", TLS))
    items = out_of_place(env, [proper, wallet, link], False, seams=s)
    by = {i.target: i for i in items if i.status == "could-not"}
    assert by["~/.ssh/server.pem"].detail == "in a proper place"
    assert by["~/.password-store/tls.pem"].detail == "in the wallet"
    assert by["~/tls-link.pem"].detail == "a symbolic link"
    assert proper.exists() and wallet.exists() and (home / "real/tls.pem").exists()


def test_file_option_counts_as_hidden_key(box, monkeypatch):
    home, s, env = box
    tls = put(home / "t/tls.pem", TLS)
    put(home / "t/other.pem", TLS)
    _no_clipboard(monkeypatch)
    report = cleanup.clean_up(env, _options(files=(tls,)), seams=s)
    assert report.hidden_keys == 1 and not tls.exists() and (home / "t/other.pem").exists()


# D3: a clipboard manager's history outside the real home is reported, never removed

def _clip_env(on_disk):
    return LocalEnv("debian", "x11", "", ["xsel"], [], on_disk, [], [], False)


def _ok(argv, input=None):
    return subprocess.CompletedProcess(argv, 0, b"", b"")


def test_clipboard_history_outside_home_kept(tmp_path):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    outside = tmp_path / "elsewhere"
    gp = put(outside / "gpaste/history.xml", b"<item>a</item>")
    cq = outside / "copyq"
    put(cq / "x.dat", b"1")
    s = Seams(_ok, home, tmp_path / "proc", {}, tmp_path / "tmp", os.getuid())
    for dry_run, full in ((True, True), (False, True), (False, False)):
        items, n = clean(_clip_env({"gpaste": gp, "copyq": cq}), dry_run, full, seams=s)
        for name in ("gpaste", "copyq"):
            item = next(i for i in items if i.target == name)
            assert (item.status, item.detail) == ("kept", "outside this home")
        assert n == 3  # the three selections only
        assert gp.exists() and (cq / "x.dat").exists()


def test_clipboard_history_through_linked_folder_kept(tmp_path):
    home = tmp_path / "home"
    outside = tmp_path / "elsewhere"
    put(outside / "copyq/x.dat", b"1")
    (home / ".local").mkdir(parents=True)
    (home / ".local/share").symlink_to(outside)
    s = Seams(_ok, home, tmp_path / "proc", {}, tmp_path / "tmp", os.getuid())
    items, _ = clean(_clip_env({"copyq": home / ".local/share/copyq"}), False, True, seams=s)
    item = next(i for i in items if i.target == "copyq")
    assert (item.status, item.detail) == ("kept", "outside this home")
    assert (outside / "copyq/x.dat").exists()


def test_xdg_data_home_outside_home_untouched_with_full(tmp_path):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    proc = tmp_path / "proc"
    (proc / "self").mkdir(parents=True)
    (proc / "self/mounts").write_text("")
    data, cache = tmp_path / "data", tmp_path / "cache"
    put(data / "copyq/x.dat", b"1")
    put(cache / "greenclip.history", b"a\nb\n")
    environ = {"XDG_DATA_HOME": str(data), "XDG_CACHE_HOME": str(cache), "PATH": ""}
    s = Seams(_ok, home, proc, environ, tmp_path / "tmp", os.getuid())
    env = explore(seams=s)
    assert env.managers_on_disk == {"copyq": data / "copyq", "greenclip": cache / "greenclip.history"}
    items, _ = clean(env, False, True, seams=s)
    assert {i.target: (i.status, i.detail) for i in items if i.place == "clipboard-history"} == {
        "copyq": ("kept", "outside this home"), "greenclip": ("kept", "outside this home")}
    assert (data / "copyq/x.dat").exists() and (cache / "greenclip.history").exists()


def test_clipboard_history_inside_home_still_removed_with_full(tmp_path):
    home = tmp_path / "home"
    gp = put(home / ".local/share/gpaste/history.xml", b"<item>a</item>")
    s = Seams(_ok, home, tmp_path / "proc", {}, tmp_path / "tmp", os.getuid())
    items, _ = clean(_clip_env({"gpaste": gp}), False, True, seams=s)
    assert next(i for i in items if i.target == "gpaste").status == "cleaned" and not gp.exists()


def test_public_names_documented():
    assert files.key_kind.__doc__ and "OTHER_KEY" in files.__all__
