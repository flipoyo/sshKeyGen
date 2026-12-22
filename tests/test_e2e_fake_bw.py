"""genkey against our own fictitious Bitwarden (tests/fakes/bw), a real executable on PATH.

The fake keeps its vault in a JSON file of the test's temporary folder; nothing here reaches the real ``bw``, the real
wallet or the real home. It checks what nobody can check with the real tool: sealed bytes through ``get attachment
--raw`` on stdout, a snap ``bw`` that sees only ``~/snap/bw/common``, a locked vault. The cli runs in this process; the
relock scheduler is faked by the autouse guard of conftest.py, so no timer is started.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import warnings
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sshKeyGen import KeyGen, cli
from sshKeyGen.gitcrypt import GitCrypt

FAKE = Path(__file__).parent / "fakes" / "bw"
PASSWORD = "correct horse battery staple 42"
OTHER = "another long master password 7"
EMAIL = "me@x.org"
EMAIL2 = "you@y.org"
T1 = datetime(2026, 12, 22, 9, 0, 0, tzinfo=UTC)
T2 = datetime(2026, 12, 22, 17, 30, 0, tzinfo=UTC)
UID = re.compile(r"\b[0-9a-f]{64}\b")
MAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")


@pytest.fixture
def wallet(tmp_path, monkeypatch):
    """The fake as ``bw`` (and as a snap one in ``snapbin``), its vault in the test folder, a session, a private TMPDIR."""
    state = tmp_path / "walletstate"
    plain = tmp_path / "bin"
    plain.mkdir()
    (plain / "bw").symlink_to(FAKE)
    snapbin = tmp_path / "snapbin"
    snapbin.mkdir()
    shutil.copy2(FAKE, snapbin / "snap")  # a snap bw resolves to a file named snap
    (snapbin / "bw").symlink_to(snapbin / "snap")
    tmp = tmp_path / "tmp"
    tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp))
    monkeypatch.setenv("FAKE_BW_STATE", str(state))
    monkeypatch.setenv("BW_SESSION", "fake")
    monkeypatch.delenv("FAKE_BW_SNAP", raising=False)
    base = os.environ["PATH"]

    class Wallet:
        def use(self, snap: bool = False) -> None:
            monkeypatch.setenv("PATH", f"{snapbin if snap else plain}{os.pathsep}{base}")

        def vault(self) -> dict:
            path = state / "vault.json"
            return json.loads(path.read_text()) if path.exists() else {"items": {}, "data": {}}

        def titles(self) -> list[str]:
            return sorted(i["name"] for i in self.vault()["items"].values())

        def calls(self) -> str:
            return (state / "calls.log").read_text() if (state / "calls.log").exists() else ""

        state_dir = state

    w = Wallet()
    w.use()
    return w


def clock(monkeypatch, moment: datetime) -> None:
    monkeypatch.setattr(cli, "_utc_now", lambda: moment)


def genkey(capsys, argv, *secrets, before_dash: bool = True):
    """cli.main in this process; one --password-fd per secret, put before a ``--`` when there is one."""
    reads, extra = [], []
    for secret in secrets:
        read, write = os.pipe()
        os.write(write, (secret + "\n").encode())
        os.close(write)
        reads.append(read)
        extra += ["--password-fd", str(read)]
    argv = list(argv)
    at = argv.index("--") if "--" in argv else len(argv)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            code = cli.main([*argv[:at], *extra, *argv[at:]])
    finally:
        for read in reads:
            os.close(read)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def make_store(email=EMAIL, password=PASSWORD, key="laptop") -> KeyGen:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        kg = KeyGen(email, password)
    kg.universal_add(KeyGen.ssh_key("github", key))
    return kg


def store_dir() -> Path:
    return Path(os.environ["ATCGS_UKEYS"])


def sealed() -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in sorted(store_dir().glob("*.ukey"))}


def clear_store() -> None:
    for p in store_dir().glob("*.ukey"):
        p.unlink()


def new_host(tmp_path, monkeypatch, name: str) -> Path:
    """Another machine: its own HOME (with the snap folder) and an empty store."""
    home = tmp_path / name
    (home / "snap" / "bw" / "common").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("ATCGS_UKEYS", str(tmp_path / f"ukeys-{name}"))
    return home


def assert_s15(*texts: str, mail_alone_ok: bool = False) -> None:
    """S15: no line pairs an e-mail with a uid; the success output of these commands prints no e-mail at all.

    A refusal may name the e-mail the user typed, alone (``mail_alone_ok``).
    """
    for text in texts:
        for line in text.splitlines():
            assert not (MAIL.search(line) and UID.search(line)), line
            assert mail_alone_ok or not MAIL.search(line), line


@pytest.fixture
def home_with_snap(isolated):
    (isolated / "snap" / "bw" / "common").mkdir(parents=True)
    return isolated


# --- (1) a round trip, through a plain bw and a snap bw, two identities -------------------------------------------


@pytest.mark.parametrize("snap", [False, True], ids=["plain-bw", "snap-bw"])
def test_create_to_wallet_wipe_load_in_a_fresh_home_then_list(snap, wallet, capsys, tmp_path, monkeypatch, home_with_snap):
    wallet.use(snap)
    clock(monkeypatch, T1)
    kg = make_store()
    kg2 = make_store(EMAIL2, OTHER, key="desktop")
    original = sealed()
    assert set(original) == {kg.universal_path().name, kg2.universal_path().name}
    code, out_create, err = genkey(capsys, ["bck-up", "create", "--email", EMAIL, "--email", EMAIL2, "--to-wallet"], PASSWORD, OTHER)
    assert code == 0, err
    assert wallet.titles() == [f"20261222T090000Z-{EMAIL}.bck.ukey"]
    (item,) = wallet.vault()["items"].values()
    assert [a["fileName"] for a in item["attachments"]] == [f"20261222T090000Z-{kg.uid}.bck.ukey"]
    assert "wallet: bitwarden, one item added (made 20261222T090000Z)" in out_create
    clear_store()
    new_host(tmp_path, monkeypatch, "fresh")
    (tmp_path / "fresh" / "snap" / "bw" / "common").mkdir(parents=True, exist_ok=True)
    assert sealed() == {}
    code, out_load, err = genkey(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet"], PASSWORD)
    assert (code, err) == (0, "")
    assert "using the archive made at 20261222T090000Z" in out_load
    assert sealed() == original  # the bytes crossed the wallet and the (snap) folder untouched
    code, out_list, err = genkey(capsys, ["list", "--email", EMAIL, "--file"], PASSWORD)
    assert (code, err) == (0, "") and "laptop" in out_list
    code, out_list2, err = genkey(capsys, ["list", "--email", EMAIL2, "--file"], OTHER)
    assert (code, err) == (0, "") and "desktop" in out_list2
    assert_s15(out_create, out_load, out_list, out_list2)  # (7)
    assert not list((tmp_path / "tmp").iterdir())  # no wallet folder left behind
    assert PASSWORD not in wallet.calls() and "fake" not in wallet.calls()  # no secret, no session in any argument


def test_a_snap_bw_that_cannot_see_the_file_is_named_and_leaves_no_item(wallet, capsys, monkeypatch, home_with_snap):
    """The tool is a snap, genkey thinks it is not: the attachment is silently dropped, exit 0, nothing read back."""
    monkeypatch.setenv("FAKE_BW_SNAP", "1")
    clock(monkeypatch, T1)
    make_store()
    code, _out, err = genkey(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)
    assert code == 1 and "bw wrote nothing" in err
    assert wallet.titles() == []  # the item just made was deleted again


# --- (2) newest, --at, --item ------------------------------------------------------------------------------------


def test_newest_by_default_then_at_then_item(wallet, capsys, monkeypatch, home_with_snap):
    clock(monkeypatch, T1)
    make_store(key="first")
    assert genkey(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)[0] == 0
    clock(monkeypatch, T2)
    make_store(key="second")
    assert genkey(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)[0] == 0
    assert wallet.titles() == [f"20261222T090000Z-{EMAIL}.bck.ukey", f"20261222T173000Z-{EMAIL}.bck.ukey"]

    def load(*extra):
        clear_store()
        code, out, err = genkey(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet", *extra], PASSWORD)
        assert err == "" and code == 0, err
        listing = genkey(capsys, ["list", "--email", EMAIL, "--file"], PASSWORD)[1]
        return out, listing

    out, listing = load()
    assert "using the archive made at 20261222T173000Z" in out and "second" in listing
    out, listing = load("--at", "20261222T09")
    assert "using the archive made at 20261222T090000Z" in out and "second" not in listing and "first" in listing
    out, listing = load("--item", f"20261222T090000Z-{EMAIL}.bck.ukey")
    assert "using the archive made at 20261222T090000Z" in out and "first" in listing
    clear_store()
    code, out, err = genkey(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--at", "2025"], PASSWORD)
    assert code == 1 and sealed() == {}
    assert_s15(out, err, mail_alone_ok=True)


# --- (3) a locked vault --------------------------------------------------------------------------------------------


def test_a_locked_bw_refuses_create_and_load(wallet, capsys, monkeypatch, home_with_snap):
    make_store()
    clock(monkeypatch, T1)
    assert genkey(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)[0] == 0
    before = wallet.vault()
    monkeypatch.delenv("BW_SESSION")
    code, out, err = genkey(capsys, ["bck-up", "create", "--email", EMAIL, "--to-wallet"], PASSWORD)
    assert (code, out) == (1, "") and "Bitwarden is locked" in err
    clear_store()
    code, out, err = genkey(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet"], PASSWORD)
    assert (code, out) == (1, "") and "Bitwarden is locked" in err and sealed() == {}
    assert wallet.vault() == before
    code, _out, err = genkey(capsys, ["wallet", "pull", "--email", EMAIL], PASSWORD)
    assert code == 1 and "Bitwarden is locked" in err


# --- (4) crypt-add --from-wallet and (5) crypt-run, with a real git-crypt ------------------------------------------

needs_git_crypt = pytest.mark.skipif(shutil.which("git-crypt") is None, reason="git-crypt is not installed")
ORIGIN = "git@forge-alias:OWNER/secrets.git"
SECRET = b"hello secret\n"


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def crypt_repo(tmp_path, monkeypatch, agent):
    """A committed git-crypt repository, locked, its key only in a (fake) wallet item; then another, empty home."""
    for k, v in {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
                 "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_GLOBAL": "/dev/null",
                 "GIT_CONFIG_SYSTEM": "/dev/null"}.items():
        monkeypatch.setenv(k, v)
    repo = tmp_path / "work" / "secrets"
    repo.mkdir(parents=True)
    git(repo, "init", "-q")
    git(repo, "remote", "add", "origin", ORIGIN)
    return repo


def init_repo(capsys, repo) -> bytes:
    assert genkey(capsys, ["crypt-init", str(repo), "--email", EMAIL], PASSWORD)[0] == 0
    (repo / ".gitattributes").write_text("secret.txt filter=git-crypt diff=git-crypt\n")
    (repo / "secret.txt").write_bytes(SECRET)
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "first")
    key = GitCrypt.export(repo)
    assert cli.main(["crypt-lock", str(repo.parent)]) == 0
    assert GitCrypt.is_encrypted(repo / "secret.txt")
    return key


def put_key_in_wallet(wallet, key: bytes, attachment="gitcrypt.key", title="my repo key") -> None:
    """Make the item through the fake itself, as the owner would with the vault's own client."""
    folder = wallet.state_dir.parent / "outside"
    folder.mkdir(exist_ok=True)
    keyfile = folder / attachment
    keyfile.write_bytes(key)
    env = {**os.environ, "BW_SESSION": "fake"}
    body = json.dumps({"type": 2, "name": title, "notes": "", "secureNote": {"type": 0}})
    made = subprocess.run([str(FAKE), "create", "item", base64.b64encode(body.encode()).decode()],
                          env=env, capture_output=True, check=True)
    item_id = json.loads(made.stdout)["id"]
    subprocess.run([str(FAKE), "create", "attachment", "--file", str(keyfile), "--itemid", item_id],
                   env=env, capture_output=True, check=True)
    keyfile.unlink()
    folder.rmdir()


def trees_hold(key: bytes, tmp_path, skip: Path) -> list[Path]:
    """Every file under the test folder (home, temp, ukeys, repositories) that holds the key in any common form."""
    forms = {key, key.hex().encode(), base64.b64encode(key)}
    found = []
    for path in tmp_path.rglob("*"):
        if path.is_file() and not path.is_symlink() and skip not in path.parents:
            data = path.read_bytes()
            if any(f in data for f in forms):
                found.append(path)
    return found


@needs_git_crypt
def test_crypt_add_from_wallet_leaves_no_key_file_and_a_closed_repository(wallet, crypt_repo, capsys, tmp_path, monkeypatch):
    key = init_repo(capsys, crypt_repo)
    put_key_in_wallet(wallet, key)
    new_host(tmp_path, monkeypatch, "other")  # a store with nothing in it
    code, out, err = genkey(capsys, ["crypt-add", str(crypt_repo), "--email", EMAIL, "--from-wallet", "my repo key"], PASSWORD)
    assert code == 0, err
    assert "stored OWNER/secrets in the crypt store (key read from the wallet, no file made)" in out
    assert "OWNER/secrets is locked again" in out
    assert not GitCrypt.is_unlocked(crypt_repo) and GitCrypt.is_encrypted(crypt_repo / "secret.txt")
    (store,) = store_dir().glob("*.crypt.ukey")
    assert key not in store.read_bytes()
    assert trees_hold(key, tmp_path, skip=wallet.state_dir) == []  # home, temp, ukeys, repositories: no key anywhere
    assert "get attachment" in wallet.calls() and "--raw" in wallet.calls()  # by stdout, never --output
    assert "--output" not in wallet.calls()
    assert_s15(out, err)
    # the sealed key now opens the repository, closed again after use
    secret = str(crypt_repo / "secret.txt")
    assert genkey(capsys, ["crypt-run", str(crypt_repo), "--email", EMAIL, "--", "grep", "-q", "hello", secret], PASSWORD)[0] == 0
    assert GitCrypt.is_encrypted(crypt_repo / "secret.txt")


@needs_git_crypt
def test_crypt_add_from_wallet_refuses_a_missing_item_and_changes_nothing(wallet, crypt_repo, capsys, tmp_path, monkeypatch):
    key = init_repo(capsys, crypt_repo)
    put_key_in_wallet(wallet, key)
    new_host(tmp_path, monkeypatch, "other")
    code, _out, err = genkey(capsys, ["crypt-add", str(crypt_repo), "--email", EMAIL, "--from-wallet", "no such item"], PASSWORD)
    assert code == 1 and "no item" in err
    assert list(store_dir().glob("*.crypt.ukey")) == [] and not GitCrypt.is_unlocked(crypt_repo)


@needs_git_crypt
def test_crypt_run_opens_runs_relocks_and_passes_the_exit_code(wallet, crypt_repo, capsys, tmp_path):
    init_repo(capsys, crypt_repo)
    secret = str(crypt_repo / "secret.txt")
    for status in (0, 7):
        code = genkey(capsys, ["crypt-run", str(crypt_repo), "--email", EMAIL, "--", "sh", "-c",
                               f"grep -q hello {secret} && exit {status}"], PASSWORD)[0]
        assert code == status
        assert GitCrypt.is_encrypted(crypt_repo / "secret.txt") and not GitCrypt.is_unlocked(crypt_repo)
    # the command really saw the plain file: it prints it
    copy = tmp_path / "seen.txt"
    code, _out, _err = genkey(capsys, ["crypt-run", str(crypt_repo), "--email", EMAIL, "--", "cp", secret, str(copy)], PASSWORD)
    assert code == 0 and copy.read_bytes() == SECRET
    assert not GitCrypt.is_unlocked(crypt_repo)
    code = genkey(capsys, ["crypt-run", str(crypt_repo), "--email", EMAIL, "--", "no-such-command-genkey"], PASSWORD)[0]
    assert code == 127 and not GitCrypt.is_unlocked(crypt_repo)


# --- (6) another host -----------------------------------------------------------------------------------------------


def test_another_host_restores_from_the_wallet_alone(wallet, capsys, tmp_path, monkeypatch, home_with_snap):
    clock(monkeypatch, T1)
    make_store()
    original = sealed()
    assert genkey(capsys, ["wallet", "push", "--email", EMAIL], PASSWORD)[0] == 0
    first_home = Path(os.environ["HOME"])
    new_host(tmp_path, monkeypatch, "server")
    assert Path(os.environ["HOME"]) != first_home and sealed() == {}
    code, out, err = genkey(capsys, ["wallet", "pull", "--email", EMAIL], PASSWORD)
    assert (code, err) == (0, "") and sealed() == original
    assert (store_dir()).stat().st_mode & 0o777 == 0o700
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in store_dir().iterdir())
    assert_s15(out)
    code, out, _ = genkey(capsys, ["bck-up", "load", "--email", EMAIL, "--from-wallet"], PASSWORD)
    assert code == 0 and out.count("(same)") == len(original)  # a second restore changes nothing


# --- (7) S15 on the other printed lines ------------------------------------------------------------------------------


def test_identity_list_and_where_print_no_pair(wallet, capsys, home_with_snap):
    make_store()
    make_store(EMAIL2, OTHER, key="desktop")
    code, out, err = genkey(capsys, ["identity", "list", "--email", EMAIL, "--email", EMAIL2], PASSWORD, OTHER)
    assert code == 0, err
    assert_s15(out, err)


# --- importability of the relock command's interpreter ---------------------------------------------------------------


def test_the_package_imports_in_isolated_mode_with_a_minimal_environment():
    done = subprocess.run([sys.executable, "-I", "-c", "import sshKeyGen"], env={"PATH": os.environ["PATH"]},
                          capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
