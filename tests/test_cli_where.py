"""genkey where, genkey list's columns, --public and --file, and KeyGen.store_files (ticket UkeyErgonomics, lane L1).

Everything runs in a temporary HOME (tests/conftest.py); the sealed files are made with the real KeyGen.
"""

from __future__ import annotations

import datetime
import os
import warnings
from pathlib import Path

import pytest

from sshKeyGen import KeyGen, StoreFile, cli

PASSWORD = "correct horse battery staple 42"
OTHER = "another long master password 7"
EMAIL = "me@x.org"


def make_kg(login: str = EMAIL, password: str = PASSWORD) -> KeyGen:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        return KeyGen(login, password)


def run(capsys, args, *secrets):
    """Run the CLI in this process; secrets go through --password-fd."""
    extra, read = [], None
    if secrets:
        read, write = os.pipe()
        os.write(write, "".join(s + "\n" for s in secrets).encode())
        os.close(write)
        extra = ["--password-fd", str(read)]
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            code = cli.main([*args, *extra])
    finally:
        if read is not None:
            os.close(read)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def ukey_dir(tmp_path: Path) -> Path:
    return tmp_path / "ukeys"


def add_key(kg: KeyGen, platform="github", host="laptop"):
    key = KeyGen.ssh_key(platform, host)
    kg.universal_add(key)
    return key


def set_mtime(path: Path, day: str) -> None:
    stamp = datetime.datetime.fromisoformat(day + " 12:00").timestamp()
    os.utime(path, (stamp, stamp))


# --- store_files -------------------------------------------------------------------------------

def test_store_files_is_empty_without_a_folder(tmp_path):
    assert KeyGen.store_files() == []
    assert KeyGen.store_files(tmp_path / "nowhere") == []


def test_store_files_lists_kinds_sizes_and_modes_sorted(tmp_path):
    kg = make_kg()
    add_key(kg)
    add_key(kg, "gitlab", "laptop")  # second write leaves a .bak
    kg.crypt_add("OWNER/repo", b"\x00key")
    (ukey_dir(tmp_path) / "notes.txt").write_text("not sealed")
    files = KeyGen.store_files()
    assert all(isinstance(f, StoreFile) for f in files)
    assert [f.path.name for f in files] == sorted(f.path.name for f in files)
    kinds = {f.kind for f in files}
    assert kinds == {"ukey", "crypt", "bak"}
    ukey = next(f for f in files if f.kind == "ukey")
    assert ukey.size == 8192 and ukey.mode == 0o600 and ukey.mtime > 0
    assert "notes.txt" not in [f.path.name for f in files]
    assert KeyGen.store_files(ukey_dir(tmp_path)) == files


# --- genkey where ----------------------------------------------------------------------------------

def test_where_without_a_folder_says_none_yet(capsys, tmp_path):
    code, out, err = run(capsys, ["where"])
    assert code == 0 and err == ""
    assert out.splitlines() == [f"store: {ukey_dir(tmp_path)}",
                                "none yet: no sealed file here. Make the first with: genkey create --email EMAIL --universal"]


def test_where_lists_every_file_and_the_wallet_copy(capsys, tmp_path):
    first, second = make_kg(), make_kg("you@x.org", OTHER)
    add_key(first)
    add_key(second)
    first.crypt_add("OWNER/repo", b"\x00key")
    code, out, _ = run(capsys, ["where"])
    lines = out.splitlines()
    assert code == 0
    assert lines[0] == f"store: {ukey_dir(tmp_path)}" and lines[1] == "UniversalKeys: 2"
    assert lines[2] == "KIND\tFILE\tSIZE\tMODE\tCHANGED"
    rows = [line.split("\t") for line in lines[3:6]]
    assert sorted(r[0] for r in rows) == ["crypt", "ukey", "ukey"]
    assert all(r[3] == "0600" and len(r[4]) == 16 for r in rows)
    assert "note: 2 UniversalKeys: one e-mail and master password per person; several mean a second store was started" in lines
    assert "warning" not in out
    wallet = lines[lines.index("copy to your wallet: all") + 1:]
    assert sorted(wallet) == sorted([f"  {first.uid}.ukey", f"  {second.uid}.ukey", f"  {first.uid}.crypt.ukey"])
    assert PASSWORD not in out and EMAIL not in out


def test_where_one_key_has_no_note(capsys):
    add_key(make_kg())
    _, out, _ = run(capsys, ["where"])
    assert "UniversalKeys: 1" in out and "note:" not in out


def test_where_since_filters_the_wallet_list_but_never_lists_a_bak(capsys, tmp_path):
    kg = make_kg()
    add_key(kg)
    add_key(kg, "gitlab", "laptop")  # makes the .bak
    ukey = kg.universal_path()
    set_mtime(ukey, "2026-12-10")
    _, out, _ = run(capsys, ["where", "--since", "2026-12-11"])
    assert out.splitlines()[-2:] == ["copy to your wallet: changed since 2026-12-11", "  none"]
    assert "bak\t" in out  # the table still shows it
    _, out, _ = run(capsys, ["where", "--since", "2026-12-10"])
    assert out.splitlines()[-2:] == ["copy to your wallet: changed since 2026-12-10", f"  {ukey.name}"]


def test_where_bad_date_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(["where", "--since", "15/12/2026"])
    assert stop.value.code == 2


def test_where_warns_about_modes_and_a_work_tree(capsys, tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    monkeypatch.setenv("ATCGS_UKEYS", str(repo / "ukeys"))
    kg = make_kg()
    add_key(kg)
    (repo / ".git").mkdir()  # the store was made first: genkey itself would refuse to write there
    folder, ukey = repo / "ukeys", kg.universal_path()
    os.chmod(ukey, 0o644)
    os.chmod(folder, 0o755)
    code, out, _ = run(capsys, ["where"])
    assert code == 0
    assert f"warning: {ukey.name} has mode 0644, expected 0600" in out
    assert f"warning: {folder} has mode 0755, expected 0700" in out
    assert "warning: the store is inside a git work tree (S5)" in out


def test_where_writes_nothing(capsys, tmp_path):
    add_key(make_kg())
    before = {p.name: p.read_bytes() for p in ukey_dir(tmp_path).iterdir()}
    run(capsys, ["where"])
    assert {p.name: p.read_bytes() for p in ukey_dir(tmp_path).iterdir()} == before


# --- genkey list -----------------------------------------------------------------------------------

def test_list_columns_ssh_alias_and_agent(capsys, isolated, agent):
    kg = make_kg()
    key = add_key(kg)
    other = add_key(kg, "github", "desk")
    ssh = isolated / ".ssh"
    ssh.mkdir(mode=0o700)
    kg.write(key, ssh)
    (ssh / "config").write_text(f'Host work\n    IdentityFile "{ssh / key.repo}"\n')
    kg.load_into_agent(other)
    code, out, _ = run(capsys, ["list", "--email", EMAIL], PASSWORD)
    rows = {line.split("\t")[0]: line.split("\t") for line in out.splitlines()}
    assert code == 0
    assert rows[key.repo][1:] == [key.fingerprint, "ssh", "work", "-"]
    assert rows[other.repo][1:] == [other.fingerprint, "-", "-", "loaded"]


def test_list_marks_a_provider_block_that_names_another_key(capsys, isolated):
    kg = make_kg()
    key = add_key(kg)
    ssh = isolated / ".ssh"
    ssh.mkdir(mode=0o700)
    (ssh / "config").write_text("Host github.com\n    IdentityFile ~/.ssh/old\n")
    _, out, _ = run(capsys, ["list", "--email", EMAIL], PASSWORD)
    assert out.splitlines() == [f"{key.repo}\t{key.fingerprint}\t-\t!github.com\t-"]


def test_list_keeps_the_crypt_names(capsys):
    kg = make_kg()
    add_key(kg)
    kg.crypt_add("OWNER/repo", b"\x00key")
    _, out, _ = run(capsys, ["list", "--email", EMAIL], PASSWORD)
    assert out.splitlines()[-1] == "OWNER/repo\tgit-crypt"


def test_list_public_is_exactly_the_pub_line_export_writes(capsys, isolated):
    kg = make_kg()
    key = add_key(kg)
    code, out, _ = run(capsys, ["list", "--email", EMAIL, "--public"], PASSWORD)
    assert code == 0
    kg.write(key, isolated / "out")
    assert out == (isolated / "out" / f"{key.repo}.pub").read_text()


def test_list_public_has_no_crypt_names(capsys):
    kg = make_kg()
    add_key(kg)
    kg.crypt_add("OWNER/repo", b"\x00key")
    _, out, _ = run(capsys, ["list", "--email", EMAIL, "--public"], PASSWORD)
    assert out.count("\n") == 1 and out.startswith("ssh-ed25519 ") and "git-crypt" not in out


def test_list_file_with_no_path_opens_the_users_own_file(capsys, tmp_path):
    kg = make_kg()
    key = add_key(kg)
    code, out, _ = run(capsys, ["list", "--email", EMAIL, "--file"], PASSWORD)
    lines = out.splitlines()
    assert code == 0
    assert lines[0] == f"file: {kg.universal_path()}" and lines[1] == "opens: level 0, 1 key(s)"
    assert lines[2].startswith(key.repo + "\t")


def test_list_file_with_a_path_opens_a_restored_copy_and_writes_nothing(capsys, tmp_path):
    kg = make_kg()
    add_key(kg)
    copy = tmp_path / "wallet" / "copy.ukey"
    copy.parent.mkdir()
    copy.write_bytes(kg.universal_path().read_bytes())
    kg.universal_path().unlink()
    before = sorted(p.name for p in tmp_path.rglob("*"))
    code, out, _ = run(capsys, ["list", "--email", EMAIL, f"--file={copy}"], PASSWORD)
    assert code == 0 and out.splitlines()[0] == f"file: {copy}"
    assert sorted(p.name for p in tmp_path.rglob("*")) == before


def test_list_file_that_does_not_open_says_so_without_a_trace(capsys, tmp_path):
    kg = make_kg()
    add_key(kg)
    code, out, err = run(capsys, ["list", "--email", EMAIL, f"--file={kg.universal_path()}"], OTHER)
    assert code == 1 and out == ""
    assert err.strip() == f"genkey: {kg.universal_path()} does not open with this e-mail and master password"
    assert "Traceback" not in err


def test_list_help_states_the_default_of_file():
    sub = cli._parser()._subparsers._group_actions[0].choices["list"]
    assert "with no PATH, your own ~/.cgs/.ukey/<uid>.ukey" in " ".join(sub.format_help().split())
