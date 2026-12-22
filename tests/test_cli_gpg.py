"""The GPG commands of genkey with the engine (``sshKeyGen.gpg``) and git-crypt faked (ticket GitCryptGpg, lane L3).

The sealed files are the real ones of ``KeyGen`` in a temporary HOME; ``cli.gpg`` is replaced by a recorder, so these
tests prove the parser, the refusals, the order of the calls and the printed lines. ``tests/test_e2e_gpg.py`` runs the
real ``gpg`` and ``git-crypt``. No e-mail, address or key below is real.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import types
import warnings

import pytest

from sshKeyGen import GpgError, GpgRecord, KeyGen, cli

PASSWORD = "correct horse battery staple 42"
EMAIL = "me@x.org"
NAME = "OWNER/repo"
OWN = "A" * 40
OTHER = "B" * 40
THIRD = "C" * 40
UID = re.compile(r"\b[0-9a-f]{64}\b")
MAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")


def make_kg() -> KeyGen:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        return KeyGen(EMAIL, PASSWORD)


def public_key_packet(seed: bytes = b"x") -> tuple[bytes, str]:
    """A binary v4 public key packet (nothing gpg could use) and the fingerprint OpenPGP computes for it."""
    body = b"\x04" + b"\x00\x00\x00\x01" + b"\x16" + seed * 8
    packet = bytes([0xC0 | 6, len(body)]) + body
    return packet, hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()


def record(fingerprint: str = OWN, users: dict | None = None) -> GpgRecord:
    public, _ = public_key_packet(b"o")
    return GpgRecord(keyid=fingerprint[-16:], fingerprint=fingerprint, created="2026-12-22", secret=b"SECRET-KEY-BYTES",
                     public=public, users=users or {})


class FakeEngine:
    """``sshKeyGen.gpg`` recorded: the calls it gets and what it answers."""

    def __init__(self):
        self.calls, self.present, self.fail = [], [], None

    def install(self, monkeypatch) -> None:
        eng = self

        def call(name, result=None):
            def fn(*args, **kwargs):
                eng.calls.append((name, *args))
                if eng.fail == name:
                    raise GpgError(f"{name} refused")
                return result(*args, **kwargs) if callable(result) else result
            return fn

        def add_user(tree, rec, *, public=None):
            eng.calls.append(("add_user", rec.fingerprint, public))
            fp = rec.fingerprint if public is None else eng.next_fp
            eng.present.append(fp)
            return fp

        def remove(tree, rec, fp, *, rotate=True):
            eng.calls.append(("remove_user", fp, rotate))
            if eng.fail == "remove_user":
                raise GpgError("a refusal of the engine")
            eng.present.remove(fp)
            return types.SimpleNamespace(removed=fp, remaining=tuple(eng.present), rotated=rotate)

        def migrate(tree, rec, key, publics=()):
            eng.calls.append(("migrate", key, tuple(publics)))
            if eng.fail == "migrate":
                raise GpgError("migrate refused")
            return types.SimpleNamespace(removed="", remaining=(rec.fingerprint, *[OTHER] * len(publics)), rotated=True)

        self.next_fp = OTHER
        fake = types.SimpleNamespace(make_key=call("make_key", lambda name: record()), users=lambda tree: list(eng.present),
                                     add_user=add_user, remove_user=remove, migrate=migrate, unlock=call("unlock"),
                                     GpgError=GpgError)
        monkeypatch.setattr(cli, "gpg", fake)


class FakeGit:
    def __init__(self):
        self.unlocked, self.calls, self.skipped, self.run_code = True, [], [], 0

    def install(self, monkeypatch) -> None:
        fake = self
        target = cli.GitCrypt

        def method(name, result):
            def call(*args, **kwargs):
                fake.calls.append((name, *args))
                return result() if callable(result) else result
            monkeypatch.setattr(target, name, staticmethod(call), raising=False)

        method("repo_name", NAME)
        method("is_unlocked", lambda: fake.unlocked)
        method("lock_all", lambda: types.SimpleNamespace(skipped=fake.skipped, locked=[], remaining=[]))

        def unlock_timed(tree, key, minutes=5, *, unlocker=None, **_):
            fake.calls.append(("unlock_timed", key, unlocker is not None))
            (unlocker or (lambda t: None))(tree)
            return types.SimpleNamespace(relock_at=cli._now(), minutes=minutes, mechanism="systemd", replaced=False)

        def run(tree, key, argv, *, unlocker=None, **_):
            fake.calls.append(("run", key, tuple(argv), unlocker is not None))
            if unlocker is not None and not fake.unlocked:
                unlocker(tree)
            return fake.run_code

        monkeypatch.setattr(target, "unlock_timed", staticmethod(unlock_timed), raising=False)
        monkeypatch.setattr(target, "run", staticmethod(run), raising=False)


@pytest.fixture
def engine(monkeypatch):
    eng = FakeEngine()
    eng.install(monkeypatch)
    return eng


@pytest.fixture
def git(monkeypatch):
    fake = FakeGit()
    fake.install(monkeypatch)
    return fake


@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "work"
    (folder / ".git").mkdir(parents=True)
    (folder / ".git-crypt").mkdir()
    return folder


def run(capsys, argv, *secrets):
    read, write = os.pipe()
    os.write(write, "".join(s + "\n" for s in secrets).encode())
    os.close(write)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            cut = argv.index("--") if "--" in argv else len(argv)  # the option goes before the command of crypt-run
            code = cli.main([*argv[:cut], "--password-fd", str(read), *argv[cut:]])
    finally:
        os.close(read)
    out = capsys.readouterr()
    return code, out.out, out.err


def no_leak(*texts: str) -> None:
    for text in texts:
        assert PASSWORD not in text and "SECRET-KEY-BYTES" not in text and EMAIL not in text
        assert not UID.search(text) and not MAIL.search(text)


# --- the parser ---------------------------------------------------------------------------------

@pytest.mark.parametrize("argv", [
    ["crypt-add-user", ".", "--email", EMAIL],
    ["crypt-add-user", ".", "--gpg", "A" * 16, "--public-key", "k.asc", "--email", EMAIL],
    ["crypt-remove-user", ".", "--email", EMAIL],
    ["crypt-remove-user", ".", "--gpg", "xyz", "--email", EMAIL],
    ["crypt-add-user", ".", "--gpg", "A" * 15, "--email", EMAIL],
    ["gpg-create", "--email", EMAIL, "--name", "no-slash"],
    ["gpg-list"],
])
def test_a_misuse_is_a_usage_error(argv):
    with pytest.raises(SystemExit) as stop:
        cli.main(argv)
    assert stop.value.code == 2


def test_help_names_the_commands(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = capsys.readouterr().out
    for word in ("gpg-create", "gpg-list", "crypt-add-user", "crypt-remove-user", "crypt-migrate", "crypt-users"):
        assert word in out


# --- gpg-create and gpg-list ----------------------------------------------------------------------

def test_gpg_create_seals_the_record_and_prints_the_public_key_only(engine, git, capsys, repo):
    code, out, err = run(capsys, ["gpg-create", str(repo), "--email", EMAIL], PASSWORD)
    assert code == 0 and err == ""
    lines = out.splitlines()
    assert lines[0] == f"created a GPG key for {NAME}" and lines[1] == f"fingerprint {OWN}"
    assert lines[2] == "public key (give it to whoever adds you):"
    assert lines[3] == "-----BEGIN PGP PUBLIC KEY BLOCK-----" and lines[-1] == "-----END PGP PUBLIC KEY BLOCK-----"
    kg = make_kg()
    assert kg.gpg_names() == [NAME] and kg.gpg_get(NAME).secret == b"SECRET-KEY-BYTES"
    assert kg.gpg_path().stat().st_mode & 0o777 == 0o600
    no_leak(out, err)


def test_gpg_create_takes_the_name_option_and_needs_no_work_tree(engine, git, capsys, tmp_path):
    code, out, _ = run(capsys, ["gpg-create", str(tmp_path / "nowhere"), "--email", EMAIL, "--name", "acme/other"], PASSWORD)
    assert code == 0 and "created a GPG key for acme/other" in out
    assert make_kg().gpg_names() == ["acme/other"]


def test_gpg_create_refuses_a_held_name_and_makes_no_key(engine, git, capsys, repo):
    assert run(capsys, ["gpg-create", str(repo), "--email", EMAIL], PASSWORD)[0] == 0
    before = make_kg().gpg_path().read_bytes()
    engine.calls.clear()
    code, out, err = run(capsys, ["gpg-create", str(repo), "--email", EMAIL], PASSWORD)
    assert code == 1 and out == ""
    assert err.strip() == f"genkey: {NAME} already has a GPG key in this store: nothing made"
    assert not engine.calls and make_kg().gpg_path().read_bytes() == before


def test_gpg_create_reports_an_engine_refusal_and_writes_nothing(engine, git, capsys, repo):
    engine.fail = "make_key"
    code, _, err = run(capsys, ["gpg-create", str(repo), "--email", EMAIL], PASSWORD)
    assert code == 1 and "make_key refused" in err
    assert not make_kg().gpg_path().exists()


def test_gpg_list(engine, git, capsys, repo):
    code, out, _ = run(capsys, ["gpg-list", "--email", EMAIL], PASSWORD)
    assert code == 0 and out == "no GPG key in this store\n"
    run(capsys, ["gpg-create", str(repo), "--email", EMAIL], PASSWORD)
    run(capsys, ["gpg-create", str(repo), "--email", EMAIL, "--name", "a/b"], PASSWORD)
    code, out, _ = run(capsys, ["gpg-list", "--email", EMAIL], PASSWORD)
    assert out.splitlines() == [f"{NAME}  {OWN}  2026-12-22", f"a/b  {OWN}  2026-12-22"]
    no_leak(out)


# --- crypt-add-user -------------------------------------------------------------------------------

def made(capsys, repo, users=None):
    kg = make_kg()
    kg.gpg_put(NAME, record(users=users))
    return kg


def test_add_user_by_the_key_of_this_store(engine, git, capsys, repo):
    made(capsys, repo)
    code, out, err = run(capsys, ["crypt-add-user", str(repo), "--gpg", OWN[-16:].lower(), "--email", EMAIL], PASSWORD)
    assert code == 0 and out == f"added {OWN} to {NAME}\n" and err == ""
    assert engine.calls == [("add_user", OWN, None)]
    no_leak(out)


def test_add_user_by_a_public_key_file_keeps_the_key_for_a_later_rotation(engine, git, capsys, repo, tmp_path):
    kg = made(capsys, repo)
    packet, fingerprint = public_key_packet(b"p")
    engine.next_fp = fingerprint
    path = tmp_path / "friend.pgp"
    path.write_bytes(packet)
    code, out, _ = run(capsys, ["crypt-add-user", str(repo), "--public-key", str(path), "--email", EMAIL], PASSWORD)
    assert code == 0 and out == f"added {fingerprint} to {NAME}\n"
    assert engine.calls == [("add_user", OWN, packet)]
    assert kg.gpg_get(NAME).users == {fingerprint: packet}


def test_add_user_reads_an_armored_public_key(engine, git, capsys, repo, tmp_path):
    made(capsys, repo)
    packet, fingerprint = public_key_packet(b"q")
    engine.next_fp = fingerprint
    body = base64.b64encode(packet).decode()
    path = tmp_path / "friend.asc"
    path.write_text(f"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{body}\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n")
    assert run(capsys, ["crypt-add-user", str(repo), "--public-key", str(path), "--email", EMAIL], PASSWORD)[0] == 0
    assert engine.calls[0][2] == path.read_bytes()  # the file as given: gpg reads armor


def test_add_user_by_a_key_id_the_store_holds_from_before(engine, git, capsys, repo):
    packet, fingerprint = public_key_packet(b"h")
    made(capsys, repo, users={fingerprint: packet})
    code, _, _ = run(capsys, ["crypt-add-user", str(repo), "--gpg", fingerprint, "--email", EMAIL], PASSWORD)
    assert code == 0 and engine.calls == [("add_user", OWN, packet)]


@pytest.mark.parametrize("content", [b"", b"not a key", b"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nAAAA\n-----END PGP PRIVATE KEY BLOCK-----\n",
                                     bytes([0xC0 | 2, 3, 4, 0, 0])])
def test_add_user_refuses_a_file_with_no_usable_key_before_the_password(engine, git, capsys, repo, tmp_path, content):
    made(capsys, repo)
    path = tmp_path / "bad"
    path.write_bytes(content)
    code, out, err = run(capsys, ["crypt-add-user", str(repo), "--public-key", str(path), "--email", EMAIL])
    assert code == 1 and out == "" and "the public key file holds no usable key" in err
    assert engine.calls == []


def test_add_user_refuses_what_it_must_before_any_change(engine, git, capsys, repo):
    kg = made(capsys, repo)
    git.unlocked = False
    code, _, err = run(capsys, ["crypt-add-user", str(repo), "--gpg", OWN[-16:], "--email", EMAIL], PASSWORD)
    assert code == 1 and err.strip() == f"genkey: {NAME} is locked: unlock it first with genkey crypt-unlock"
    git.unlocked = True
    code, _, err = run(capsys, ["crypt-add-user", str(repo), "--gpg", "D" * 16, "--email", EMAIL], PASSWORD)
    assert code == 1 and err.strip() == f"genkey: no key {'D' * 16} for {NAME} in this store: give --public-key FILE"
    engine.present.append(OWN)
    code, _, err = run(capsys, ["crypt-add-user", str(repo), "--gpg", OWN, "--email", EMAIL], PASSWORD)
    assert code == 1 and err.strip() == f"genkey: {OWN} is already a user of {NAME}"
    kg.gpg_path().unlink()
    code, _, err = run(capsys, ["crypt-add-user", str(repo), "--gpg", OWN, "--email", EMAIL], PASSWORD)
    assert code == 1 and err.strip() == f"genkey: {NAME} has no GPG key in this store: run genkey gpg-create first"
    assert not [c for c in engine.calls if c[0] == "add_user"]


def test_add_user_on_a_fresh_repository_needs_no_unlock(engine, git, capsys, repo):
    made(capsys, repo)
    (repo / ".git-crypt").rmdir()
    git.unlocked = False
    assert run(capsys, ["crypt-add-user", str(repo), "--gpg", OWN, "--email", EMAIL], PASSWORD)[0] == 0


def test_a_folder_that_is_no_work_tree_is_refused(engine, git, capsys, tmp_path):
    code, _, err = run(capsys, ["crypt-users", str(tmp_path), "--email", EMAIL, "--name", NAME], PASSWORD)
    assert code == 1 and "is not a git work tree" in err


# --- crypt-remove-user ----------------------------------------------------------------------------

def test_remove_user_rotates_and_says_what_it_cannot_revoke(engine, git, capsys, repo):
    made(capsys, repo)
    engine.present[:] = [OWN, OTHER]
    code, out, _ = run(capsys, ["crypt-remove-user", str(repo), "--gpg", OTHER[-16:], "--email", EMAIL], PASSWORD)
    assert code == 0
    assert out.splitlines() == [
        f"removed {OTHER} from {NAME}",
        "rotated the repository key: 1 user(s) remain, every file re-encrypted, committed",
        (f"warning: {OTHER} keeps anything it already read, and the old history stays readable with the old key: "
         "change the secrets inside")]
    assert engine.calls[-1] == ("remove_user", OTHER, True)
    no_leak(out)


def test_remove_user_without_rotation(engine, git, capsys, repo):
    made(capsys, repo)
    engine.present[:] = [OWN, OTHER]
    code, out, _ = run(capsys, ["crypt-remove-user", str(repo), "--gpg", OTHER, "--no-rotate", "--email", EMAIL], PASSWORD)
    assert code == 0 and engine.calls[-1] == ("remove_user", OTHER, False)
    assert out.splitlines() == [
        f"removed {OTHER} from {NAME} (committed)",
        "warning: --no-rotate revokes nothing already granted: the old key still opens the old history and every clone that holds it"]


def test_remove_user_refusals_come_before_any_change(engine, git, capsys, repo):
    made(capsys, repo)
    engine.present[:] = [OWN]
    code, _, err = run(capsys, ["crypt-remove-user", str(repo), "--gpg", OTHER, "--email", EMAIL], PASSWORD)
    assert code == 1 and err.strip() == f"genkey: {OTHER} is not a user of {NAME}"
    git.unlocked = False
    code, _, err = run(capsys, ["crypt-remove-user", str(repo), "--gpg", OWN, "--email", EMAIL])
    assert code == 1 and "is locked: unlock it first with genkey crypt-unlock" in err
    git.unlocked = True
    engine.fail = "remove_user"
    code, out, err = run(capsys, ["crypt-remove-user", str(repo), "--gpg", OWN, "--email", EMAIL], PASSWORD)
    assert code == 1 and out == "" and "a refusal of the engine" in err


# --- crypt-migrate --------------------------------------------------------------------------------

def test_migrate_moves_to_gpg_and_drops_the_symmetric_key(engine, git, capsys, repo, tmp_path):
    kg = made(capsys, repo)
    kg.crypt_add(NAME, b"\x00symmetric")
    packet, fingerprint = public_key_packet(b"m")
    path = tmp_path / "friend.pgp"
    path.write_bytes(packet)
    code, out, _ = run(capsys, ["crypt-migrate", str(repo), "--public-key", str(path), "--email", EMAIL], PASSWORD)
    assert code == 0
    assert out.splitlines() == [
        f"moved {NAME} to GPG mode: new repository key, 2 user(s), committed",
        f"removed the symmetric key of {NAME} from the crypt store",
        "warning: the old key still opens the old history and any clone that holds it: change the secrets inside"]
    assert engine.calls == [("migrate", b"\x00symmetric", (packet,))]
    assert NAME not in make_kg().crypt_names() and make_kg().gpg_get(NAME).users == {fingerprint: packet}
    no_leak(out)


def test_migrate_refuses_without_a_symmetric_key_or_a_gpg_key(engine, git, capsys, repo):
    code, _, err = run(capsys, ["crypt-migrate", str(repo), "--email", EMAIL], PASSWORD)
    assert code == 1 and err.strip() == f"genkey: {NAME} holds no symmetric key in the crypt store: nothing to move"
    make_kg().crypt_add(NAME, b"\x00symmetric")
    code, _, err = run(capsys, ["crypt-migrate", str(repo), "--email", EMAIL], PASSWORD)
    assert code == 1 and err.strip() == f"genkey: {NAME} has no GPG key in this store: run genkey gpg-create first"
    assert engine.calls == []


def test_a_failed_migration_keeps_the_symmetric_key(engine, git, capsys, repo):
    kg = made(capsys, repo)
    kg.crypt_add(NAME, b"\x00symmetric")
    engine.fail = "migrate"
    code, out, _ = run(capsys, ["crypt-migrate", str(repo), "--email", EMAIL], PASSWORD)
    assert code == 1 and out == "" and make_kg().crypt_names() == [NAME]


# --- crypt-users ----------------------------------------------------------------------------------

def test_users_marks_the_key_of_this_store(engine, git, capsys, repo):
    made(capsys, repo)
    engine.present[:] = [OWN, OTHER]
    code, out, _ = run(capsys, ["crypt-users", str(repo), "--email", EMAIL], PASSWORD)
    assert out.splitlines() == [f"{OWN}  (this store)", OTHER] and code == 0
    engine.present[:] = []
    assert run(capsys, ["crypt-users", str(repo), "--email", EMAIL], PASSWORD)[1] == "no GPG user\n"


# --- crypt-unlock and crypt-run by the GPG key --------------------------------------------------------

def test_unlock_uses_the_gpg_key_when_the_crypt_store_holds_no_key(engine, git, capsys, repo):
    made(capsys, repo)
    git.unlocked = False
    code, out, err = run(capsys, ["crypt-unlock", str(repo), "--email", EMAIL], PASSWORD)
    assert code == 0 and out.splitlines()[0] == f"unlocked {NAME}" and out.splitlines()[1].startswith("relock: ")
    assert [c[0] for c in engine.calls] == ["unlock"] and "stays in .git/git-crypt/" in err
    no_leak(out)


def test_unlock_prefers_the_symmetric_key_while_it_is_held(engine, git, capsys, repo):
    kg = made(capsys, repo)
    kg.crypt_add(NAME, b"\x00symmetric")
    git.unlocked = False
    assert run(capsys, ["crypt-unlock", str(repo), "--email", EMAIL], PASSWORD)[0] == 0
    assert ("unlock_timed", b"\x00symmetric", False) in git.calls and engine.calls == []


def test_unlock_with_no_key_of_either_kind_keeps_the_old_refusal(engine, git, capsys, repo):
    git.unlocked = False
    code, _, err = run(capsys, ["crypt-unlock", str(repo), "--email", EMAIL], PASSWORD)
    assert code == 1 and "no crypt store for this e-mail and master password" in err


def test_run_by_the_gpg_key_hands_the_unlocker_to_git_crypt(engine, git, capsys, repo):
    made(capsys, repo)
    git.unlocked, git.run_code = False, 7
    code, _, _ = run(capsys, ["crypt-run", str(repo), "--email", EMAIL, "--", "sh", "-c", "exit 7"], PASSWORD)
    assert code == 7
    assert [c[0] for c in engine.calls] == ["unlock"]
    assert ("run", b"", ("sh", "-c", "exit 7"), True) in git.calls


def test_run_leaves_an_open_repository_open(engine, git, capsys, repo):
    made(capsys, repo)
    git.unlocked = True
    code, _, _ = run(capsys, ["crypt-run", str(repo), "--email", EMAIL, "--", "true"], PASSWORD)
    assert code == 0 and engine.calls == []


def test_migrate_locks_a_repository_it_found_locked(engine, git, capsys, repo):
    kg = made(capsys, repo)
    kg.crypt_add(NAME, b"\x00symmetric")
    git.unlocked = False
    assert run(capsys, ["crypt-migrate", str(repo), "--email", EMAIL], PASSWORD)[0] == 0
    assert ("lock_all", repo) in git.calls
    git.calls.clear()
    kg.crypt_add("a/b", b"\x00other")
    kg.gpg_put("a/b", record())
    git.unlocked = True
    assert run(capsys, ["crypt-migrate", str(repo), "--email", EMAIL, "--name", "a/b"], PASSWORD)[0] == 0
    assert not [c for c in git.calls if c[0] == "lock_all"]


# --- where ------------------------------------------------------------------------------------------

def test_where_lists_the_index_and_gpg_files_for_the_wallet(capsys, tmp_path):
    kg = make_kg()
    kg.gpg_put(NAME, record())
    folder = tmp_path / "ukeys"
    index = folder / f"{kg.uid}.id.ukey"
    index.write_bytes(b"sealed index")
    index.chmod(0o600)
    os.utime(index, (1_700_000_000, 1_700_000_000))  # 2023: before any --since below
    code = cli.main(["where"])
    out = capsys.readouterr().out
    assert code == 0
    rows = {line.split("\t")[0]: line.split("\t")[1] for line in out.splitlines() if "\t" in line}
    assert rows["gpg"] == f"{kg.uid}.gpg.ukey" and rows["id"] == f"{kg.uid}.id.ukey"
    tail = out.splitlines()[out.splitlines().index("copy to your wallet: all") + 1:]
    assert sorted(tail) == sorted([f"  {kg.uid}.gpg.ukey", f"  {kg.uid}.id.ukey"])
    cli.main(["where", "--since", "2030-01-01"])
    assert "  none" in capsys.readouterr().out
    cli.main(["where", "--since", "2024-01-01"])
    assert f"  {kg.uid}.gpg.ukey" in capsys.readouterr().out.splitlines()
