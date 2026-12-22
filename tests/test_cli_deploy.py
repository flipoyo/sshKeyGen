"""genkey deploy, genkey adopt, ``--deploy`` on the loads and the Host record of create, the command line only.

Ticket HostKeys, lane L5, wave W1 (AdditionalSpecs 2.5, H3 and H6). The index (H1), the marked part of the ssh
config (H2) and deploy itself (H3) are replaced by small in-memory stand-ins with the frozen interfaces, so these
tests check the order, the printed lines, the exit codes, the refusals and that the master password is asked once,
whether or not the other lanes' code has landed. Everything runs in a temporary HOME with the real KeyGen.
The end-to-end gate with the real modules is tests/test_e2e_hostkeys.py.
"""

from __future__ import annotations

import dataclasses
import os
import re
import types
from pathlib import Path

import pytest

from sshKeyGen import KeyGen, KeyGenError, cli

from .test_cli_secrets import EMAIL, PASSWORD, adapter, archive, file_of, make_store, run, usage_error  # noqa: F401

WARNING = "warning: deploy writes keys to this machine's disk; to keep nothing on disk use genkey load"
UID = re.compile(r"\b[0-9a-f]{64}\b")
MAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
ADDRESS = "192.0.2.10"


@dataclasses.dataclass(frozen=True)
class Record:
    machine: str
    alias: str
    hostname: str = ""
    port: int | None = None
    user: str = ""
    kind: str = "server"
    level: str = ""


class Index:
    """The in-memory index: one shared state, as the sealed file would be."""

    def __init__(self, stand):
        self.stand, self.table = stand, dict(stand.table)

    def hosts(self):
        return dict(self.table)

    def record(self, name, record):
        self.table[name] = record

    def forget(self, name):
        return self.table.pop(name, None) is not None

    def save(self, kg, path=None):
        self.stand.table = dict(self.table)
        self.stand.saved += 1
        return Path("index")


class Stand:
    """What the other lanes provide, as the CLI sees them, with every call recorded."""

    def __init__(self):
        self.table: dict[str, Record] = {}
        self.saved = 0
        self.scripted: list = []          # what deploy returns
        self.adopted: list = []           # what adopt returns
        self.deploy_calls: list[dict] = []
        self.adopt_calls: list[dict] = []
        self.record_calls: list[tuple] = []
        self.part: dict[str, str] = {}    # genkey's marked part of the config
        self.outside: set[str] = set()    # aliases of a Host outside the marks
        self.written: list[dict] = []     # every write_part
        self.worktree = False             # write_part answers None, as inside a git work tree
        self.open_error: KeyGenError | None = None
        self.backup = False

    def line(self, status, name, alias="", detail=""):
        return types.SimpleNamespace(status=status, name=name, alias=alias, detail=detail)

    # the modules, as the CLI imports them
    def deploy_module(self):
        stand = self

        def deploy(kg, index, *, host, names=(), ssh_dir=None, dry_run=False):
            stand.deploy_calls.append({"login": kg.login, "host": host, "names": list(names), "ssh_dir": ssh_dir,
                                       "dry_run": dry_run})
            if not dry_run:
                for removed in [n for n in index.hosts() if n.startswith("gone")]:
                    index.forget(removed)
            return list(stand.scripted)

        def adopt(kg, index, *, names=(), ssh_dir=None):
            stand.adopt_calls.append({"names": list(names), "ssh_dir": ssh_dir})
            for line in stand.adopted:
                if line.status == "recorded":
                    index.record(line.name, Record("laptop", line.alias))
            return list(stand.adopted)

        def record(kg, index, name, block, *, machine=""):
            stand.record_calls.append((name, block, machine))
            alias = block.split()[1]
            index.record(name, Record(machine or "thishost", alias))

        return types.SimpleNamespace(deploy=deploy, adopt=adopt, record=record, short_host=lambda: "thishost")

    def index_module(self):
        stand = self

        class UkeyIndex(Index):
            @classmethod
            def open(cls, kg, path=None):
                if stand.open_error:
                    raise stand.open_error
                return cls(stand)

        return types.SimpleNamespace(UkeyIndex=UkeyIndex)

    def sshconfig_module(self):
        stand = self

        def write_part(path, blocks):
            if stand.worktree:
                return None
            stand.written.append(dict(blocks))
            stand.part = dict(blocks)
            return Path(path)

        return types.SimpleNamespace(
            read_part=lambda path: dict(stand.part),
            write_part=write_part,
            outside_part=lambda path, alias: alias in stand.outside,
        )


@pytest.fixture
def stand(monkeypatch, isolated):
    s = Stand()
    monkeypatch.setattr(cli, "_deploy_module", s.deploy_module)
    monkeypatch.setattr(cli, "_index_module", s.index_module)
    monkeypatch.setattr(cli, "_sshconfig_module", s.sshconfig_module)
    return s


def no_pair(*texts: str) -> None:
    """S15 and S16: no line pairs an e-mail with a uid and none holds an address."""
    for text in texts:
        for line in text.splitlines():
            assert not (MAIL.search(line) and UID.search(line)), line
            assert ADDRESS not in line, line


# --- genkey deploy ---------------------------------------------------------------------------------------------------


def test_deploy_prints_the_host_first_the_warning_on_stderr_then_each_status(stand, capsys):
    make_store()
    stand.scripted = [stand.line("written", "id_ed25519_htb1_laptop", "htb1"),
                      stand.line("already there", "id_ed25519_github_laptop", "github.com"),
                      stand.line("kept", "id_ed25519_x", "x", "Host x exists outside genkey's part"),
                      stand.line("no record", "id_ed25519_old"),
                      stand.line("no key", "id_ed25519_missing")]
    code, out, err = run(capsys, ["deploy", "--email", EMAIL, "--host", "Laptop"], PASSWORD)
    assert code == 0 and err.strip() == WARNING
    assert out.splitlines() == [
        "deploy for host Laptop: 5 key(s)",
        "written id_ed25519_htb1_laptop",
        "already there id_ed25519_github_laptop",
        "kept id_ed25519_x: Host x exists outside genkey's part",
        "no record id_ed25519_old: run genkey adopt on a machine that has it",
        "no key id_ed25519_missing: not in the UniversalKey",
        "config: 0 block(s) in genkey's part of ~/.ssh/config",
        "test: ssh github.com",
        "test: ssh htb1",
    ]
    real = [c for c in stand.deploy_calls if not c["dry_run"]]
    assert len(real) == 1 and real[0]["host"] == "Laptop" and real[0]["login"] == EMAIL
    no_pair(out, err)


def test_deploy_without_host_uses_the_short_host_name_and_takes_each_name(stand, capsys):
    make_store()
    code, out, _ = run(capsys, ["deploy", "--email", EMAIL, "--name", "a", "--name", "b"], PASSWORD)
    assert code == 0 and out.splitlines()[0] == "deploy for host thishost: 0 key(s)"
    assert all(c["host"] == "thishost" and c["names"] == ["a", "b"] for c in stand.deploy_calls)
    assert "config:" not in out  # nothing was placed: no config line, no test line


def test_the_config_line_says_how_many_blocks_and_names_the_backup_only_when_there_is_one(stand, capsys, isolated):
    make_store()
    stand.scripted = [stand.line("written", "k", "htb1")]
    stand.part = {"htb1": "Host htb1\n", "github.com": "Host github.com\n"}
    _, out, _ = run(capsys, ["deploy", "--email", EMAIL], PASSWORD)
    assert "config: 2 block(s) in genkey's part of ~/.ssh/config\n" in out
    (isolated / ".ssh").mkdir()
    (isolated / ".ssh" / "config.bak").write_text("")
    _, out, _ = run(capsys, ["deploy", "--email", EMAIL], PASSWORD)
    assert "config: 2 block(s) in genkey's part of ~/.ssh/config (the old one is config.bak)\n" in out


def test_dry_run_says_would_write_and_would_keep_writes_nothing_and_does_not_warn(stand, capsys):
    make_store()
    stand.scripted = [stand.line("written", "id_ed25519_htb1_laptop", "htb1"),
                      stand.line("no record", "id_ed25519_old")]
    code, out, err = run(capsys, ["deploy", "--email", EMAIL, "--dry-run"], PASSWORD)
    assert (code, err) == (0, "")
    assert out.splitlines() == [
        "deploy for host thishost: 2 key(s)",
        "would write id_ed25519_htb1_laptop",
        "no record id_ed25519_old: run genkey adopt on a machine that has it",
    ]
    assert [c["dry_run"] for c in stand.deploy_calls] == [True] and stand.saved == 0 and stand.written == []


def test_dry_run_keeps_the_frozen_words_for_the_rest(stand, capsys):
    make_store()
    stand.scripted = [stand.line("kept", "k", "x", "Host x exists outside genkey's part"),
                      stand.line("already there", "a", "y"), stand.line("no key", "m")]
    _, out, _ = run(capsys, ["deploy", "--email", EMAIL, "--dry-run"], PASSWORD)
    assert out.splitlines()[1:] == ["would keep k: Host x exists outside genkey's part", "already there a",
                                    "no key m: not in the UniversalKey"]


def test_each_command_saves_the_index_exactly_once_and_only_when_it_changed(stand, capsys):
    make_store()
    stand.adopted = [stand.line("recorded", "k1", "a"), stand.line("recorded", "k2", "b")]
    run(capsys, ["adopt", "--email", EMAIL], PASSWORD)
    assert stand.saved == 1  # two records, one save
    stand.table = {"gone1": Record("thishost", "g1"), "gone2": Record("thishost", "g2")}
    stand.scripted = [stand.line("already there", "k", "a")]
    before = stand.saved
    run(capsys, ["deploy", "--email", EMAIL], PASSWORD)
    assert stand.saved == before + 1  # two drops, one save
    run(capsys, ["deploy", "--email", EMAIL], PASSWORD)
    assert stand.saved == before + 1  # nothing changed: no save


def test_the_index_is_saved_only_when_deploy_changed_it(stand, capsys):
    make_store()
    stand.table = {"gone_key": Record("thishost", "gone")}
    stand.scripted = [stand.line("already there", "k", "htb1")]
    run(capsys, ["deploy", "--email", EMAIL], PASSWORD)
    assert stand.saved == 1 and stand.table == {}  # D4: a key removed from the UniversalKey leaves the index
    run(capsys, ["deploy", "--email", EMAIL], PASSWORD)
    assert stand.saved == 1  # the second run changes nothing


def test_deploy_refuses_a_missing_universal_key_before_any_write(stand, capsys):
    code, out, err = run(capsys, ["deploy", "--email", EMAIL], PASSWORD)
    assert code == 1 and out == "" and "no UniversalKey for this e-mail" in err
    assert stand.deploy_calls == [] and stand.saved == 0


def test_a_refusal_of_deploy_is_exit_1_and_names_no_address(stand, capsys, monkeypatch):
    make_store()

    def refuse(*a, **k):
        raise KeyGenError("~/.ssh/config sits inside a git work tree: paste the blocks by hand")

    monkeypatch.setattr(stand, "deploy_module", lambda: types.SimpleNamespace(deploy=refuse, short_host=lambda: "h"))
    monkeypatch.setattr(cli, "_deploy_module", stand.deploy_module)
    code, out, err = run(capsys, ["deploy", "--email", EMAIL], PASSWORD)
    assert code == 1 and out == "" and err.startswith("genkey: ") and WARNING not in err


def test_a_wrong_password_or_a_changed_index_is_refused_before_any_write(stand, capsys):
    make_store()
    stand.open_error = KeyGenError("the index does not open with this e-mail and master password: nothing changed")
    code, _out, err = run(capsys, ["deploy", "--email", EMAIL], PASSWORD)
    assert code == 1 and "nothing changed" in err and stand.deploy_calls == []


def test_deploy_needs_an_email_and_takes_the_ssh_dir(stand, capsys, tmp_path):
    usage_error(["deploy"])
    make_store()
    run(capsys, ["deploy", "--email", EMAIL, "--ssh-dir", str(tmp_path / "sshdir")], PASSWORD)
    assert stand.deploy_calls[0]["ssh_dir"] == tmp_path / "sshdir"


# --- genkey adopt ----------------------------------------------------------------------------------------------------


def test_adopt_prints_recorded_and_no_block_then_the_count_and_saves_the_index(stand, capsys):
    make_store()
    stand.adopted = [stand.line("recorded", "id_ed25519_github_laptop", "github.com"),
                     stand.line("no block", "id_ed25519_other")]
    code, out, err = run(capsys, ["adopt", "--email", EMAIL, "--name", "id_ed25519_github_laptop"], PASSWORD)
    assert (code, err) == (0, "")
    assert out.splitlines() == ["recorded id_ed25519_github_laptop (Host github.com)", "no block id_ed25519_other",
                                "adopt: 1 recorded"]
    assert stand.adopt_calls == [{"names": ["id_ed25519_github_laptop"], "ssh_dir": Path.home() / ".ssh"}]
    assert stand.saved == 1
    no_pair(out, err)


def test_adopt_with_nothing_found_saves_nothing(stand, capsys):
    make_store()
    stand.adopted = [stand.line("no block", "k")]
    code, out, _ = run(capsys, ["adopt", "--email", EMAIL], PASSWORD)
    assert code == 0 and out.splitlines()[-1] == "adopt: 0 recorded" and stand.saved == 0


def test_adopt_refuses_a_missing_universal_key(stand, capsys):
    code, out, err = run(capsys, ["adopt", "--email", EMAIL], PASSWORD)
    assert code == 1 and out == "" and "no UniversalKey for this e-mail" in err and stand.adopt_calls == []


def test_adopt_changes_no_block_and_no_key_file(stand, capsys, isolated):
    make_store()
    ssh = isolated / ".ssh"
    ssh.mkdir()
    (ssh / "config").write_text("Host github.com\n    IdentityFile ~/.ssh/k\n")
    stand.adopted = [stand.line("recorded", "k", "github.com")]
    run(capsys, ["adopt", "--email", EMAIL], PASSWORD)
    assert (ssh / "config").read_text() == "Host github.com\n    IdentityFile ~/.ssh/k\n" and sorted(p.name for p in ssh.iterdir()) == ["config"]
    assert stand.written == []


# --- --deploy on bck-up load and wallet pull -----------------------------------------------------------------------


@pytest.fixture
def archived(archive, tmp_path, capsys):  # noqa: F811
    """A store packed to a file, then emptied: the state of a machine that has only the archive."""
    make_store()
    target = tmp_path / "arch" / "a.bck.ukey"
    assert run(capsys, ["bck-up", "create", "--email", EMAIL, "--out", str(target)], PASSWORD)[0] == 0
    for f in (tmp_path / "ukeys").iterdir():
        f.unlink()
    return target


def test_load_deploy_runs_deploy_after_the_load_with_the_same_password(stand, archived, monkeypatch, capsys):
    asked = []
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": asked.append(prompt) or PASSWORD)
    stand.scripted = [stand.line("written", "k", "htb1")]
    code = cli.main(["bck-up", "load", "--email", EMAIL, str(archived), "--deploy", "--host", "Laptop"])
    out, err = capsys.readouterr()[:2]
    assert code == 0 and len(asked) == 1  # the master password is asked once
    lines = out.splitlines()
    assert lines.index("deploy for host Laptop: 1 key(s)") > lines.index(next(x for x in lines if x.startswith("made ")))
    assert stand.deploy_calls[-1]["host"] == "Laptop" and WARNING in err
    no_pair(out, err)


def test_pull_deploy_without_host_uses_the_short_host_name(stand, adapter, tmp_path, capsys):  # noqa: F811
    make_store()
    assert run(capsys, ["wallet", "push", "--email", EMAIL], PASSWORD)[0] == 0
    for f in (tmp_path / "ukeys").iterdir():
        f.unlink()
    code, out, _ = run(capsys, ["wallet", "pull", "--email", EMAIL, "--deploy"], PASSWORD)
    assert code == 0 and "deploy for host thishost: 0 key(s)" in out.splitlines()


def test_a_load_that_fails_deploys_nothing(stand, archived, capsys, tmp_path):
    other = tmp_path / "nothing.bck.ukey"
    other.write_bytes(b"not an archive")
    code, out, err = run(capsys, ["bck-up", "load", "--email", EMAIL, str(other), "--deploy"], PASSWORD)
    assert code == 1 and "deploy for host" not in out and stand.deploy_calls == [] and WARNING not in err


def test_the_exit_status_of_a_load_with_deploy_is_the_loads_when_deploy_succeeds(stand, archived, capsys):
    code, _out, _err = run(capsys, ["bck-up", "load", "--email", EMAIL, str(archived), "--deploy"], PASSWORD)
    assert code == 0


@pytest.mark.parametrize("argv", [
    ["bck-up", "load", "--email", EMAIL, "x.bck.ukey", "--host", "laptop"],
    ["bck-up", "load", "--email", EMAIL, "--from-wallet", "--host", "laptop"],
    ["wallet", "pull", "--email", EMAIL, "--host", "laptop"],
])
def test_host_without_deploy_is_a_usage_error_before_any_password(argv, stand, adapter, monkeypatch):  # noqa: F811
    def never(prompt=""):
        raise AssertionError("no password may be asked")

    monkeypatch.setattr(cli.getpass, "getpass", never)
    usage_error(argv)
    assert adapter.calls == [] and stand.deploy_calls == []


def test_deploy_flags_are_not_on_the_commands_that_write_nothing_to_disk():
    for argv in (["bck-up", "create", "--email", EMAIL, "--deploy"], ["wallet", "push", "--email", EMAIL, "--host", "h"]):
        usage_error(argv)


# --- create and make-universal record the block in the same run ---------------------------------------------------------


def create(capsys, *extra, secrets=(PASSWORD, PASSWORD, "my own key passphrase"), command="create"):
    """The command in this process; every secret on one --password-fd, one per line."""
    code = None
    reads = []
    argv = [command, "--email", EMAIL, *(["--no-agent"] if command == "create" else []), *extra]
    read, write = os.pipe()
    os.write(write, "".join(s + "\n" for s in secrets).encode())
    os.close(write)
    reads.append(read)
    try:
        code = cli.main([*argv, "--password-fd", str(read)])
    finally:
        os.close(read)
    out, err = capsys.readouterr()
    return code, out, err


def test_create_universal_records_the_block_it_wrote_and_prints_no_extra_line(stand, capsys, isolated):
    plain_args = ["--universal", "--server", "htb1", "--user", "me", "--host", "laptop", "--address", ADDRESS]
    code, out, err = create(capsys, *plain_args, secrets=(PASSWORD, "my own key passphrase"))
    assert code == 0, err
    (name, block, machine), = stand.record_calls
    assert name == "id_ed25519_htb1_laptop" and machine == "laptop"
    assert block.startswith("Host htb1\n") and f"HostName {ADDRESS}" in block and "User me" in block
    assert stand.part == {"htb1": block} and stand.saved == 1 and stand.adopt_calls == []
    assert [x for x in out.splitlines() if x.startswith("config")] == [
        f"config  : {isolated / '.ssh' / 'config'} now sends htb1 to this key"]
    assert [x.split(" ")[0] for x in out.splitlines()] == ["UNIVKEY", "KEY", "config"]  # H6: no extra line


def test_create_universal_for_a_provider_records_it_too(stand, capsys):
    code, _out, err = create(capsys, "--universal", "--git-provider", "github", "--host", "laptop",
                             secrets=(PASSWORD, "my own key passphrase"))
    assert code == 0, err
    assert [c[0] for c in stand.record_calls] == ["id_ed25519_github_laptop"] and "github.com" in stand.part


def test_create_without_universal_has_no_index_and_still_uses_the_marked_part(stand, capsys):
    code, _out, err = create(capsys, "--server", "htb1", "--host", "laptop", secrets=("my own key passphrase",) * 2)
    assert code == 0, err
    assert stand.record_calls == [] and stand.adopt_calls == [] and stand.saved == 0 and list(stand.part) == ["htb1"]


def test_a_host_outside_the_marks_is_never_changed_and_is_adopted_not_overwritten(stand, capsys):
    stand.outside = {"htb1"}
    code, out, err = create(capsys, "--universal", "--server", "htb1", "--host", "laptop",
                            secrets=(PASSWORD, "my own key passphrase"))
    assert code == 0, err
    assert stand.written == [] and stand.part == {}  # nothing written: the Host outside the marks stays as it is
    assert "already has a 'Host htb1' entry; left unchanged" in out and "genkey use id_ed25519_htb1_laptop" in out
    assert stand.record_calls == [] and stand.adopt_calls[0]["names"] == ["id_ed25519_htb1_laptop"]  # recorded only if it names this key


def test_a_host_already_in_the_marked_part_is_not_written_twice(stand, capsys):
    stand.part = {"htb1": "Host htb1\n"}
    code, out, _ = create(capsys, "--server", "htb1", "--host", "laptop", secrets=("my own key passphrase",) * 2)
    assert code == 0 and stand.written == [] and "left unchanged" in out


def test_existing_blocks_of_the_part_are_kept_when_a_new_one_is_added(stand, capsys):
    stand.part = {"github.com": "Host github.com\n"}
    create(capsys, "--server", "htb1", "--host", "laptop", secrets=("my own key passphrase",) * 2)
    assert sorted(stand.written[0]) == ["github.com", "htb1"] and stand.written[0]["github.com"] == "Host github.com\n"


def test_a_config_in_a_work_tree_prints_the_block_and_the_key_stays(stand, capsys):
    stand.worktree = True
    code, out, _ = create(capsys, "--universal", "--server", "htb1", "--host", "laptop",
                          secrets=(PASSWORD, "my own key passphrase"))
    assert code == 0 and "sits inside a git work tree" in out and "Host htb1" in out
    assert stand.part == {} and stand.record_calls == []  # no block written, so none recorded


def test_an_index_failure_leaves_the_key_and_says_so_on_stderr(stand, capsys, isolated):
    stand.open_error = KeyGenError("the index does not open with this e-mail and master password: nothing changed")
    code, _out, err = create(capsys, "--universal", "--server", "htb1", "--host", "laptop",
                             secrets=(PASSWORD, "my own key passphrase"))
    assert code == 0 and "the Host record was not saved" in err and "genkey adopt" in err
    assert (isolated / ".ssh" / "id_ed25519_htb1_laptop").exists()
    assert stand.part.keys() == {"htb1"}


def test_make_universal_adopts_the_block_found_for_the_key(stand, capsys, isolated):
    ssh = isolated / ".ssh"
    key = KeyGen.ssh_key("github", "laptop")
    KeyGen.write_key(key, "my own key passphrase", ssh, comment=EMAIL)
    stand.adopted = [stand.line("recorded", key.repo, "github.com")]
    code, out, err = create(capsys, "--name", key.repo, secrets=(PASSWORD, "my own key passphrase"), command="make-universal")
    assert code == 0, err
    assert stand.adopt_calls == [{"names": [key.repo], "ssh_dir": ssh}] and stand.saved == 1
    assert len(out.splitlines()) == 3 and "recorded" not in out  # the three lines make-universal always printed


# --- help, the frozen words, S6 ------------------------------------------------------------------------------------------


def test_help_names_deploy_adopt_and_the_load_flag(capsys):
    for argv, words in ((["--help"], ("deploy", "adopt")), (["deploy", "--help"], ("--dry-run", "--host", "--name", "marked", "disk")),
                        (["adopt", "--help"], ("--name", "no block")),
                        (["bck-up", "load", "--help"], ("--deploy", "--host")), (["wallet", "pull", "--help"], ("--deploy", "--host"))):
        with pytest.raises(SystemExit) as stop:
            cli.main(argv)
        assert stop.value.code == 0
        shown = capsys.readouterr().out
        for word in words:
            assert word in shown, (argv, word)


def test_the_commands_are_known_so_a_bare_deploy_is_not_taken_for_a_key(capsys):
    assert {"deploy", "adopt"} <= cli.COMMANDS


def test_no_secret_is_an_argument_of_deploy_or_adopt():
    parser = cli._parser()
    for command in ("deploy", "adopt"):
        sub = next(a for a in parser._actions if isinstance(a, __import__("argparse")._SubParsersAction)).choices[command]
        flags = {s for a in sub._actions for s in a.option_strings}
        assert "--password" not in flags and "--password-fd" in flags
