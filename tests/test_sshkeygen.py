import os
import re
import shutil
import subprocess
import sys
import tomllib
import warnings
from pathlib import Path

import pytest

import sshKeyGen
from sshKeyGen import (
    KeyGen,
    KeyGenError,
    PolicyError,
    UniversalKeyError,
    check_key_passphrase,
    check_password,
    key_name,
)
from sshKeyGen.keygen import UNIVERSAL_KEY_BYTES
from tests.conftest import LOGIN, PASSWORD, agent_keys

ROOT = Path(__file__).resolve().parent.parent


def snapshot(root: Path) -> set[Path]:
    return {p for p in root.rglob("*")}


# --- naming (as genkey.sh) -----------------------------------------------------

def test_key_names_match_genkey_sh():
    assert key_name("github", "workstation", "pro") == "id_ed25519_github_workstation_pro"
    assert key_name() == "id_ed25519"
    assert key_name("GitLab", "", "admin") == "id_ed25519_gitlab_admin"


@pytest.mark.parametrize("bad", [("nope", "", ""), ("github", "../x", ""), ("github", "a b", ""), ("", "", "p/q")])
def test_bad_name_parts_refused(bad):
    with pytest.raises(KeyGenError):
        key_name(*bad)


def test_a_server_names_the_key_and_a_git_provider_name_is_not_a_server():
    assert key_name(hostname="zagros", server="htb1") == "id_ed25519_htb1_zagros"
    assert key_name(server="build.lab.org") == "id_ed25519_build.lab.org"
    for bad in [{"server": "github"}, {"server": "GitHub.com"}, {"server": "gitlab_x"}, {"server": "a/b"},
                {"server": "-oProxy"}, {"platform": "github", "server": "x"}]:
        with pytest.raises(KeyGenError):
            key_name(**bad)
    with pytest.raises(KeyGenError, match="--server htb1"):
        key_name("htb1")


def test_server_config_block(kg):
    block = kg.ssh_config("", "/k", server="htb1", user="me")
    assert block == 'Host htb1\n    HostName htb1\n    User me\n    IdentityFile "/k"\n    IdentitiesOnly yes\n'
    assert "User" not in kg.ssh_config("", "/k", server="htb1")
    with pytest.raises(KeyGenError):
        kg.ssh_config("", "/k", user="me")


def test_codeberg_has_snippet_and_url(kg):
    assert "Host codeberg.org" in kg.ssh_config("codeberg", "/k")
    assert kg.register_url("codeberg").startswith("https://codeberg.org/")
    assert kg.test_command("gitlab") == "ssh -T git@gitlab.com"


# --- S3: master password; test profile gating ---------------------------------------

@pytest.mark.parametrize("pw", ["short", "x" * 15, "passwordpassword", "aaaaaaaaaaaaaaaaaaaa"])
def test_weak_passwords_refused(pw):
    with pytest.raises(PolicyError):
        check_password(pw, LOGIN)


def test_password_may_not_contain_login():
    with pytest.raises(PolicyError):
        check_password("my-name-is-jonathan-and-more", "jonathan@x.org")


def test_policy_error_never_echoes_the_password():
    with pytest.raises(PolicyError) as error:
        check_password("Sup3rSecret", LOGIN)
    assert "Sup3rSecret" not in str(error.value)


def test_test_profile_needs_explicit_env(monkeypatch):
    monkeypatch.delenv("SSHKEYGEN_ALLOW_TEST_PROFILE")
    with pytest.raises(KeyGenError, match="CI only"):
        KeyGen(LOGIN, PASSWORD)


def test_test_profile_warns(monkeypatch):
    with pytest.warns(RuntimeWarning, match="weak"):
        KeyGen(LOGIN, PASSWORD)


# --- S9: typed key-file passphrase ------------------------------------------------------

@pytest.mark.parametrize("pw", ["", "   ", "1234567"])
def test_typed_passphrase_floor(pw):
    with pytest.raises(PolicyError):
        check_key_passphrase(pw)


def test_typed_passphrase_of_eight_is_accepted():
    check_key_passphrase("12345678")


def test_write_refuses_a_weak_typed_passphrase(kg, tmp_path):
    with pytest.raises(PolicyError):
        kg.write(kg.ssh_key("github"), tmp_path / ".ssh", passphrase="short")
    assert not (tmp_path / ".ssh" / "id_ed25519_github").exists()


# --- C1, C6: the shared vectors; the same login+password is the same identity ----------

def test_vectors_are_stable():
    vectors = tomllib.loads((ROOT / "tests" / "vectors.toml").read_text())
    for v in vectors["vector"]:
        seed = sshKeyGen.derive(v["login"], v["password"], v["profile"])
        assert seed.hex() == v["idseed"]
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            assert KeyGen(v["login"], v["password"], v["profile"]).uid == v["uid"]


def test_same_login_and_password_same_uid_anywhere(kg):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        assert KeyGen(LOGIN, PASSWORD).uid == kg.uid
        assert KeyGen("other@x.org", PASSWORD).uid != kg.uid


def test_nfc_normalisation_is_part_of_the_contract():
    assert sshKeyGen.derive("é", "x" * 20, "test") == sshKeyGen.derive("é", "x" * 20, "test")


def test_purposes_are_domain_separated(kg):
    assert kg.passphrase() != kg.universal_seal_key().hex() and kg.passphrase() != kg.seed.hex()


# --- the key file export ---------------------------------------------------------------------

def test_write_makes_an_encrypted_key_with_modes(kg, tmp_path):
    key = kg.ssh_key("github", "laptop", "pro")
    path = kg.write(key, tmp_path / ".ssh")
    assert path.name == "id_ed25519_github_laptop_pro"
    assert (path.parent.stat().st_mode & 0o777) == 0o700 and (path.stat().st_mode & 0o777) == 0o600
    assert (path.with_name(path.name + ".pub").stat().st_mode & 0o777) == 0o644
    assert key.private not in path.read_text()
    no = subprocess.run(["ssh-keygen", "-y", "-P", "wrong", "-f", str(path)], capture_output=True, check=False)
    ok = subprocess.run(["ssh-keygen", "-y", "-P", kg.passphrase(), "-f", str(path)], capture_output=True, text=True, check=False)
    assert no.returncode != 0 and ok.returncode == 0 and ok.stdout.split()[1] == key.public.split()[1]


def test_write_never_overwrites(kg, tmp_path):
    key = kg.ssh_key("github")
    kg.write(key, tmp_path / ".ssh")
    with pytest.raises(KeyGenError, match="already exists"):
        kg.write(key, tmp_path / ".ssh")


def test_a_typed_passphrase_opens_the_file(kg, tmp_path):
    key = kg.ssh_key()
    path = kg.write(key, tmp_path / ".ssh", passphrase="twelve chars!")
    ok = subprocess.run(["ssh-keygen", "-y", "-P", "twelve chars!", "-f", str(path)], capture_output=True, check=False)
    assert ok.returncode == 0


# --- S1, S5, S8: the UniversalKey ---------------------------------------------------------------------

def test_universal_key_roundtrip_and_size(kg):
    key = kg.ssh_key("github", "a", "b")
    sealed = kg.universal_seal([key])
    assert len(sealed) == UNIVERSAL_KEY_BYTES == 8192
    (back,) = kg.universal_open(sealed)
    assert (back.repo, back.role, back.private) == (key.repo, key.role, key.private)


def test_universal_key_hides_the_private_key(kg):
    key = kg.ssh_key()
    sealed = kg.universal_seal([key])
    body = key.private.split("\n")[1].encode()
    assert body not in sealed and b"OPENSSH" not in sealed


def test_two_universal_keys_of_one_user_differ(kg):
    key = kg.ssh_key()
    assert kg.universal_seal([key]) != kg.universal_seal([key])


def test_flipped_bit_is_refused(kg):
    sealed = bytearray(kg.universal_seal([kg.ssh_key()]))
    sealed[200] ^= 1
    with pytest.raises(UniversalKeyError):
        kg.universal_open(bytes(sealed))


def test_wrong_password_is_refused(kg):
    sealed = kg.universal_seal([kg.ssh_key()])
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        other = KeyGen(LOGIN, PASSWORD + " but different")
    with pytest.raises(UniversalKeyError):
        other.universal_open(sealed)


def test_universal_key_grows_by_level_and_never_shrinks(kg):
    keys = [kg.ssh_key("github", f"h{i}") for i in range(40)]  # too many for level 0's 8 KB
    sealed = kg.universal_seal(keys)
    assert kg.universal_level(sealed) == 1 and len(sealed) == 4 * UNIVERSAL_KEY_BYTES
    assert [k.repo for k in kg.universal_open(sealed)] == [k.repo for k in keys]
    assert kg.universal_level(kg.universal_seal(keys[:1], min_level=1)) == 1  # never shrinks


def test_universal_add_tightens_a_folder_made_by_hand(kg, tmp_path):
    folder = tmp_path / "made-by-hand"
    folder.mkdir(mode=0o755)
    os.chmod(folder, 0o755)
    path = kg.universal_add(kg.ssh_key("github", "a"), folder / "u.ukey")
    assert (folder.stat().st_mode & 0o777) == 0o700 and (path.stat().st_mode & 0o777) == 0o600


def test_universal_add_keeps_the_level_of_the_file(kg, tmp_path):
    path = tmp_path / "u.ukey"
    path.write_bytes(kg.universal_seal([kg.ssh_key("github", "a")], min_level=2))
    kg.universal_add(kg.ssh_key("github", "b"), path)
    assert kg.universal_level(path.read_bytes()) == 2


def test_universal_key_capacity_is_reported(kg):
    huge = sshKeyGen.SshKey("huge", "", "x" * (2 * 1024 * 1024))  # more than level 4's 2 MiB
    with pytest.raises(UniversalKeyError, match="do not fit"):
        kg.universal_seal([huge])


def test_a_length_of_no_level_is_refused(kg):
    with pytest.raises(UniversalKeyError, match="wrong size"):
        kg.universal_open(kg.universal_seal([kg.ssh_key()]) + b"\0")


# --- compatibility: files written by atCGS and by genkey 0.4.3 open unchanged -------------------------

FIXTURES = ROOT / "tests" / "fixtures"
EXPECTED = tomllib.loads((FIXTURES / "expected.toml").read_text())


@pytest.mark.parametrize("case", ["atcgs-level0", "atcgs-level1", "genkey-043"])
def test_universal_keys_written_elsewhere_open(kg, case):
    """C1-C3 and the layout: the same login and password open atCGS's files, at levels 0 and 1, and 0.4.3's."""
    expected = EXPECTED[case]
    keys = kg.universal_open((FIXTURES / expected["file"]).read_bytes())
    assert [(k.repo, k.public) for k in keys] == [(e["name"], e["public"]) for e in expected["keys"]]


def test_a_key_file_exported_by_0_4_3_opens_with_the_derived_passphrase(kg):
    expected = EXPECTED["genkey-043"]
    key = KeyGen.read_key(FIXTURES / expected["key_file"], kg.passphrase())
    assert key.public == expected["key_file_public"]


def test_universal_add_modes_backup_and_duplicates(kg, tmp_path):
    path = kg.universal_add(kg.ssh_key("github", "a"))
    assert (path.stat().st_mode & 0o777) == 0o600 and (path.parent.stat().st_mode & 0o777) == 0o700
    kg.universal_add(kg.ssh_key("gitlab", "a"))
    assert path.with_name(path.name + ".bak").exists()
    assert {k.repo for k in kg.universal_keys()} == {"id_ed25519_github_a", "id_ed25519_gitlab_a"}
    with pytest.raises(KeyGenError, match="already holds"):
        kg.universal_add(kg.ssh_key("github", "a"))


def test_universal_key_refused_inside_a_git_work_tree(kg, tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    with pytest.raises(KeyGenError, match="git work tree"):
        kg.universal_add(kg.ssh_key(), repo / "x.ukey")


# --- S4: the agent, nothing on disk -------------------------------------------------------------------

def test_load_into_agent_writes_nothing(kg, agent, isolated, tmp_path):
    key = kg.ssh_key("github", "tmp")
    before = snapshot(isolated)
    kg.load_into_agent(key, lifetime=60)
    assert snapshot(isolated) == before
    (line,) = agent_keys(agent)
    assert key.fingerprint in line


def test_no_agent_is_a_clear_error(kg):
    with pytest.raises(KeyGenError, match="no ssh-agent"):
        kg.load_into_agent(kg.ssh_key())


# --- S6: the secret leaves no trace ------------------------------------------------------------------------

def run_cli(args, env, *secrets):
    """Secrets go through --password-fd, one per line: the master password if any, then the key passphrase."""
    read, write = os.pipe()
    os.write(write, "".join(s + "\n" for s in secrets).encode())
    os.close(write)
    result = subprocess.run([sys.executable, "-m", "sshKeyGen", *args, "--password-fd", str(read)], capture_output=True,
                            text=True, env=env, pass_fds=(read,), cwd=ROOT, check=False)
    os.close(read)
    return result


@pytest.fixture
def cli_env(isolated, tmp_path, agent):
    return {**os.environ, "PYTHONPATH": str(ROOT / "src"), "HOME": str(isolated)}


KEY_PASSPHRASE = "my own key passphrase"


def key_opens_with(path: Path, passphrase: str) -> bool:
    from cryptography.hazmat.primitives.serialization import load_ssh_private_key

    try:
        load_ssh_private_key(path.read_bytes(), password=passphrase.encode())
    except ValueError:
        return False
    return True


def universal_files(tmp_path: Path) -> list[Path]:
    return sorted((tmp_path / "ukeys").glob("*.ukey")) if (tmp_path / "ukeys").exists() else []


def test_simple_key_asks_only_the_key_passphrase_and_writes_no_universal_key(cli_env, isolated, tmp_path):
    result = run_cli(["--email", "me@x.org", "--git-provider", "github", "--host", "laptop", "--no-agent"],
                     cli_env, KEY_PASSPHRASE)
    assert result.returncode == 0, result.stderr
    key = isolated / ".ssh" / "id_ed25519_github_laptop"
    assert key_opens_with(key, KEY_PASSPHRASE)
    assert (isolated / ".ssh" / "id_ed25519_github_laptop.pub").read_text().endswith(" me@x.org\n")
    assert universal_files(tmp_path) == [] and "UniversalKey" not in result.stdout
    assert KEY_PASSPHRASE not in result.stdout + result.stderr


# --- the ssh config is written for you, and the public key is handed over on stderr ---------------------------

def marked(block: str) -> str:
    """A new block lands in genkey's marked part of the config (D5), nowhere else."""
    return f"# >>> genkey >>>\n{block}# <<< genkey <<<\n"


def test_create_writes_the_ssh_config_and_prints_the_public_key_on_stderr(cli_env, isolated):
    result = run_cli(["--email", "me@x.org", "--git-provider", "github", "--host", "laptop", "--no-agent"],
                     cli_env, KEY_PASSPHRASE)
    assert result.returncode == 0, result.stderr
    ssh = isolated / ".ssh"
    config = ssh / "config"
    assert oct(config.stat().st_mode & 0o777) == "0o600"
    assert config.read_text() == marked(KeyGen.ssh_config("github", ssh / "id_ed25519_github_laptop"))
    public_line = (ssh / "id_ed25519_github_laptop.pub").read_text().strip()
    assert public_line in result.stderr and public_line not in result.stdout
    assert "https://github.com/settings/keys" in result.stderr and "ssh -T git@github.com" in result.stderr


def test_an_existing_host_entry_is_left_unchanged(cli_env, isolated):
    ssh = isolated / ".ssh"
    ssh.mkdir(mode=0o700)
    (ssh / "config").write_text("Host *\n    ServerAliveInterval 60\n\nhost GitHub.com\n    IdentityFile ~/.ssh/old\n")
    before = (ssh / "config").read_text()
    result = run_cli(["--email", "me@x.org", "--git-provider", "github", "--no-agent"], cli_env, KEY_PASSPHRASE)
    assert result.returncode == 0, result.stderr
    assert (ssh / "config").read_text() == before
    assert "left unchanged" in result.stdout and str(ssh / "id_ed25519_github") in result.stdout


def test_a_config_with_other_hosts_gets_the_block_appended(cli_env, isolated):
    ssh = isolated / ".ssh"
    ssh.mkdir(mode=0o700)
    (ssh / "config").write_text("Host myserver\n    User me")  # no final newline
    assert run_cli(["--email", "me@x.org", "--git-provider", "gitlab", "--no-agent"], cli_env,
                   KEY_PASSPHRASE).returncode == 0
    text = (ssh / "config").read_text()
    assert text.startswith("Host myserver\n    User me\n\n# >>> genkey >>>\nHost gitlab.com\n")
    assert KeyGen.ssh_config_has_host(text, "gitlab.com") and KeyGen.ssh_config_has_host(text, "myserver")


def test_no_config_flag_and_generic_keys_leave_the_config_alone(cli_env, isolated):
    assert run_cli(["--email", "me@x.org", "--git-provider", "codeberg", "--no-config", "--no-agent"],
                   cli_env, KEY_PASSPHRASE).returncode == 0
    result = run_cli(["--email", "me@x.org", "--no-agent"], cli_env, KEY_PASSPHRASE)
    assert result.returncode == 0, result.stderr
    assert not (isolated / ".ssh" / "config").exists()
    assert "authorized_keys" in result.stderr


def test_export_writes_the_config_for_the_platform_in_the_key_name(cli_env, isolated):
    assert run_cli(["--email", "me@x.org", "--git-provider", "gitlab", "--host", "a", "--no-export", "--no-agent"],
                   cli_env, PASSWORD).returncode == 0
    result = run_cli(["export", "--email", "me@x.org", "--name", "id_ed25519_gitlab_a"], cli_env,
                     PASSWORD, KEY_PASSPHRASE)
    assert result.returncode == 0, result.stderr
    config = (isolated / ".ssh" / "config").read_text()
    assert "Host gitlab.com" in config and str(isolated / ".ssh" / "id_ed25519_gitlab_a") in config


@pytest.mark.skipif(not shutil.which("ssh"), reason="ssh not available")
def test_a_home_with_a_space_gives_a_config_ssh_accepts(cli_env, tmp_path):
    home = tmp_path / "my home"
    home.mkdir()
    env = {**cli_env, "HOME": str(home)}
    result = run_cli(["--email", "me@x.org", "--git-provider", "github", "--no-agent"], env, KEY_PASSPHRASE)
    assert result.returncode == 0, result.stderr
    config = home / ".ssh" / "config"
    parsed = subprocess.run(["ssh", "-G", "-F", str(config), "github.com"], capture_output=True, text=True, check=False)
    assert parsed.returncode == 0, parsed.stderr
    assert f"identityfile {home / '.ssh' / 'id_ed25519_github'}" in parsed.stdout


def test_a_key_path_with_a_double_quote_is_refused_in_a_config():
    with pytest.raises(KeyGenError):
        KeyGen.ssh_config("github", '/tmp/a"b/id_ed25519')


def test_ssh_config_host_detection():
    assert KeyGen.ssh_config_has_host("Host=github.com\n", "github.com")
    assert KeyGen.ssh_config_has_host("  HOST a.org github.com\n", "github.com")
    assert not KeyGen.ssh_config_has_host("Hostname github.com\nHost *\n", "github.com")
    assert KeyGen.platform_of("id_ed25519_github_laptop") == "github" and KeyGen.platform_of("id_ed25519") == ""


def test_create_for_a_server_writes_its_config_and_says_how_to_install_the_key(cli_env, isolated):
    result = run_cli(["--email", "me@x.org", "--server", "htb1", "--user", "me", "--host", "zagros", "--no-agent"],
                     cli_env, KEY_PASSPHRASE)
    assert result.returncode == 0, result.stderr
    ssh = isolated / ".ssh"
    assert key_opens_with(ssh / "id_ed25519_htb1_zagros", KEY_PASSPHRASE)
    assert (ssh / "config").read_text() == marked(KeyGen.ssh_config("", ssh / "id_ed25519_htb1_zagros", "htb1", "me"))
    assert "ssh-copy-id -o PubkeyAuthentication=no -i" in result.stderr and "me@htb1" in result.stderr and "Then test:  ssh me@htb1" in result.stderr


@pytest.mark.parametrize("argv, message", [
    (["--git-provider", "github", "--server", "htb1"], "not allowed with"),
    (["--user", "me"], "--user goes with --server"),
    (["--platform", "htb1"], "--server htb1"),
    (["--server", "gitlab"], "--git-provider gitlab"),
    (["--server", "codeberg.org"], "--git-provider codeberg"),
    (["--server", "htb1", "--user=-oProxyCommand"], "cannot start with '-'"),
])
def test_git_provider_and_server_are_explicit(cli_env, isolated, argv, message):
    result = run_cli(["--email", "me@x.org", *argv, "--no-agent"], cli_env, KEY_PASSPHRASE)
    assert result.returncode != 0 and message in result.stderr
    assert not (isolated / ".ssh").exists() or not list((isolated / ".ssh").glob("id_*"))


def test_positional_form_of_genkey_sh_still_works(cli_env, isolated):
    result = run_cli(["me@x.org", "github", "laptop", "pro", "--no-agent"], cli_env, KEY_PASSPHRASE)
    assert result.returncode == 0, result.stderr
    assert key_opens_with(isolated / ".ssh" / "id_ed25519_github_laptop_pro", KEY_PASSPHRASE)


def test_simple_key_loads_into_the_agent(cli_env, agent):
    result = run_cli(["--email", "me@x.org", "--git-provider", "github"], cli_env, KEY_PASSPHRASE)
    assert result.returncode == 0, result.stderr
    assert len(agent_keys(agent)) == 1


def test_universal_key_key_asks_master_password_then_key_passphrase(cli_env, isolated, tmp_path, kg):
    result = run_cli(["--email", "me@x.org", "--git-provider", "github", "--host", "a", "--universal", "--no-agent"],
                     cli_env, PASSWORD, KEY_PASSPHRASE)
    assert result.returncode == 0, result.stderr
    key = isolated / ".ssh" / "id_ed25519_github_a"
    assert key_opens_with(key, KEY_PASSPHRASE) and not key_opens_with(key, kg.passphrase())
    assert [k.repo for k in kg.universal_keys()] == ["id_ed25519_github_a"]
    assert PASSWORD not in result.stdout + result.stderr and KEY_PASSPHRASE not in result.stdout + result.stderr


def test_derived_passphrase_implies_universal(cli_env, isolated, kg):
    result = run_cli(["--email", "me@x.org", "--git-provider", "gitlab", "--derived-passphrase", "--no-agent"],
                     cli_env, PASSWORD)
    assert result.returncode == 0, result.stderr
    assert key_opens_with(isolated / ".ssh" / "id_ed25519_gitlab", kg.passphrase())
    assert [k.repo for k in kg.universal_keys()] == ["id_ed25519_gitlab"]


def test_own_passphrase_flag_is_still_accepted(cli_env, isolated):
    result = run_cli(["me@x.org", "codeberg", "--own-passphrase", "--no-agent"], cli_env, KEY_PASSPHRASE)
    assert result.returncode == 0, result.stderr
    assert key_opens_with(isolated / ".ssh" / "id_ed25519_codeberg", KEY_PASSPHRASE)


def test_short_key_passphrase_is_refused_before_anything_is_written(cli_env, isolated):
    result = run_cli(["--email", "me@x.org", "--no-agent"], cli_env, "short")
    assert result.returncode == 1 and "at least 8" in result.stderr
    assert not (isolated / ".ssh").exists()


def test_weak_master_password_is_refused(cli_env):
    result = run_cli(["--email", "me@x.org", "--universal"], cli_env, "short")
    assert result.returncode == 1 and "at least 16" in result.stderr


def test_a_field_given_twice_differently_is_refused(cli_env):
    result = run_cli(["create", "me@x.org", "--email", "other@x.org"], cli_env, KEY_PASSPHRASE)
    assert result.returncode == 2 and "email given twice" in result.stderr


def test_email_is_required(cli_env):
    result = run_cli(["create", "--git-provider", "github"], cli_env, KEY_PASSPHRASE)
    assert result.returncode == 2 and "--email is required" in result.stderr


def test_cli_secret_not_in_argv_and_not_in_output(cli_env):
    result = run_cli(["me@x.org", "--no-export", "--no-agent"], cli_env, PASSWORD)
    assert result.returncode == 0, result.stderr
    assert PASSWORD not in result.stdout + result.stderr


@pytest.mark.skipif(not Path("/proc/self/cmdline").exists(), reason="reads /proc, Linux only")
def test_running_genkey_holds_the_secret_in_no_argv_and_no_environment(cli_env):
    """S6, checked on the live process: while genkey waits for the secret, then after it has read it."""
    read, write = os.pipe()
    proc = subprocess.Popen([sys.executable, "-m", "sshKeyGen", "me@x.org", "--no-export", "--no-agent",
                             "--password-fd", str(read)], env=cli_env, pass_fds=(read,), cwd=ROOT,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    os.close(read)

    def sample():
        return Path(f"/proc/{proc.pid}/cmdline").read_bytes() + Path(f"/proc/{proc.pid}/environ").read_bytes()

    seen = [sample()]  # waiting for the secret: genkey blocks reading the descriptor
    os.write(write, (PASSWORD + "\n").encode())
    os.close(write)
    while proc.poll() is None:
        try:
            seen.append(Path(f"/proc/{proc.pid}/cmdline").read_bytes() + Path(f"/proc/{proc.pid}/environ").read_bytes())
        except (FileNotFoundError, ProcessLookupError, PermissionError):  # ended: a zombie hides its environ
            break
    out, err = proc.communicate(timeout=60)
    assert proc.returncode == 0, err
    assert seen, "the process ended before /proc could be read"
    assert all(PASSWORD.encode() not in snapshot for snapshot in seen)
    assert PASSWORD not in out + err


def test_cli_has_no_password_argument():
    from sshKeyGen.cli import _parser

    flags = " ".join(a.option_strings[0] for sp in _parser()._subparsers._group_actions[0].choices.values()
                     for a in sp._actions if a.option_strings)
    assert "--password " not in flags + " " and "--password-fd" in flags


def test_load_then_list_from_universal_key_only(cli_env, isolated, agent):
    assert run_cli(["me@x.org", "github", "a", "--no-export", "--no-agent"], cli_env, PASSWORD).returncode == 0
    ssh_before = snapshot(isolated)
    result = run_cli(["load", "--email", "me@x.org"], cli_env, PASSWORD)
    assert result.returncode == 0, result.stderr
    assert snapshot(isolated) == ssh_before
    assert len(agent_keys(agent)) == 1
    listed = run_cli(["list", "--email", "me@x.org"], cli_env, PASSWORD)
    assert "id_ed25519_github_a" in listed.stdout


def test_export_by_name_with_own_passphrase(cli_env, isolated):
    assert run_cli(["--email", "me@x.org", "--git-provider", "github", "--no-export", "--no-agent"],
                   cli_env, PASSWORD).returncode == 0
    result = run_cli(["export", "--email", "me@x.org", "--name", "id_ed25519_github"], cli_env,
                     PASSWORD, KEY_PASSPHRASE)
    assert result.returncode == 0, result.stderr
    assert key_opens_with(isolated / ".ssh" / "id_ed25519_github", KEY_PASSPHRASE)


def test_passphrase_command_matches_the_class(cli_env, kg):
    result = run_cli(["passphrase", "--email", "me@x.org"], cli_env, PASSWORD)
    assert result.stdout.strip() == kg.passphrase()


def test_write_key_needs_no_identity_and_checks_the_passphrase(isolated):
    key = KeyGen.ssh_key("github", "box")
    with pytest.raises(PolicyError):
        KeyGen.write_key(key, "short")
    path = KeyGen.write_key(key, KEY_PASSPHRASE, comment="me@x.org")
    assert key_opens_with(path, KEY_PASSPHRASE)
    assert oct(path.stat().st_mode & 0o777) == "0o600" and oct(path.parent.stat().st_mode & 0o777) == "0o700"


# --- make-universal: a level 1 key moves into the UniversalKey ------------------------------------------------

def test_make_universal_moves_a_level_1_key_into_the_universal_key(cli_env, isolated, kg, agent):
    assert run_cli(["--email", "me@x.org", "--git-provider", "github", "--host", "box", "--no-agent"],
                   cli_env, KEY_PASSPHRASE).returncode == 0
    key_file = isolated / ".ssh" / "id_ed25519_github_box"
    before = key_file.read_bytes()
    result = run_cli(["make-universal", "--email", "me@x.org", "--name", "id_ed25519_github_box"],
                     cli_env, PASSWORD, KEY_PASSPHRASE)
    assert result.returncode == 0, result.stderr
    assert key_file.read_bytes() == before  # the file is left as it is
    (sealed,) = kg.universal_keys()
    assert sealed.repo == "id_ed25519_github_box"
    assert sealed.public.split()[1] == (isolated / ".ssh" / "id_ed25519_github_box.pub").read_text().split()[1]
    assert PASSWORD not in result.stdout + result.stderr and KEY_PASSPHRASE not in result.stdout + result.stderr
    assert run_cli(["load", "--email", "me@x.org"], cli_env, PASSWORD).returncode == 0
    assert len(agent_keys(agent)) == 1


def test_make_universal_refuses_a_wrong_key_passphrase_and_writes_no_universal_key(cli_env, isolated, tmp_path):
    assert run_cli(["--email", "me@x.org", "--no-agent"], cli_env, KEY_PASSPHRASE).returncode == 0
    result = run_cli(["make-universal", "--email", "me@x.org", "--name", "id_ed25519"],
                     cli_env, PASSWORD, "not the passphrase")
    assert result.returncode == 1 and "wrong passphrase" in result.stderr
    assert universal_files(tmp_path) == []


def test_make_universal_refuses_a_missing_file_before_asking_anything(cli_env):
    result = run_cli(["make-universal", "--email", "me@x.org", "--name", "id_ed25519_nothing"], cli_env)
    assert result.returncode == 1 and "no key file" in result.stderr


def test_make_universal_refuses_a_key_already_in_the_universal_key(cli_env, isolated):
    assert run_cli(["--universal", "--email", "me@x.org", "--no-agent"], cli_env,
                   PASSWORD, KEY_PASSPHRASE).returncode == 0
    result = run_cli(["make-universal", "--email", "me@x.org", "--name", "id_ed25519"],
                     cli_env, PASSWORD, KEY_PASSPHRASE)
    assert result.returncode == 1 and "already holds" in result.stderr


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="ssh-keygen not available")
def test_make_universal_takes_a_key_made_by_ssh_keygen_without_passphrase(cli_env, isolated, kg):
    ssh = isolated / ".ssh"
    ssh.mkdir(mode=0o700)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ssh / "id_ed25519")], check=True)
    result = run_cli(["make-universal", "--email", "me@x.org", "--name", "id_ed25519"], cli_env, PASSWORD)
    assert result.returncode == 0, result.stderr
    assert [k.repo for k in kg.universal_keys()] == ["id_ed25519"]


def test_read_key_refuses_what_is_not_a_key(isolated):
    junk = isolated / "junk"
    junk.write_text("hello")
    with pytest.raises(KeyGenError):
        KeyGen.key_file_is_encrypted(junk)


# --- the key passphrase never equals the master password; nothing is left half-written --------------------

def test_universal_key_passphrase_equal_to_master_is_refused_before_anything_is_written(cli_env, isolated, tmp_path):
    result = run_cli(["--universal", "--email", "me@x.org", "--no-agent"], cli_env, PASSWORD, PASSWORD)
    assert result.returncode == 1 and "differ from the master password" in result.stderr
    assert universal_files(tmp_path) == [] and not (isolated / ".ssh").exists()


def test_export_passphrase_equal_to_master_is_refused(cli_env, isolated):
    assert run_cli(["--email", "me@x.org", "--no-export", "--no-agent"], cli_env, PASSWORD).returncode == 0
    result = run_cli(["export", "--email", "me@x.org", "--name", "id_ed25519"], cli_env, PASSWORD, PASSWORD)
    assert result.returncode == 1 and "differ from the master password" in result.stderr
    assert not (isolated / ".ssh" / "id_ed25519").exists()


def test_make_universal_refuses_a_key_file_locked_by_the_master_password(cli_env, isolated, tmp_path):
    KeyGen.write_key(KeyGen.ssh_key(), PASSWORD, isolated / ".ssh")
    result = run_cli(["make-universal", "--email", "me@x.org", "--name", "id_ed25519"], cli_env, PASSWORD, PASSWORD)
    assert result.returncode == 1 and "ssh-keygen -p" in result.stderr
    assert universal_files(tmp_path) == []


def test_a_leftover_pub_file_stops_create_before_the_universal_key_changes(cli_env, isolated, tmp_path):
    ssh = isolated / ".ssh"
    ssh.mkdir(mode=0o700)
    (ssh / "id_ed25519_github.pub").write_text("ssh-ed25519 AAAA old\n")
    result = run_cli(["--universal", "--email", "me@x.org", "--git-provider", "github", "--no-agent"],
                     cli_env, PASSWORD, KEY_PASSPHRASE)
    assert result.returncode == 1 and "already exists" in result.stderr
    assert universal_files(tmp_path) == []


def test_list_with_a_wrong_master_password_says_there_is_no_universal_key(cli_env):
    assert run_cli(["--email", "me@x.org", "--no-export", "--no-agent"], cli_env, PASSWORD).returncode == 0
    result = run_cli(["list", "--email", "me@x.org"], cli_env, "another long master password 7")
    assert result.returncode == 1 and "no UniversalKey for this e-mail and master password" in result.stderr


# --- versions agree ---------------------------------------------------------------------------------------------

def test_version_is_single_sourced():
    py = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    pixi = tomllib.loads((ROOT / "pixi.toml").read_text())["workspace"]["version"]
    assert sshKeyGen.__version__ == py == pixi
    assert re.fullmatch(r"\d+\.\d+\.\d+", sshKeyGen.__version__)


# --- deploy keys (0.4.2): a server's key opens one repository, read-only ---------------

def test_deploy_key_has_its_own_host_alias():
    block = KeyGen.ssh_config("github", "/k", repo="OWNER/adminSys")
    assert block.startswith("Host github-adminsys\n    HostName github.com\n    User git\n")
    assert KeyGen.config_host("github", repo="OWNER/adminSys") == "github-adminsys"


@pytest.mark.parametrize("repo", ["adminSys", "a/b/c", "/x", "-o/x", "OWNER/.x", "a b/c"])
def test_deploy_key_refuses_a_malformed_repository(repo):
    with pytest.raises(KeyGenError):
        KeyGen.ssh_config("github", "/k", repo=repo)


def test_deploy_key_needs_a_git_provider():
    with pytest.raises(KeyGenError):
        KeyGen.ssh_config("", "/k", server="htb1", repo="OWNER/adminSys")


def test_deploy_key_message_points_to_the_repository_not_the_account():
    message = KeyGen.registration_message("github", "ssh-ed25519 AAA me", "k.pub", repo="OWNER/adminSys")
    assert "https://github.com/OWNER/adminSys/settings/keys" in message
    assert "github.com/settings/keys" not in message
    assert "ssh -T git@github-adminsys" in message
    assert "git clone git@github-adminsys:OWNER/adminSys.git" in message


def test_create_a_deploy_key_names_it_after_the_repository(cli_env, isolated):
    result = run_cli(["--email", "me@x.org", "--git-provider", "github", "--deploy-key", "OWNER/adminSys",
                      "--host", "htb1", "--no-agent"], cli_env, KEY_PASSPHRASE)
    assert result.returncode == 0, result.stderr
    ssh = isolated / ".ssh"
    key = ssh / "id_ed25519_github_htb1_adminsys"
    assert key_opens_with(key, KEY_PASSPHRASE)
    assert (ssh / "config").read_text() == marked(KeyGen.ssh_config("github", key, repo="OWNER/adminSys"))
    assert "deploy key of OWNER/adminSys" in result.stderr


@pytest.mark.parametrize("argv, message", [
    (["--server", "htb1", "--deploy-key", "OWNER/adminSys"], "--deploy-key goes with --git-provider"),
    (["--git-provider", "github", "--deploy-key", "adminSys"], "OWNER/NAME"),
])
def test_create_refuses_a_bad_deploy_key_before_any_key_is_written(cli_env, isolated, argv, message):
    result = run_cli(["--email", "me@x.org", "--host", "htb1", "--no-agent", *argv], cli_env, KEY_PASSPHRASE)
    assert result.returncode != 0 and message in result.stderr
    assert not (isolated / ".ssh").exists() or not any((isolated / ".ssh").glob("id_*"))
