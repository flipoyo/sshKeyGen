"""temp.py (L1), the gpg kind: layout, refusals, list, revoke, expire and the dry run, with a fake gpg and a fixed clock."""

import tomllib
from datetime import timedelta
from pathlib import Path

import pytest

from sshKeyGen import temp
from sshKeyGen.temp import TempError

from .test_temp import NOW, FakeAgent, FakeRunner, clock, mode, tree

FPR = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"
ARMOR = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nZmFrZQ==\n-----END PGP PUBLIC KEY BLOCK-----\n"


@pytest.fixture(autouse=True)
def no_owner_env(monkeypatch):
    monkeypatch.delenv("GENKEY_TEMP_OWNER", raising=False)
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)


@pytest.fixture(autouse=True)
def tmpfs(monkeypatch, tmp_path):
    monkeypatch.setattr(temp, "_tmpfs_base", lambda: tmp_path)


@pytest.fixture
def base(tmp_path):
    folder = tmp_path / "keys"
    folder.mkdir(mode=0o700)
    return folder


class FakeGpg:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def __call__(self, name, owner, repo, lifetime, *, runner=None):
        self.calls.append((name, owner, repo, lifetime))
        if self.fail:
            raise TempError("gpg failed: boom")
        return b"SECRET-BYTES", ARMOR, FPR


def make(base, name="ci", repos=("org1/repo1",), gpg=None, **kw):
    return temp.create(base, name, repos, kw.pop("lifetime", temp.LIFETIME_DEFAULT), now=clock(), kind="gpg",
                       gpg=gpg or FakeGpg(), **kw)


def test_kinds_and_check_kind():
    assert temp.KINDS == ("ssh", "gpg")
    assert temp.check_kind("gpg") == "gpg"
    with pytest.raises(TempError, match="the kind is ssh or gpg"):
        temp.check_kind("pgp")


def test_kind_defaults_to_ssh(base):
    key = temp.create(base, "ci", ["org1/repo1"], now=clock(), runner=FakeRunner())[0]
    assert key.kind == "ssh"


def test_create_layout_and_modes(base):
    (key,) = make(base)
    assert key.kind == "gpg" and key.fingerprint == FPR and key.state == "live"
    assert key.public.startswith("-----BEGIN PGP")
    folder = base / "ci" / "org1" / "repo1"
    assert key.folder == folder
    for level in (base / "ci", base / "ci" / "org1", folder, folder / "gpg"):
        assert mode(level) == 0o700
    assert (folder / "gpg" / "secret.gpg").read_bytes() == b"SECRET-BYTES"
    assert mode(folder / "gpg" / "secret.gpg") == 0o600
    assert mode(folder / "gpg" / "public.gpg") == 0o644
    assert mode(folder / "gpg" / "meta.toml") == 0o600
    meta = tomllib.loads((folder / "gpg" / "meta.toml").read_text())
    assert meta["kind"] == "gpg" and meta["fingerprint"] == FPR and meta["name"] == "ci"
    assert meta["repo"] == "org1/repo1" and meta["serial"] == key.serial
    assert meta["expires"] == "2026-12-23T22:00:00Z"
    assert not (folder / "key").exists()


def test_gpg_called_before_any_write(base, tmp_path):
    seen = []

    def gpg(name, owner, repo, lifetime, *, runner=None):
        seen.append(tree(base))
        return b"S", ARMOR, FPR

    make(base, gpg=gpg)
    assert seen == [[]]


def test_bare_repo_without_owner_refused(base):
    with pytest.raises(TempError, match="has no owner"):
        make(base, repos=("repo1",))
    assert tree(base) == []


def test_live_gpg_key_refused(base):
    make(base)
    with pytest.raises(TempError, match="a gpg key for org1/repo1 already exists under ci: revoke it first"):
        make(base)


def test_failing_gpg_leaves_nothing(base):
    with pytest.raises(TempError, match="boom"):
        make(base, repos=("org1/repo1", "org1/repo2"), gpg=FakeGpg(fail=True))
    assert tree(base) == []


def test_failure_after_first_key_removes_all(base):
    class Second(FakeGpg):
        def __call__(self, name, owner, repo, lifetime, *, runner=None):
            if repo == "repo2":
                raise TempError("gpg failed: second")
            return super().__call__(name, owner, repo, lifetime)

    with pytest.raises(TempError, match="second"):
        make(base, repos=("org1/repo1", "org1/repo2"), gpg=Second())
    assert tree(base) == []


def test_no_tmpfs_refused(base, monkeypatch):
    monkeypatch.setattr(temp, "_tmpfs_base", lambda: None)
    with pytest.raises(TempError, match=r"no tmpfs folder is available for a GPG key: nothing done"):
        make(base)
    assert tree(base) == []


def test_socket_limit_is_for_ssh_only(base, tmp_path):
    deep = tmp_path / ("d" * 90)
    deep.mkdir(mode=0o700)
    (key,) = make(deep)
    assert key.kind == "gpg"
    with pytest.raises(TempError, match="socket path"):
        temp.create(deep, "ci", ["org1/repo1"], now=clock(), runner=FakeRunner())


def test_ssh_and_gpg_coexist_and_list_sorted(base):
    temp.create(base, "ci", ["org1/repo1"], now=clock(), runner=FakeRunner())
    make(base)
    keys = temp.list_keys(base, now=clock())
    assert [(k.owner, k.repo, k.kind) for k in keys] == [("org1", "repo1", "gpg"), ("org1", "repo1", "ssh")]
    assert keys[1].fingerprint.startswith("SHA256:") and keys[0].fingerprint == FPR


def test_list_ends_state(base):
    make(base)
    later = NOW + timedelta(days=1)
    (key,) = temp.list_keys(base, now=lambda: later)
    assert key.state == "expired" and key.kind == "gpg"


def test_revoke_default_takes_both_kinds(base):
    temp.create(base, "ci", ["org1/repo1"], now=clock(), runner=FakeRunner())
    make(base)
    agent = FakeAgent()
    done = temp.revoke(base, "ci", now=clock(), agent=agent)
    assert sorted(k.kind for k in done) == ["gpg", "ssh"]
    gpg = next(k for k in done if k.kind == "gpg")
    assert gpg.state == "revoked" and gpg.fingerprint == FPR and gpg.public == ""
    folder = base / "ci" / "org1" / "repo1"
    assert not (folder / "gpg" / "secret.gpg").exists() and not (folder / "gpg" / "public.gpg").exists()
    meta = tomllib.loads((folder / "gpg" / "meta.toml").read_text())
    assert "revoked" in meta and meta["fingerprint"] == FPR
    assert [e for e in agent.events if e[0] == "take_out"] == [("take_out", "ci", "org1", "repo1")]


def test_revoke_kind_gpg_only(base):
    temp.create(base, "ci", ["org1/repo1"], now=clock(), runner=FakeRunner())
    make(base)
    agent = FakeAgent()
    done = temp.revoke(base, "ci", kind="gpg", now=clock(), agent=agent)
    assert [k.kind for k in done] == ["gpg"]
    assert agent.events == []
    assert (base / "ci" / "org1" / "repo1" / "key").exists()


def test_revoke_without_gpg_key_refused(base):
    temp.create(base, "ci", ["org1/repo1"], now=clock(), runner=FakeRunner())
    with pytest.raises(TempError, match="the name ci has no live gpg key for org1/repo1"):
        temp.revoke(base, "ci", ["org1/repo1"], kind="gpg", now=clock(), agent=FakeAgent())


def test_revoke_twice_refused(base):
    make(base)
    temp.revoke(base, "ci", now=clock(), agent=FakeAgent())
    with pytest.raises(TempError, match="no live gpg key"):
        temp.revoke(base, "ci", ["org1/repo1"], kind="gpg", now=clock(), agent=FakeAgent())


def test_revoke_bad_kind(base):
    make(base)
    with pytest.raises(TempError, match="the kind is ssh or gpg"):
        temp.revoke(base, "ci", kind="x", now=clock())


def test_expire_covers_gpg_and_never_imports_agent(base):
    make(base)
    later = NOW + timedelta(hours=13)
    done = temp.expire(base, now=lambda: later)
    assert [(k.kind, k.state) for k in done] == [("gpg", "expired")]
    assert "expired" in tomllib.loads((base / "ci" / "org1" / "repo1" / "gpg" / "meta.toml").read_text())
    assert temp.expire(base, now=lambda: later) == []


def test_expire_leaves_live_gpg(base):
    make(base)
    assert temp.expire(base, now=clock()) == []
    assert (base / "ci" / "org1" / "repo1" / "gpg" / "secret.gpg").exists()


def test_recreate_after_revoke_replaces_tombstone(base):
    make(base)
    temp.revoke(base, "ci", now=clock(), agent=FakeAgent())
    make(base)
    meta = tomllib.loads((base / "ci" / "org1" / "repo1" / "gpg" / "meta.toml").read_text())
    assert "revoked" not in meta


def test_text_helpers(base):
    (key,) = make(base)
    lines = temp.gpg_create_lines(key)
    folder = base / "ci" / "org1" / "repo1"
    assert lines[0] == f"org1/repo1 on github: {folder}  (gpg key)"
    assert lines[1] == f"fingerprint {FPR}"
    assert lines[2] == "public key (give it to whoever adds it to the repository):"
    assert lines[4] == (f"it ends 2026-12-23T22:00:00Z; to add it, on the repository: "
                        f"genkey crypt-add-user REPO --public-key {folder}/gpg/public.gpg")
    (done,) = temp.revoke(base, "ci", now=clock(), agent=FakeAgent())
    assert temp.gpg_taken_line(done) == "revoked org1/repo1 of ci (gpg key)"
    warning = temp.gpg_warning(done)
    assert f"genkey crypt-remove-user REPO --gpg {FPR}" in warning
    assert warning.startswith(f"warning: {FPR} is still a user of org1/repo1 until")
    expired = done.__class__(**{**done.__dict__, "state": "expired"})
    assert temp.gpg_taken_line(expired) == "expired org1/repo1 of ci (gpg key) (ended 2026-12-23T22:00:00Z)"


def test_dry_run_bash_and_no_write(base):
    lines = temp.plan_create(base, "ci", ["org1/repo1"], timedelta(minutes=30), kind="gpg", now=clock())
    assert tree(base) == []
    folder = f"{base}/ci/org1/repo1"
    assert lines[0] == f"mkdir -p -m 700 {base} {base}/ci {base}/ci/org1 {folder} {folder}/gpg"
    assert lines[1].startswith("GNUPGHOME=$(mktemp -d -p /dev/shm genkey-gpg-XXXXXX); echo 'trust-model always'")
    assert lines[2] == ("GNUPGHOME=\"$GNUPGHOME\" gpg --batch --pinentry-mode loopback --passphrase '' "
                        "--quick-generate-key temp-ci-org1-repo1 default default seconds=1800")
    assert lines[3] == ("umask 077; GNUPGHOME=\"$GNUPGHOME\" gpg --batch --pinentry-mode loopback --passphrase '' "
                        f"--export-secret-keys temp-ci-org1-repo1 > {folder}/gpg/secret.gpg")
    assert lines[4] == (f"GNUPGHOME=\"$GNUPGHOME\" gpg --batch --armor --export temp-ci-org1-repo1 > "
                        f"{folder}/gpg/public.gpg; chmod 644 {folder}/gpg/public.gpg")
    assert lines[5] == f"cat > {folder}/gpg/meta.toml <<'EOF'"
    assert "kind = \"gpg\"" in lines and "EOF" in lines
    assert lines[-2] == f"chmod 600 {folder}/gpg/meta.toml"
    assert lines[-1] == 'GNUPGHOME="$GNUPGHOME" gpgconf --kill gpg-agent; rm -rf "$GNUPGHOME"'


def test_dry_run_create_and_revoke_write_nothing(base):
    keys = temp.create(base, "ci", ["org1/repo1"], now=clock(), kind="gpg", dry_run=True, gpg=FakeGpg())
    assert keys[0].kind == "gpg" and tree(base) == []
    make(base)
    before = tree(base)
    lines = temp.plan_revoke(base, "ci", kind="gpg", now=clock())
    assert lines == [f"rm -f {base}/ci/org1/repo1/gpg/secret.gpg {base}/ci/org1/repo1/gpg/public.gpg"]
    temp.revoke(base, "ci", kind="gpg", now=clock(), dry_run=True)
    assert tree(base) == before


def test_dry_run_refuses_like_create(base, monkeypatch):
    monkeypatch.setattr(temp, "_tmpfs_base", lambda: None)
    with pytest.raises(TempError, match="no tmpfs"):
        temp.plan_create(base, "ci", ["org1/repo1"], kind="gpg", now=clock())


def test_vocabulary_of_temp_py():
    text = Path(temp.__file__).read_text().lower()
    for word in ("profile", "twin", "login", "git-identity"):
        assert word not in text
