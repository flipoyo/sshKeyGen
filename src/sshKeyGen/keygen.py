"""sshKeyGen: one class that makes a user's ssh keys on any machine, and that atCGS can use.

One login and one password give the same identity everywhere. The derivation is
atCGS's, byte for byte (ticket rule C1): same salt, same Argon2id costs, same
NFC normalisation. Everything else is HKDF of that seed under a named purpose
(C3), so no derived value can stand in for another.

Where the secrets live (ticket, "Security reminder"):

* The UniversalKey is the source of truth for private keys (S1). It keeps atCGS's file
  layout, so atCGS opens what sshKeyGen writes and the reverse.
* ``~/.ssh/<key>`` is an export, encrypted. Nothing leaves this module in an
  argument list, a log line or an exception text (S6).
* Python cannot promise that a secret is wiped from memory. The seed is kept in
  one object and never printed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import unicodedata
import warnings
from base64 import b64decode, b64encode
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_ssh_private_key,
)

__version__ = "2.7.0"  # SemVer 2.0.0; must equal pyproject.toml and pixi.toml

# --- the atCGS contract (C1, C2): changing any of these is a major version of both ---
KDF_PROFILES: Mapping[str, tuple[int, int, int]] = {
    "real": (256 * 1024, 3, 1),  # memory KiB, iterations, lanes
    "test": (8 * 1024, 1, 1),
}
PROFILE_ENV = "ATCGS_KDF_PROFILE"
ALLOW_TEST_ENV = "SSHKEYGEN_ALLOW_TEST_PROFILE"
SALT_PREFIX = "atCGS/id/v1/"
# The UniversalKey (ukey) file: ~/.cgs/.ukey/<uid>.ukey, or $ATCGS_UKEYS/<uid>.ukey.
UNIVERSAL_KEY_DIR_ENV = "ATCGS_UKEYS"
UNIVERSAL_KEY_DIR = Path(".cgs") / ".ukey"  # under $HOME
UNIVERSAL_KEY_SUFFIX = ".ukey"
# Bytes inside the file, frozen: atCGS's layout. Changing them makes every existing ukey
# unreadable, so a new value is a new version (v2), with the old one still read.
UNIVERSAL_KEY_INFO = b"atCGS/glyph/v1"

# --- sshKeyGen's own purposes (C3). The "gk/" prefix is frozen: it is part of every derived
# passphrase, so renaming it would make every exported key file unreadable. ---
PASSPHRASE_INFO = b"gk/passphrase/v1"
CRYPT_INFO = b"gk/crypt/v1"  # the crypt store's own seal key: it never opens as a UniversalKey
CRYPT_SUFFIX = ".crypt.ukey"
INDEX_INFO = b"gk/index/v1"  # the index of Host records: sealed as a blob, it never opens as a keys file or a crypt store
INDEX_SUFFIX = ".id.ukey"
GPG_INFO = b"gk/gpg/v1"  # the GPG secret keys of repositories: sealed as a blob, it never opens as another sealed file
GPG_SUFFIX = ".gpg.ukey"
# The archive of every sealed file (A1, D1): sealed with ``KeyGen.blob_seal``, a variable-size blob that never
# opens as a UniversalKey (magic CGSG) or the crypt store, and they never open as it. Frozen forever (section 5).
BACKUP_INFO = b"gk/backup/v1"
BLOB_MAGIC = b"GKB1"
BLOB_MAX = 256 * 1024 * 1024  # most bytes of one sealed blob; more is refused
_BLOB_LENGTH = struct.Struct(">Q")

# --- UniversalKey layout, atCGS's (atcgs/glyph.py): the file's length names its level ---
UNIVERSAL_KEY_BYTES = 8192  # level 0
UNIVERSAL_KEY_GROWTH = 4  # each level holds 4 times as many bytes as the one before
UNIVERSAL_KEY_MAX_LEVEL = 4  # 2 MiB, about 4 500 keys
MAGIC, UNIVERSAL_KEY_VERSION = b"CGSG", 1
NONCE, TAG = 12, 16
HEADER = len(MAGIC) + 1 + NONCE
PLAINTEXT = UNIVERSAL_KEY_BYTES - HEADER - TAG  # level 0
_LENGTH = struct.Struct(">I")
_BLOB_HEADER = len(BLOB_MAGIC) + NONCE + _BLOB_LENGTH.size  # 24 bytes: magic, nonce, length (a blob's associated data)

MIN_PASSWORD = 16  # S3: the UniversalKey master password
MIN_KEY_PASSPHRASE = 8  # S9: a passphrase a person types for a key file

PLATFORMS: Mapping[str, tuple[str, str]] = {
    "github": ("github.com", "https://github.com/settings/keys"),
    "gitlab": ("gitlab.com", "https://gitlab.com/-/user_settings/ssh_keys"),
    "codeberg": ("codeberg.org", "https://codeberg.org/user/settings/keys"),
}

# Where a repository's deploy keys are added: a key that opens ONE repository, read-only.
DEPLOY_URLS: Mapping[str, str] = {
    "github": "https://github.com/{repo}/settings/keys",
    "gitlab": "https://gitlab.com/{repo}/-/settings/repository",
    "codeberg": "https://codeberg.org/{repo}/settings/keys",
}

# Entries of 16 characters or more from public breach lists. Length is the real
# defence at this size; a full list is a follow-up (ticket, S3).
_COMMON = frozenset({
    "1234567890123456", "12345678901234567890", "passwordpassword", "password12345678", "password1234567890",
    "qwertyuiopasdfgh", "qwertyuiopasdfghjkl", "iloveyouiloveyou", "0123456789abcdef", "abcdefghijklmnop",
    "abcdefghijklmnopqrstuvwxyz", "1111111111111111", "0000000000000000", "letmeinletmein1234",
    "administrator1234", "changemechangeme1", "correcthorsebatterystaple",
})
_NAME_PART = re.compile(r"^[A-Za-z0-9._-]*$")
_HOST_LINE = re.compile(r"^\s*host\s*(?:=\s*|\s)(.+)$", re.IGNORECASE)


class KeyGenError(ValueError):
    """Something sshKeyGen refuses to do. The message never contains a secret."""


class PolicyError(KeyGenError):
    """A password or passphrase is too weak."""


class UniversalKeyError(KeyGenError):
    """The UniversalKey does not open, or the keys do not fit in it."""


def _normalise(text: str, what: str) -> bytes:
    if not text:
        raise KeyGenError(f"empty {what}")
    return unicodedata.normalize("NFC", text).encode("utf-8")


def derive(login: str, password: str, profile: str = "real") -> bytes:
    """IDSEED = Argon2id(password, salt = "atCGS/id/v1/" + profile + "/" + login), 32 bytes (C1)."""
    if profile not in KDF_PROFILES:
        raise KeyGenError(f"unknown KDF profile: {profile!r}")
    memory, iterations, lanes = KDF_PROFILES[profile]
    salt = SALT_PREFIX.encode() + profile.encode() + b"/" + _normalise(login, "login")
    return Argon2id(
        salt=salt, length=32, iterations=iterations, lanes=lanes, memory_cost=memory
    ).derive(_normalise(password, "password"))


def uid_of(public: bytes) -> str:
    """UID = sha256(IDPUB): the only name atCGS gives a user."""
    return hashlib.sha256(public).hexdigest()


def check_password(password: str, login: str = "") -> None:
    """S3: the UniversalKey master password. Raises PolicyError; never echoes the password."""
    text = unicodedata.normalize("NFC", password)
    if len(text) < MIN_PASSWORD:
        raise PolicyError(f"the password must have at least {MIN_PASSWORD} characters")
    lowered = text.lower()
    if lowered in _COMMON:
        raise PolicyError("this password is on a list of common passwords")
    if len(set(text)) < 5:
        raise PolicyError("the password repeats too few distinct characters")
    local = login.split("@")[0].lower()
    if len(local) >= 4 and local in lowered:
        raise PolicyError("the password must not contain your login")


def check_key_passphrase(passphrase: str, master_password: str | None = None) -> None:
    """S9: a passphrase a person types for a key file. Where ssh-keygen accepts '' and 5 characters.

    With ``master_password``, the two must differ: a key file's passphrase falls to OpenSSH's
    bcrypt, far cheaper to attack than the UniversalKey's Argon2id, so a stolen key file must not
    let anyone test guesses at the master password.
    """
    if not passphrase or not passphrase.strip():
        raise PolicyError("an empty key passphrase is refused")
    if len(passphrase) < MIN_KEY_PASSPHRASE:
        raise PolicyError(f"a key passphrase must have at least {MIN_KEY_PASSPHRASE} characters")
    check_not_master_password(passphrase, master_password)


def check_not_master_password(passphrase: str | None, master_password: str | None) -> None:
    """Refuse a key file passphrase equal to the master password (see check_key_passphrase)."""
    if passphrase and master_password and (
            unicodedata.normalize("NFC", passphrase) == unicodedata.normalize("NFC", master_password)):
        raise PolicyError("the key passphrase must differ from the master password")


def _part(value: str, what: str) -> str:
    if not _NAME_PART.match(value):
        raise KeyGenError(f"{what} may only contain letters, digits, '.', '_' and '-'")
    return value


def check_server(server: str) -> str:
    """A server is any ssh host (``htb1``, ``build.lab.org``, ``localhost``) but a git provider.

    ``github``, ``github.com`` and ``github_x`` are refused: the first two need ``User git``,
    and the last would name a key that ``platform_of`` reads as a github key.
    """
    name = server.lower()
    for provider, (host, _) in PLATFORMS.items():
        if name in (provider, host) or name.startswith(provider + "_"):
            raise KeyGenError(f"{server!r} is a git provider: use --git-provider {provider}")
    if server.startswith((".", "-")):
        raise KeyGenError("a server name cannot start with '.' or '-'")
    return _part(server, "server")


def check_repo(repo: str) -> str:
    """A repository as OWNER/NAME (``OWNER/adminSys``), for a deploy key."""
    parts = repo.split("/")
    if len(parts) != 2 or not all(parts):
        raise KeyGenError(f"a deploy key names its repository as OWNER/NAME, e.g. OWNER/adminSys: {repo!r}")
    for part in parts:
        if part.startswith((".", "-")):
            raise KeyGenError("a repository owner or name cannot start with '.' or '-'")
        _part(part, "repository")
    return repo


def deploy_host(platform: str, repo: str) -> str:
    """The ssh alias of a deploy key: ``github-adminsys`` for github and OWNER/adminSys.

    Each deploy key opens one repository, so each needs its own ``Host`` name: two deploy
    keys behind one ``Host github.com`` would make ssh offer the wrong one.
    """
    return f"{platform.lower()}-{check_repo(repo).split('/')[1].lower()}"


def check_user(user: str) -> str:
    """A login on a server. It cannot start with '-', so a printed ssh command never reads it as an option."""
    if user.startswith("-"):
        raise KeyGenError("a user name cannot start with '-'")
    return _part(user, "user")


_LABEL = re.compile(r"[a-z0-9]{1,16}")


def check_label(label: str) -> str:
    """The opaque label of a ``--level``: 1 to 16 lower case letters and digits, case-folded.

    genkey checks the shape only; it knows no list of labels and gives none a meaning.
    """
    folded = label.lower()
    if not _LABEL.fullmatch(folded):
        raise KeyGenError("the level must be 1 to 16 lower case letters and digits")
    return folded


def level_host(server: str, level: str) -> str:
    """The ssh alias of a server key made for a label: ``<server>-<label>``."""
    return f"{server}-{check_label(level)}"


def _check_level_use(level: str, platform: str, server: str, repo: str = "") -> None:
    if level and (platform or repo or not server):
        raise KeyGenError("--level goes with --server only")


def key_name(platform: str = "", hostname: str = "", profile: str = "", server: str = "",
             level: str = "") -> str:
    """id_ed25519[_platform|_server][_hostname][_label][_profile], as genkey.sh named it.

    ``platform`` is a git provider (github, gitlab, codeberg); ``server`` any other ssh host.
    At most one of the two is given. ``level`` is an opaque label that goes with a server only.
    """
    if level:
        _check_level_use(level, platform, server)
        label = check_label(level)
        for word in (hostname, profile):
            if word.lower() == label:
                raise KeyGenError(f"the host or profile {word} is the same word as the level: choose another")
        target = check_server(server)
        parts = [target, _part(hostname, "hostname"), label, _part(profile, "profile")]
        return "_".join(["id_ed25519", *[p for p in parts if p]])
    platform = platform.lower()
    if platform and server:
        raise KeyGenError("give a git provider or a server, not both")
    if platform and platform not in PLATFORMS:
        raise KeyGenError(f"unsupported git provider {platform!r}; one of {', '.join(PLATFORMS)}. "
                      f"For any other ssh host, use --server {platform}")
    target = platform or (check_server(server) if server else "")
    parts = [target, _part(hostname, "hostname"), _part(profile, "profile")]
    return "_".join(["id_ed25519", *[p for p in parts if p]])


def _public_line(private_pem: str) -> str:
    key = load_ssh_private_key(private_pem.encode(), password=None)
    return key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()


def fingerprint(public_line: str) -> str:
    """The SHA256 fingerprint ssh prints, from an OpenSSH public key line."""
    digest = hashlib.sha256(b64decode(public_line.split()[1])).digest()
    return "SHA256:" + b64encode(digest).decode().rstrip("=")


@dataclass(frozen=True, slots=True, repr=False)
class SshKey:
    """One ssh key, in the shape of atCGS's SshKey (C4).

    ``repo`` carries the key name (``id_ed25519_github_laptop_pro``) and ``role``
    the profile, so a key keeps its file name through the UniversalKey. The private half
    is an unencrypted OpenSSH key held in memory only.
    """

    repo: str
    role: str
    private: str

    @classmethod
    def generate(cls, name: str, role: str = "") -> SshKey:
        pem = Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption())
        return cls(name, role, pem.decode())

    @property
    def public(self) -> str:
        return _public_line(self.private)

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.public)

    def __repr__(self) -> str:
        return f"SshKey(repo={self.repo!r}, role={self.role!r})"


def _fingerprint_or_none(key: SshKey) -> str | None:
    """The key's fingerprint, or None when its private half is not an OpenSSH key (it then matches nothing)."""
    try:
        return key.fingerprint
    except ValueError:
        return None


def check_address(address: str) -> str:
    """A server address that ssh can take: no space or control character, no quote, no leading dash."""
    if (not address or address.startswith("-") or '"' in address or "'" in address
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in address)):
        raise KeyGenError("a server address has no space and no quote, and does not start with a dash")
    return address


def check_port(port: int) -> int:
    """A TCP port, 1 to 65535."""
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise KeyGenError("a port is a whole number from 1 to 65535")
    return port


def inside_git_worktree(path: Path) -> bool:
    """S5: a UniversalKey must never be written where git could add it."""
    for parent in [path.resolve(), *path.resolve().parents]:
        if (parent / ".git").exists():
            return True
    return False


def _write_private(path: Path, data: bytes, *, replace: bool = False) -> None:
    """Write with mode 0600 from the first byte; atomically when replacing (S5)."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = path.with_name(path.name + ".tmp") if replace else path
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if replace:
            os.replace(target, path)
    except BaseException:
        if replace and target.exists():
            target.unlink()
        raise


def _export(key: SshKey, passphrase: str, ssh_dir: str | Path | None, comment: str) -> Path:
    """Write ``key`` to ``ssh_dir`` (700), encrypted (600), with a public half (644). Never overwrites."""
    directory = Path(ssh_dir).expanduser() if ssh_dir else Path.home() / ".ssh"
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    path = directory / _part(key.repo, "key name")
    pub_path = path.with_name(path.name + ".pub")
    if path.exists() or pub_path.exists():
        raise KeyGenError(f"an ssh key already exists: {path}")
    private = load_ssh_private_key(key.private.encode(), password=None).private_bytes(
        Encoding.PEM, PrivateFormat.OpenSSH, BestAvailableEncryption(passphrase.encode()))
    _write_private(path, private)
    pub_path.write_text(f"{key.public} {comment}".rstrip() + "\n", encoding="utf-8")
    os.chmod(pub_path, 0o644)
    return path


def _read_key_file(path: str | Path) -> bytes:
    path = Path(path).expanduser()
    if not path.is_file():
        raise KeyGenError(f"no key file: {path}")
    return path.read_bytes()


# --- the ssh config: read-only parsing and the one edit genkey use makes (AdditionalSpecs 2.1) ----------

_MATCH_LINE = re.compile(r"^\s*match\s", re.IGNORECASE)
_IDENTITY_LINE = re.compile(r"^(\s*)identityfile(\s*=\s*|\s+)(.*?)\s*$", re.IGNORECASE)
_IDENTITIES_ONLY_LINE = re.compile(r"^\s*identitiesonly(\s|=|$)", re.IGNORECASE)
_AGENT_ENV = "SSH_AUTH_SOCK"


@dataclass(frozen=True)
class GpgRecord:
    """The GPG key of one repository (I1): ids, the exported keys and the public keys of its users.

    ``secret`` is the exported secret key: it is hidden from ``repr`` and never printed. ``users`` maps a
    user's fingerprint to that user's public key.
    """

    keyid: str
    fingerprint: str
    created: str
    secret: bytes = field(repr=False)
    public: bytes = b""
    users: Mapping[str, bytes] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class StoreFile:
    """One sealed file of the store folder, read without any secret (``KeyGen.store_files``).

    ``kind`` is ``"ukey"`` (a UniversalKey), ``"crypt"`` (the crypt store), ``"id"`` (the index of Host
    records), ``"gpg"`` (the GPG secret keys of repositories) or ``"bak"`` (a backup);
    ``size`` is in bytes, ``mode`` the permission bits (e.g. ``0o600``), ``mtime`` seconds since the epoch.
    """

    path: Path
    kind: str
    size: int
    mode: int
    mtime: float


@dataclass(frozen=True, slots=True)
class UseReport:
    """What ``KeyGen.use_key`` did: the ``Host`` alias, the config, the lines before and after, the backup and the test.

    ``test`` is ``"authenticated"``, ``"unknown-key"``, ``"offline"``, ``"server"`` or ``"skipped"``;
    ``account`` is the forge account read from the forge's reply (empty otherwise). ``backup`` is None
    when nothing was backed up (a block appended, or nothing changed).
    """

    host: str
    config_path: Path
    before: str
    after: str
    changed: bool
    backup: Path | None
    test: str
    account: str


def _run_ssh(command: list[str]) -> tuple[int, str]:
    """Run ssh and return its status and its output (stdout and stderr together). Replaceable: ``KeyGen.ssh_runner``."""
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=40, check=False,
                                stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        return 127, "ssh was not found on PATH"
    except subprocess.TimeoutExpired:
        return 255, "Connection timed out"
    return result.returncode, (result.stdout or "") + (result.stderr or "")


def _read_config(path: Path) -> str:
    return path.read_bytes().decode("utf-8", errors="surrogateescape") if path.is_file() else ""


def _norm_path(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    return os.path.normpath(os.path.expanduser(value))


def _config_blocks(lines: list[str]) -> list[tuple[int, int, list[str]]]:
    """The ``Host`` blocks of an ssh config as (first line, end line exclusive, host tokens)."""
    blocks: list[tuple[int, int, list[str]]] = []
    start: int | None = None
    tokens: list[str] = []
    for index, line in enumerate(lines):
        match = _HOST_LINE.match(line)
        if match or _MATCH_LINE.match(line):
            if start is not None:
                blocks.append((start, index, tokens))
            start, tokens = index, (match.group(1).split() if match else [])
    if start is not None:
        blocks.append((start, len(lines), tokens))
    return blocks


def _block_for(lines: list[str], host: str) -> tuple[int, int] | None:
    for start, end, tokens in _config_blocks(lines):
        if host.lower() in (token.lower() for token in tokens):
            return start, end
    return None


def _identity_values(lines: list[str]) -> list[str]:
    return [m.group(3) for line in lines if (m := _IDENTITY_LINE.match(line.rstrip("\r\n")))]


def _inside_work_tree_or_link(path: Path) -> str:
    """Why genkey must not write ``path``, or ''."""
    if path.is_symlink():
        return f"{path} is a symbolic link"
    if inside_git_worktree(path.parent):
        return f"{path} sits inside a git work tree"
    return ""


def _lines(text: str) -> list[str]:
    """Lines with their endings kept (only ``\\n`` splits, so a lone ``\\r`` or form feed stays inside a line)."""
    return re.findall(r"[^\n]*\n|[^\n]+", text)


def _append_block(path: Path, block: str) -> None:
    """Append a ``Host`` block to the config, as ``add_ssh_config`` does (mode 600)."""
    existing = _read_config(path)
    separator = "" if not existing else "\n" if existing.endswith("\n") else "\n\n"
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8", errors="surrogateescape") as handle:
        handle.write(separator + block)
    os.chmod(path, 0o600)


class KeyGen:
    """A user's identity and everything made from it.

    >>> kg = KeyGen("me@x.org", password)          # derives once; nothing is stored
    >>> key = kg.ssh_key("github", "laptop", "pro")
    >>> kg.universal_add(key); kg.write(key); kg.load_into_agent(key)
    """

    def __init__(self, login: str, password: str, profile: str | None = None, *,
                 env: Mapping[str, str] | None = None) -> None:
        self._env = os.environ if env is None else env
        profile = profile or self._env.get(PROFILE_ENV, "real")
        if profile not in KDF_PROFILES:
            raise KeyGenError(f"{PROFILE_ENV} must be one of {sorted(KDF_PROFILES)}")
        if profile == "test":
            if self._env.get(ALLOW_TEST_ENV) != "1":
                raise KeyGenError(f"the 'test' profile is for CI only; set {ALLOW_TEST_ENV}=1 to use it")
            warnings.warn("genkey: the 'test' KDF profile is weak; never use it for real keys", RuntimeWarning, stacklevel=2)
        check_password(password, login)
        self.login, self.profile = login, profile
        self._seed = derive(login, password, profile)
        self._public = Ed25519PrivateKey.from_private_bytes(self._seed).public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)

    # --- identity -------------------------------------------------------------

    @property
    def uid(self) -> str:
        return uid_of(self._public)

    @property
    def seed(self) -> bytes:
        """The IDSEED, for the shared test vectors (C6) and for atCGS. Treat as the password."""
        return self._seed

    def _hkdf(self, info: bytes) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(self._seed)

    def passphrase(self) -> str:
        """The passphrase of an exported key file: HKDF(IDSEED, "gk/passphrase/v1"), hex. Not the password (D1)."""
        return self._hkdf(PASSPHRASE_INFO).hex()

    def universal_seal_key(self) -> bytes:
        return self._hkdf(UNIVERSAL_KEY_INFO)

    def crypt_seal_key(self) -> bytes:
        return self._hkdf(CRYPT_INFO)

    def __repr__(self) -> str:
        return f"KeyGen(uid={self.uid})"

    # --- keys -------------------------------------------------------------------

    @staticmethod
    def ssh_key(platform: str = "", hostname: str = "", profile: str = "", server: str = "",
                level: str = "") -> SshKey:
        return SshKey.generate(key_name(platform, hostname, profile, server, level), profile)

    @staticmethod
    def register_url(platform: str) -> str | None:
        return PLATFORMS[platform.lower()][1] if platform else None

    @staticmethod
    def test_command(platform: str) -> str | None:
        return f"ssh -T git@{PLATFORMS[platform.lower()][0]}" if platform else None

    @staticmethod
    def server_test_command(server: str, user: str = "") -> str:
        return f"ssh {user + '@' if user else ''}{server}"

    @staticmethod
    def ssh_config(platform: str, key_path: str | Path, server: str = "", user: str = "", repo: str = "",
                   *, address: str = "", port: int | None = None, level: str = "") -> str:
        """The ``Host`` block for a git provider or a ``server``; with neither, an example to adapt.

        The key path is quoted, so a space cannot break ssh. A server's block has a ``User``
        line only when ``user`` is given: ssh uses your local login otherwise. With ``address``
        (a server only), ``HostName`` is the address, and ``Port`` is written only when ``port`` is given.
        """
        _check_level_use(level, platform, server, repo)
        if level:
            check_label(level)
        if '"' in str(key_path):
            raise KeyGenError(f"a key path with a double quote cannot go in an ssh config: {key_path}")
        if platform and server:
            raise KeyGenError("give a git provider or a server, not both")
        if user and not server:
            raise KeyGenError("--user goes with --server")
        if repo and not platform:
            raise KeyGenError("--deploy-key goes with --git-provider")
        check_user(user)
        if (address or port is not None) and not server:
            raise KeyGenError("--address and --port go with --server")
        if address:
            check_address(address)
        if port is not None:
            check_port(port)
        if platform and repo:
            host, hostname, user_line, head = deploy_host(platform, repo), PLATFORMS[platform.lower()][0], "git", ""
        elif platform:
            host, hostname, user_line, head = PLATFORMS[platform.lower()][0], PLATFORMS[platform.lower()][0], "git", ""
        elif server:
            host, hostname, user_line, head = check_server(server), address or server, user, ""
            if level:
                host = level_host(host, level)
        else:
            host, hostname, user_line, head = "myserver", "example.org", "myuser", "# Generic SSH configuration example\n"
        port_block = f"    Port {port}\n" if port is not None and server else ""
        user_block = f"    User {user_line}\n" if user_line else ""
        return (f"{head}Host {host}\n    HostName {hostname}\n{port_block}{user_block}"
                f"    IdentityFile \"{key_path}\"\n    IdentitiesOnly yes\n")

    @staticmethod
    def config_host(platform: str, server: str = "", repo: str = "", level: str = "") -> str:
        """The ``Host`` name genkey writes: the deploy alias, the provider's host, the server, or ``<server>-<label>``."""
        _check_level_use(level, platform, server, repo)
        if level:
            return level_host(server, level)
        if platform and repo:
            return deploy_host(platform, repo)
        return PLATFORMS[platform.lower()][0] if platform else server

    @staticmethod
    def platform_of(name: str) -> str:
        """The platform a key name carries (``id_ed25519_github_laptop`` -> ``github``), or ''."""
        parts = name.split("_")
        return parts[2] if len(parts) > 2 and parts[2] in PLATFORMS else ""

    @staticmethod
    def ssh_config_has_host(text: str, host: str) -> bool:
        """Whether an ssh config already has a ``Host`` line naming ``host`` exactly (case-insensitive)."""
        for line in text.splitlines():
            match = _HOST_LINE.match(line)
            if match and host.lower() in (token.lower() for token in match.group(1).split()):
                return True
        return False

    @classmethod
    def add_ssh_config(cls, platform: str, key_path: str | Path,
                       config_path: str | Path | None = None, *, server: str = "", user: str = "",
                       repo: str = "", address: str = "", port: int | None = None,
                       level: str = "") -> tuple[Path, bool]:
        """Add the git provider's or the server's ``Host`` block to ``~/.ssh/config`` (mode 600).

        An existing ``Host`` entry for the same server is never changed: ssh obeys the first
        entry it finds, and rewriting a person's config could break what works. Returns the
        config path and whether the block was written. With an ``address``, a config inside a
        git work tree is never written: ``KeyGenError`` carries the block to paste by hand.
        """
        if not platform and not server:
            raise KeyGenError("an ssh config block needs a git provider or a server")
        block = cls.ssh_config(platform, key_path, server, user, repo,
                               address=address, port=port, level=level)  # checks every field before any write
        host = cls.config_host(platform, server, repo, level)
        path = Path(config_path).expanduser() if config_path else Path.home() / ".ssh" / "config"
        existing = path.read_text(encoding="utf-8") if path.exists() else ""
        if cls.ssh_config_has_host(existing, host):
            return path, False
        if address and inside_git_worktree(path.parent):
            raise KeyGenError(
                f"{path} sits inside a git work tree, so genkey writes nothing there. "
                f"Paste this block into your ssh config by hand:\n\n{block}")
        separator = "" if not existing else "\n" if existing.endswith("\n") else "\n\n"
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(separator + block)
        os.chmod(path, 0o600)
        return path, True

    @staticmethod
    def registration_message(platform: str, public_line: str, public_path: str | Path = "KEY.pub",
                             server: str = "", user: str = "", repo: str = "", level: str = "") -> str:
        """What to do with the public key: where to paste it, then how to test."""
        _check_level_use(level, platform, server, repo)
        if level:
            alias = level_host(server, level)
            return (f"Your public key:\n\n{public_line}\n\n"
                    f"Add it to ~/.ssh/authorized_keys on {server}, e.g. with  ssh-copy-id -o PubkeyAuthentication=no -i {public_path} {alias}\n"
                    f"This key is for label {check_label(level)} of {server}: give it to the account meant for that label.\n\n"
                    f"Then test:  ssh {alias}\n")
        if platform and repo:
            alias = deploy_host(platform, repo)
            url = DEPLOY_URLS[platform.lower()].format(repo=repo)
            return (f"Add this line as a READ-ONLY deploy key of {repo} at {url}\n"
                    f"(not in your account keys: this key must open {repo} only):\n\n{public_line}\n\n"
                    f"Then test:  ssh -T git@{alias}\n"
                    f"and clone:  git clone git@{alias}:{repo}.git\n"
                    f"(an existing clone: git remote set-url origin git@{alias}:{repo}.git)\n")
        if server:
            target = KeyGen.server_test_command(server, user)[4:]
            return (f"Your public key:\n\n{public_line}\n\n"
                    f"Add it to ~/.ssh/authorized_keys on {server}, e.g. with  ssh-copy-id -o PubkeyAuthentication=no -i {public_path} {target}\n\n"
                    f"Then test:  ssh {target}\n")
        if not platform:
            return (f"Your public key:\n\n{public_line}\n\n"
                    f"Add it to ~/.ssh/authorized_keys on the server, e.g. with  ssh-copy-id -o PubkeyAuthentication=no -i {public_path} USER@SERVER\n")
        return (f"Copy this line and paste it at {PLATFORMS[platform.lower()][1]} (\"New SSH key\"):\n\n"
                f"{public_line}\n\nThen test:  {KeyGen.test_command(platform)}\n")

    # --- the ~/.ssh export (S1: optional; S9: a typed passphrase is checked) ---------

    @staticmethod
    def write_key(key: SshKey, passphrase: str, ssh_dir: str | Path | None = None, *, comment: str = "") -> Path:
        """The simple use, with no identity and no UniversalKey: write ``key`` as ``ssh-keygen`` would.

        ``passphrase`` is the one the user typed (S9: 8+ characters, never empty). It is not
        compared with a master password: a caller that holds one must call
        ``check_not_master_password`` first, as the CLI does. The
        directory is 700, the private key 600 and encrypted, the public half 644. Never overwrites.
        """
        check_key_passphrase(passphrase)
        return _export(key, passphrase, ssh_dir, comment)

    def write(self, key: SshKey, ssh_dir: str | Path | None = None, *,
              passphrase: str | None = None, comment: str | None = None) -> Path:
        """Export ``key``; without ``passphrase``, the one derived from the identity (UniversalKey mode).

        The master password is not kept, so a typed ``passphrase`` is not compared with it here:
        call ``check_not_master_password`` before, as the CLI does.
        """
        if passphrase is None:
            return _export(key, self.passphrase(), ssh_dir, comment or self.login)
        return self.write_key(key, passphrase, ssh_dir, comment=comment or self.login)

    @staticmethod
    def key_file_is_encrypted(path: str | Path) -> bool:
        """Whether the OpenSSH private key at ``path`` has a passphrase. Refuses what is not one."""
        data = _read_key_file(path)
        try:
            load_ssh_private_key(data, password=None)
        except TypeError:
            return True
        except ValueError:
            raise KeyGenError(f"not an OpenSSH private key: {path}") from None
        return False

    @staticmethod
    def read_key(path: str | Path, passphrase: str | None = None, *, role: str = "") -> SshKey:
        """Read an existing key file, e.g. a level 1 key, so it can go into the UniversalKey.

        The key keeps its file name. The file itself is left as it is.
        """
        path = Path(path).expanduser()
        data = _read_key_file(path)
        try:
            key = load_ssh_private_key(data, password=passphrase.encode() if passphrase else None)
        except TypeError:
            raise KeyGenError(f"the key file has a passphrase: {path}") from None
        except ValueError:
            raise KeyGenError(f"wrong passphrase, or not an OpenSSH private key: {path}") from None
        pem = key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()).decode()
        return SshKey(_part(path.name, "key name"), role, pem)

    # --- the agent (S4: nothing on disk) ----------------------------------------------

    @staticmethod
    def add_to_agent(key: SshKey, *, lifetime: int | None = None, env: Mapping[str, str] | None = None) -> None:
        """Pipe the key to ssh-agent through stdin. ``lifetime`` is ssh-add -t, in seconds. Needs no identity."""
        env = os.environ if env is None else env
        sock = env.get("SSH_AUTH_SOCK")
        if not sock:
            raise KeyGenError("no ssh-agent: run  eval \"$(ssh-agent -s)\"  first")
        if not shutil.which("ssh-add"):
            raise KeyGenError("ssh-add was not found on PATH")
        command = ["ssh-add"] + (["-t", str(int(lifetime))] if lifetime else []) + ["-"]
        result = subprocess.run(command, input=key.private.encode(), capture_output=True,
                                env={**os.environ, "SSH_AUTH_SOCK": sock}, check=False)
        if result.returncode != 0:
            raise KeyGenError("ssh-add refused the key: " + result.stderr.decode(errors="replace").strip()[:200])

    def load_into_agent(self, key: SshKey, *, lifetime: int | None = None) -> None:
        self.add_to_agent(key, lifetime=lifetime, env=self._env)

    # --- the UniversalKey (S1, S5) ------------------------------------------------------------

    def universal_path(self) -> Path:
        base = self._env.get(UNIVERSAL_KEY_DIR_ENV)
        return (Path(base) if base else Path.home() / UNIVERSAL_KEY_DIR) / f"{self.uid}{UNIVERSAL_KEY_SUFFIX}"

    @staticmethod
    def universal_bytes(level: int = 0) -> int:
        """The size of a UniversalKey at ``level``: 8 192 bytes at level 0, four times more per level."""
        return UNIVERSAL_KEY_BYTES * UNIVERSAL_KEY_GROWTH**level

    @classmethod
    def universal_level(cls, sealed: bytes) -> int:
        """The level a UniversalKey's length names; UniversalKeyError for any other length."""
        return cls._level_of(sealed, "UniversalKey")

    @classmethod
    def _level_of(cls, sealed: bytes, what: str) -> int:
        for level in range(UNIVERSAL_KEY_MAX_LEVEL + 1):
            if len(sealed) == cls.universal_bytes(level):
                return level
        raise UniversalKeyError(f"not a {what}: wrong size, magic or version")

    def _seal(self, info: bytes, payload: bytes, min_level: int, what: str, items: str, count: int) -> bytes:
        """The one sealing helper: ``payload`` under ``HKDF(IDSEED, info)``, in atCGS's layout."""
        used = _LENGTH.size + len(payload)
        level = next((n for n in range(min_level, UNIVERSAL_KEY_MAX_LEVEL + 1)
                      if used <= self.universal_bytes(n) - HEADER - TAG), None)
        if level is None:
            largest = self.universal_bytes(UNIVERSAL_KEY_MAX_LEVEL) - HEADER - TAG
            raise UniversalKeyError(f"{count} {items} do not fit in one {what} ({largest} bytes)")
        plaintext = _LENGTH.pack(len(payload)) + payload
        plaintext += bytes(self.universal_bytes(level) - HEADER - TAG - len(plaintext))
        nonce = os.urandom(NONCE)
        header = MAGIC + bytes([UNIVERSAL_KEY_VERSION]) + nonce
        sealed = header + ChaCha20Poly1305(self._hkdf(info)).encrypt(nonce, plaintext, header)
        assert len(sealed) == self.universal_bytes(level)
        return sealed

    def _open(self, info: bytes, sealed: bytes, what: str) -> bytes:
        """The one opening helper: the payload bytes; a wrong password, a changed bit or another purpose is refused."""
        self._level_of(sealed, what)
        if sealed[:4] != MAGIC or sealed[4] != UNIVERSAL_KEY_VERSION:
            raise UniversalKeyError(f"not a {what}: wrong size, magic or version")
        header, nonce = sealed[:HEADER], sealed[5:HEADER]
        try:
            plaintext = ChaCha20Poly1305(self._hkdf(info)).decrypt(nonce, sealed[HEADER:], header)
        except InvalidTag:
            raise UniversalKeyError(
                f"the {what} does not open: wrong login/password, or the {what} was altered") from None
        (length,) = _LENGTH.unpack_from(plaintext)
        return plaintext[4:4 + length]

    def universal_seal(self, keys: Sequence[SshKey], min_level: int = 0) -> bytes:
        """Seal ssh keys into a UniversalKey that atCGS opens; a fresh nonce each time.

        The file takes the smallest level the keys fit in, and never less than ``min_level``:
        it grows, it never shrinks, as atCGS's does.
        """
        payload = json.dumps([{"repo": k.repo, "role": k.role, "private": k.private} for k in keys]).encode()
        return self._seal(UNIVERSAL_KEY_INFO, payload, min_level, "UniversalKey", "ssh keys", len(keys))

    def universal_open(self, sealed: bytes) -> list[SshKey]:
        """Open a UniversalKey of any level; a wrong password or a single changed bit is refused."""
        payload = self._open(UNIVERSAL_KEY_INFO, sealed, "UniversalKey")
        return [SshKey(e["repo"], e["role"], e["private"]) for e in json.loads(payload)]

    def blob_seal(self, info: bytes, payload: bytes) -> bytes:
        """Seal ``payload`` of any size under ``HKDF(IDSEED, info)`` (A1); a fresh nonce each time.

        Layout, no padding: ``GKB1`` (4 bytes), a random 12-byte nonce, the payload's length as an 8-byte
        big-endian integer, then the ChaCha20-Poly1305 ciphertext and its 16-byte tag; the first 24 bytes
        are the associated data. ``KeyGenError`` for an empty ``info`` or a payload above ``BLOB_MAX``.
        """
        if not info:
            raise KeyGenError("a sealed blob needs a purpose (info)")
        if len(payload) > BLOB_MAX:
            raise KeyGenError(f"a sealed blob holds at most {BLOB_MAX} bytes")
        nonce = os.urandom(NONCE)
        header = BLOB_MAGIC + nonce + _BLOB_LENGTH.pack(len(payload))
        return header + ChaCha20Poly1305(self._hkdf(info)).encrypt(nonce, bytes(payload), header)

    def blob_open(self, info: bytes, sealed: bytes) -> bytes:
        """Open a blob made by ``blob_seal`` under the same ``info``.

        ``UniversalKeyError("sealed blob does not open")`` for every failure (a wrong password, a changed
        bit, another ``info``, a short or odd blob): the same text for each cause (S8). The magic and the
        exact size are checked before anything is decrypted.
        """
        refusal = UniversalKeyError("sealed blob does not open")
        if not info or len(sealed) < _BLOB_HEADER + TAG or sealed[:len(BLOB_MAGIC)] != BLOB_MAGIC:
            raise refusal
        (length,) = _BLOB_LENGTH.unpack_from(sealed, len(BLOB_MAGIC) + NONCE)
        if length > BLOB_MAX or len(sealed) != _BLOB_HEADER + length + TAG:
            raise refusal
        header = sealed[:_BLOB_HEADER]
        try:
            return ChaCha20Poly1305(self._hkdf(info)).decrypt(header[len(BLOB_MAGIC):len(BLOB_MAGIC) + NONCE],
                                                              sealed[_BLOB_HEADER:], header)
        except InvalidTag:
            raise refusal from None

    def universal_keys(self, path: str | Path | None = None) -> list[SshKey]:
        target = Path(path) if path else self.universal_path()
        return self.universal_open(target.read_bytes()) if target.exists() else []

    def universal_add(self, key: SshKey, path: str | Path | None = None) -> Path:
        """Add ``key`` to this user's UniversalKey, keeping one backup of the previous file (S5, S1)."""
        target = Path(path) if path else self.universal_path()
        if inside_git_worktree(target.parent):
            raise KeyGenError(f"refusing to write a UniversalKey inside a git work tree: {target.parent}")
        current = target.read_bytes() if target.exists() else None
        existing = self.universal_open(current) if current else []
        if any(k.repo == key.repo for k in existing):
            raise KeyGenError(f"the UniversalKey already holds a key named {key.repo}")
        held = _fingerprint_or_none(key)
        for other in existing:  # H4: one key, one name
            if held is not None and _fingerprint_or_none(other) == held:
                raise KeyGenError(f"the UniversalKey already holds this key as {other.repo}: one key, one name")
        sealed = self.universal_seal([*existing, key], min_level=self.universal_level(current) if current else 0)
        self._write_store(target, sealed)
        return target

    @staticmethod
    def _write_store(target: Path, sealed: bytes) -> None:
        """S5: folder 0700, file 0600, atomic, one ``.bak`` of the previous file."""
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(target.parent, 0o700)  # S5 even for a folder made by hand, e.g. with a plain mkdir -p
        if target.exists():
            backup = target.with_name(target.name + ".bak")
            shutil.copyfile(target, backup)
            os.chmod(backup, 0o600)
        _write_private(target, sealed, replace=True)

    def index_path(self) -> Path:
        base = self._env.get(UNIVERSAL_KEY_DIR_ENV)
        return (Path(base) if base else Path.home() / UNIVERSAL_KEY_DIR) / f"{self.uid}{INDEX_SUFFIX}"

    # --- the crypt store: the git-crypt keys of the user's repositories (I1, S5, S10) ----------

    def crypt_path(self) -> Path:
        base = self._env.get(UNIVERSAL_KEY_DIR_ENV)
        return (Path(base) if base else Path.home() / UNIVERSAL_KEY_DIR) / f"{self.uid}{CRYPT_SUFFIX}"

    def _crypt_entries(self) -> tuple[list[dict[str, str]], int]:
        target = self.crypt_path()
        if not target.exists():
            return [], 0
        sealed = target.read_bytes()
        return list(json.loads(self._open(CRYPT_INFO, sealed, "crypt store"))), self._level_of(sealed, "crypt store")

    def crypt_names(self) -> list[str]:
        """The repository names the crypt store holds; empty when there is no store."""
        return [e["name"] for e in self._crypt_entries()[0]]

    def crypt_get(self, name: str) -> bytes:
        """The git-crypt key stored under ``name``; KeyGenError when the store does not hold it."""
        for entry in self._crypt_entries()[0]:
            if entry["name"] == name:
                return b64decode(entry["key"])
        raise KeyGenError(f"the crypt store holds no key named {name}; if this clone's origin differs from the one used to seal it, add --name OWNER/NAME")

    def crypt_add(self, name: str, key: bytes) -> Path:
        """Add a git-crypt key under ``name``, keeping one backup of the previous file (S5)."""
        if not name or not key:
            raise KeyGenError("the crypt store needs a name and a key")
        target = self.crypt_path()
        if inside_git_worktree(target.parent):
            raise KeyGenError(f"refusing to write the crypt store inside a git work tree: {target.parent}")
        existing, level = self._crypt_entries()
        if any(e["name"] == name for e in existing):
            raise KeyGenError(f"the crypt store already holds a key named {name}")
        payload = json.dumps([*existing, {"name": name, "key": b64encode(key).decode("ascii")}]).encode()
        sealed = self._seal(CRYPT_INFO, payload, level, "crypt store", "git-crypt keys", len(existing) + 1)
        self._write_store(target, sealed)
        return target

    def crypt_remove(self, name: str) -> bool:
        """Drop the symmetric key of ``name`` from the crypt store; True when it held one.

        The old file is kept as ``.bak`` (S5) and the file never shrinks. Nothing is written when there is no such key.
        """
        existing, level = self._crypt_entries()
        kept = [e for e in existing if e["name"] != name]
        if len(kept) == len(existing):
            return False
        target = self.crypt_path()
        if inside_git_worktree(target.parent):
            raise KeyGenError(f"refusing to write the crypt store inside a git work tree: {target.parent}")
        sealed = self._seal(CRYPT_INFO, json.dumps(kept).encode(), level, "crypt store", "git-crypt keys", len(kept))
        self._write_store(target, sealed)
        return True

    # --- the GPG file: the GPG secret key of each repository (I1, S5, S18) --------------------

    def gpg_path(self) -> Path:
        """``<store>/<uid>.gpg.ukey``."""
        base = self._env.get(UNIVERSAL_KEY_DIR_ENV)
        return (Path(base) if base else Path.home() / UNIVERSAL_KEY_DIR) / f"{self.uid}{GPG_SUFFIX}"

    def _gpg_doc(self) -> dict:
        """The opened document of the GPG file (``{"v": 1, "keys": {}}`` when there is none)."""
        target = self.gpg_path()
        if not target.exists():
            return {"v": 1, "keys": {}}
        try:
            payload = self.blob_open(GPG_INFO, target.read_bytes())
        except UniversalKeyError:
            raise KeyGenError("the GPG file does not open with this e-mail and master password: nothing changed") from None
        damaged = KeyGenError("the GPG file is damaged: nothing changed")
        try:
            doc = json.loads(payload)
        except ValueError:
            raise damaged from None
        if not isinstance(doc, dict) or "v" not in doc:
            raise damaged
        if type(doc["v"]) is not int or doc["v"] != 1:
            raise KeyGenError("the GPG file is of a newer format: nothing changed")
        if not isinstance(doc.get("keys", {}), dict) or not all(isinstance(v, dict) for v in doc.get("keys", {}).values()):
            raise damaged
        doc.setdefault("keys", {})
        return doc

    def gpg_names(self) -> list[str]:
        """The repository names the GPG file holds, sorted; empty when there is no file."""
        return sorted(self._gpg_doc()["keys"])

    def gpg_get(self, name: str) -> GpgRecord:
        """The GPG key of repository ``name``; KeyGenError when the store holds none."""
        entry = self._gpg_doc()["keys"].get(name)
        if entry is None:
            raise KeyGenError(f"no GPG key for {name} in this store")
        try:
            return GpgRecord(
                keyid=entry["keyid"], fingerprint=entry["fingerprint"], created=entry["created"],
                secret=b64decode(entry["secret"]), public=b64decode(entry.get("public", "")),
                users={fp: b64decode(pub) for fp, pub in entry.get("users", {}).items()})
        except (KeyError, TypeError, ValueError, AttributeError):
            raise KeyGenError("the GPG file is damaged: nothing changed") from None

    def gpg_put(self, name: str, record: GpgRecord, *, replace: bool = False) -> Path:
        """Seal ``record`` under ``name`` in the GPG file (S5: atomic, 0600, the old file kept as ``.bak``).

        A held name is refused unless ``replace`` (which only adds a user's public key). Fields of the file
        that genkey does not know are written back.
        """
        if not name or not record.secret:
            raise KeyGenError("the GPG file needs a repository name and a secret key")
        target = self.gpg_path()
        if inside_git_worktree(target.parent):
            raise KeyGenError(f"refusing to write a sealed file inside a git work tree: {target.parent}")
        doc = self._gpg_doc()
        old = doc["keys"].get(name)
        if old is not None and not replace:
            raise KeyGenError(f"{name} already has a GPG key in this store")
        entry = dict(old) if old is not None else {}
        entry.update(keyid=record.keyid, fingerprint=record.fingerprint, created=record.created,
                     secret=b64encode(record.secret).decode("ascii"), public=b64encode(record.public).decode("ascii"),
                     users={fp: b64encode(pub).decode("ascii") for fp, pub in record.users.items()})
        doc["keys"][name] = entry
        doc["v"] = 1
        self._write_store(target, self.blob_seal(GPG_INFO, json.dumps(doc, sort_keys=True).encode()))
        return target

    def find(self, name: str | None = None, path: str | Path | None = None) -> list[SshKey]:
        keys = self.universal_keys(path)
        return [k for k in keys if name is None or k.repo == name]

    # --- where the sealed files are, and where the ssh config points (AdditionalSpecs 2.1) ---------

    @staticmethod
    def store_files(directory: Path | None = None) -> list[StoreFile]:
        """The sealed files of ``~/.cgs/.ukey`` (or ``$ATCGS_UKEYS``, or ``directory``), sorted by name. No secret.

        ``[]`` when the folder does not exist. Only ``*.ukey`` (kind ``ukey``), ``*.crypt.ukey`` (``crypt``),
        ``*.id.ukey`` (``id``), ``*.gpg.ukey`` (``gpg``) and ``*.bak`` (``bak``) are listed; nothing is read but the files' metadata.
        """
        if directory is None:
            base = os.environ.get(UNIVERSAL_KEY_DIR_ENV)
            directory = Path(base) if base else Path.home() / UNIVERSAL_KEY_DIR
        directory = Path(directory)
        if not directory.is_dir():
            return []
        found: list[StoreFile] = []
        for path in sorted(directory.iterdir(), key=lambda p: p.name):
            if path.name.endswith(CRYPT_SUFFIX):
                kind = "crypt"
            elif path.name.endswith(GPG_SUFFIX):
                kind = "gpg"
            elif path.name.endswith(INDEX_SUFFIX):
                kind = "id"
            elif path.name.endswith(UNIVERSAL_KEY_SUFFIX):
                kind = "ukey"
            elif path.name.endswith(".bak"):
                kind = "bak"
            else:
                continue
            if not path.is_file():
                continue
            info = path.stat()
            found.append(StoreFile(path, kind, info.st_size, info.st_mode & 0o777, info.st_mtime))
        return found

    @staticmethod
    def config_identities(config_path: str | Path) -> list[tuple[str, list[str]]]:
        """Each ``Host`` block of an ssh config as (its first alias without a wildcard, its IdentityFile paths).

        Paths are normalised (``~`` expanded, quotes removed). A block with only wildcard names is skipped.
        Read-only; a missing config gives ``[]``.
        """
        lines = _lines(_read_config(Path(config_path).expanduser()))
        found = []
        for start, end, tokens in _config_blocks(lines):
            alias = next((t for t in tokens if not any(c in t for c in "*?!")), "")
            if alias:
                found.append((alias, [_norm_path(v) for v in _identity_values(lines[start:end])]))
        return found

    @classmethod
    def host_identity_files(cls, config_path: str | Path, host: str) -> list[str]:
        """The normalised IdentityFile paths of the first ``Host`` block naming ``host``; ``[]`` if none."""
        lines = _lines(_read_config(Path(config_path).expanduser()))
        block = _block_for(lines, host)
        return [_norm_path(v) for v in _identity_values(lines[block[0]:block[1]])] if block else []

    @classmethod
    def alias_of(cls, name: str, ssh_dir: str | Path | None = None,
                 config_path: str | Path | None = None) -> str:
        """The ``Host`` alias key ``name`` belongs to, or '' when it cannot be told.

        In order: a block that already names the key; for a provider's key, the deploy alias
        (``github-<repo>``) when that block exists, else the provider's host (``github.com``); for any
        other key, the server named in it when a block of that name exists.
        """
        directory = Path(ssh_dir).expanduser() if ssh_dir else Path.home() / ".ssh"
        config = Path(config_path).expanduser() if config_path else directory / "config"
        mine = _norm_path(str(directory / name))
        known = cls.config_identities(config)
        for alias, paths in known:
            if mine in paths:
                return alias
        names = {alias.lower() for alias, _ in known}
        parts = name.split("_")
        platform = cls.platform_of(name)
        if platform:
            deploy = f"{platform}-{parts[-1].lower()}"
            return deploy if len(parts) >= 5 and deploy in names else PLATFORMS[platform][0]
        if len(parts) >= 3 and parts[2].lower() in names:
            return parts[2]
        return ""

    @staticmethod
    def agent_blobs(env: Mapping[str, str] | None = None) -> set[str]:
        """The base64 body of every public key the ssh-agent holds (``ssh-add -L``); empty without an agent."""
        env = os.environ if env is None else env
        if not env.get(_AGENT_ENV) or not shutil.which("ssh-add"):
            return set()
        result = subprocess.run(["ssh-add", "-L"], capture_output=True, text=True, check=False,
                                env={**os.environ, _AGENT_ENV: env[_AGENT_ENV]})
        if result.returncode != 0:
            return set()
        return {parts[1] for line in result.stdout.splitlines() if len(parts := line.split()) >= 2}

    # --- genkey use: point one Host block to one key -----------------------------------------------

    ssh_runner = staticmethod(_run_ssh)  # replaceable: tests put a fake ssh here; (command) -> (status, output)

    @staticmethod
    def set_identity_file(config_path: str | Path, host: str, key_path: str | Path) -> tuple[str, str]:
        """In the first ``Host`` block naming ``host``, replace every IdentityFile line by one, and add IdentitiesOnly.

        The one line takes the first one's place and indentation; ``    IdentitiesOnly yes`` follows it when
        the block has no IdentitiesOnly line. The write is atomic (0600), every other byte stays, line
        endings included. Returns ``(before, after)``, the replaced lines and the new ones joined by ``\\n``
        (``before`` is empty when the block had no IdentityFile). ``KeyGenError``, nothing written: no such
        block, a config that is a symbolic link or sits in a git work tree, a double quote in ``key_path``.
        No backup is made here: that is ``use_key``'s.
        """
        path = Path(config_path).expanduser()
        if '"' in str(key_path):
            raise KeyGenError(f"a key path with a double quote cannot go in an ssh config: {key_path}")
        reason = _inside_work_tree_or_link(path)
        if reason:
            raise KeyGenError(f"{reason}, so genkey writes nothing there")
        lines = _lines(_read_config(path))
        block = _block_for(lines, host)
        if block is None:
            raise KeyGenError(f"there is no Host {host} block in {path}")
        start, end = block
        eol = "\r\n" if lines[start].endswith("\r\n") else "\n"
        identity_at = [i for i in range(start, end) if _IDENTITY_LINE.match(lines[i].rstrip("\r\n"))]
        add_only = not any(_IDENTITIES_ONLY_LINE.match(lines[i]) for i in range(start + 1, end))
        if identity_at:
            first = identity_at[0]
            indent = _IDENTITY_LINE.match(lines[first].rstrip("\r\n")).group(1)  # type: ignore[union-attr]
            ending = lines[first][len(lines[first].rstrip("\r\n")):]
            before = "\n".join(lines[i].rstrip("\r\n") for i in identity_at)
            new = [f'{indent}IdentityFile "{key_path}"' + (eol if add_only else ending)]
            if add_only:
                new.append(f"{indent}IdentitiesOnly yes{ending}")
            replacement = {first: new, **{i: [] for i in identity_at[1:]}}
            out = [piece for i, line in enumerate(lines) for piece in replacement.get(i, [line])]
        else:
            before = ""
            last = max((i for i in range(start, end) if lines[i].strip()), default=start)
            body = next((lines[i] for i in range(start + 1, end) if lines[i].strip()), "    ")
            indent = body[:len(body) - len(body.lstrip())] or "    "
            new = [f'{indent}IdentityFile "{key_path}"{eol}']
            if add_only:
                new.append(f"{indent}IdentitiesOnly yes{eol}")
            head = lines[:last + 1]
            if not head[-1].endswith("\n"):
                head[-1] += eol
            out = head + new + lines[last + 1:]
        after = "\n".join(line.rstrip("\r\n") for line in new)
        _write_private(path, "".join(out).encode("utf-8", errors="surrogateescape"), replace=True)
        os.chmod(path, 0o600)
        return before, after

    @classmethod
    def use_key(cls, name: str, *, host: str = "", ssh_dir: str | Path | None = None,
                config_path: str | Path | None = None, test: bool = True) -> UseReport:
        """Make the ``Host`` alias use the key ``name`` of ``ssh_dir`` (the logic of ``genkey use``, after the export).

        Finds the alias (``host``, else ``alias_of``); with no block for it, appends genkey's block; with a
        block that already names this key, changes nothing; otherwise backs up the config to ``config.bak``
        (0600) and changes only the IdentityFile line (``set_identity_file``). Refuses, writing nothing, a
        config that is a symbolic link or sits in a git work tree. Then tests, unless ``test`` is False.
        """
        _part(name, "key name")
        directory = Path(ssh_dir).expanduser() if ssh_dir else Path.home() / ".ssh"
        config = Path(config_path).expanduser() if config_path else directory / "config"
        key_path = directory / name
        if not key_path.is_file():
            raise KeyGenError(f"{key_path} does not exist: export {name} first")
        alias = host or cls.alias_of(name, directory, config)
        if not alias:
            raise KeyGenError(f"cannot tell which Host {name} belongs to: give --host ALIAS")
        _part(alias, "host")
        platform = cls.platform_of(name)
        line = f'    IdentityFile "{key_path}"'
        lines = _lines(_read_config(config))
        block = _block_for(lines, alias)
        backup: Path | None = None
        if block is None:
            if platform and alias.lower() == PLATFORMS[platform][0]:
                text = cls.ssh_config(platform, key_path)
            elif platform:
                text = (f"Host {alias}\n    HostName {PLATFORMS[platform][0]}\n    User git\n"
                        f"{line}\n    IdentitiesOnly yes\n")
            else:
                text = cls.ssh_config("", key_path, alias)
            reason = _inside_work_tree_or_link(config)
            if reason:
                raise KeyGenError(f"{reason}, so genkey writes nothing there. "
                                  f"Paste this block into your ssh config by hand:\n\n{text}")
            _append_block(config, text)
            before, after, changed = "", line, True
        else:
            found = _identity_values(lines[block[0]:block[1]])
            if len(found) == 1 and _norm_path(found[0]) == _norm_path(str(key_path)):
                before = after = next(ln.rstrip("\r\n") for ln in lines[block[0]:block[1]]
                                      if _IDENTITY_LINE.match(ln.rstrip("\r\n")))
                changed = False
            else:
                reason = _inside_work_tree_or_link(config)
                if reason:
                    raise KeyGenError(f"{reason}, so genkey writes nothing there. "
                                      f"Set this in the Host {alias} block by hand:\n{line}\n    IdentitiesOnly yes")
                backup = config.with_name(config.name + ".bak")
                _write_private(backup, config.read_bytes(), replace=True)
                before, after = cls.set_identity_file(config, alias, key_path)
                changed = True
        outcome, account = "skipped", ""
        if test and not platform:
            outcome = "server"
        elif test:
            outcome, account = cls._test_forge(alias, config if config_path else None)
        return UseReport(alias, config, before, after, changed, backup, outcome, account)

    @classmethod
    def _test_forge(cls, alias: str, config: Path | None) -> tuple[str, str]:
        """``ssh -T`` through the alias: (outcome, account). The account is read from the forge's reply."""
        command = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
        if config is not None and config != Path.home() / ".ssh" / "config":
            command += ["-F", str(config)]
        status, output = cls.ssh_runner([*command, alias])
        if "permission denied" in output.lower():
            return "unknown-key", ""
        found = (re.search(r"Hi (?:there, )?@?([A-Za-z0-9][A-Za-z0-9._-]*)!", output)
                 or re.search(r"Welcome to GitLab, @?([A-Za-z0-9][A-Za-z0-9._-]*)!", output))
        if found or "successfully authenticated" in output or status == 0:
            return "authenticated", found.group(1) if found else ""
        return "offline", ""
