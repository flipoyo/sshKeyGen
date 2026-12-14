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
from dataclasses import dataclass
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

__version__ = "1.1.0"  # SemVer 2.0.0; must equal pyproject.toml and pixi.toml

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

# --- UniversalKey layout, atCGS's (atcgs/glyph.py): the file's length names its level ---
UNIVERSAL_KEY_BYTES = 8192  # level 0
UNIVERSAL_KEY_GROWTH = 4  # each level holds 4 times as many bytes as the one before
UNIVERSAL_KEY_MAX_LEVEL = 4  # 2 MiB, about 4 500 keys
MAGIC, UNIVERSAL_KEY_VERSION = b"CGSG", 1
NONCE, TAG = 12, 16
HEADER = len(MAGIC) + 1 + NONCE
PLAINTEXT = UNIVERSAL_KEY_BYTES - HEADER - TAG  # level 0
_LENGTH = struct.Struct(">I")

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
    """A repository as OWNER/NAME (``flipoyo/adminSys``), for a deploy key."""
    parts = repo.split("/")
    if len(parts) != 2 or not all(parts):
        raise KeyGenError(f"a deploy key names its repository as OWNER/NAME, e.g. flipoyo/adminSys: {repo!r}")
    for part in parts:
        if part.startswith((".", "-")):
            raise KeyGenError("a repository owner or name cannot start with '.' or '-'")
        _part(part, "repository")
    return repo


def deploy_host(platform: str, repo: str) -> str:
    """The ssh alias of a deploy key: ``github-adminsys`` for github and flipoyo/adminSys.

    Each deploy key opens one repository, so each needs its own ``Host`` name: two deploy
    keys behind one ``Host github.com`` would make ssh offer the wrong one.
    """
    return f"{platform.lower()}-{check_repo(repo).split('/')[1].lower()}"


def check_user(user: str) -> str:
    """A login on a server. It cannot start with '-', so a printed ssh command never reads it as an option."""
    if user.startswith("-"):
        raise KeyGenError("a user name cannot start with '-'")
    return _part(user, "user")


def key_name(platform: str = "", hostname: str = "", profile: str = "", server: str = "") -> str:
    """id_ed25519[_platform|_server][_hostname][_profile], as genkey.sh named it.

    ``platform`` is a git provider (github, gitlab, codeberg); ``server`` any other ssh host.
    At most one of the two is given.
    """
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
    def ssh_key(platform: str = "", hostname: str = "", profile: str = "", server: str = "") -> SshKey:
        return SshKey.generate(key_name(platform, hostname, profile, server), profile)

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
                   *, address: str = "", port: int | None = None) -> str:
        """The ``Host`` block for a git provider or a ``server``; with neither, an example to adapt.

        The key path is quoted, so a space cannot break ssh. A server's block has a ``User``
        line only when ``user`` is given: ssh uses your local login otherwise. With ``address``
        (a server only), ``HostName`` is the address, and ``Port`` is written only when ``port`` is given.
        """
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
        else:
            host, hostname, user_line, head = "myserver", "example.org", "myuser", "# Generic SSH configuration example\n"
        port_block = f"    Port {port}\n" if port is not None and server else ""
        user_block = f"    User {user_line}\n" if user_line else ""
        return (f"{head}Host {host}\n    HostName {hostname}\n{port_block}{user_block}"
                f"    IdentityFile \"{key_path}\"\n    IdentitiesOnly yes\n")

    @staticmethod
    def config_host(platform: str, server: str = "", repo: str = "") -> str:
        """The ``Host`` name genkey writes: the deploy alias, the provider's host, or the server."""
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
                       repo: str = "", address: str = "", port: int | None = None) -> tuple[Path, bool]:
        """Add the git provider's or the server's ``Host`` block to ``~/.ssh/config`` (mode 600).

        An existing ``Host`` entry for the same server is never changed: ssh obeys the first
        entry it finds, and rewriting a person's config could break what works. Returns the
        config path and whether the block was written. With an ``address``, a config inside a
        git work tree is never written: ``KeyGenError`` carries the block to paste by hand.
        """
        if not platform and not server:
            raise KeyGenError("an ssh config block needs a git provider or a server")
        block = cls.ssh_config(platform, key_path, server, user, repo,
                               address=address, port=port)  # checks every field before any write
        host = cls.config_host(platform, server, repo)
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
                             server: str = "", user: str = "", repo: str = "") -> str:
        """What to do with the public key: where to paste it, then how to test."""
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
        raise KeyGenError(f"the crypt store holds no key named {name}")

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

    def find(self, name: str | None = None, path: str | Path | None = None) -> list[SshKey]:
        keys = self.universal_keys(path)
        return [k for k in keys if name is None or k.repo == name]
