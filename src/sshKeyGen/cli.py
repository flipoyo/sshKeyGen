"""The genkey command (`pixi run genkey`, or `genkey` once installed): a thin parser over KeyGen.

No logic lives here (ticket, section 3). Every field has a name:

    genkey --email me@x.org --git-provider github --host laptop    level 1: a key for this machine, as ssh-keygen makes
    genkey --email me@x.org --server htb1 [--user me] --host laptop  the same, for any ssh server
    genkey --email me@x.org --git-provider github --deploy-key OWNER/REPO --host htb1
                                                               on a server: a read-only key for one repository
    genkey --universal --email me@x.org ...                    level 2: also in your UniversalKey, for every machine
    genkey make-universal --email me@x.org --name NAME         move a level 1 key of ~/.ssh into the UniversalKey
    genkey load --email me@x.org [--name NAME]                 put UniversalKey keys in the agent, nothing on disk
    genkey export --email me@x.org --name NAME                 write a UniversalKey key to ~/.ssh
    genkey passphrase --email me@x.org                         print the derived key-file passphrase
    genkey list --email me@x.org                               list the UniversalKey's keys and the git-crypt names
    genkey create --email me@x.org --server htb1 --hosts-file secrets/hosts.toml --host laptop
                                                               the Host block takes address, port and login from the inventory
    genkey create --email me@x.org --server htb1 --address 192.0.2.10 [--port 22] --host laptop
                                                               the same, without the file (not with --hosts-file)

    genkey crypt-init [REPO] --email me@x.org [--name OWNER/NAME]    git-crypt init, then keep the key under your master password
    genkey crypt-add [REPO] --email me@x.org [--name OWNER/NAME]     keep the key of a repository you unlocked by hand
    genkey crypt-unlock [REPO] --email me@x.org [--name OWNER/NAME]  take the key from the store and unlock REPO
    genkey crypt-lock [DIR]                                          end a session: lock every unlocked repository under DIR
                                                                     (asks no password; says what remains on this machine;
                                                                     exit status 1 if a tree was skipped: its key is still on disk)

REPO is a work tree, `.` by default. A repository is kept under the OWNER/NAME of its origin remote,
whatever the URL's form; --name overrides it. The git-crypt key stays in REPO/.git/git-crypt/ while
the repository is unlocked, and until genkey crypt-lock.

A key goes to a git provider (--git-provider github, gitlab or codeberg) or to any ssh
server (--server NAME, e.g. htb1 or localhost), never both. With neither, genkey makes
a plain key and prints an ssh config example to adapt.

The short form `genkey EMAIL [GIT_PROVIDER] [HOST] [PROFILE]` still works, as genkey.sh had it.

A key file is protected by a passphrase you type (8+ characters), as ssh-keygen does.
The master password (16+ characters) is asked only at level 2: --universal, and every
command that reads the UniversalKey. --derived-passphrase derives the key file's passphrase
from it instead of asking.

Secrets are read with getpass, or from a file descriptor with --password-fd, one per
line: the master password first when one is needed, then the key passphrase. A secret
is never an argument and never an environment value (S6).
"""

from __future__ import annotations

import argparse
import getpass
import os
import re
import shlex
import sys
from pathlib import Path

from sshKeyGen.gitcrypt import GitCrypt
from sshKeyGen.hosts import read_host
from sshKeyGen.keygen import (
    PLATFORMS,
    KeyGen,
    KeyGenError,
    __version__,
    check_key_passphrase,
    check_not_master_password,
    check_repo,
    check_user,
)

CRYPT_COMMANDS = {"crypt-init", "crypt-add", "crypt-unlock"}
COMMANDS = {"create", "make-universal", "load", "export", "passphrase", "list", "crypt-lock", *CRYPT_COMMANDS}
TOP_LEVEL = {"-h", "--help", "--version"}
MASTER_PROMPT = "Master password (16+ characters): "
KEY_PROMPT = "Key passphrase (8+ characters): "
_ADDRESS = re.compile(r"[A-Za-z0-9.:][A-Za-z0-9.:-]{0,252}")  # AdditionalSpecs 1.1: no leading '-', no space, no quote


def _fd_line(fd: int) -> str:
    """One line from ``fd``, read unbuffered so the next line stays for the next call."""
    data = bytearray()
    while (byte := os.read(fd, 1)) and byte != b"\n":
        data += byte
    return data.decode("utf-8").rstrip("\r")


def _secret(prompt: str, fd: int | None) -> str:
    return _fd_line(fd) if fd is not None else getpass.getpass(prompt)


def _new_secret(prompt: str, fd: int | None) -> str:
    first = _secret(prompt, fd)
    if fd is None and getpass.getpass("Again: ") != first:
        raise KeyGenError("the two entries differ")
    return first


def _own_passphrase(fd: int | None, master: str | None = None) -> str:
    """S9: at least 8 characters, never empty, typed twice at a terminal, not the master password."""
    if fd is not None:
        passphrase = _fd_line(fd)
        check_key_passphrase(passphrase, master)
        return passphrase
    first = getpass.getpass(KEY_PROMPT)
    check_key_passphrase(first, master)
    if getpass.getpass("Again: ") != first:
        raise KeyGenError("the two entries differ")
    return first


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="genkey", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"genkey {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def field(sp: argparse.ArgumentParser, name: str, help_text: str, *aliases: str) -> None:
        """A field given by name (--email X) or, as before, by position."""
        sp.add_argument(name, nargs="?", metavar=name.upper(), help=argparse.SUPPRESS)
        sp.add_argument(f"--{name}", *aliases, dest=f"{name}_opt", metavar=name.upper(), help=help_text)

    def common(sp: argparse.ArgumentParser) -> None:
        field(sp, "email", "your login, e.g. me@x.org (required)")
        sp.add_argument("--password-fd", type=int, metavar="N",
                        help="read secrets from file descriptor N, one per line: master password, key passphrase")
        sp.add_argument("--ssh-dir", metavar="DIR", help="default: ~/.ssh")

    def passphrase_choice(sp: argparse.ArgumentParser) -> None:
        group = sp.add_mutually_exclusive_group()
        group.add_argument("--derived-passphrase", action="store_true",
                           help="derive the key file passphrase from the master password (implies --universal)")
        group.add_argument("--own-passphrase", action="store_true", help=argparse.SUPPRESS)  # the default now

    c = sub.add_parser("create", help="make a key (the default when no command is given)")
    common(c)
    target = c.add_mutually_exclusive_group()
    c.add_argument("git_provider", nargs="?", metavar="GIT_PROVIDER", help=argparse.SUPPRESS)  # genkey.sh's short form
    target.add_argument("--git-provider", dest="git_provider_opt", metavar="PROVIDER",
                        help="github, gitlab or codeberg")
    target.add_argument("--server", default="", metavar="SERVER",
                        help="any other ssh server, by its name or address, e.g. htb1, build.lab.org, localhost")
    c.add_argument("--platform", dest="old_platform", help=argparse.SUPPRESS)  # replaced in 0.4.0, see _parse
    c.add_argument("--user", default="", metavar="LOGIN", help="your login on --server (default: ssh uses your local one)")
    c.add_argument("--hosts-file", default="", metavar="PATH",
                   help="with --server: take address, port and login from this host's entry in adminSys's hosts.toml")
    c.add_argument("--address", default="", metavar="A", help="with --server: the HostName to write, without a file")
    c.add_argument("--port", type=int, default=None, metavar="P", help="with --address: the Port to write (1 to 65535)")
    c.add_argument("--deploy-key", default="", metavar="OWNER/REPO",
                   help="with --git-provider: a read-only key for this one repository (for a server), "
                        "with its own Host alias, e.g. flipoyo/adminSys -> github-adminsys")
    field(c, "host", "a name for this machine, e.g. laptop", "--hostname")
    field(c, "profile", "an extra name part, e.g. pro")
    c.add_argument("--universal", action="store_true",
                   help="level 2: also keep the key in your UniversalKey, under a master password, for every machine")
    passphrase_choice(c)
    c.add_argument("--no-export", action="store_true", help="UniversalKey only; write nothing to ~/.ssh (implies --universal)")
    c.add_argument("--no-agent", action="store_true", help="do not load the key into the ssh-agent")
    c.add_argument("--no-config", action="store_true", help="do not add the Host block to ~/.ssh/config")
    mu = sub.add_parser("make-universal", help="put an existing ~/.ssh key in your UniversalKey; the file is unchanged")
    common(mu)
    field(mu, "name", "the key file in ~/.ssh, e.g. id_ed25519_github_laptop (required)")
    ld = sub.add_parser("load", help="load UniversalKey keys into the ssh-agent; nothing is written to disk")
    common(ld)
    field(ld, "name", "one key, e.g. id_ed25519_github_laptop (default: all)")
    ld.add_argument("--lifetime", type=int, default=3600, metavar="SECONDS", help="agent lifetime (default 3600)")
    ex = sub.add_parser("export", help="write a UniversalKey key to ~/.ssh")
    common(ex)
    field(ex, "name", "the key, e.g. id_ed25519_github_laptop (required)")
    passphrase_choice(ex)
    ex.add_argument("--no-config", action="store_true", help="do not add the Host block to ~/.ssh/config")
    ps = sub.add_parser("passphrase", help="print the derived key-file passphrase (it is a secret)")
    common(ps)
    ls = sub.add_parser("list", help="list the UniversalKey's keys and the git-crypt names")
    common(ls)
    crypt_help = {
        "crypt-init": "git-crypt init in REPO, then keep its key under your master password",
        "crypt-add": "keep the key of a repository already unlocked, under your master password",
        "crypt-unlock": "take REPO's key from the store and unlock it; the key stays in .git/git-crypt/ until crypt-lock",
    }
    for command, text in crypt_help.items():
        cp = sub.add_parser(command, help=text)
        cp.add_argument("repo", nargs="?", default=".", metavar="REPO", help="a work tree (default: .)")
        cp.add_argument("--email", dest="email_opt", metavar="EMAIL", help="your login, e.g. me@x.org (required)")
        cp.add_argument("--name", dest="repo_name", metavar="OWNER/NAME",
                        help="the name to keep the key under (default: OWNER/NAME of the origin remote)")
        cp.add_argument("--password-fd", type=int, metavar="N", help="read the master password from file descriptor N")
    cl = sub.add_parser("crypt-lock", help="lock every unlocked git-crypt repository under DIR; asks no password")
    cl.add_argument("directory", nargs="?", default=".", metavar="DIR", help="a folder (default: .)")
    return p


def _merge(parser: argparse.ArgumentParser, args: argparse.Namespace, name: str, *, required: bool) -> None:
    """Fold --NAME and the positional NAME into args.NAME."""
    positional, named = getattr(args, name, None), getattr(args, f"{name}_opt", None)
    if positional and named and positional != named:
        parser.error(f"{name} given twice: {positional!r} and {named!r}")
    value = named or positional
    if required and not value:
        parser.error(f"--{name} is required")
    setattr(args, name, value or "")


def _parse(argv: list[str]) -> argparse.Namespace:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "crypt-lock":
        return args  # no e-mail, no password
    _merge(parser, args, "email", required=True)
    if args.command in CRYPT_COMMANDS:
        if args.repo_name is not None:
            try:
                args.repo_name = _check_crypt_name(args.repo_name)
            except KeyGenError as error:
                parser.error(str(error))
        return args
    if args.command == "create" and args.old_platform is not None:
        flag = "--git-provider" if args.old_platform.lower() in PLATFORMS else "--server"
        parser.error(f"--platform is replaced: use {flag} {args.old_platform} "
                     "(--git-provider for github, gitlab or codeberg, --server for any other ssh server)")
    if args.command == "create":
        for name in ("git_provider", "host", "profile"):
            _merge(parser, args, name, required=False)
        if args.git_provider and args.server:
            parser.error("give --git-provider or --server, not both")
        if args.user and not args.server:
            parser.error("--user goes with --server")
        if args.deploy_key and not args.git_provider:
            parser.error("--deploy-key goes with --git-provider")
        args.host_entry = None
        if (args.hosts_file or args.address or args.port is not None) and not args.server:
            parser.error("--hosts-file, --address and --port go with --server")
        if args.hosts_file and (args.address or args.port is not None):
            parser.error("give --hosts-file or --address and --port, not both: one source for the block")
        if args.port is not None and not args.address and not args.hosts_file:
            parser.error("--port goes with --address")
        try:
            if args.address or args.port is not None:
                _check_address(args.address, args.port)
            if args.hosts_file:
                args.host_entry = read_host(Path(args.hosts_file).expanduser(), args.server)
                args.address, args.port = args.host_entry.address, args.host_entry.port
                args.user = args.user or args.host_entry.login  # --user wins over the entry's login
            check_user(args.user)  # before any key is written, as --server is
            if args.deploy_key:
                check_repo(args.deploy_key)
                # the key name says which repository it opens: id_ed25519_github_htb1_adminsys
                args.profile = args.profile or args.deploy_key.split("/")[1].lower()
        except KeyGenError as error:
            parser.error(str(error))
    if args.command in {"load", "export", "make-universal"}:
        _merge(parser, args, "name", required=args.command != "load")
        args.name = args.name or None
    return args


def _check_address(address: str, port: int | None) -> None:
    """A HostName and a Port that ssh can read, before any key is written. The message never repeats the address."""
    if address and not _ADDRESS.fullmatch(address):
        raise KeyGenError("the address may hold only A-Z a-z 0-9 . : - (at most 253 characters, no leading '-')")
    if port is not None and not 1 <= port <= 65535:
        raise KeyGenError("the port is a number from 1 to 65535")


def _check_crypt_name(name: str) -> str:
    """A repository's name in the store: OWNER/NAME, no space or control character."""
    parts = name.split("/")
    if len(parts) != 2 or not all(parts) or name.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in name):
        raise KeyGenError("--name is OWNER/NAME, e.g. OWNER/adminSys")
    return name


def _create(args: argparse.Namespace) -> int:
    """Level 1 by default: a key for this machine. Level 2, --universal: also sealed in the UniversalKey."""
    fd = args.password_fd
    universal = args.universal or args.derived_passphrase or args.no_export
    key = KeyGen.ssh_key(args.git_provider, args.host, args.profile, args.server)
    ssh_dir = Path(args.ssh_dir).expanduser() if args.ssh_dir else Path.home() / ".ssh"
    if not args.no_export and any((ssh_dir / name).exists() for name in (key.repo, key.repo + ".pub")):
        raise KeyGenError(f"an ssh key already exists: {ssh_dir / key.repo}")  # checked before the UniversalKey changes
    master = _new_secret(MASTER_PROMPT, fd) if universal else None
    kg = KeyGen(args.email, master) if master is not None else None
    own = None if args.no_export or args.derived_passphrase else _own_passphrase(fd, master)
    if kg is not None:
        print(f"UNIVKEY : {kg.universal_add(key)}")
    path = None
    if not args.no_export:
        path = kg.write(key, ssh_dir, passphrase=own) if kg else KeyGen.write_key(key, own, ssh_dir, comment=args.email)
        print(f"KEY PATH: {path}")
    if not args.no_agent and os.environ.get("SSH_AUTH_SOCK"):
        KeyGen.add_to_agent(key)
        print("agent   : loaded")
    if path and (args.git_provider or args.server) and not args.no_config:
        _config(args.git_provider, path, ssh_dir, args.server, args.user, args.deploy_key,
                address=args.address, port=args.port)
    elif path and not (args.git_provider or args.server):
        try:
            print(f"\nSSH CONFIG (an example to adapt in {ssh_dir / 'config'})\n{KeyGen.ssh_config('', path)}")
        except KeyGenError as error:
            print(f"config  : no example: {error}")
    public_path = path.with_name(path.name + ".pub") if path else None
    public_line = public_path.read_text(encoding="utf-8").strip() if public_path else f"{key.public} {args.email}"
    if path and own is None:
        print("The key file's passphrase is derived from your master password: use  genkey load  or  genkey passphrase.")
    if kg is None:
        print("This key is for this machine only. For a key on every machine: pixi run genkey --universal ...")
    sys.stdout.flush()
    message = KeyGen.registration_message(args.git_provider, public_line, public_path or "KEY.pub",
                                          args.server, args.user, args.deploy_key)
    print("\n" + message, file=sys.stderr)  # the next step, last
    return 0


def _config(platform: str, key_path: Path, ssh_dir: Path, server: str = "", user: str = "", repo: str = "",
            *, address: str = "", port: int | None = None) -> None:
    extra = {"address": address, "port": port} if address else {}  # without them, the call is 1.0.0's
    try:
        config, written = KeyGen.add_ssh_config(platform, key_path, ssh_dir / "config", server=server, user=user,
                                                repo=repo, **extra)
    except KeyGenError as error:  # the key is already written: say why the config is not, and carry on
        print(f"config  : not written: {error}")
        return
    host = KeyGen.config_host(platform, server, repo)
    if written:
        print(f"config  : {config} now sends {host} to this key")
    else:
        print(f"config  : {config} already has a 'Host {host}' entry; left unchanged.\n"
              f"          To use this key there, set its IdentityFile line to {key_path}")
        if address:  # the address goes to the terminal, never into a file
            print(f"          and its HostName line to {address}" + (f", its Port line to {port}" if port is not None else ""))


def _make_universal(args: argparse.Namespace) -> int:
    """Level 1 to level 2: seal an existing key file in the UniversalKey. The file stays as it is."""
    fd = args.password_fd
    ssh_dir = Path(args.ssh_dir).expanduser() if args.ssh_dir else Path.home() / ".ssh"
    path = ssh_dir / args.name
    encrypted = KeyGen.key_file_is_encrypted(path)  # refuses a missing or foreign file before any prompt
    master = _new_secret(MASTER_PROMPT, fd)
    kg = KeyGen(args.email, master)
    passphrase = _secret(KEY_PROMPT.replace("(8+ characters)", "of this key file"), fd) if encrypted else None
    key = KeyGen.read_key(path, passphrase)
    try:
        check_not_master_password(passphrase, master)
    except KeyGenError:
        raise KeyGenError(f"this key file's passphrase is your master password: change it first with  ssh-keygen -p -f {path}") from None
    print(f"UNIVKEY : {kg.universal_add(key)}")
    print(f"{key.repo} is now universal: use it on any machine with  genkey export  or  genkey load.")
    print(f"Its file {path} is unchanged.")
    return 0


def _list(kg: KeyGen) -> int:
    """The UniversalKey's keys, then the names in the crypt store (``<name>\\tgit-crypt``)."""
    has_crypt = kg.crypt_path().exists()
    if not kg.universal_path().exists() and not has_crypt:
        raise KeyGenError(f"no UniversalKey for this e-mail and master password: {kg.universal_path()} does not exist")
    if kg.universal_path().exists():
        for key in kg.universal_keys():
            print(f"{key.repo}\t{key.fingerprint}")
    if has_crypt:
        for name in kg.crypt_names():
            print(f"{name}\tgit-crypt")
    return 0


def _crypt(args: argparse.Namespace) -> int:
    """crypt-init, crypt-add and crypt-unlock: the repository and its name are checked before the password is asked."""
    repo = Path(args.repo).expanduser()
    name = args.repo_name or GitCrypt.repo_name(repo)
    unlocked = GitCrypt.is_unlocked(repo)
    if args.command == "crypt-unlock" and unlocked:
        print(f"{name} is already unlocked; left as it is.")
        return 0
    if args.command == "crypt-add" and not unlocked:
        raise KeyGenError(f"{repo} is not unlocked: unlock it first, then  genkey crypt-add")
    fd = args.password_fd
    master = _secret(MASTER_PROMPT, fd)
    kg = KeyGen(args.email, master)
    exists = kg.crypt_path().exists()
    if not exists and args.command != "crypt-unlock" and fd is None and getpass.getpass("Again: ") != master:
        raise KeyGenError("the two entries differ")  # this password makes the store: typed twice
    if args.command == "crypt-unlock":
        if not exists:
            raise KeyGenError(f"no crypt store for this e-mail and master password: {kg.crypt_path()} does not exist")
        key = kg.crypt_get(name)
        print(f"The git-crypt key stays in {repo / '.git' / 'git-crypt'} until  genkey crypt-lock  "
              "(on a machine you do not own, run it before you leave).", file=sys.stderr)
        sys.stderr.flush()
        GitCrypt.unlock(repo, key)
        print(f"unlocked {name}")
        return 0
    if exists and name in kg.crypt_names():  # before git-crypt init changes the repository
        raise KeyGenError(f"the crypt store already holds {name}")
    key = GitCrypt.init(repo) if args.command == "crypt-init" else GitCrypt.export(repo)
    retry = f"genkey crypt-add {shlex.quote(str(args.repo))} --email {shlex.quote(args.email)}"
    if args.repo_name:
        retry += f" --name {shlex.quote(args.repo_name)}"
    try:
        print(f"CRYPT   : {kg.crypt_add(name, key)}")
    except KeyGenError as error:
        print(f"genkey: {error}", file=sys.stderr)
        print(f"The key of {name} is only in {repo / '.git' / 'git-crypt'} for now. To store it, run:\n  {retry}",
              file=sys.stderr)
        return 1
    print(f"{name} is kept in your crypt store: use  genkey crypt-unlock  on any machine that has the file.")
    return 0


def _crypt_lock(args: argparse.Namespace) -> int:
    """End a session: lock what is unlocked under DIR, name what could not be, say what stays on the machine."""
    report = GitCrypt.lock_all(Path(args.directory).expanduser())
    for path in report.locked:
        print(f"locked  : {path}")
    for path, reason in report.skipped:
        print(f"skipped : {path}: {reason}")
    if not report.locked and not report.skipped:
        print("nothing was unlocked here.")
    print("Remaining on this machine:")
    for line in report.remaining:
        print(f"  {line}")
    return 1 if report.skipped else 0  # a skipped tree still holds the key on disk: not a clean end of session


def _run(args: argparse.Namespace) -> int:
    if args.command == "create":
        return _create(args)
    if args.command == "make-universal":
        return _make_universal(args)
    if args.command == "crypt-lock":
        return _crypt_lock(args)
    if args.command in CRYPT_COMMANDS:
        return _crypt(args)
    fd = args.password_fd
    master = _secret(MASTER_PROMPT, fd)
    kg = KeyGen(args.email, master)
    if args.command == "list":
        return _list(kg)
    if args.command != "passphrase" and not kg.universal_path().exists():
        raise KeyGenError(f"no UniversalKey for this e-mail and master password: {kg.universal_path()} does not exist")
    if args.command == "passphrase":
        print("Anyone with this passphrase and your key file can use the key.", file=sys.stderr)
        print(kg.passphrase())
        return 0
    if args.command == "load":
        keys = kg.find(args.name)
        if not keys:
            raise KeyGenError("no matching key in the UniversalKey")
        for key in keys:
            kg.load_into_agent(key, lifetime=args.lifetime)
            print(f"loaded {key.repo} for {args.lifetime}s")
        return 0
    # export
    found = kg.find(args.name)
    if not found:
        raise KeyGenError("no such key in the UniversalKey")
    own = None if args.derived_passphrase else _own_passphrase(fd, master)
    path = kg.write(found[0], args.ssh_dir, passphrase=own)
    print(f"exported {path}")
    platform = KeyGen.platform_of(found[0].repo)
    if platform and not args.no_config:
        _config(platform, path, path.parent)
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in COMMANDS and argv[0] not in TOP_LEVEL:
        argv.insert(0, "create")  # genkey --email X ...  or the short form  genkey EMAIL [PLATFORM] [HOST] [PROFILE]
    try:
        return _run(_parse(argv))
    except KeyGenError as error:
        print(f"genkey: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
