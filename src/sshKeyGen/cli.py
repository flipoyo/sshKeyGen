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
    genkey list --email me@x.org [--public] [--file [PATH]]    list the UniversalKey's keys and the git-crypt names;
                                                               --public: the public lines to paste; --file [PATH]: open a
                                                               copy (with no PATH, your own ~/.cgs/.ukey/<uid>.ukey)
    genkey where [--since YYYY-MM-DD]                          the sealed files, and which to copy to your wallet (no password)
    genkey bck-up create --email E [--email E2 ...] [--pseudo P] [--out PATH | --to-wallet [NAME]]
                                                               seal every sealed file of the store into one archive
                                                               <TS>-<label>.bck.ukey (master password asked once per e-mail)
    genkey bck-up load --email E [--force] (PATH | --from-wallet [NAME] [--item TITLE] [--at TS] [--pseudo P])
                                                               open the archive and write its files back, checked first
    genkey wallet push --email E [--email E2 ...] [--pseudo P]   short form of bck-up create --to-wallet
    genkey wallet pull --email E [--pseudo P] [--force]          short form of bck-up load --from-wallet
    genkey deploy --email E [--host H] [--name NAME ...] [--dry-run] [--ssh-dir DIR]
                                                               write to this machine's disk the keys recorded for HOST (default:
                                                               this machine's short host name) and their Host blocks, in genkey's
                                                               marked part of ~/.ssh/config; asks the master password once
    genkey adopt --email E [--name NAME ...] [--ssh-dir DIR]   record the Host blocks of keys already in the UniversalKey,
                                                               read from this machine's ~/.ssh/config (changes no block, no key file)
    genkey bck-up load ... --deploy [--host H]                 then run deploy with the same master password (also wallet pull)
    genkey use NAME [--host ALIAS] [--no-test]                 make a Host of ~/.ssh/config use the key NAME, then test it
    genkey create --email me@x.org --server htb1 --hosts-file secrets/hosts.toml --host laptop
                                                               the Host block takes address, port and login from the inventory
    genkey create --email me@x.org --server htb1 --address 192.0.2.10 [--port 22] --host laptop
                                                               the same, without the file (not with --hosts-file)
    genkey create --email me@x.org --server htb1 --host laptop --level a1
                                                               its own key and alias: Host htb1-a1, key id_ed25519_htb1_laptop_a1

    genkey crypt-init [REPO] --email me@x.org [--name OWNER/NAME]    git-crypt init, then keep the key under your master password
    genkey crypt-add [REPO] --email me@x.org [--name OWNER/NAME]     keep the key of a repository you unlocked by hand
    genkey crypt-add [REPO] --email me@x.org --from-wallet ITEM [--attachment NAME] [--wallet NAME] [--name OWNER/NAME]
                                                                     keep the key held by a wallet item, no file made
    genkey crypt-unlock [REPO] --email me@x.org [--remain [MINUTES]] [--name OWNER/NAME]
                                                                     unlock REPO, relocked after 5 minutes or MINUTES (1 to 1440)
    genkey crypt-run [REPO] --email me@x.org [--remain MINUTES] [--name OWNER/NAME] -- COMMAND [ARG ...]
                                                                     unlock REPO, run COMMAND, relock whatever happens
    genkey crypt-lock [DIR]                                          end a session: lock every unlocked repository under DIR
                                                                     (asks no password; says what remains on this machine;
                                                                     exit status 1 if a tree was skipped: its key is still on disk)

    genkey gpg-create [REPO] --email me@x.org [--name OWNER/NAME]    make a GPG key for a repository, sealed in <uid>.gpg.ukey
    genkey gpg-list --email me@x.org                                 the repositories that have a GPG key in your store
    genkey crypt-add-user [REPO] (--gpg KEYID | --public-key FILE) --email me@x.org [--name OWNER/NAME]
                                                                     add a GPG user to an unlocked repository (git-crypt GPG mode)
    genkey crypt-remove-user [REPO] --gpg KEYID [--no-rotate] --email me@x.org [--name OWNER/NAME]
                                                                     remove a GPG user, then rotate the repository key
    genkey crypt-migrate [REPO] [--public-key FILE ...] --email me@x.org [--name OWNER/NAME]
                                                                     move a repository from its symmetric key to GPG mode
    genkey crypt-users [REPO] --email me@x.org [--name OWNER/NAME]   the GPG users of a repository (fingerprints)

    genkey identity list [--email E ...] [--password-fd N ...]       what each identity holds (read-only; ranks, no e-mail, no uid beside it)

    genkey temp create --name N --repo R [--repo R ...] [--owner OWNER] [--provider github|gitlab|codeberg] [--kind ssh|gpg] [--lifetime T] --dir PATH [--dry-run]
                                                                     a random ssh or gpg key per repository that ends (T: 30m, 12h, 7d; default 12h)
    genkey temp list [--name N] --dir PATH [--json]                  the temporary keys, live, expired or revoked, and whether an agent serves them
    genkey temp unlock [REPO] --name N [--repo R] [--owner OWNER] --dir PATH [--remain MINUTES] [--dry-run]
                                                                     unlock REPO with the gpg key of NAME; it relocks by itself, never after the key's end
    genkey temp run [REPO] --name N [--repo R] [--owner OWNER] --dir PATH [--dry-run] -- COMMAND [ARG ...]
                                                                     the same around COMMAND; the exit status is COMMAND's
    genkey temp revoke --name N [--repo R ...] [--owner OWNER] [--kind ssh|gpg] --dir PATH [--dry-run]
                                                                     take keys out of their agent and delete their files (no --kind: both kinds)
    genkey temp expire --dir PATH [--dry-run]                        the same for every key whose end has passed
    genkey temp agent --name N [--name M ...] --dir PATH [--lifetime T] [--ssh-config FILE] [--dry-run]
                                                                     one ssh-agent of its own per name, the live ssh keys added, the ssh_config lines printed

    genkey local-memory-clean-up [--explore | --dry-run] [--full] [--file PATH]... [--repo DIR]... [--os {debian,rhel}] [--yes]
                                 [--archive-in-wallet FILE]... [--email E] [--password-fd N]
                                                                     clean what handling secrets leaves on this machine (a real clean asks your master password)

REPO is a work tree, `.` by default. A repository is kept under the OWNER/NAME of its origin remote,
whatever the URL's form; --name overrides it. With a GPG key in your store (gpg-create) and no symmetric key for
the repository, crypt-unlock and crypt-run unlock it by that GPG key. The git-crypt key stays in REPO/.git/git-crypt/ while
the repository is unlocked, until it relocks (crypt-unlock and crypt-run relock by themselves) or genkey crypt-lock.

A temporary key (genkey temp) needs no password and no e-mail: genkey prints its public key and the repository, you register it
as a read-only deploy key, and it stays registered at the provider until you remove it there. --owner, or the environment value
GENKEY_TEMP_OWNER, is the owner of a bare repository name; --name is a short label of your own (1 to 16 lower case letters and digits).
A temporary gpg key (--kind gpg) is added to a git-crypt repository by its admin (crypt-add-user --public-key); temp unlock and
temp run then open the repository with it. Its end date takes the secret away; the repository stays open to a copy of it until
the admin runs crypt-remove-user.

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
import base64
import dataclasses
import datetime
import getpass
import hashlib
import importlib
import json
import os
import re
import shlex
import shutil
import sys
from pathlib import Path

from sshKeyGen import cleanup, gpg
from sshKeyGen.cleanup.report import safe_text
from sshKeyGen.gitcrypt import GitCrypt, GitCryptError
from sshKeyGen.hosts import read_host
from sshKeyGen.keygen import (
    DEPLOY_URLS,
    PLATFORMS,
    UNIVERSAL_KEY_DIR,
    UNIVERSAL_KEY_DIR_ENV,
    KeyGen,
    KeyGenError,
    UseReport,
    __version__,
    check_key_passphrase,
    check_not_master_password,
    check_repo,
    check_user,
    inside_git_worktree,
)

CRYPT_COMMANDS = {"crypt-init", "crypt-add", "crypt-unlock"}
GPG_COMMANDS = {"gpg-create", "gpg-list", "crypt-add-user", "crypt-remove-user", "crypt-migrate", "crypt-users"}
COMMANDS = {"create", "make-universal", "load", "export", "passphrase", "list", "where", "use", "crypt-lock",
            "local-memory-clean-up", "wallet", "bck-up", "crypt-run", "identity", "deploy", "adopt", "temp", *CRYPT_COMMANDS,
            *GPG_COMMANDS}
DEFAULT_REMAIN, MAX_REMAIN, RUN_REMAIN = 5, 1440, 60  # minutes: crypt-unlock's default, the longest, crypt-run's fallback timer
WALLET_TOOLS = {"bitwarden": "bw"}  # the command-line tool of each wallet
_BW_ABSENT = "bw (the Bitwarden command-line tool) was not found: install it, then run: bw login"
_BW_LOCKED = ("Bitwarden is locked: run bw unlock, then export the BW_SESSION line it prints, "
              "then run genkey {action} again")
ARCHIVE_READ_MAX = 256 * 1024 * 1024
TOP_LEVEL = {"-h", "--help", "--version"}
MASTER_PROMPT = "Master password (16+ characters): "
KEY_PROMPT = "Key passphrase (8+ characters): "
_ADDRESS = re.compile(r"[A-Za-z0-9.:][A-Za-z0-9.:-]{0,252}")  # AdditionalSpecs 1.1: no leading '-', no space, no quote


NEW_STORE_PROMPT = ("No UniversalKey opens with this e-mail and master password; {n} other(s) exist in {directory}. "
                    "A different e-mail or master password starts a new one. Start a new UniversalKey? [y/N] ")


def _interactive() -> bool:
    """Whether a person can answer a question: standard input is a terminal."""
    return sys.stdin.isatty()


def _tilde(path: Path) -> str:
    """A path printed with ``~`` for the home folder."""
    text, home = str(path), str(Path.home())
    return "~" + text[len(home):] if text == home or text.startswith(home + os.sep) else text


def _yes(prompt: str) -> bool:
    try:
        return input(prompt).strip().lower() in {"y", "yes"}
    except EOFError:
        return False


MAX_FD = 1 << 20


def _fd_line(fd: int) -> str:
    """One line from ``fd``, read unbuffered so the next line stays for the next call."""
    data = bytearray()
    try:
        while (byte := os.read(fd, 1)) and byte != b"\n":
            data += byte
        return data.decode("utf-8").rstrip("\r")
    except (OSError, ValueError, OverflowError) as error:
        raise KeyGenError(f"cannot read the password from file descriptor {fd}") from error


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


NEW_STORE_HELP = ("start a new UniversalKey without asking, when this e-mail and master password open none "
                  "but others exist (needed with --password-fd)")


def _since(text: str) -> datetime.date:
    try:
        return datetime.date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a date YYYY-MM-DD: {text!r}") from None


def _wallet_module():
    """The wallet adapter module, imported only when a wallet command runs (keygen.py never imports it)."""
    return importlib.import_module("sshKeyGen.wallet")


def _archive_module():
    """The archive module (lane L1), imported only when a bck-up or wallet command runs."""
    return importlib.import_module("sshKeyGen.archive")


def _secret_module():
    """The secret module (A4), imported only when ``crypt-add --from-wallet`` runs."""
    return importlib.import_module("sshKeyGen.secret")


def _identity_module():
    """The identity module (A6), imported only when ``identity list`` runs."""
    return importlib.import_module("sshKeyGen.identity")


def _deploy_module():
    """The deploy module (H3), imported only when a Host record is read or written."""
    return importlib.import_module("sshKeyGen.deploy")


def _index_module():
    """The index module (H1), imported only when a Host record is read or written."""
    return importlib.import_module("sshKeyGen.index")


def _sshconfig_module():
    """The marked-part module of ~/.ssh/config (H2)."""
    return importlib.import_module("sshKeyGen.sshconfig")


def _temp_module():
    """The temporary keys module (I1), imported only when ``genkey temp`` runs."""
    return importlib.import_module("sshKeyGen.temp")


def _tempgpg_module():
    """The temporary gpg keys' module (T2), imported only when ``genkey temp unlock`` or ``run`` runs."""
    return importlib.import_module("sshKeyGen.tempgpg")


def _tempagent_module():
    """The temporary keys' agent module (I1b), imported only when ``genkey temp`` runs."""
    return importlib.import_module("sshKeyGen.tempagent")


def _temp_now() -> datetime.datetime:
    """The UTC clock of ``genkey temp`` (a test replaces it)."""
    return datetime.datetime.now(datetime.UTC)


def _now() -> datetime.datetime:
    """The local time (a test replaces it): the end time the warning of crypt-unlock shows."""
    return datetime.datetime.now()


def _wallet_names() -> tuple[str, ...]:
    try:
        return tuple(_wallet_module().WALLETS)
    except ImportError:
        return ("bitwarden",)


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
                        "with its own Host alias, e.g. OWNER/adminSys -> github-adminsys")
    c.add_argument("--level", default="", metavar="NAME",
                   help="with --server: an opaque label (1 to 16 lower case letters and digits) that gives this key its own "
                        "alias 'Host SERVER-NAME' and its own name; genkey knows no list of labels")
    field(c, "host", "a name for this machine, e.g. laptop", "--hostname")
    field(c, "profile", "an extra name part, e.g. pro")
    c.add_argument("--universal", action="store_true",
                   help="level 2: also keep the key in your UniversalKey, under a master password, for every machine")
    passphrase_choice(c)
    c.add_argument("--no-export", action="store_true", help="UniversalKey only; write nothing to ~/.ssh (implies --universal)")
    c.add_argument("--no-agent", action="store_true", help="do not load the key into the ssh-agent")
    c.add_argument("--no-config", action="store_true", help="do not add the Host block to ~/.ssh/config")
    c.add_argument("--new-store", action="store_true", help=NEW_STORE_HELP)
    mu = sub.add_parser("make-universal", help="put an existing ~/.ssh key in your UniversalKey; the file is unchanged")
    common(mu)
    mu.add_argument("--new-store", action="store_true", help=NEW_STORE_HELP)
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
    ls.add_argument("--public", action="store_true",
                    help="print only the public line of each key, ready to paste on a forge (no crypt names)")
    ls.add_argument("--file", nargs="?", const="", default=None, metavar="PATH",
                    help="open this UniversalKey file; with no PATH, your own ~/.cgs/.ukey/<uid>.ukey "
                         "(give the e-mail before it, or write --file=PATH)")
    wh = sub.add_parser("where", help="list the sealed files and say which to copy to your wallet (asks no password)")
    wh.add_argument("--since", type=_since, default=None, metavar="YYYY-MM-DD",
                    help="copy only the files changed on or after this date (default: all)")
    wallets = _wallet_names()
    pseudo_help = ("the wallet item's title is <TS>-<PSEUDO>.bck.ukey, TS the UTC moment (default PSEUDO: the first e-mail, whole); "
                   "the file and the attachment are <TS>-<uid>.bck.ukey, with no e-mail")

    def multi(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--email", dest="emails", action="append", metavar="EMAIL",
                        help="your login; give it again for each other identity to pack (the first is the main one; required)")
        sp.add_argument("--password-fd", dest="password_fds", action="append", type=int, metavar="N",
                        help="read a master password from file descriptor N; give it once per --email, in order "
                             "(without it, each is asked with a prompt)")
        sp.add_argument("--pseudo", metavar="PSEUDO", help=pseudo_help)

    def single(sp: argparse.ArgumentParser, force_help: str) -> None:
        sp.add_argument("--email", dest="emails", action="append", metavar="EMAIL", help="your login, e.g. me@x.org (required)")
        sp.add_argument("--password-fd", type=int, metavar="N", help="read the master password from file descriptor N")
        sp.add_argument("--force", action="store_true", help=force_help)
        sp.add_argument("--deploy", action="store_true",
                        help="after a load that succeeded, run genkey deploy with the same master password: it writes keys "
                             "to this machine's disk")
        sp.add_argument("--host", metavar="HOST", help="with --deploy: the machine to deploy for (default: this machine's short host name)")

    pick_help = ("with --from-wallet: take the items of this label, titled <TS>-<PSEUDO>.bck.ukey (default: the --email), "
                 "the newest unless --at")
    attach_help = ("with --from-wallet: take exactly the item with this title, e.g. 20261222T164500Z-me@x.org.bck.ukey "
                   "(also an older item with another title when it holds exactly one .bck.ukey attachment)")
    at_help = "with --from-wallet: take the archive whose TS starts with this, e.g. 20261222 or 20261222T1645"
    wallet_help = f"which password manager (default: {wallets[0]})"
    bk = sub.add_parser("bck-up", help="seal the whole store into one archive, or open one back (create, load)")
    bsub = bk.add_subparsers(dest="bck_action", required=True, metavar="{create,load}")
    bc = bsub.add_parser("create", help="seal every sealed file of the store into one archive <TS>-<uid>.bck.ukey")
    multi(bc)
    where_to = bc.add_mutually_exclusive_group()
    where_to.add_argument("--out", metavar="PATH",
                          help="the file to write (default: ./<TS>-<uid>.bck.ukey); a folder gets <TS>-<uid>.bck.ukey in it; "
                               "never over an existing file, never in the store folder or a git work tree")
    where_to.add_argument("--to-wallet", nargs="?", const=wallets[0], default=None, choices=wallets, metavar="NAME",
                          help=f"put the archive in your password manager instead of a file (default wallet: {wallets[0]})")
    bl = bsub.add_parser("load", help="open an archive and write its sealed files back; checked whole before the first write")
    single(bl, "replace a differing file, keeping the old one as NAME.bak")
    bl.add_argument("path", nargs="?", metavar="PATH", help="the archive file (or use --from-wallet)")
    bl.add_argument("--from-wallet", nargs="?", const=wallets[0], default=None, choices=wallets, metavar="NAME",
                    help=f"take the archive from your password manager (default wallet: {wallets[0]})")
    bl.add_argument("--pseudo", metavar="PSEUDO", help=pick_help)
    bl.add_argument("--item", metavar="TITLE", help=attach_help)
    bl.add_argument("--at", metavar="TS", help=at_help)
    wl = sub.add_parser("wallet", help="short forms of bck-up for your password manager (push, pull)")
    wsub = wl.add_subparsers(dest="wallet_action", required=True, metavar="{push,pull}")
    wpush = wsub.add_parser("push", help="the same as: bck-up create --to-wallet; asks the master password")
    multi(wpush)
    wpull = wsub.add_parser("pull", help="the same as: bck-up load --from-wallet; an old file stays as .bak with --force")
    single(wpull, "replace a differing file, keeping the old one as NAME.bak")
    wpull.add_argument("--pseudo", metavar="PSEUDO", help=pick_help)
    wpull.add_argument("--item", metavar="TITLE", help=attach_help)
    wpull.add_argument("--at", metavar="TS", help=at_help)
    for wp in (wpush, wpull):
        wp.add_argument("--wallet", choices=wallets, default=wallets[0], help=wallet_help)
    us = sub.add_parser("use", help="make a Host of ~/.ssh/config use the key NAME: changes only its IdentityFile line")
    us.add_argument("name", nargs="?", metavar="NAME", help=argparse.SUPPRESS)
    us.add_argument("--name", dest="name_opt", metavar="NAME", help="the key, e.g. id_ed25519_github_laptop (required)")
    us.add_argument("--email", dest="email_opt", metavar="EMAIL",
                    help="your login; needed only when the key is not yet in ~/.ssh and must be exported first")
    us.add_argument("--password-fd", type=int, metavar="N",
                    help="read secrets from file descriptor N (only to export the key first)")
    us.add_argument("--ssh-dir", metavar="DIR", help="default: ~/.ssh")
    us.add_argument("--host", dest="host_alias", metavar="ALIAS",
                    help="the Host alias to change (default: told from the key name)")
    us.add_argument("--no-test", action="store_true", help="do not test the key with ssh -T afterwards")
    passphrase_choice(us)
    dp = sub.add_parser("deploy", help="write to this machine's disk the keys recorded for a host, and their Host blocks "
                        "(in genkey's part of ~/.ssh/config)",
                        description="Write to this machine's disk the keys recorded for HOST (default: this machine's short host "
                                    "name, printed first) plus each --name, and their Host blocks in genkey's marked part of "
                                    "~/.ssh/config (the old file is kept as config.bak; a Host outside the marks is never changed). "
                                    "This puts private keys on disk; to keep nothing on disk use genkey load. A key with no "
                                    "record gets its file and a line asking for genkey adopt. The master password is asked once.")
    common(dp)
    dp.add_argument("--host", metavar="HOST", help="the machine to deploy for (default: this machine's short host name, printed first)")
    dp.add_argument("--name", dest="names", action="append", default=[], metavar="NAME",
                    help="also this key, whatever its host (repeatable)")
    dp.add_argument("--dry-run", action="store_true", help="print what would be written; write nothing")
    ad = sub.add_parser("adopt", help="record the Host blocks of keys already in the UniversalKey, read from ~/.ssh/config; "
                        "changes no block and no key file",
                        description="Record, for each key of the UniversalKey (or each --name), the Host block of ~/.ssh/config "
                                    "whose IdentityFile names it, so that genkey deploy can rebuild it on another machine. "
                                    "Prints 'recorded NAME (Host ALIAS)' or 'no block NAME'. Changes no block and no key file.")
    common(ad)
    ad.add_argument("--name", dest="names", action="append", default=[], metavar="NAME",
                    help="only this key (repeatable; default: every key)")
    crypt_help = {
        "crypt-init": "git-crypt init in REPO, then keep its key under your master password",
        "crypt-add": "keep the key of a repository already unlocked (or, with --from-wallet, held by a wallet item)",
        "crypt-unlock": "take REPO's key from the store and unlock it; it relocks by itself (5 minutes, or --remain)",
        "crypt-run": "unlock REPO, run COMMAND (after --), relock whatever the exit; exit status is COMMAND's",
    }
    for command, text in crypt_help.items():
        cp = sub.add_parser(command, help=text)
        cp.add_argument("repo", nargs="?", default=".", metavar="REPO", help="a work tree (default: .)")
        cp.add_argument("--email", dest="email_opt", metavar="EMAIL", help="your login, e.g. me@x.org (required)")
        cp.add_argument("--name", dest="repo_name", metavar="OWNER/NAME",
                        help="the name to keep the key under (default: OWNER/NAME of the origin remote)")
        cp.add_argument("--password-fd", type=int, metavar="N", help="read the master password from file descriptor N")
        if command == "crypt-add":
            cp.add_argument("--from-wallet", metavar="ITEM",
                            help="take the git-crypt key from the one attachment of this wallet item (no file is made; "
                                 "the repository must be locked)")
            cp.add_argument("--attachment", metavar="NAME", help="with --from-wallet: the attachment to read, when the item has several")
            cp.add_argument("--wallet", choices=wallets, default=None, metavar="NAME",
                            help=f"with --from-wallet: which password manager (default: {wallets[0]})")
        elif command == "crypt-unlock":
            cp.add_argument("--remain", nargs="?", const=str(DEFAULT_REMAIN), default=None, metavar="MINUTES",
                            help=f"relock after MINUTES ({1} to {MAX_REMAIN}); alone, or absent: {DEFAULT_REMAIN}. "
                                 "A second --remain on an unlocked repository replaces the timer")
        elif command == "crypt-run":
            cp.add_argument("--remain", default=None, metavar="MINUTES",
                            help=f"a fallback timer ({1} to {MAX_REMAIN}, default {RUN_REMAIN}) that relocks if genkey is killed; "
                                 "it is not the length of the run")
            cp.add_argument("command_argv", nargs=argparse.REMAINDER, metavar="-- COMMAND",
                            help="the command to run, after --; it gets your environment and folder unchanged")
    gpg_help = {
        "gpg-create": "make a GPG key for REPO, sealed in your <uid>.gpg.ukey (no passphrase of its own: your master password protects it)",
        "gpg-list": "the repositories that have a GPG key in your store, with its fingerprint and date",
        "crypt-add-user": "add a GPG user to REPO (unlocked), by a key id or a public key file: git-crypt GPG mode",
        "crypt-remove-user": "remove a GPG user from REPO (unlocked), then rotate the repository key; the user keeps what they read",
        "crypt-migrate": "move REPO from its symmetric key (crypt store) to GPG mode: new repository key, the symmetric key dropped",
        "crypt-users": "the fingerprints of the GPG users of REPO",
    }
    for command, text in gpg_help.items():
        gp = sub.add_parser(command, help=text)
        if command != "gpg-list":
            gp.add_argument("repo", nargs="?", default=".", metavar="REPO", help="a work tree (default: .)")
            gp.add_argument("--name", dest="repo_name", metavar="OWNER/NAME",
                            help="the name of the repository in your store (default: OWNER/NAME of the origin remote)")
        gp.add_argument("--email", dest="email_opt", metavar="EMAIL", help="your login, e.g. me@x.org (required)")
        gp.add_argument("--password-fd", type=int, metavar="N", help="read the master password from file descriptor N")
        if command == "crypt-add-user":
            who = gp.add_mutually_exclusive_group(required=True)
            who.add_argument("--gpg", metavar="KEYID", help="the user's key id (16 hex digits) or fingerprint (40), "
                                                              "when this store holds the key: your own, or one given before")
            who.add_argument("--public-key", metavar="FILE", help="the user's public key, a file (armored or binary)")
        elif command == "crypt-remove-user":
            gp.add_argument("--gpg", required=True, metavar="KEYID", help="the key id or fingerprint of the user to remove")
            gp.add_argument("--no-rotate", action="store_true",
                            help="remove the user's file only, with no new repository key: this revokes nothing already granted")
        elif command == "crypt-migrate":
            gp.add_argument("--public-key", action="append", default=[], metavar="FILE",
                            help="the public key of another user to keep; give it again for each")
    idn = sub.add_parser("identity", help="what each identity holds (list)")
    isub = idn.add_subparsers(dest="identity_action", required=True, metavar="{list}")
    il = isub.add_parser("list", help="per --email given: its keys and crypt repositories; then the files no --email opens. "
                                      "Read-only; never an e-mail beside a uid")
    il.add_argument("--email", dest="emails", action="append", metavar="EMAIL",
                    help="your login; give it again for each other identity (shown by rank: identity 1, identity 2 ...)")
    il.add_argument("--password-fd", dest="password_fds", action="append", type=int, metavar="N",
                    help="read a master password from file descriptor N; once per --email, in order (without it, each is asked)")
    cl = sub.add_parser("crypt-lock", help="lock every unlocked git-crypt repository under DIR; asks no password")
    cl.add_argument("directory", nargs="?", default=".", metavar="DIR", help="a folder (default: .)")
    lm = sub.add_parser("local-memory-clean-up", help="clean the clipboard, trash, stray key files, agent and shell "
                        "history of this machine; a real clean asks your master password")
    mode = lm.add_mutually_exclusive_group()
    mode.add_argument("--explore", action="store_true", help="print what this machine has; change nothing")
    mode.add_argument("--dry-run", action="store_true", help="print the plan, key files with their path; change nothing")
    lm.add_argument("--full", action="store_true",
                    help="empty the whole clipboard history, the whole trash and every shell history file")
    lm.add_argument("--file", action="append", default=[], metavar="PATH", help="a file to clean too (repeatable)")
    lm.add_argument("--repo", action="append", default=[], metavar="DIR",
                    help="lock the git-crypt repositories under DIR, as crypt-lock (repeatable)")
    lm.add_argument("--archive-in-wallet", action="append", default=[], metavar="FILE",
                    help="a leftover backup archive (<TS>-<uid>.bck.ukey) that you say is in your wallet: a real clean opens it "
                    "with your master password and, if it opens, erases it; genkey never asks the wallet. Without this option "
                    "an archive is kept. Repeatable.")
    lm.add_argument("--os", dest="os_family", choices=["debian", "rhel"], default="debian",
                    help="the system family, for the install hints (default: debian)")
    lm.add_argument("--yes", action="store_true",
                    help="do not ask for the confirmation (the password is still asked; ignored with --explore and --dry-run)")
    lm.add_argument("--email", dest="email_opt", metavar="EMAIL",
                    help="the e-mail of your UniversalKey (a real clean only: it checks your master password)")
    lm.add_argument("--password-fd", type=int, metavar="N",
                    help="read the master password from file descriptor N (a real clean only)")
    tp = sub.add_parser("temp", help="ssh and gpg keys that end: create, list, unlock, run, revoke, expire, agent (no password, no e-mail)")
    tsub = tp.add_subparsers(dest="temp_action", required=True, metavar="{create,list,unlock,run,revoke,expire,agent}")
    owner_help = "the owner of a bare repository name (default: the environment value GENKEY_TEMP_OWNER; none is built in)"
    dir_help = "the folder of the temporary keys: never in a git work tree, not readable by others; a tmpfs is advised"
    tc = tsub.add_parser("create", help="a random ed25519 key per repository, ending after --lifetime; prints the public keys")
    tc.add_argument("--name", required=True, metavar="NAME", help="a short label of your own for this set of keys (1 to 16 lower case letters and digits)")
    tc.add_argument("--repo", action="append", required=True, metavar="R", help="OWNER/NAME, or NAME with --owner (repeatable)")
    tc.add_argument("--owner", metavar="OWNER", help=owner_help)
    tc.add_argument("--provider", choices=sorted(PLATFORMS), default="github", help="the git provider (default: github)")
    tc.add_argument("--kind", default="ssh", metavar="KIND", help="ssh (default) or gpg: a gpg key opens a git-crypt repository")
    tc.add_argument("--lifetime", default="12h", metavar="T", help="how long the keys live: 30m, 12h or 7d, from 1m to 30d (default: 12h)")
    tc.add_argument("--dir", required=True, metavar="PATH", help=dir_help)
    tc.add_argument("--dry-run", action="store_true", help="write nothing; print the plain bash that does the same")
    tl = tsub.add_parser("list", help="the temporary keys, with their state and whether an agent serves them")
    tl.add_argument("--name", metavar="NAME", help="only this name")
    tl.add_argument("--dir", required=True, metavar="PATH", help=dir_help)
    tl.add_argument("--json", action="store_true", help="a list of objects, sorted, instead of the table")
    tr = tsub.add_parser("revoke", help="take keys out of their agent and delete their files; the public key stays registered")
    tr.add_argument("--name", required=True, metavar="NAME", help="the name of the keys")
    tr.add_argument("--repo", action="append", default=[], metavar="R", help="only this repository (repeatable; default: all of the name)")
    tr.add_argument("--owner", metavar="OWNER", help=owner_help)
    tr.add_argument("--kind", default=None, metavar="KIND", help="only ssh keys or only gpg keys (default: both)")
    tr.add_argument("--dir", required=True, metavar="PATH", help=dir_help)
    tr.add_argument("--dry-run", action="store_true", help="change nothing; print the plain bash that does the same")
    for verb, text in (("unlock", "unlock REPO with the gpg key of NAME; it relocks by itself, never after the key's end"),
                       ("run", "unlock REPO with the gpg key of NAME, run COMMAND (after --), relock whatever the exit")):
        tu = tsub.add_parser(verb, help=text)
        tu.add_argument("work_tree", nargs="?", default=".", metavar="REPO", help="a work tree (default: .)")
        tu.add_argument("--name", required=True, metavar="NAME", help="the name of the key")
        tu.add_argument("--repo", dest="target_repo", metavar="R",
                        help="OWNER/NAME, or NAME with --owner (default: the repository of the origin remote)")
        tu.add_argument("--owner", metavar="OWNER", help=owner_help)
        tu.add_argument("--dir", required=True, metavar="PATH", help=dir_help)
        tu.add_argument("--dry-run", action="store_true", help="change nothing; print the plain bash that does the same")
        if verb == "unlock":
            tu.add_argument("--remain", default=None, metavar="MINUTES",
                            help=f"relock after MINUTES (1 to {MAX_REMAIN}, default {DEFAULT_REMAIN}), never after the end of the key")
    te = tsub.add_parser("expire", help="revoke every key, of every name, whose end has passed")
    te.add_argument("--dir", required=True, metavar="PATH", help=dir_help)
    te.add_argument("--dry-run", action="store_true", help="change nothing; print the plain bash that does the same")
    ta = tsub.add_parser("agent", help="serve the live ssh keys of NAME from an ssh-agent of its own; print the ssh_config lines")
    ta.add_argument("--name", action="append", required=True, metavar="NAME", help="a name to serve (repeatable)")
    ta.add_argument("--dir", required=True, metavar="PATH", help=dir_help)
    ta.add_argument("--lifetime", default=None, metavar="T", help="drop the keys from the agent after T if that is before their end (default: their end)")
    ta.add_argument("--ssh-config", metavar="FILE", help="write the ssh_config lines to FILE (never ~/.ssh/config) instead of printing them")
    ta.add_argument("--dry-run", action="store_true", help="start nothing; print the plain bash that does the same")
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


def _remain(parser: argparse.ArgumentParser, text: str | None, default: int | None) -> int | None:
    """``--remain`` as whole minutes, 1 to 1440; a usage error (2) otherwise."""
    if text is None:
        return default
    if not re.fullmatch(r"[0-9]{1,6}", text) or not 1 <= int(text) <= MAX_REMAIN:
        parser.error(f"--remain is a whole number of minutes from 1 to {MAX_REMAIN}")
    return int(text)


def _parse(argv: list[str]) -> argparse.Namespace:
    parser = _parser()
    command_argv: list[str] = []
    temp_run = argv[:2] == ["temp", "run"]
    if (temp_run or argv[:1] == ["crypt-run"]) and "--" in argv:  # everything after the first -- is the command, untouched
        cut = argv.index("--")
        argv, command_argv = argv[:cut], argv[cut + 1:]
    args = parser.parse_args(argv)
    if args.command == "crypt-run" and args.command_argv:
        # REMAINDER swallowed the options that follow REPO (the real command was cut off above): parse them again, REPO last
        args = parser.parse_args([argv[0], *args.command_argv, args.repo])
    if args.command == "identity":
        return _parse_identity(parser, args)
    if args.command == "crypt-run":
        if not command_argv:
            parser.error("crypt-run needs a command after --, e.g.  genkey crypt-run REPO --email E -- make")
        args.command_argv = command_argv
    fd = getattr(args, "password_fd", None)
    if fd is not None and not 0 <= fd <= MAX_FD:
        parser.error(f"--password-fd must be a file descriptor number between 0 and {MAX_FD}")
    if args.command in {"bck-up", "wallet"}:
        return _parse_archive(parser, args)
    if args.command == "temp":
        if hasattr(args, "owner"):
            args.owner = args.owner or ""  # empty: temp.py reads GENKEY_TEMP_OWNER itself
        if temp_run:
            if not command_argv:
                parser.error("temp run needs a command after --, e.g.  genkey temp run --name N --dir PATH -- make")
            args.command_argv = command_argv
        if getattr(args, "temp_action", "") == "unlock":
            args.remain = _remain(parser, args.remain, None)
        return args  # no e-mail, no password
    if args.command == "local-memory-clean-up":
        if args.explore and args.archive_in_wallet:
            parser.error("--archive-in-wallet goes with a real clean or --dry-run, not --explore")
        return args  # no e-mail, no password (a real clean reads its own, _check_requester)
    if args.command in {"crypt-lock", "where"}:
        return args  # no e-mail, no password (a real clean reads its own, _check_requester)
    if args.command == "use":
        _merge(parser, args, "email", required=False)
        _merge(parser, args, "name", required=True)
        return args
    _merge(parser, args, "email", required=True)
    if args.command in GPG_COMMANDS:
        for field_name in ("gpg",):
            keyid = getattr(args, field_name, None)
            if keyid is not None:
                try:
                    setattr(args, field_name, _check_keyid(keyid))
                except KeyGenError as error:
                    parser.error(str(error))
        if getattr(args, "repo_name", None) is not None:
            try:
                args.repo_name = _check_crypt_name(args.repo_name)
            except KeyGenError as error:
                parser.error(str(error))
        return args
    if args.command in CRYPT_COMMANDS or args.command == "crypt-run":
        if args.command == "crypt-add":
            args.label = "crypt-add"
            if (args.attachment or args.wallet) and not args.from_wallet:
                parser.error("--attachment and --wallet go with --from-wallet")
            args.wallet = args.wallet or _wallet_names()[0]
        if args.command == "crypt-unlock":
            args.remain = _remain(parser, args.remain, None)
        if args.command == "crypt-run":
            args.remain = _remain(parser, args.remain, RUN_REMAIN)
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


def _parse_identity(parser: argparse.ArgumentParser, args: argparse.Namespace) -> argparse.Namespace:
    emails, fds = args.emails or [], args.password_fds or []
    for fd in fds:
        if not 0 <= fd <= MAX_FD:
            parser.error(f"--password-fd must be a file descriptor number between 0 and {MAX_FD}")
    if fds and len(fds) != len(emails):
        parser.error(f"give --password-fd once per --email ({len(emails)} e-mail(s), {len(fds)} descriptor(s)), or not at all")
    args.emails, args.fds = emails, fds
    return args


def _parse_archive(parser: argparse.ArgumentParser, args: argparse.Namespace) -> argparse.Namespace:
    """bck-up and wallet: one shape for both. Every usage error here is exit 2, before any password is read."""
    if args.command == "wallet":
        action = {"push": "create", "pull": "load"}[args.wallet_action]
        args.label = f"wallet {args.wallet_action}"
        args.to_wallet = args.from_wallet = args.wallet
        args.out = args.path = None
    else:
        action = args.bck_action
        args.label = f"bck-up {action}"
    args.action = action
    if action == "create":
        emails, fds = args.emails or [], args.password_fds or []
        if not emails:
            parser.error("--email is required")
    else:
        emails = args.emails or []
        if len(emails) != 1:
            parser.error("give --email once" if emails else "--email is required")
        fds = [] if args.password_fd is None else [args.password_fd]
        if args.command == "bck-up":
            if args.path and args.from_wallet:
                parser.error("give the archive PATH or --from-wallet, not both")
            if not args.path and not args.from_wallet:
                parser.error("give the archive PATH, or --from-wallet to take it from your wallet")
            if (args.pseudo or args.item or args.at) and not args.from_wallet:
                parser.error("--pseudo, --item and --at go with --from-wallet")
        if args.host is not None and not args.deploy:
            parser.error("--host goes with --deploy")
        if args.item and (args.pseudo or args.at):
            parser.error("--item names one archive: do not add --pseudo or --at")
        if args.at and not re.fullmatch(r"[0-9TZ]{1,16}", args.at):
            parser.error("--at is a start of the UTC moment, like 20261222 or 20261222T1645")
    for fd in fds:
        if not 0 <= fd <= MAX_FD:
            parser.error(f"--password-fd must be a file descriptor number between 0 and {MAX_FD}")
    if fds and len(fds) != len(emails):
        parser.error(f"give --password-fd once per --email ({len(emails)} e-mail(s), {len(fds)} descriptor(s)), or not at all")
    args.emails, args.fds = emails, fds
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


def _check_level(args: argparse.Namespace) -> dict[str, str]:
    """``{"level": label}`` for the KeyGen calls, or ``{}`` without ``--level`` (then every call is 1.0.0's).

    Raises ``KeyGenError`` (exit 1) before anything is asked or written; the shape of the label and the host or
    profile equal to it are refused by ``key_name``, in the call that makes the name.
    """
    if not args.level:
        return {}
    if not args.server or args.git_provider:
        raise KeyGenError("--level goes with --server only")
    return {"level": args.level}


def _create(args: argparse.Namespace) -> int:
    """Level 1 by default: a key for this machine. Level 2, --universal: also sealed in the UniversalKey."""
    fd = args.password_fd
    universal = args.universal or args.derived_passphrase or args.no_export
    level = _check_level(args)  # every refusal of the label comes before any prompt, file or UniversalKey
    key = KeyGen.ssh_key(args.git_provider, args.host, args.profile, args.server, **level)
    ssh_dir = Path(args.ssh_dir).expanduser() if args.ssh_dir else Path.home() / ".ssh"
    if not args.no_export and any((ssh_dir / name).exists() for name in (key.repo, key.repo + ".pub")):
        raise KeyGenError(f"an ssh key already exists: {ssh_dir / key.repo}")  # checked before the UniversalKey changes
    master = _new_secret(MASTER_PROMPT, fd) if universal else None
    kg = KeyGen(args.email, master) if master is not None else None
    if kg is not None:
        _guard_new_store(kg, fd, args.new_store)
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
        block = _config(args.git_provider, path, ssh_dir, args.server, args.user, args.deploy_key,
                        address=args.address, port=args.port, fd=fd, **level)
        if kg is not None:
            _record_host(kg, key.repo, block, machine=args.host, ssh_dir=ssh_dir)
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
                                          args.server, args.user, args.deploy_key, **level)
    print("\n" + message, file=sys.stderr)  # the next step, last
    return 0


def _guard_new_store(kg: KeyGen, fd: int | None, new_store: bool) -> None:
    """Before anything is written: other UniversalKeys exist and this e-mail and password open none, so ask."""
    target = kg.universal_path()
    if new_store or target.exists():
        return
    others = [f for f in KeyGen.store_files(target.parent) if f.kind == "ukey"]
    if not others:
        return
    if fd is not None:
        raise KeyGenError(f"no UniversalKey opens with this e-mail and master password; {len(others)} other(s) exist. "
                          "Nothing written. To start a new one on purpose, add --new-store")
    if not _interactive() or not _yes(NEW_STORE_PROMPT.format(n=len(others), directory=_tilde(target.parent))):
        raise KeyGenError("nothing written")


def _offer_switch(alias: str, name: str, ssh_dir: Path, fd: int | None) -> None:
    """The provider's Host block names another key: offer ``genkey use``, or say how (no question under --password-fd)."""
    mine = os.path.normpath(str(ssh_dir / name))
    named = KeyGen.host_identity_files(ssh_dir / "config", alias)
    if not named or mine in named:
        return
    other = os.path.basename(named[0])
    if fd is not None or not _interactive():
        print(f"Host {alias} uses {other}; to switch it: genkey use {name}")
        return
    if _yes(f"Host {alias} uses {other}. Switch it to this key? [y/N] "):
        try:
            _print_use(KeyGen.use_key(name, host=alias, ssh_dir=ssh_dir), name, ssh_dir)
        except KeyGenError as error:
            print(f"genkey: {error}", file=sys.stderr)


def _config(platform: str, key_path: Path, ssh_dir: Path, server: str = "", user: str = "", repo: str = "",
            *, address: str = "", port: int | None = None, fd: int | None = None, level: str = "") -> str | None:
    """Put the key's ``Host`` block in genkey's marked part of the config (D5); the block written, or None.

    A ``Host`` of the same alias outside the marks, or already in the part, is never changed (§2.1, S16): it is said,
    with the ``genkey use`` command. A config inside a git work tree is never written: the block is printed.
    """
    sshconfig = _sshconfig_module()
    extra = {"address": address, "port": port} if address else {}  # without them, the call is 1.0.0's
    labelled = {"level": level} if level else {}
    config = ssh_dir / "config"
    try:
        block = KeyGen.ssh_config(platform, key_path, server, user, repo, **extra, **labelled)  # checks every field before any write
        host = KeyGen.config_host(platform, server, repo, **labelled)
        written = False
        if not sshconfig.outside_part(config, host) and host not in sshconfig.read_part(config):
            part = {**sshconfig.read_part(config), host: block}
            if sshconfig.write_part(config, part) is None:
                raise KeyGenError(f"{config} sits inside a git work tree, so genkey writes nothing there. "
                                  f"Paste this block into your ssh config by hand:\n\n{block}")
            written = True
    except KeyGenError as error:  # the key is already written: say why the config is not, and carry on
        print(f"config  : not written: {error}")
        return None
    if written:
        print(f"config  : {config} now sends {host} to this key")
        return block
    print(f"config  : {config} already has a 'Host {host}' entry; left unchanged.\n"
          f"          To use this key there: genkey use {Path(key_path).name}")
    if address:  # the address goes to the terminal, never into a file
        print(f"          and its HostName line to {address}" + (f", its Port line to {port}" if port is not None else ""))
    _offer_switch(host, key_path.name, ssh_dir, fd)
    return None


def _record_host(kg: KeyGen, name: str, block: str | None, *, machine: str = "", ssh_dir: Path) -> None:
    """Seal the key's Host block in the index, in the same run and with no line printed (H6).

    ``block`` is the one just written; without it the block already in ``<ssh_dir>/config`` that names the key is
    adopted, if there is one. The index is never needed to open a key: a failure here is said on stderr, the key
    and its config stand, and ``genkey adopt`` records the block later.
    """
    try:
        deploy, index = _deploy_module(), _index_module().UkeyIndex.open(kg)
        before = index.hosts()
        if block is not None:
            deploy.record(kg, index, name, block, machine=machine)
        else:
            deploy.adopt(kg, index, names=[name], ssh_dir=ssh_dir)
        if index.hosts() != before:
            index.save(kg)
    except KeyGenError as error:
        print(f"genkey: the Host record was not saved ({safe_text(str(error))}): run genkey adopt later", file=sys.stderr)


def _make_universal(args: argparse.Namespace) -> int:
    """Level 1 to level 2: seal an existing key file in the UniversalKey. The file stays as it is."""
    fd = args.password_fd
    ssh_dir = Path(args.ssh_dir).expanduser() if args.ssh_dir else Path.home() / ".ssh"
    path = ssh_dir / args.name
    encrypted = KeyGen.key_file_is_encrypted(path)  # refuses a missing or foreign file before any prompt
    master = _new_secret(MASTER_PROMPT, fd)
    kg = KeyGen(args.email, master)
    _guard_new_store(kg, fd, args.new_store)
    passphrase = _secret(KEY_PROMPT.replace("(8+ characters)", "of this key file"), fd) if encrypted else None
    key = KeyGen.read_key(path, passphrase)
    try:
        check_not_master_password(passphrase, master)
    except KeyGenError:
        raise KeyGenError(f"this key file's passphrase is your master password: change it first with  ssh-keygen -p -f {path}") from None
    print(f"UNIVKEY : {kg.universal_add(key)}")
    print(f"{key.repo} is now universal: use it on any machine with  genkey export  or  genkey load.")
    print(f"Its file {path} is unchanged.")
    platform = KeyGen.platform_of(key.repo)
    if platform:
        _offer_switch(PLATFORMS[platform][0], key.repo, ssh_dir, fd)
    _record_host(kg, key.repo, None, ssh_dir=ssh_dir)  # the block of ~/.ssh/config that names this key, if any
    return 0


def _list(kg: KeyGen, args: argparse.Namespace) -> int:
    """The UniversalKey's keys, then the names in the crypt store (``<name>\\tgit-crypt``).

    A key line is ``NAME FINGERPRINT SSH ALIAS AGENT``, tab-separated; ``--public`` prints the public lines instead.
    """
    header: list[str] = []
    if args.file is not None:  # one given copy, or the user's own file: nothing else is read, nothing written
        path = Path(args.file).expanduser() if args.file else kg.universal_path()
        if not path.is_file():
            raise KeyGenError(f"no UniversalKey file: {path}")
        try:
            sealed = path.read_bytes()
            keys, level = kg.universal_open(sealed), kg.universal_level(sealed)
        except (KeyGenError, ValueError, KeyError, TypeError):
            raise KeyGenError(f"{path} does not open with this e-mail and master password") from None
        header, names = [f"file: {path}", f"opens: level {level}, {len(keys)} key(s)"], []
    else:
        has_crypt = kg.crypt_path().exists()
        if not kg.universal_path().exists() and not has_crypt:
            raise KeyGenError(f"no UniversalKey for this e-mail and master password: {kg.universal_path()} does not exist")
        keys = kg.universal_keys() if kg.universal_path().exists() else []
        names = kg.crypt_names() if has_crypt and not args.public else []
    if args.public:
        for line in header:
            print(line, file=sys.stderr)  # stdout stays one public line per key
        for key in keys:
            print(f"{key.public} {kg.login}")  # exactly what export writes to ~/.ssh/NAME.pub
        return 0
    for line in header:
        print(line)
    ssh_dir = Path(args.ssh_dir).expanduser() if args.ssh_dir else Path.home() / ".ssh"
    hosts = KeyGen.config_identities(ssh_dir / "config")
    loaded = KeyGen.agent_blobs()
    for key in keys:
        mine = os.path.normpath(str(ssh_dir / key.repo))
        alias = next((host for host, paths in hosts if mine in paths), "-")
        platform = KeyGen.platform_of(key.repo)
        if alias == "-" and platform:
            provider = PLATFORMS[platform][0]
            if any(host.lower() == provider and paths for host, paths in hosts):
                alias = f"!{provider}"
        present = "ssh" if (ssh_dir / key.repo).exists() else "-"
        agent = "loaded" if key.public.split()[1] in loaded else "-"
        print(f"{key.repo}\t{key.fingerprint}\t{present}\t{alias}\t{agent}")
    for name in names:
        print(f"{name}\tgit-crypt")
    return 0


def _where(args: argparse.Namespace) -> int:
    """The sealed files of the store folder, with no password and no secret; what to copy to a wallet."""
    base = os.environ.get(UNIVERSAL_KEY_DIR_ENV)
    directory = Path(base) if base else Path.home() / UNIVERSAL_KEY_DIR
    files = KeyGen.store_files(directory)
    print(f"store: {_tilde(directory)}")
    if not files:
        print("none yet: no sealed file here. Make the first with: genkey create --email EMAIL --universal")
        return 0
    ukeys = [f for f in files if f.kind == "ukey"]
    print(f"UniversalKeys: {len(ukeys)}")
    print("KIND\tFILE\tSIZE\tMODE\tCHANGED")
    for f in files:
        changed = datetime.datetime.fromtimestamp(f.mtime).strftime("%Y-%m-%d %H:%M")
        print(f"{f.kind}\t{f.path.name}\t{f.size}\t{f.mode:04o}\t{changed}")
    for f in files:
        if f.mode != 0o600:
            print(f"warning: {f.path.name} has mode {f.mode:04o}, expected 0600")
    folder_mode = directory.stat().st_mode & 0o777
    if folder_mode != 0o700:
        print(f"warning: {_tilde(directory)} has mode {folder_mode:04o}, expected 0700")
    if inside_git_worktree(directory):
        print("warning: the store is inside a git work tree (S5)")
    if len(ukeys) >= 2:
        print(f"note: {len(ukeys)} UniversalKeys: one e-mail and master password per person; "
              "several mean a second store was started")
    wallet = [f for f in files if f.kind in {"ukey", "crypt", "id", "gpg"}
              and (args.since is None or datetime.datetime.fromtimestamp(f.mtime).date() >= args.since)]
    print("copy to your wallet: " + ("all" if args.since is None else f"changed since {args.since.isoformat()}"))
    for f in wallet:
        print(f"  {f.path.name}")
    if not wallet:
        print("  none")
    return 0


def _store_directory() -> Path:
    base = os.environ.get(UNIVERSAL_KEY_DIR_ENV)
    return Path(base) if base else Path.home() / UNIVERSAL_KEY_DIR


def _read_passwords(args: argparse.Namespace) -> list[str]:
    """One master password per e-mail, in order: from its descriptor, else a prompt. Each is read once (D6, S6)."""
    if args.fds:
        return [_fd_line(fd) for fd in args.fds]
    return [getpass.getpass(f"Master password for {email}: ") for email in args.emails]


def _open_identity(email: str, password: str, main: bool) -> KeyGen:
    """The UniversalKey of this e-mail must open with this password: a typo seals and fetches nothing."""
    kg = KeyGen(email, password)
    path = kg.universal_path()
    try:
        kg.universal_open(path.read_bytes())
    except (OSError, KeyGenError, ValueError, KeyError, TypeError):
        text = "no UniversalKey opens with this e-mail and master password: nothing made"
        raise KeyGenError(text if main else f"{safe_text(email)}: {text}") from None
    return kg


def _check_wallet_tool(args: argparse.Namespace, wallet_name: str):
    """The adapter of the wallet, its tool found and unlocked, before any wallet call that writes or reads."""
    adapter = _wallet_module().get_adapter(wallet_name)
    if shutil.which(WALLET_TOOLS.get(wallet_name, wallet_name)) is None:
        raise KeyGenError(_BW_ABSENT)
    if not adapter.available():
        raise KeyGenError(_BW_LOCKED.format(action=args.label))
    return adapter


def _archive_target(out: str | None, name: str, suffix: str) -> Path:
    """Where the archive file ``name`` goes: never in a git work tree, the store, or over a file.

    Called once before any password with a stand-in name (the uid is not known yet), then again with the real one.
    """
    given = Path(out).expanduser() if out is not None else None
    target = given / name if given is not None and given.is_dir() else (given or Path.cwd() / name)
    target = Path(os.path.abspath(target))
    folder = target.parent
    if inside_git_worktree(folder):
        raise KeyGenError(f"refusing to write an archive inside a git work tree: {safe_text(str(folder))}")
    store = Path(os.path.realpath(_store_directory()))
    real = Path(os.path.realpath(folder))
    if real == store or store in real.parents:
        raise KeyGenError("refusing to write an archive inside the store folder")
    if not target.name.endswith(suffix):
        raise KeyGenError(f"the archive file name must end with {suffix}")
    if os.path.lexists(target):
        raise KeyGenError(f"{safe_text(target.name)} already exists: choose another --out")
    return target


def _write_archive(target: Path, data: bytes) -> None:
    """0600 from the first byte, atomic, and never over an existing file (a hard link fails where a rename would replace)."""
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(tmp, target)
    except FileExistsError:
        raise KeyGenError(f"{safe_text(target.name)} already exists: choose another --out") from None
    except OSError as error:
        raise KeyGenError(f"cannot write {safe_text(str(target))}: {safe_text(error.strerror or 'error')}") from None
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


class _Name:
    """The label (``--pseudo``, else the first e-mail, whole) and the archive's names, resolved once.

    The label and the item title (the only name that holds an e-mail) are known at once; the file and
    attachment name ``<TS>-<uid>.bck.ukey`` needs the main identity's uid, set with ``bind`` once it is open.
    """

    def __init__(self, archive, pseudo: str | None, email: str, moment: datetime.datetime) -> None:
        self._archive, self._moment = archive, moment
        self.pseudo = archive.check_pseudo(pseudo) if pseudo else archive.default_pseudo(email)
        self.title = archive.item_title(self.pseudo, moment)
        self.suffix = archive.ARCHIVE_SUFFIX
        self.name = archive.archive_name("0" * 64, moment)  # a stand-in until ``bind``

    def bind(self, uid: str) -> None:
        self.name = self._archive.archive_name(uid, self._moment)


def _bck_create(args: argparse.Namespace) -> int:
    """bck-up create and wallet push, in the frozen order (AdditionalSpecs 2.4, A7); every refusal comes before a write."""
    archive = _archive_module()
    moment = _utc_now().replace(microsecond=0)  # the file name's TS and the manifest's date are this one moment
    label = _Name(archive, args.pseudo, args.emails[0], moment)
    if not args.to_wallet:
        _archive_target(args.out, label.name, label.suffix)  # a first look before any password; the name is final below
    passwords = _read_passwords(args)
    kgs = [_open_identity(email, password, main=i == 0) for i, (email, password) in enumerate(zip(args.emails, passwords))]
    label.bind(kgs[0].uid)
    target = None if args.to_wallet else _archive_target(args.out, label.name, label.suffix)
    adapter = _check_wallet_tool(args, args.to_wallet) if args.to_wallet else None
    for position in range(len(kgs)):  # the rank only: never an e-mail beside a uid on the screen (S6)
        print("main identity: opens its UniversalKey" if position == 0 else f"identity {position + 1}: opens its UniversalKey")
    data, names = archive.pack_store(kgs[0], pseudo=label.pseudo, others=kgs[1:], now=lambda: moment)
    if target is not None:
        _write_archive(target, data)
    else:
        adapter.push(label.title, label.name, data)
    for name in names:
        print(f"packed {safe_text(name)}")
    print(f"archive: {label.name}, {len(names)} file(s), sha256 {hashlib.sha256(data).hexdigest()}")
    if target is not None:
        print(f"written to {safe_text(str(target))}")
    else:
        print(f"wallet: {adapter.name}, one item added (made {label.title.split('-', 1)[0]})")
    return 0


def _read_archive_file(path: str) -> bytes:
    try:
        with open(Path(path).expanduser(), "rb") as handle:
            data = handle.read(ARCHIVE_READ_MAX + 1)
    except OSError:
        raise KeyGenError(f"cannot read {safe_text(path)}") from None
    if len(data) > ARCHIVE_READ_MAX:
        raise KeyGenError(f"cannot read {safe_text(path)}: more than 256 MiB")
    return data


def _capped_names(names: list[str], limit: int = 10) -> str:
    """At most ``limit`` names, each through ``safe_text``, then ``... and N more``."""
    text = ", ".join(safe_text(n) for n in names[:limit])
    return text + (f", ... and {len(names) - limit} more" if len(names) > limit else "")


def _fetch_archive(args: argparse.Namespace, archive) -> bytes:
    """The sealed archive from PATH, or from the wallet: the named item, else the newest of the label (or of --at)."""
    if not args.from_wallet:
        return _read_archive_file(args.path)
    adapter = _check_wallet_tool(args, args.from_wallet)
    wallet = _wallet_module()
    chosen = args.item
    if not chosen:
        label = archive.check_pseudo(args.pseudo) if args.pseudo else archive.default_pseudo(args.emails[0])
        held = adapter.names()
        hits = archive.select_archives(held, label, args.at)
        if not hits:
            listing = _capped_names(sorted(held, reverse=True))
            if not held:
                raise wallet.WalletError("the wallet holds no archive")
            if args.at and archive.select_archives(held, label):
                moments = _capped_names(sorted((archive.parse_item_title(n)[0] for n in archive.select_archives(held, label)),
                                               reverse=True))
                raise wallet.WalletError(f"the wallet holds no archive of {safe_text(label)} at {safe_text(args.at)}; "
                                         f"it holds those made at: {moments}")
            raise wallet.WalletError(f"the wallet holds no archive of {safe_text(label)}; it holds: {listing}")
        chosen = hits[0]
    parsed = archive.parse_item_title(chosen)
    print(f"using the archive made at {parsed[0]}" if parsed else "using the item you named")
    return adapter.pull(chosen)


def _bck_load(args: argparse.Namespace) -> int:
    """bck-up load and wallet pull: needs the e-mail and password only; the archive says its own pseudo (D3)."""
    archive = _archive_module()
    kg = KeyGen(args.emails[0], _read_passwords(args)[0])
    sealed = _fetch_archive(args, archive)
    info = archive.archive_info(kg, sealed)  # opens and checks the whole archive: nothing is written yet
    done = archive.unpack_store(kg, sealed, force=args.force)
    for name, status in done:
        shown = f"replaced; the old one is {safe_text(name)}.bak" if status.startswith("kept") else status
        print(f"unpacked {safe_text(name)} ({shown})")
    print(f"made {info.made}")
    code = _where(argparse.Namespace(since=None))
    if args.deploy:  # the load succeeded: the same e-mail and master password, asked once
        code = _deploy_run(kg, host=args.host, names=[], dry_run=False, ssh_dir=None) or code
    return code


def _ssh_dir(text: str | None) -> Path:
    return Path(text).expanduser() if text else Path.home() / ".ssh"


def _deploy_run(kg: KeyGen, *, host: str | None, names: list[str], dry_run: bool, ssh_dir: Path | None) -> int:
    """``genkey deploy`` once the master password is known (H6): the plan first, then the writes, then the lines.

    Names, aliases and statuses only: no address, e-mail or uid. The warning comes before anything is written.
    """
    deploy, index_module, sshconfig = _deploy_module(), _index_module(), _sshconfig_module()
    if not kg.universal_path().exists():
        raise KeyGenError(f"no UniversalKey for this e-mail and master password: {kg.universal_path()} does not exist")
    where = ssh_dir or Path.home() / ".ssh"
    host = host or deploy.short_host()
    index = index_module.UkeyIndex.open(kg)
    before = index.hosts()
    plan = deploy.deploy(kg, index, host=host, names=names, ssh_dir=where, dry_run=True)  # writes nothing: counts the keys
    print(f"deploy for host {safe_text(host)}: {len(plan)} key(s)")
    sys.stdout.flush()
    if dry_run:
        lines = plan
    else:
        print("warning: deploy writes keys to this machine's disk; to keep nothing on disk use genkey load", file=sys.stderr)
        sys.stderr.flush()
        lines = deploy.deploy(kg, index, host=host, names=names, ssh_dir=where)
        if index.hosts() != before:  # a key gone from the UniversalKey leaves the index (D4)
            index.save(kg)
    for line in lines:
        name = safe_text(line.name)
        if line.status == "no record":
            print(f"no record {name}: run genkey adopt on a machine that has it")
        elif line.status == "no key":
            print(f"no key {name}: not in the UniversalKey")
        elif line.status == "kept":
            print(f"{'would keep' if dry_run else 'kept'} {name}: {safe_text(line.detail)}")
        elif line.status == "written" and dry_run:
            print(f"would write {name}")
        else:
            print(f"{line.status} {name}")
    if dry_run:
        return 0
    placed = sorted({line.alias for line in lines if line.status in {"written", "already there"} and line.alias})
    if placed:
        config = where / "config"
        backup = " (the old one is config.bak)" if config.with_name("config.bak").exists() else ""
        print(f"config: {len(sshconfig.read_part(config))} block(s) in genkey's part of ~/.ssh/config{backup}")
        for alias in placed:
            print(f"test: ssh {safe_text(alias)}")
    return 0


def _deploy(args: argparse.Namespace) -> int:
    master = _secret(MASTER_PROMPT, args.password_fd)
    kg = KeyGen(args.email, master)
    return _deploy_run(kg, host=args.host, names=args.names, dry_run=args.dry_run,
                       ssh_dir=_ssh_dir(args.ssh_dir) if args.ssh_dir else None)


def _adopt(args: argparse.Namespace) -> int:
    """Record the Host blocks of keys the UniversalKey holds, from ``<ssh_dir>/config``: no block and no key file changes."""
    kg = KeyGen(args.email, _secret(MASTER_PROMPT, args.password_fd))
    if not kg.universal_path().exists():
        raise KeyGenError(f"no UniversalKey for this e-mail and master password: {kg.universal_path()} does not exist")
    index = _index_module().UkeyIndex.open(kg)
    before = index.hosts()
    lines = _deploy_module().adopt(kg, index, names=args.names, ssh_dir=_ssh_dir(args.ssh_dir))
    if index.hosts() != before:
        index.save(kg)
    for line in lines:
        name = safe_text(line.name)
        if line.status == "recorded":
            print(f"recorded {name} (Host {safe_text(line.alias)})")
        elif line.status == "no block":
            print(f"no block {name}")
        elif line.status == "no key":
            print(f"no key {name}: not in the UniversalKey")
        else:
            print(f"{line.status} {name}")
    print(f"adopt: {sum(1 for line in lines if line.status == 'recorded')} recorded")
    return 0


def _bck(args: argparse.Namespace) -> int:
    return _bck_create(args) if args.action == "create" else _bck_load(args)


def _print_use(report: UseReport, name: str, ssh_dir: Path) -> int:
    """Print what ``KeyGen.use_key`` did; the exit status says whether the forge knows the key."""
    if not report.changed:
        print(f"Host {report.host} already uses {name}: nothing to change")
    elif report.backup is None:
        print(f"Host {report.host}: block added to {report.config_path}\n  after : {report.after.strip()}")
    else:
        print(f"Host {report.host}: IdentityFile changed\n  before: {report.before.strip() or '(none)'}\n"
              f"  after : {report.after.splitlines()[0].strip()}\nbackup: {report.backup}")
    platform = KeyGen.platform_of(name)
    if report.test == "authenticated":
        print(f"authenticated as {report.account}" if report.account else "authenticated")
    elif report.test == "unknown-key":
        public_path = ssh_dir / f"{name}.pub"
        line = public_path.read_text(encoding="utf-8").strip() if public_path.exists() else ""
        print(f"the forge does not know this key: paste this line at {PLATFORMS[platform][1]}\n{line}", file=sys.stderr)
        return 1
    elif report.test == "offline":
        print(f"could not reach {PLATFORMS[platform][0]}: the config change stands; "
              f"test later with: ssh -T {report.host}")
    elif report.test == "server":
        print(f"try: ssh {report.host}")
    return 0


def _use(args: argparse.Namespace) -> int:
    """genkey use NAME: export the key first when it is not in ~/.ssh, then point one Host block to it."""
    fd = args.password_fd
    ssh_dir = Path(args.ssh_dir).expanduser() if args.ssh_dir else Path.home() / ".ssh"
    name = args.name
    alias = args.host_alias or KeyGen.alias_of(name, ssh_dir)
    if not alias:  # said before any secret is asked
        raise KeyGenError(f"cannot tell which Host {name} belongs to: give --host ALIAS")
    if not (ssh_dir / name).exists():
        if not args.email:
            raise KeyGenError(f"{ssh_dir / name} does not exist. To use a key you already have, give its name (see: genkey list --email E); "
                f"to export {name} from your UniversalKey, give --email")
        master = _secret(MASTER_PROMPT, fd)
        kg = KeyGen(args.email, master)
        if not kg.universal_path().exists():
            raise KeyGenError(f"no UniversalKey for this e-mail and master password: {kg.universal_path()} does not exist")
        found = kg.find(name)
        if not found:
            raise KeyGenError("no such key in the UniversalKey")
        own = None if args.derived_passphrase else _own_passphrase(fd, master)
        print(f"exported {kg.write(found[0], ssh_dir, passphrase=own)}")
    report = KeyGen.use_key(name, host=alias, ssh_dir=ssh_dir, test=not args.no_test)
    return _print_use(report, name, ssh_dir)


def _early_export_check(args: argparse.Namespace) -> None:
    """A key already in the ssh folder is refused before any secret is asked."""
    ssh_dir = Path(args.ssh_dir).expanduser() if args.ssh_dir else Path.home() / ".ssh"
    if not any((ssh_dir / f"{args.name}{suffix}").exists() for suffix in ("", ".pub")):
        return
    message = f"{args.name} is already in {'~/.ssh' if not args.ssh_dir else ssh_dir}: nothing to export."
    alias = KeyGen.alias_of(args.name, ssh_dir)
    if alias and os.path.normpath(str(ssh_dir / args.name)) not in KeyGen.host_identity_files(ssh_dir / "config", alias):
        message += f" To make {alias} use it: genkey use {args.name}"
    raise KeyGenError(message)


def _relock_warning(at: datetime.datetime) -> None:
    """S10, S13: always said on stderr first, with the end time the plan will have."""
    print("warning: the git-crypt key stays in .git/git-crypt/ of this repository until it relocks at "
          f"{at.strftime('%H:%M:%S')} or until genkey crypt-lock", file=sys.stderr)
    sys.stderr.flush()


def _relock_line(report) -> str:
    """``relock: HH:MM:SS (in N minutes, by systemd timer)``; a replaced timer is said (D8)."""
    how = "systemd timer" if report.mechanism == "systemd" else "background helper"
    when = f"{report.relock_at.strftime('%H:%M:%S')} (in {report.minutes} minutes, by {how})"
    return f"relock: replaced the earlier timer; {when}" if report.replaced else f"relock: {when}"


def _crypt_add_from_wallet(args: argparse.Namespace, repo: Path, name: str, unlocked: bool) -> int:
    """crypt-add --from-wallet: every refusal before the password and before any change, then the key goes wallet to store."""
    if unlocked:
        raise GitCryptError(f"{name} is already unlocked: run genkey crypt-add without --from-wallet")
    adapter = _check_wallet_tool(args, args.wallet)
    fd = args.password_fd
    master = _secret(MASTER_PROMPT, fd)  # getpass or --password-fd, never the clipboard (S14)
    kg = KeyGen(args.email, master)
    if not kg.crypt_path().exists() and fd is None and getpass.getpass("Again: ") != master:
        raise KeyGenError("the two entries differ")  # this password makes the store: typed twice
    stored = _secret_module().adopt_from_wallet(kg, repo, adapter, args.from_wallet, name=args.attachment,
                                                repo_name=args.repo_name)
    print(f"stored {safe_text(stored)} in the crypt store (key read from the wallet, no file made)")
    print(f"{safe_text(stored)} is locked again")
    return 0


def _crypt_unlock(args: argparse.Namespace, repo: Path, name: str, unlocked: bool) -> int:
    """crypt-unlock: the key from the store, unlocked, and a relock by a timer (S13); a second --remain replaces it."""
    minutes = args.remain if args.remain is not None else DEFAULT_REMAIN
    if unlocked:
        if args.remain is None:
            print(f"{name} is already unlocked; left as it is.")
            return 0
        _relock_warning(_now() + datetime.timedelta(minutes=minutes))
        report = GitCrypt.schedule_relock(repo, minutes)  # no password: nothing is read from the store
        print(f"{name} is already unlocked")
        print(_relock_line(report))
        return 0
    kg = KeyGen(args.email, _secret(MASTER_PROMPT, args.password_fd))
    record = _gpg_record_if_no_symmetric_key(kg, name)
    if record is not None:  # the GPG path: no symmetric key is held, the key of the gpg file unlocks
        _relock_warning(_now() + datetime.timedelta(minutes=minutes))
        report = GitCrypt.unlock_timed(repo, b"", minutes, unlocker=lambda tree: gpg.unlock(tree, record))
        print(f"unlocked {safe_text(name)}")
        print(_relock_line(report))
        return 0
    if not kg.crypt_path().exists():
        raise KeyGenError(f"no crypt store for this e-mail and master password: {kg.crypt_path()} does not exist")
    key = kg.crypt_get(name)
    _relock_warning(_now() + datetime.timedelta(minutes=minutes))
    report = GitCrypt.unlock_timed(repo, key, minutes)
    print(f"unlocked {name}")
    print(_relock_line(report))
    return 0


def _gpg_record_if_no_symmetric_key(kg: KeyGen, name: str):
    """The GPG record of ``name`` when the crypt store holds no symmetric key for it and the gpg file holds a record, else None."""
    if kg.crypt_path().exists() and name in kg.crypt_names():
        return None
    return kg.gpg_get(name) if name in kg.gpg_names() else None



def _crypt_run(args: argparse.Namespace) -> int:
    """crypt-run [REPO] -- COMMAND: unlock, run, relock in a finally; the status is the command's (A5, S13)."""
    repo = Path(args.repo).expanduser()
    name = args.repo_name or GitCrypt.repo_name(repo)
    unlocked = GitCrypt.is_unlocked(repo)
    kg = KeyGen(args.email, _secret(MASTER_PROMPT, args.password_fd))
    record = _gpg_record_if_no_symmetric_key(kg, name)
    if not kg.crypt_path().exists() and record is None:
        raise KeyGenError(f"no crypt store for this e-mail and master password: {kg.crypt_path()} does not exist")
    key = b"" if record is not None else kg.crypt_get(name)
    timer_set = False
    if not unlocked:  # a fallback timer, so that a killed genkey still ends locked; a repository found open is left open
        try:
            GitCrypt.schedule_relock(repo, args.remain)
            timer_set = True
        except GitCryptError as error:
            print(f"warning: no fallback relock could be set: {safe_text(str(error))}", file=sys.stderr)
    try:
        if record is not None:  # the GPG key unlocks; the timer, the relock and the exit status are GitCrypt.run's
            return GitCrypt.run(repo, b"", list(args.command_argv), unlocker=lambda tree: gpg.unlock(tree, record))
        return GitCrypt.run(repo, key, list(args.command_argv))
    finally:
        if timer_set:
            _end_fallback_timer(repo)


def _end_fallback_timer(repo: Path) -> None:
    """The command ended: cancel the fallback timer this call set, but only if the repository is closed again
    (a skipped relock keeps the timer as the safety net). Whatever fails here never changes the exit status."""
    try:
        if not GitCrypt.is_unlocked(repo):
            GitCrypt.cancel_relock(repo)
    except Exception:  # noqa: BLE001, S110
        pass


def _crypt(args: argparse.Namespace) -> int:
    """crypt-init, crypt-add and crypt-unlock: the repository and its name are checked before the password is asked."""
    repo = Path(args.repo).expanduser()
    name = args.repo_name or GitCrypt.repo_name(repo)
    unlocked = GitCrypt.is_unlocked(repo)
    if args.command == "crypt-add" and args.from_wallet:
        return _crypt_add_from_wallet(args, repo, name, unlocked)
    if args.command == "crypt-unlock":
        return _crypt_unlock(args, repo, name, unlocked)
    if args.command == "crypt-add" and not unlocked:
        raise KeyGenError(f"{repo} is not unlocked: unlock it first, then  genkey crypt-add")
    fd = args.password_fd
    master = _secret(MASTER_PROMPT, fd)
    kg = KeyGen(args.email, master)
    exists = kg.crypt_path().exists()
    if not exists and fd is None and getpass.getpass("Again: ") != master:
        raise KeyGenError("the two entries differ")  # this password makes the store: typed twice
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


# ---- GPG mode (ticket GitCryptGpg, AdditionalSpecs 2.6): the commands only collect, check, call and print ----

_NO_KEY = "the public key file holds no usable key"
_KEYID = re.compile(r"(?:0x)?([0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})")


def _check_keyid(text: str) -> str:
    """A key id (16 hex digits) or a fingerprint (40), any case, upper-cased; anything else is a usage error."""
    found = _KEYID.fullmatch(text.strip())
    if not found:
        raise KeyGenError("--gpg is a key id (16 hex digits) or a fingerprint (40), e.g. 0123456789ABCDEF")
    return found.group(1).upper()


def _crc24(data: bytes) -> int:
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def _armored(public: bytes) -> str:
    """The public key as ASCII armor: as it is when it already is, else wrapped (a public key is no secret)."""
    if public.lstrip().startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"):
        return public.decode("ascii", "replace").strip()
    body = base64.b64encode(public).decode("ascii")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    check = base64.b64encode(_crc24(public).to_bytes(3, "big")).decode("ascii")
    return "\n".join(["-----BEGIN PGP PUBLIC KEY BLOCK-----", "", *lines, "=" + check, "-----END PGP PUBLIC KEY BLOCK-----"])


def _binary_public_key(data: bytes) -> bytes:
    """The binary packets of a public key file, armored or not; a secret key or anything else is refused."""
    head = data.lstrip()[:60]
    if head.startswith(b"-----BEGIN"):
        if not head.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"):
            raise KeyGenError(_NO_KEY)
        body, state = [], 0  # 0: before, 1: headers, 2: base64
        for line in data.decode("ascii", "replace").splitlines():
            if state == 0:
                state = 1 if line.startswith("-----BEGIN") else 0
            elif state == 1:
                if not line.strip():
                    state = 2
            elif line.startswith(("=", "-----")):
                break
            else:
                body.append(line.strip())
        try:
            return base64.b64decode("".join(body), validate=True)
        except ValueError:
            raise KeyGenError(_NO_KEY) from None
    return data


def _public_key_fingerprint(data: bytes) -> str:
    """The fingerprint (40 upper-case hex) of a version 4 public key, read from its first packet; no gpg run, no secret."""
    raw = _binary_public_key(data)
    try:
        first = raw[0]
        if not first & 0x80:
            raise KeyGenError(_NO_KEY)
        if first & 0x40:
            tag, length = first & 0x3F, raw[1]
            if length < 192:
                offset = 2
            elif length < 224:
                length, offset = ((length - 192) << 8) + raw[2] + 192, 3
            elif length == 255:
                length, offset = int.from_bytes(raw[2:6], "big"), 6
            else:
                raise KeyGenError(_NO_KEY)
        else:
            tag, kind = (first >> 2) & 0xF, first & 3
            sizes = {0: 1, 1: 2, 2: 4}
            if kind not in sizes:
                raise KeyGenError(_NO_KEY)
            length, offset = int.from_bytes(raw[1:1 + sizes[kind]], "big"), 1 + sizes[kind]
        body = raw[offset:offset + length]
        if tag != 6 or len(body) != length or body[0] != 4:
            raise KeyGenError(_NO_KEY)
    except IndexError:
        raise KeyGenError(_NO_KEY) from None
    return hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body, usedforsecurity=False).hexdigest().upper()


def _read_public_key(path: str) -> tuple[str, bytes]:
    """A public key file: its fingerprint and its bytes, checked before any change."""
    try:
        data = Path(path).expanduser().read_bytes()
    except OSError:
        raise KeyGenError(f"cannot read the public key file {safe_text(path)}") from None
    if not data or len(data) > 1 << 20:
        raise KeyGenError(_NO_KEY)
    return _public_key_fingerprint(data), data


def _gpg_repo(args: argparse.Namespace, *, work_tree: bool = True) -> tuple[Path, str]:
    """The folder and the name of the repository, before any password: a work tree, and OWNER/NAME."""
    repo = Path(args.repo).expanduser()
    if work_tree and not (repo / ".git").exists():
        raise KeyGenError(f"{safe_text(str(repo))} is not a git work tree")
    return repo, args.repo_name or GitCrypt.repo_name(repo)


def _need_unlocked(repo: Path, name: str) -> None:
    if not GitCrypt.is_unlocked(repo):
        raise KeyGenError(f"{safe_text(name)} is locked: unlock it first with genkey crypt-unlock")


def _gpg_record(kg: KeyGen, name: str):
    if name not in kg.gpg_names():
        raise KeyGenError(f"{safe_text(name)} has no GPG key in this store: run genkey gpg-create first")
    return kg.gpg_get(name)


def _match_keyid(keyid: str, fingerprints) -> list[str]:
    """Every fingerprint that ``keyid`` (16 or 40 hex digits) names."""
    return [fp for fp in fingerprints if fp.upper().endswith(keyid)]


def _gpg_create(args: argparse.Namespace) -> int:
    _repo, name = _gpg_repo(args, work_tree=False)
    fd = args.password_fd
    master = _secret(MASTER_PROMPT, fd)  # asked once; typed twice only when it would start a store with no sealed file
    kg = KeyGen(args.email, master)
    if (fd is None and not kg.gpg_path().exists() and not kg.crypt_path().exists() and not kg.universal_path().exists()
            and getpass.getpass("Again: ") != master):
        raise KeyGenError("the two entries differ")
    if name in kg.gpg_names():
        raise KeyGenError(f"{safe_text(name)} already has a GPG key in this store: nothing made")
    record = gpg.make_key(name)
    kg.gpg_put(name, record)
    print(f"created a GPG key for {safe_text(name)}")
    print(f"fingerprint {record.fingerprint}")
    print("public key (give it to whoever adds you):")
    print(_armored(record.public))
    return 0


def _gpg_list(args: argparse.Namespace) -> int:
    kg = KeyGen(args.email, _secret(MASTER_PROMPT, args.password_fd))
    names = kg.gpg_names()
    if not names:
        print("no GPG key in this store")
        return 0
    for name in names:
        record = kg.gpg_get(name)
        print(f"{safe_text(name)}  {record.fingerprint}  {record.created}")
    return 0


def _gpg_add_user(args: argparse.Namespace) -> int:
    repo, name = _gpg_repo(args)
    public: bytes | None = None
    fingerprint = ""
    if args.public_key:  # read and checked before the password is asked
        fingerprint, public = _read_public_key(args.public_key)
    if (repo / ".git-crypt").exists():  # a repository git-crypt has not touched is set up by the first user; else it must be open
        _need_unlocked(repo, name)
    kg = KeyGen(args.email, _secret(MASTER_PROMPT, args.password_fd))
    record = _gpg_record(kg, name)
    if args.gpg:
        if _match_keyid(args.gpg, [record.fingerprint]):
            fingerprint = record.fingerprint
        else:
            held = _match_keyid(args.gpg, record.users)
            if len(held) != 1:
                raise KeyGenError(f"no key {args.gpg} for {safe_text(name)} in this store: give --public-key FILE")
            fingerprint = held[0]
            public = record.users[fingerprint]
    public_given = None if fingerprint == record.fingerprint else public
    if fingerprint in gpg.users(repo):
        raise KeyGenError(f"{fingerprint} is already a user of {safe_text(name)}")
    done = gpg.add_user(repo, record, public=public_given)
    if public_given is not None and done not in record.users:  # kept, so a later rotation can add this user again
        users = {**record.users, done: public_given}
        try:
            kg.gpg_put(name, dataclasses.replace(record, users=users), replace=True)
        except KeyGenError as error:
            print(f"warning: the public key of {done} was not kept in your store ({safe_text(str(error))}): "
                  "give it again with --public-key before a rotation", file=sys.stderr)
    print(f"added {done} to {safe_text(name)}")
    return 0


def _gpg_remove_user(args: argparse.Namespace) -> int:
    repo, name = _gpg_repo(args)
    _need_unlocked(repo, name)
    kg = KeyGen(args.email, _secret(MASTER_PROMPT, args.password_fd))
    record = _gpg_record(kg, name)
    found = _match_keyid(args.gpg, gpg.users(repo))
    if len(found) != 1:
        raise KeyGenError(f"{args.gpg} is not a user of {safe_text(name)}")
    fingerprint = found[0]
    report = gpg.remove_user(repo, record, fingerprint, rotate=not args.no_rotate)
    if report.rotated:
        print(f"removed {fingerprint} from {safe_text(name)}")
        print(f"rotated the repository key: {len(report.remaining)} user(s) remain, every file re-encrypted, committed")
        print(f"warning: {fingerprint} keeps anything it already read, and the old history stays readable with the old key: "
              "change the secrets inside")
    else:
        print(f"removed {fingerprint} from {safe_text(name)} (committed)")
        print("warning: --no-rotate revokes nothing already granted: the old key still opens the old history "
              "and every clone that holds it")
    return 0


def _gpg_migrate(args: argparse.Namespace) -> int:
    repo, name = _gpg_repo(args)
    publics = [_read_public_key(path) for path in args.public_key]  # every file checked before the password
    kg = KeyGen(args.email, _secret(MASTER_PROMPT, args.password_fd))
    if not (kg.crypt_path().exists() and name in kg.crypt_names()):
        raise KeyGenError(f"{safe_text(name)} holds no symmetric key in the crypt store: nothing to move")
    record = _gpg_record(kg, name)
    key = kg.crypt_get(name)
    was_unlocked = GitCrypt.is_unlocked(repo)
    report = gpg.migrate(repo, record, key, [data for _fp, data in publics])
    if not was_unlocked:  # migrate leaves the repository open with the new key: closed by default (S13)
        try:
            skipped = GitCrypt.lock_all(repo).skipped
            why = skipped[0][1] if skipped else ""
        except GitCryptError as error:
            why = str(error)
        if why:
            print(f"warning: {safe_text(name)} could not be locked again: {safe_text(why)}; run genkey crypt-lock", file=sys.stderr)
    kept = {fp: data for fp, data in publics if fp != record.fingerprint and fp not in record.users}
    if kept:
        try:
            kg.gpg_put(name, dataclasses.replace(record, users={**record.users, **kept}), replace=True)
        except KeyGenError as error:
            print(f"warning: the public keys of the other users were not kept in your store ({safe_text(str(error))}): "
                  "give them again with crypt-add-user --public-key before a rotation", file=sys.stderr)
    dropped = kg.crypt_remove(name)
    print(f"moved {safe_text(name)} to GPG mode: new repository key, {len(report.remaining)} user(s), committed")
    if dropped:
        print(f"removed the symmetric key of {safe_text(name)} from the crypt store")
    print("warning: the old key still opens the old history and any clone that holds it: change the secrets inside")
    return 0


def _gpg_users(args: argparse.Namespace) -> int:
    repo, name = _gpg_repo(args)
    kg = KeyGen(args.email, _secret(MASTER_PROMPT, args.password_fd))
    own = kg.gpg_get(name).fingerprint if name in kg.gpg_names() else ""
    found = gpg.users(repo)
    if not found:
        print("no GPG user")
        return 0
    for fingerprint in found:
        print(f"{safe_text(fingerprint)}  (this store)" if own and fingerprint.upper() == own.upper() else safe_text(fingerprint))
    return 0


def _gpg_command(args: argparse.Namespace) -> int:
    """gpg-create, gpg-list, crypt-add-user, crypt-remove-user, crypt-migrate, crypt-users (AdditionalSpecs 2.6)."""
    return {"gpg-create": _gpg_create, "gpg-list": _gpg_list, "crypt-add-user": _gpg_add_user,
            "crypt-remove-user": _gpg_remove_user, "crypt-migrate": _gpg_migrate, "crypt-users": _gpg_users}[args.command](args)


def _identity_list(args: argparse.Namespace) -> int:
    """identity list: read-only; a person is the rank of the --email given, never an e-mail beside a uid (S15)."""
    emails = args.emails
    if args.fds:
        passwords = [_fd_line(fd) for fd in args.fds]
    else:  # the prompt names the rank too: a terminal log never pairs an e-mail with a uid
        passwords = [getpass.getpass(f"Master password for identity {n}: ") for n in range(1, len(emails) + 1)]
    result = _identity_module().list_identities(list(zip(emails, passwords, strict=True)))
    known = list(result.known)
    by_rank = {v.rank: v for v in known} if known and all(isinstance(getattr(v, "rank", None), int) for v in known) else None
    code = 0
    for rank, email in enumerate(emails, start=1):
        if by_rank is not None:  # the 1-based index of the pair, said by identity.py
            view = by_rank.get(rank)
        else:  # a copy of identity.py without ``rank``: match by order and e-mail
            view = known.pop(0) if known and known[0].email.casefold() == email.casefold() else None
        if view is not None:
            names = list(view.crypt_repos)
            crypt = f"{len(names)} repository(ies) in its crypt store" if names else "crypt store: none"
            print(f"identity {rank}: {len(view.keys)} key(s), {crypt}")
            for key in view.keys:
                columns = [key.name, *([key.target] if key.target else []), key.created]
                print("  " + "  ".join(safe_text(c) for c in columns))
            for repo_name in names:
                print(f"  crypt: {safe_text(repo_name)}")
        else:
            print(f"identity {rank}: no UniversalKey opens with this e-mail and master password")
            code = 1
    for other in result.others:
        print(f"{safe_text(other)}  belongs to another identity")
    if not emails:
        print("give --email E to see what a file holds")
    return code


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


CLEAN_PROMPT = "Clean these {n} items? [y/N] "
_DROPPED = ("key files out of place", "hidden keys found", "clipboard history would be cleaned", "nothing changed")


def _seams():
    """The real machine; a test replaces this to use a fake home, runner and environment."""
    return None  # noqa: RET501


def _explore_lines(env, seams) -> list[str]:
    """The --explore output: the environment's lines, the count of key files, the two last lines."""
    planned = cleanup.plan(env, cleanup.CleanOptions(dry_run=True), seams=seams)
    out: list[str] = []
    count = f"key files out of place: {sum(1 for i in planned.items if i.key and i.status not in ('kept', 'not-found'))}"
    for line in env.lines():
        if line.startswith(_DROPPED):
            continue
        if line.startswith("kept in their proper place"):
            out.append(count)
            count = ""
        out.append(line)
    if count:
        out.append(count)
    return [safe_text(x) for x in out + [f"unreadable folders skipped: {planned.unreadable}"]
            + planned.summary() + ["nothing changed"]]


def _confirm_texts(plan, full: bool) -> list[str]:
    archive_kind = getattr(cleanup.files, "ARCHIVE_KIND", "backup archive")
    keys = [i for i in plan.items if i.key and i.status != "kept" and i.kind != archive_kind]
    archives = sum(1 for i in plan.items if i.kind == archive_kind and i.status == "would-clean")
    lines = [f"{len(keys)} key file(s) out of place ({sum(1 for i in keys if i.place == 'trash')} of them in the trash)"]
    if archives:
        lines.append(f"{archives} backup archive(s) you say are in your wallet")
    if full:
        files = sum(1 for i in plan.items if i.place == "history")
        lines.append(f"--full: {files} shell history file(s), the whole clipboard history and the whole trash will be emptied")
    return lines


def _plan_lines(plan, show_paths: bool) -> list[str]:
    lines = plan.lines(show_paths)
    return lines[:lines.index("not promised:")] if "not promised:" in lines else lines


def _check_requester(args: argparse.Namespace) -> str | None:
    """Ask the person running a real clean for the master password, and check it against the UniversalKey here.

    Returns ``None`` when it opens this machine's UniversalKey for ``--email``, otherwise the sentence to print
    (nothing is cleaned). When it accepts, the opened ``KeyGen`` stays in ``args.requester_kg`` (never printed). The password is read with ``getpass`` or ``--password-fd`` only (S6) and kept in memory
    for the check. A machine with no UniversalKey for that e-mail cannot be cleaned: there is nothing to check
    against. Never prints, logs or stores the password.
    """
    if not args.email_opt:
        return "--email is required for a real clean (the e-mail of your UniversalKey): nothing cleaned"
    fd = args.password_fd
    if fd is None and not sys.stdin.isatty():
        return "no terminal: nothing cleaned. Give the master password with --password-fd N, or run in a terminal"
    master = _secret(MASTER_PROMPT, fd)
    try:
        kg = KeyGen(args.email_opt, master)
    except KeyGenError as error:  # too short, a common word...: the rule of S3, with its own sentence
        return f"{error}: nothing cleaned"
    refusal = "no UniversalKey on this machine opens with this e-mail and master password: nothing cleaned"
    path = kg.universal_path()  # a wrong password or e-mail names another file, so it is simply not found
    if not path.is_file():
        return refusal
    try:
        kg.universal_open(path.read_bytes())
    except (KeyGenError, ValueError, KeyError, TypeError):
        return refusal
    args.requester_kg = kg
    return None


ARCHIVE_READ_MAX = 256 * 1024 * 1024


def _archive_checker(args: argparse.Namespace):
    """``check_archive(path) -> str`` for the clean-up: ``""`` when the archive opens with the master password here."""
    kg = getattr(args, "requester_kg", None)

    def check_archive(path: Path) -> str:
        if kg is None:
            return "no master password was checked"
        try:
            if path.stat().st_size > ARCHIVE_READ_MAX:
                return "too big to be an archive (over 256 MiB)"
            sealed = path.read_bytes()
        except OSError:
            return "cannot be read"
        try:
            _archive_module().archive_info(kg, sealed)
        except _archive_module().ArchiveError as error:
            return (str(error).splitlines() or ["does not open"])[0]
        return ""

    return check_archive


def _clean_up(args: argparse.Namespace) -> int:
    """genkey local-memory-clean-up: explore, plan or clean this machine.

    ``--explore`` and ``--dry-run`` ask nothing. A real clean asks the master password first (checked against this
    machine's UniversalKey), then the confirmation. No secret is printed on any line.
    """
    seams = _seams()
    env = cleanup.explore(args.os_family, seams=seams)
    if args.explore:
        print("\n".join(_explore_lines(env, seams)))
        return 0
    archives = tuple(Path(f).expanduser() for f in args.archive_in_wallet)
    options = cleanup.CleanOptions(dry_run=args.dry_run, full=args.full,
                                   files=tuple(Path(f).expanduser() for f in args.file),
                                   repos=tuple(Path(r).expanduser() for r in args.repo),
                                   archives=archives)
    if args.dry_run:
        report = cleanup.plan(env, options, seams=seams)
        print("\n".join(report.lines(show_paths=True) + report.summary()))
        return report.exit_code
    if not args.yes and not sys.stdin.isatty():
        print("no terminal: nothing cleaned. Run in a terminal, or give --yes, --email and --password-fd N", file=sys.stderr)
        return 1
    refusal = _check_requester(args)
    if refusal:
        print(refusal, file=sys.stderr)
        return 1
    if archives:
        options = dataclasses.replace(options, check_archive=_archive_checker(args))

    def confirm(plan) -> bool:
        print("\n".join(_plan_lines(plan, False) + _confirm_texts(plan, args.full)))
        if args.yes:
            return True
        n = sum(1 for i in plan.items if i.status == "would-clean")
        try:
            return input(CLEAN_PROMPT.format(n=n)).strip().lower() in {"y", "yes"}
        except EOFError:
            return False

    try:
        report = cleanup.clean_up(env, options, seams=seams, confirm=confirm)
    except cleanup.CleanCancelled:
        print("nothing cleaned", file=sys.stderr)
        return 1
    print("\n".join(report.lines() + report.summary()))
    return report.exit_code


def _stamp(moment: datetime.datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.UTC)
    return moment.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _kind_of(key) -> str:
    """``ssh`` or ``gpg``: a key of a stand-in without the field is an ssh key."""
    return getattr(key, "kind", "ssh")


def _temp_dir(text: str) -> Path:
    return Path(os.path.abspath(os.path.expanduser(text)))


def _agent_view(directory: Path, keys, tempagent) -> dict[str, tuple[str, frozenset[str]]]:
    """Per name: the agent's state (none, stale, alive) and the fingerprints it holds. Reads no agent of the caller's."""
    view: dict[str, tuple[str, frozenset[str]]] = {}
    for name in sorted({key.name for key in keys}):
        state = tempagent.probe(directory, name)
        view[name] = (state, frozenset(tempagent.held(directory, name)) if state == "alive" else frozenset())
    return view


def _temp_create(args: argparse.Namespace, temp) -> int:
    directory = _temp_dir(args.dir)
    lifetime = temp.parse_lifetime(args.lifetime)
    kwargs = {"provider": args.provider, "owner": args.owner or "", "now": _temp_now}
    if args.kind != "ssh":  # the default kind is passed on as nothing: an ssh command line keeps its meaning
        kwargs["kind"] = temp.check_kind(args.kind)
    if args.dry_run:
        print("\n".join(temp.plan_create(directory, args.name, args.repo, lifetime, **kwargs)))
        return 0
    keys = temp.create(directory, args.name, args.repo, lifetime, **kwargs)
    for key in keys:
        if _kind_of(key) == "gpg":
            print(f"{key.owner}/{key.repo} on {key.provider}: {key.folder}  (gpg key)")
            print(f"fingerprint {key.fingerprint}")
            print("public key (give it to whoever adds it to the repository):")
            print(key.public.rstrip("\n"))
            print(f"it ends {_stamp(key.expires)}; to add it, on the repository: "
                  f"genkey crypt-add-user REPO --public-key {key.folder / 'gpg' / 'public.gpg'}")
            continue
        url = DEPLOY_URLS[key.provider].format(repo=f"{key.owner}/{key.repo}")
        print(f"{key.owner}/{key.repo} on {key.provider}: {key.folder}")
        print(f"public key: {key.public}")
        print(f"register it as a READ-ONLY deploy key at {url}; it ends {_stamp(key.expires)}")
    if not _secret_module().is_tmpfs(directory):
        print(f"advice: {directory} is not on a tmpfs: a key there is a plain file until it ends or is revoked", file=sys.stderr)
    return 0


def _temp_list(args: argparse.Namespace, temp, tempagent) -> int:
    directory = _temp_dir(args.dir)
    notes: list[str] = []
    keys = sorted(temp.list_keys(directory, args.name, now=_temp_now, notes=notes),
                  key=lambda k: (k.name, k.owner, k.repo, _kind_of(k)))
    for note in notes:
        print(note, file=sys.stderr)
    view = _agent_view(directory, [k for k in keys if k.state == "live" and _kind_of(k) == "ssh"], tempagent)

    def agent_of(key) -> str:
        if key.state != "live" or _kind_of(key) != "ssh":  # a gpg key has no agent
            return "-"
        state, held = view.get(key.name, ("none", frozenset()))
        if state != "alive":
            return "no agent"
        return "serving" if key.fingerprint in held else "idle"

    if args.json:
        rows = [{"agent": agent_of(k), "created": _stamp(k.created), "expires": _stamp(k.expires), "fingerprint": k.fingerprint, "kind": _kind_of(k),
                 "name": k.name, "provider": k.provider, "repo": f"{k.owner}/{k.repo}", "serial": k.serial, "state": k.state}
                for k in keys]
        print(json.dumps(rows, indent=2, sort_keys=True))
        return 0
    if not keys:
        print("no temporary key here")
        return 0
    print("NAME\tREPOSITORY\tFINGERPRINT\tENDS\tSTATE\tAGENT\tKIND")
    for k in keys:
        print(f"{k.name}\t{k.owner}/{k.repo}\t{k.fingerprint or '-'}\t{_stamp(k.expires)}\t{k.state}\t{agent_of(k)}\t{_kind_of(k)}")
    return 0


def _temp_take_back(args: argparse.Namespace, temp, *, revoke: bool) -> int:
    directory = _temp_dir(args.dir)
    extra = {"kind": temp.check_kind(args.kind)} if revoke and args.kind else {}  # no --kind: both, and nothing is passed
    if args.dry_run:  # the plain bash; nothing changes
        if revoke:
            lines = temp.plan_revoke(directory, args.name, args.repo, owner=args.owner or "", now=_temp_now, **extra)
        else:
            lines = temp.plan_expire(directory, now=_temp_now)
        print("\n".join(lines) if lines else ("no temporary key to revoke" if revoke else "no temporary key has expired"))
        return 0
    notes: list[str] = []
    if revoke:
        done = temp.revoke(directory, args.name, args.repo, owner=args.owner or "", now=_temp_now, notes=notes, **extra)
    else:
        done = temp.expire(directory, now=_temp_now, notes=notes)
    if not done:
        print("no temporary key to revoke" if revoke else "no temporary key has expired")
        return 0
    gpg_keys = [key for key in done if _kind_of(key) == "gpg"]
    for key in done:
        tag = " (gpg key)" if _kind_of(key) == "gpg" else ""
        if revoke:
            print(f"revoked {key.owner}/{key.repo} of {key.name}{tag}")
        else:
            print(f"expired {key.owner}/{key.repo} of {key.name}{tag} (ended {_stamp(key.expires)})")
        for note in [n for n in notes if n.endswith(f"agent of {key.name}")]:
            print(note)
            notes.remove(note)
    for note in notes:  # the lines about an agent that stopped, once per name
        print(note)
    for key in gpg_keys:  # the repository is closed to the key only by its admin's crypt-remove-user
        print(f"warning: {key.fingerprint} is still a user of {key.owner}/{key.repo} until the repository's admin runs "
              f"genkey crypt-remove-user REPO --gpg {key.fingerprint}: a copy of its secret still unlocks until then, "
              "it keeps what it already read and the old history stays readable")
    providers = sorted({key.provider for key in done if _kind_of(key) != "gpg"})
    if providers:
        print(f"warning: the public key stays registered at {', '.join(providers)} until you remove it there")
    return 0


def _temp_key_of(args: argparse.Namespace, temp, work_tree: Path):
    """The live gpg key of ``--name`` for ``--repo`` (default: the repository of ``origin``), every refusal before any change."""
    if not inside_git_worktree(work_tree):
        raise KeyGenError(f"{safe_text(str(work_tree))} is not a git work tree")
    directory = _temp_dir(args.dir)
    if args.target_repo:
        owner, repo = temp.resolve_repos([args.target_repo], args.owner or os.environ.get("GENKEY_TEMP_OWNER", ""))[0]
    else:
        try:
            owner, repo = GitCrypt.repo_name(work_tree).split("/")
        except GitCryptError as error:
            raise KeyGenError(str(error).replace("--name OWNER/NAME", "--repo OWNER/NAME")) from None
    found = [k for k in temp.list_keys(directory, args.name, now=_temp_now)
             if _kind_of(k) == "gpg" and (k.owner, k.repo) == (owner, repo) and k.state in {"live", "expired"}]
    if not found:
        raise temp.TempError(f"the name {args.name} has no live gpg key for {owner}/{repo}")
    key = found[0]
    if _temp_now() >= key.expires:
        raise temp.TempError(f"{owner}/{repo} key of {args.name} ended {_stamp(key.expires)}: nothing unlocked")
    return key


def _temp_cap(key, wanted: int) -> int:
    """``min(wanted, whole minutes left)``; under a minute left both verbs refuse (D7)."""
    left = int((key.expires - _temp_now()).total_seconds() // 60)
    if left < 1:
        raise _temp_module().TempError(
            f"{key.name} key of {key.owner}/{key.repo} ends in less than a minute: nothing unlocked")
    return min(wanted, left, MAX_REMAIN)


def _temp_unlock_bash(work_tree: Path, key, argv: list[str] | None, minutes: int) -> list[str]:
    """The plain bash of ``temp unlock`` (``argv`` None) or ``temp run``: a throwaway home, the secret from stdin, git-crypt."""
    tree = shlex.quote(str(work_tree))
    home = 'GNUPGHOME="$GNUPGHOME"'
    lines = ["GNUPGHOME=$(mktemp -d -p /dev/shm genkey-gpg-XXXXXX); echo 'trust-model always' > \"$GNUPGHOME/gpg.conf\"",
             f"{home} gpg --batch --import < {shlex.quote(str(key.folder / 'gpg' / 'secret.gpg'))}",
             f"cd {tree} && {home} git-crypt unlock",
             f'{home} gpgconf --kill gpg-agent; rm -rf "$GNUPGHOME"']
    if argv is None:
        lines.append(f"# in {minutes} minutes: cd {tree} && git-crypt lock")
    else:
        lines += [f"cd {tree} && {shlex.join(argv)}", f"cd {tree} && git-crypt lock"]
    return lines


def _temp_use(args: argparse.Namespace, temp) -> int:
    """temp unlock and temp run: no master password, no store; the gpg key of a name opens a repository that lists it (D4, D7)."""
    work_tree = Path(args.work_tree).expanduser()
    key = _temp_key_of(args, temp, work_tree)
    running = args.temp_action == "run"
    minutes = _temp_cap(key, RUN_REMAIN if running else (args.remain or DEFAULT_REMAIN))
    if args.dry_run:
        print("\n".join(_temp_unlock_bash(work_tree, key, list(args.command_argv) if running else None, minutes)))
        return 0
    tempgpg = _tempgpg_module()
    where = f"{key.owner}/{key.repo}"
    if running:  # tempgpg.run sets the fallback timer (capped at the end of the key), relocks and ends the timer
        return tempgpg.run(work_tree, key, list(args.command_argv), now=_temp_now)
    wanted = args.remain or DEFAULT_REMAIN
    _relock_warning(_now() + datetime.timedelta(minutes=minutes))
    report = GitCrypt.unlock_timed(work_tree, b"", minutes, unlocker=lambda tree: tempgpg.unlock(tree, key, now=_temp_now))
    print(f"unlocked {where} with the temporary key of {key.name}")
    print(_relock_line(report))
    if report.minutes < wanted:
        print(f"relock capped at the end date of the key: {report.relock_at.strftime('%H:%M:%S')}")
    return 0


def _temp_ssh_config_target(text: str | None) -> Path | None:
    if not text:
        return None
    target = Path(os.path.abspath(os.path.expanduser(text)))
    if target == Path.home() / ".ssh" / "config" or target.resolve() == (Path.home() / ".ssh" / "config").resolve():
        raise KeyGenError(f"{target} is ~/.ssh/config: genkey never writes there")
    if inside_git_worktree(target.parent):
        raise KeyGenError(f"{target} sits inside a git work tree: nothing was written")
    if target.is_symlink():
        raise KeyGenError(f"{target} is a symbolic link: nothing was written")
    return target


def _temp_agent(args: argparse.Namespace, temp, tempagent) -> int:
    directory = _temp_dir(args.dir)
    lifetime = temp.parse_lifetime(args.lifetime) if args.lifetime else None
    target = _temp_ssh_config_target(args.ssh_config)
    names = list(dict.fromkeys(args.name))
    for name in names:
        tempagent.socket_path(directory, name)  # a path over 100 bytes is refused before anything starts
        if not (directory / name).is_dir():
            raise temp.TempError(f"the key folder of {name} does not exist: nothing to serve")
    gathered = []
    for name in names:
        found = [k for k in temp.list_keys(directory, name, now=_temp_now) if k.state in {"live", "expired"} and k.public]
        keys = [k for k in found if _kind_of(k) == "ssh"]  # the agent serves ssh keys only
        if not keys:
            raise temp.TempError(f"the name {name} has no live ssh key" if found else f"the name {name} has no live key")
        gathered.append((name, keys))
    config_parts: list[str] = []
    for name, keys in gathered:
        report = tempagent.serve(directory, name, keys, lifetime, now=_temp_now, dry_run=args.dry_run)
        if args.dry_run:
            if report.started:
                print(f"ssh-agent -a {shlex.quote(str(report.socket))}")
            for line in report.lines:
                if line.status == "added":
                    print(f"SSH_AUTH_SOCK={shlex.quote(str(report.socket))} ssh-add -t {line.seconds} "
                          f"{shlex.quote(str(line.key.folder / 'key'))}")
            continue
        print(f"SSH_AUTH_SOCK={report.socket}")
        print(f"agent of {name}: {'started' if report.started else 'reused'}")
        serving = []
        for line in report.lines:
            where = f"{line.key.owner}/{line.key.repo}"
            if line.status == "added":
                ends = _temp_now() + datetime.timedelta(seconds=line.seconds)
                print(f"added {where} until {_stamp(ends)} ({line.seconds} seconds)")
                serving.append(line.key)
            elif line.status == "already held":
                print(f"already held {where}")
                serving.append(line.key)
            else:
                print(f"expired {where}: not added")
        if serving:
            config_parts.append(tempagent.config_lines(directory, serving))
    if config_parts and not args.dry_run:
        text = "\n\n".join(part.strip("\n") for part in config_parts) + "\n"
        if target is None:
            print(text, end="")
        else:
            _write_private(target, text)
            print(f"ssh_config lines written to {target}")
    return 0


def _write_private(target: Path, text: str) -> None:
    """Write TARGET atomically, mode 0600, through a temp file opened exclusively and never through a link."""
    if target.is_symlink():
        raise KeyGenError(f"{target} is a symbolic link: nothing was written")
    tmp = target.with_name(f".{target.name}.genkey-tmp")
    if tmp.is_symlink() or tmp.is_file():
        tmp.unlink()  # a stale leftover (or a planted link: the link itself goes, never its target)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _temp(args: argparse.Namespace) -> int:
    temp, tempagent = _temp_module(), _tempagent_module()
    action = args.temp_action
    if action == "create":
        return _temp_create(args, temp)
    if action == "list":
        return _temp_list(args, temp, tempagent)
    if action in {"unlock", "run"}:
        return _temp_use(args, temp)
    if action in {"revoke", "expire"}:
        return _temp_take_back(args, temp, revoke=action == "revoke")
    return _temp_agent(args, temp, tempagent)


def _run(args: argparse.Namespace) -> int:
    if args.command == "local-memory-clean-up":
        return _clean_up(args)
    if args.command == "create":
        return _create(args)
    if args.command == "make-universal":
        return _make_universal(args)
    if args.command == "crypt-lock":
        return _crypt_lock(args)
    if args.command == "deploy":
        return _deploy(args)
    if args.command == "adopt":
        return _adopt(args)
    if args.command == "where":
        return _where(args)
    if args.command == "temp":
        return _temp(args)
    if args.command in {"bck-up", "wallet"}:
        return _bck(args)
    if args.command == "use":
        return _use(args)
    if args.command in CRYPT_COMMANDS:
        return _crypt(args)
    if args.command in GPG_COMMANDS:
        return _gpg_command(args)
    if args.command == "crypt-run":
        return _crypt_run(args)
    if args.command == "identity":
        return _identity_list(args)
    fd = args.password_fd
    if args.command == "export":
        _early_export_check(args)
    master = _secret(MASTER_PROMPT, fd)
    kg = KeyGen(args.email, master)
    if args.command == "list":
        return _list(kg, args)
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
        _config(platform, path, path.parent, fd=fd)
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
