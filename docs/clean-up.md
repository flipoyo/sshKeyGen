# Cleaning a machine: what is and is not promised

*Created: 2026-12-16*

## Abstract

`genkey local-memory-clean-up` removes what handling secrets leaves on the machine it runs on, for
the user running it: clipboard, clipboard managers' histories, trash, key files out of place, the
store's `.bak` copies, unlocked git-crypt repositories, the ssh agent and shell history. It asks your
master password before a real clean (not for `--explore` or `--dry-run`) and checks it against the
UniversalKey on this machine, so clean a machine before you delete its sealed file there. It installs nothing and reaches no other machine. It cleans what it can reach and says,
at the end of every run, what it cannot. The step by step is [card 06](../TUTOS/06_clean_a_machine.md).

```mermaid
graph TD
    RUN["local-memory-clean-up"] --> PLAN["plan<br/>nothing changed"]
    PLAN --> ASK["one question<br/>or --yes"]
    ASK --> PLACES["eight places, in order"]
    PLACES --> END["report, not promised,<br/>two counts"]
    KEEP["kept: ~/.ssh, the store,<br/>the wallet"] -.-> PLACES
```

## The eight places, in order

1. The clipboard selections (X11 `CLIPBOARD`, `PRIMARY`, `SECONDARY`; Wayland `CLIPBOARD`, `PRIMARY`).
2. The histories of the clipboard managers.
3. The trash.
4. Key files out of place, searched in your home and in `/tmp` and your runtime folder.
5. The `.bak` copies in the store directory (`~/.cgs/.ukey`).
6. The repositories named with `--repo`, locked as `genkey crypt-lock` does.
7. The ssh agent, emptied with `ssh-add -D`.
   A real clean unloads the keys from the ssh-agent's memory (`ssh-add -D`; no key file is touched). Over `ssh -A` the agent seen on the host is the one of the machine you came from, so its keys are unloaded too.
8. The shell histories.

Without `--full` it removes the secret-like clipboard entries, the key files found in the trash and the
history lines that hold a password, a token or a private key. With `--full` it empties the whole
clipboard history of every manager, the whole trash and every shell history file (bash, zsh, fish,
python). `--dry-run` and `--explore` change nothing.

## What is guaranteed

- Nothing is removed outside these places, and no private key other than ssh's or git-crypt's unless you name it. A path you give with `--file` is resolved first (`..` and symbolic links in its folders), and one that leads outside your home, into a proper place or into the wallet is refused. `--repo DIR` must be a real folder under your home.
- No symbolic link is followed, and a file shared with another name (a hard link) is only unlinked, never overwritten.
- A file that git tracks is never removed, even with `--full`; it is listed as kept.
- `~/.ssh/`, the store directory (except its `.bak` copies), `.git/git-crypt/` of an unlocked
  repository and the wallet's data are never cleaned, and are listed as kept.
- A key file is overwritten once with random bytes, then deleted.
- No secret is printed: no key content, no unmasked history line, no clipboard text, and no key path
  except under `--dry-run`. No clipboard text or history line is passed in a command argument.
- A shell history line is recognised by a fixed list of patterns (`--password`, `password=`, `-p<secret>` glued to the option after `mysql` or `sshpass`, `git-crypt unlock`, tokens, private keys); `sshpass -p secret` with a space and `export NAME=value` where NAME holds KEY, TOKEN, SECRET or PASSWORD are recognised too; anything else, use `--full`.
- git is run with its hooks and file-system monitor switched off, so a repository you cloned cannot run a command for you while you look (`--explore`, `--dry-run`). When genkey cannot tell whether git tracks a file, the file is kept.
- A shell history named by `HISTFILE` outside your home is left alone. `--explore` counts the folders it could not read.
- The exit status is 1 when anything could not be cleaned (or the question was not answered `y`), 0 otherwise.

## What is never promised

Each run prints this block, and so does this page.

| Left behind | Why | What to do |
| --- | --- | --- |
| The swap and hibernation files | the system writes memory there | encrypt the swap, or reboot and wipe it |
| The memory of other running processes | genkey cannot reach it | restart those programs |
| The blocks of a file already deleted | on an SSD, a copy-on-write disk or a journal, old data may survive | use full-disk encryption |
| A clipboard manager genkey does not know | it is not in the list below | clear its history by hand |
| The shells still open | their history is written when they exit | type `history -c` in each open terminal |
| The wallet | it is never touched | it is yours to manage |

## The managers known

`gpaste`, `copyq`, `clipit`, `parcellite`, `diodon`, `klipper`, `xfce4-clipman`, `cliphist`
and `greenclip`.

- A manager that is running and has a client: the secret-like entries are removed one by one;
  with `--full`, its whole history.
- A manager that cannot remove one entry: reported `could not clean selectively: use --full`.
- A manager that is not running but has a history file: reported (`on disk only`, with the count of
  entries); `--full` removes the file.
- A history file or folder whose real path is outside your home (through `XDG_DATA_HOME`,
  `XDG_CACHE_HOME` or a linked folder): reported `kept`, `outside this home`, never removed, even with `--full`.
- No manager found: reported `not found`. A session with no display (a terminal, ssh) has no
  clipboard to clean.

## The proper places, and the wallet

Kept, never cleaned: `~/.ssh/`, the store directory, `.git/git-crypt/` of an unlocked repository
(until `genkey crypt-lock`). A copy of any of them elsewhere is cleaned. The wallet is never entered:
a `.kdbx` file, and the folders `.password-store`, `keyrings`, `Bitwarden`, `1Password` and
`Proton Pass`.

## What counts as key material

By default only ssh keys, git-crypt keys and copies of your sealed files are removed; any other
private key is listed and left alone unless you name it with `--file PATH`. Only the first 256 bytes
of a file of 1 MiB or less are read.

- An ssh key: a file starting with `-----BEGIN OPENSSH PRIVATE KEY-----`, or with
  `-----BEGIN RSA PRIVATE KEY-----`, `EC` or `DSA` when its name starts with `id_` or a `<name>.pub` sits beside it.
- A git-crypt key (not an encrypted file of a git-crypt repository); a sealed file starting with
  `CGSG`; a file named `*.ukey`, `*.ukey.bak` or `*.crypt.ukey` out of the store.
- Any other private key (`BEGIN PRIVATE KEY`, `BEGIN ENCRYPTED PRIVATE KEY`, a PGP private key block,
  an RSA, EC or DSA key that does not look like ssh's): `kept`, `other private key: not touched (name
  it with --file to remove it)`, not counted in `hidden keys found`, in your files and in the trash,
  even with `--full`. `--dry-run` shows its path; a real run shows only the kind.
- Any file you name with `--file PATH`, with the same protections as above.

## A backup archive

A leftover `<TS>-<uid>.bck.ukey`, made by `genkey bck-up create`, is **kept** by default: it is no copy
of a store file and may be your only backup. The report says `backup archive: not touched (name it
with --archive-in-wallet once it is in your wallet)`. Earlier versions removed it as a sealed-file copy.

`--archive-in-wallet FILE` (repeatable) says the archive is already in your wallet. genkey never asks
the wallet: only you can know, so check the wallet entry yourself first. A real clean opens the archive
with your master password and, only if it opens, erases it (overwritten once, then removed) and counts it
in `hidden keys found`. A file that does not open (wrong password, another person's archive, a damaged
file) is kept and said. The name must end `.bck.ukey`; links, git-tracked files, files in the store and
paths outside your home, `/tmp` and the runtime folder are refused.

- `--dry-run` asks no password and says `a real run opens it with your master password first`.
- `--explore` with the option is a usage error (exit 2).
- The confirmation shows `<A> backup archive(s) you say are in your wallet` only when A is not zero.

## Missing tools, Debian and RHEL

Nothing is installed: genkey prints the command, you run it. With `--os debian` (the default) it is
`apt install xsel` (X11) or `apt install wl-clipboard` (Wayland); with `--os rhel` it is
`dnf install xsel` or `dnf install wl-clipboard`. The option only words the hint; genkey never guesses
your system.

Back to the cards: [TUTOS/README.md](../TUTOS/README.md). Why genkey is safe: [concepts.md](concepts.md).
