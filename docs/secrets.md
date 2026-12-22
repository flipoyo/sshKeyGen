# Secrets in memory — what is and is not guaranteed

*Created: 2026-12-22*

## Abstract — read this first

**What this document is.** What genkey does with a git-crypt key and a password while it
works, and what Python cannot promise.

**Why it exists.** A card says what to type; this page says where the limits are, once.

**Who it is for.** Anyone who unlocks a repository on a host they share or do not own.

**What you need to do with it.** Read the two tables, then follow [card 05](../TUTOS/05_git_crypt.md).

```mermaid
graph LR
    W["wallet item"] -->|"bw stdout"| M["memory only"]
    M -->|"stdin"| G["git-crypt"]
    G --> S["crypt store, sealed"]
    G -.->|"relock"| L["locked again"]
```

---

## What genkey guarantees

| Secret | What genkey does |
| --- | --- |
| A git-crypt key from the wallet (`crypt-add --from-wallet`) | goes into memory and to git-crypt's input, never to a file, an argument, an environment value or a log line; the buffer is overwritten at the end |
| The master password | read by `getpass` or `--password-fd`, never an argument |
| A repository you unlock | closes by itself, after 5 minutes unless `--remain` says otherwise (1 to 1440 minutes) |
| `crypt-run REPO -- COMMAND` | opens, runs, closes whatever the exit, and leaves a repository that was already open as it found it |

While a repository is unlocked, its key is in `.git/git-crypt/` until the relock or
`genkey crypt-lock`. A reboot ends the timer's helper where systemd is absent: then run `crypt-lock`.

## What it cannot guarantee

- Python cannot promise that no copy of a secret stays in memory (a `str` is copied freely),
  in a swap page or in a core dump. Ask the host for **encrypted swap**, and no core dumps.
- A clipboard manager keeps what it sees. Never put the master password through one: type it,
  pass it with `--password-fd`, or use your wallet's auto-type.
- On a machine where someone else is root, nothing here holds.

## What a session on a host leaves

| What | After the relock or `crypt-lock` | To remove it |
| --- | --- | --- |
| The two sealed files in `~/.cgs/.ukey/` | stay | clean the machine first (card 06), then `rm ~/.cgs/.ukey/<uid>.*` (also the `.bak`) |
| The key in `.git/git-crypt/` | gone | the relock (default 5 minutes, or the end of `crypt-run`), or `crypt-lock` |
| The decrypted files | encrypted again | the same |
| A tree with uncommitted changes | still unlocked, named | commit, `crypt-lock` |
| The ssh keys in the agent | until their lifetime ends | `ssh-add -D` |

Why the sealed files hold: [concepts.md](concepts.md).
