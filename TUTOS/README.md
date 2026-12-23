# Tutorials: the map

*Created: 2026-11-27*

**What it is.** The map of genkey's eight cards: pick yours, follow it.
**Why.** Each card is pictures, commands and what you should see; nothing else.
**Who for.** Anyone who needs an ssh key or a git-crypt key. No ssh knowledge needed.
**You need.** genkey installed ([README](../README.md)); every command runs as `pixi run genkey ...`.
**Time.** 5 to 10 minutes a card.

## The big picture

```mermaid
graph LR
    YOU["You<br/>one password"] --> SEAL["The sealed file<br/>your keys, locked"]
    SEAL --> KEYS["Key files<br/>on your machine"]
    KEYS --> FORGE["GitHub, a server<br/>sees public keys only"]
    SEAL -.->|"copy"| WALLET["Your wallet<br/>a safe copy"]
```

## Pick a card

| You want to... | Card | Minutes | Secrets typed |
| --- | --- | --- | --- |
| get one key for this machine and use it with Git | [01 first key](01_first_key.md) | 5 | a key passphrase |
| have the same keys on every machine | [02 universal key](02_universal_key.md) | 10 | master password, key passphrase |
| keep a copy that survives a lost laptop, or set up a new host | [03 wallet](03_wallet.md) | 5 | master password |
| log in to a server, or give it one repository | [04 servers](04_servers.md) | 10 | key passphrase (card 05 too for a git-crypt inventory) |
| unlock a git-crypt repository | [05 git-crypt](05_git_crypt.md) | 10 | master password |
| unlock a repository by GPG key, add or remove a person | [07 GPG mode](07_gpg_mode.md) | 15 | master password |
| give a repository to a script or a guest for a few hours | [08 keys that end](08_temp_keys.md) | 10 | none |
| give a repository to a script for a few minutes with a GPG key | [09 a GPG key that ends](09_temp_gpg.md) | 10 | none |
| leave a machine with no trace of your keys | [06 clean a machine](06_clean_a_machine.md) | 5 | master password (a real clean only) |

## Where things live

| Place | What is there |
| --- | --- |
| `~/.ssh/` | your key files: the private one is locked by its passphrase |
| `~/.ssh/config` | the shortcuts that say which key each forge uses; change them with `genkey use NAME` |
| `~/.cgs/.ukey/` | the sealed files; `pixi run genkey where` shows them |
| `htb1-a1` style names | a key per label on a server: `--level a1` makes the alias `<server>-<label>` (card 04) |
| `PATH/<name>/<owner>/<repo>/` | a temporary key and its end date, removed at revoke or expiry (card 08) |
| the forge | public keys only, never a private one |
| `genkey local-memory-clean-up` | removes clipboard, trash, stray key files and history traces (card 06) |
| `<uid>.gpg.ukey` | the GPG secret key of each repository, sealed (card 07) |
| your wallet | one dated archive item per backup, outside genkey (card 03) |

Why it is safe, and ssh and Git in depth: [docs/concepts.md](../docs/concepts.md),
[docs/ssh-git-guide.md](../docs/ssh-git-guide.md). What the clean-up cannot do: [docs/clean-up.md](../docs/clean-up.md).
