# Tutorial 2 of 3 — A key for every machine

*Created: 2026-11-27*

## Abstract — read this first

**What this document is.** The second tutorial in [`TUTOS/`](README.md): keep your keys
in a UniversalKey, an encrypted file opened by your e-mail and a master password, and use them on
any machine.

**Why it exists.** A level 1 key ([Tutorial 1](01_key_for_this_machine.md)) stays on one
machine. With a UniversalKey you carry one small file and remember one password, not a folder of keys.
It is the security strategy of [atCGS](https://github.com/flipoyo/atCGS), which opens the same file.

**Who it is for.** Anyone who works on several machines, or on machines they do not own.

**What you need to do with it.** Make a universal key once. Then, on each new machine,
copy your UniversalKey and either export or load your keys.

```mermaid
graph LR
    A["e-mail + master password"] --> B["UniversalKey<br/>8 KB and up, encrypted"]
    B -->|genkey load| C["ssh-agent<br/>nothing on disk"]
    B -->|genkey export| D["~/.ssh/id_ed25519_…"]
    B -.->|same file, same identity| E["atCGS"]
```

---

## The two secrets

| Secret | Length | Locks |
| --- | --- | --- |
| key passphrase | 8+ characters | one key file in `~/.ssh`, on one machine |
| master password | 16+ characters | your UniversalKey, the copy of all your universal keys |

**Draw the master password at random**: let your password manager make it, or pick four words
or more at random from a long word list. A sentence you can remember, a quotation or a word with
digits is long but not random, and a stolen UniversalKey would not hold against it.

Keep the master password in a password manager. With your e-mail, it is all you need to get
your keys back. genkey refuses a master password that is too short, too common, or that
contains your e-mail's name. The two secrets must differ: genkey refuses a key passphrase equal
to the master password, because a stolen key file would then let someone guess the master password.

If genkey says "no UniversalKey for this e-mail and master password", check both: a different e-mail or
password points to a different UniversalKey.

## Step 1. Make a universal key

```bash
pixi run genkey --universal --email me@x.org --git-provider github --host laptop
```

genkey asks for the master password twice, then the key passphrase twice. It writes the key
to `~/.ssh` as in Tutorial 1, and also seals it in your UniversalKey, `~/.cgs/.ukey/<uid>.ukey`.
genkey writes the ssh config too. Then do steps 2 and 3 of [Tutorial 1](01_key_for_this_machine.md):
paste the public key on the platform, and test.

Each new universal key is added to the same UniversalKey. The previous UniversalKey is kept as `.ukey.bak`.

## Step 2. Use your keys on another machine

Install genkey there as the [README](../README.md) shows, and copy your UniversalKey into
`~/.cgs/.ukey/` (a USB stick, `scp`, your password manager's file storage). Then:

**A machine you own.** Write a key back to `~/.ssh`, with a key passphrase you choose. genkey
also writes the ssh config for the git provider in the key's name. The key is already registered,
so there is nothing to paste:

```bash
pixi run genkey list --email me@x.org                                    # the names of your keys
pixi run genkey export --email me@x.org --name id_ed25519_github_laptop
```

**A machine you do not trust.** Load the keys into memory for one hour. Nothing is written
to disk:

```bash
eval "$(ssh-agent -s)"
pixi run genkey load --email me@x.org             # --lifetime 600 for ten minutes
```

When you leave, run `ssh-add -D` and delete the UniversalKey copy.

## One secret only

Add `--derived-passphrase` to `genkey --universal` or `genkey export`. genkey then derives the
key passphrase from the master password and never asks for it. `genkey load` does not need it.
When `ssh-add` asks for it, `pixi run genkey passphrase --email me@x.org` prints it.

## Why it is safe, and its limits

Each guess at the master password costs an attacker 256 MiB of memory and about a second
(Argon2id). A changed bit or a wrong password makes the UniversalKey refuse to open.

So if your UniversalKey is stolen, a random master password holds: four random words take a thousand
graphics cards centuries to find. A memorable one does not.

The UniversalKey does not fix a weak master password, a compromised machine or a lost file. Keep a
copy of the UniversalKey outside git; genkey refuses to write one inside a git folder. If it is lost
or stolen, remove the keys on each platform's settings page and make new ones.

## For scripts

Secrets are never command-line arguments. A script passes them with `--password-fd N`, one per
line: the master password first when one is needed, then the key passphrase.

```bash
pixi run genkey load --email me@x.org --password-fd 3 3< secret-file
```

## All the commands

| Command | Does |
| --- | --- |
| `genkey --email E [--git-provider P \| --server S [--user U]] [--host H] [--profile R]` | a key for this machine |
| `genkey --universal --email E ...` | the same, plus a copy in the UniversalKey |
| `genkey make-universal --email E --name N` | move an existing key into the UniversalKey ([Tutorial 3](03_make_a_key_universal.md)) |
| `genkey list --email E` | list the UniversalKey's keys |
| `genkey export --email E --name N` | UniversalKey to `~/.ssh/N` |
| `genkey load --email E [--name N] [--lifetime S]` | UniversalKey to the agent, nothing on disk |
| `genkey passphrase --email E` | print the derived key passphrase (a secret) |

Each starts with `pixi run`. `pixi run genkey COMMAND --help` explains its options.
