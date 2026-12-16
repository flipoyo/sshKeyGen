# Encrypted repositories

*Created: 2026-12-15*

**What.** Unlock a git-crypt repository with your master password, and lock it again.
**Why.** The repository key is sealed like your ssh keys, never copied by hand.
**Who.** You, once per repository, then every session.
**How.** `crypt-init` or `crypt-add`, `crypt-unlock`, work, `crypt-lock`.
**You need:** card 02, `git-crypt` 0.7 or later (the pixi environment has 0.8.0; an older system one fails with `git-crypt export-key failed: no filename specified`), a master password, asked twice the first time (`Again:`). **Time:** 10 minutes.

```mermaid
graph LR
    A["your repository<br/>YOU ARE HERE"] --> B["sealed file<br/>crypt.ukey"]
    B --> C["unlocked<br/>files readable"]
    C --> D["locked<br/>files encrypted"]
```

## Seal a new repository

```bash
pixi run genkey crypt-init ../NAME --email me@example.org --name OWNER/NAME
```

`crypt-init` runs `git-crypt init`; a new repository has no origin, so give `--name`. Do it BEFORE
committing the secret files, and list them in `.gitattributes` (`FILE filter=git-crypt diff=git-crypt`):
a file committed earlier stays in plain text.

You should see: the name `OWNER/NAME` stored. The store is `~/.cgs/.ukey/<uid>.crypt.ukey`;
`pixi run genkey where` shows it, and card 03 backs it up.

## Seal one that is already encrypted

```bash
pixi run genkey crypt-add ../NAME --email me@example.org --name OWNER/NAME
```

Run it on a clone you unlocked by hand. You should see: the name stored.

## Unlock

```bash
git clone git@github.com:OWNER/NAME.git ../NAME
pixi run genkey crypt-unlock ../NAME --email me@example.org
```

You should see: a warning that the key stays in `.git/git-crypt/` until `crypt-lock`, then
readable files.

## Work, then lock

```bash
pixi run genkey crypt-lock ..
```

No password is asked. `DIR` is searched, and the repositories directly below it: `..` is the
folder holding your repositories, `~` your home. You should see: the repositories locked, then what remains on this
machine. Status 1 means a tree with uncommitted changes was skipped: commit, run it again.

## On a host

```bash
ssh htb1 'mkdir -p -m 700 ~/.cgs/.ukey'
scp ~/.cgs/.ukey/<uid>.ukey ~/.cgs/.ukey/<uid>.crypt.ukey htb1:.cgs/.ukey/
pixi run genkey load --email me@example.org
pixi run genkey crypt-unlock ../NAME --email me@example.org
pixi run genkey crypt-lock ~
```

Run the last three on the host, then clean the machine (`local-memory-clean-up --email me@example.org`, [card 06](06_clean_a_machine.md)) before you delete the sealed files. You should see: your keys in the agent, then the files
encrypted again. What a session leaves:

| What | After `crypt-lock` | To remove it |
| --- | --- | --- |
| The two sealed files in `~/.cgs/.ukey/` | stay | `rm ~/.cgs/.ukey/<uid>.*` (also the `.bak`) |
| The key in `.git/git-crypt/` | gone | `crypt-lock` |
| The decrypted files | encrypted again | `crypt-lock` |
| A tree with uncommitted changes | still unlocked, named | commit, `crypt-lock` |
| The ssh keys in the agent | until their lifetime ends | `ssh-add -D` |

## If it fails

| Message | What to do |
| --- | --- |
| `no origin remote`, `no key named X` | add `--name OWNER/NAME` (the origin differs or is missing) |
| `already holds` | the name is stored: use `crypt-unlock` |
| `does not open` | check the e-mail and master password, or restore the file (card 03) |

## Next

Back to the map: [TUTOS/README.md](README.md). Why it is safe: [docs/concepts.md](../docs/concepts.md).
