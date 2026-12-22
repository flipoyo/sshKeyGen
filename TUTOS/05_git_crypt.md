# Encrypted repositories

*Created: 2026-12-15*

**What.** Unlock a git-crypt repository with your master password, and lock it again.
**Why.** The repository key is sealed like your ssh keys, never copied by hand.
**Who.** You, once per repository, then every session.
**How.** `crypt-init` or `crypt-add`, `crypt-unlock` or `crypt-run`, it relocks.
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

## Seal a key from your wallet

```bash
pixi run genkey crypt-add ../NAME --from-wallet ITEM --email me@example.org --name OWNER/NAME
```

The key is the one attachment of the wallet item `ITEM` (`--attachment NAME` when there are
several). It goes to memory and to git-crypt, never to a file. You should see: the name stored,
then locked again. No wallet: unlock the clone by hand, run `crypt-add` without `--from-wallet`.

## Unlock

```bash
git clone git@github.com:OWNER/NAME.git ../NAME
pixi run genkey crypt-unlock ../NAME --email me@example.org
```

It relocks by itself after 5 minutes: `--remain` alone means 5, `--remain 30` thirty (1 to 1440).
You should see: a warning that the key stays in `.git/git-crypt/` until the relock, `relock: HH:MM:SS`, readable files.

## Run one command

```bash
pixi run genkey crypt-run ../NAME --email me@example.org -- make deploy
```

It opens the repository, runs the command, closes it whatever the exit. You should see: the
command's output, and its exit status.

## Work, then lock

```bash
pixi run genkey crypt-lock ..
```

No password is asked; `..` holds your repositories, `~` is your home. You should see: the
repositories locked. Status 1: a tree with uncommitted changes was skipped, commit, run again.

## See who holds what

```bash
pixi run genkey identity list --email me@example.org --email me@example.net
```

You should see, per identity by rank (never an e-mail beside a hash): its keys and its crypt
repositories, and `belongs to another identity` for a file no given e-mail opens.

## On a host

```bash
ssh htb1 'mkdir -p -m 700 ~/.cgs/.ukey'
scp ~/.cgs/.ukey/<uid>.ukey ~/.cgs/.ukey/<uid>.crypt.ukey htb1:.cgs/.ukey/
```

On the host: `load`, then `crypt-run` or `crypt-unlock`, then clean the machine
(`local-memory-clean-up --email me@example.org`, [card 06](06_clean_a_machine.md)) before you delete
the sealed files and run `ssh-add -D`. Commit, then `crypt-lock`. What a session leaves, and the limits: [docs/secrets.md](../docs/secrets.md).

## If it fails

| Message | What to do |
| --- | --- |
| `no origin remote`, `no key named X` | add `--name OWNER/NAME` (the origin differs or is missing) |
| `already holds` | the name is stored: use `crypt-unlock` |
| `does not open` | check the e-mail and master password, or restore the file (card 03) |

## Next

Back to the map: [TUTOS/README.md](README.md). Why it is safe: [docs/concepts.md](../docs/concepts.md).
