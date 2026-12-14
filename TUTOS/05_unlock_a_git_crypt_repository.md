# Tutorial 5 — Unlock a git-crypt repository

*Created: 2026-12-14*

## Abstract — read this first

**What this document is.** How genkey keeps the key of a **git-crypt** repository, hands it to
git-crypt to unlock the repository, and takes it back out at the end of a session, on your own
machine and on a host. It ends with a server block that takes its address from an inventory.

**Why it exists.** A git-crypt repository holds files that are encrypted in Git and readable on
disk once it is unlocked. Its key is a secret like any other. Kept in a password manager and
copied by hand, it ends up in a file on a host, and nobody remembers to remove it. genkey seals
the key under your master password, beside your UniversalKey, and gives it to git-crypt without leaving
a copy.

**Who it is for.** Anyone who has a git-crypt repository (for example `OWNER/NAME`, a folder of
secrets) and has followed Tutorial 2, so that a master password and a UniversalKey exist. `git-crypt`
must be installed.

**What you need to do with it.** Every command is run from the `sshKeyGen` folder as `pixi run genkey ...`, the repository being an argument (here `../NAME`, a clone next to it); with genkey installed, say `genkey` instead. Make or add the key once on your machine (Part 1). On a host,
copy two files, unlock, work, lock (Part 2). Read the table of what remains (Part 3) before you
leave a host.

```mermaid
graph LR
    R["git-crypt repository<br/>OWNER/NAME"] -->|"crypt-init, crypt-add"| C["~/.cgs/.ukey/&lt;uid&gt;.crypt.ukey<br/>sealed, master password"]
    C -->|"crypt-unlock"| U["repository unlocked<br/>key in .git/git-crypt/"]
    U -->|"crypt-lock"| L["repository locked<br/>no key left"]
    K["~/.cgs/.ukey/&lt;uid&gt;.ukey<br/>your ssh keys (Tutorial 2)"] -. "not touched" .- C
```

---

## Part 1. On your own machine

The keys live in a file of their own, `~/.cgs/.ukey/<uid>.crypt.ukey`, sealed under the same
master password as your UniversalKey. The file of your ssh keys is not touched. A repository is stored
under its `OWNER/NAME`, taken from the `origin` remote, so every clone finds the same key.

**A new repository** (`../NAME` is its work tree; the default is `.`):

```bash
pixi run genkey crypt-init ../NAME --email me@example.org
```

genkey runs `git-crypt init`, reads the key into memory and seals it in the store. It refuses a
repository that git-crypt already set up: for that one, see `crypt-add`.

**A repository you already unlocked by hand:**

```bash
pixi run genkey crypt-add ../NAME --email me@example.org
```

A name the store already holds is refused, and the store is not changed. A repository without an
`origin` remote needs `--name OWNER/NAME`.

**Unlock a fresh clone:**

```bash
git clone git@github.com:OWNER/NAME.git ../NAME
pixi run genkey crypt-unlock ../NAME --email me@example.org
```

genkey always warns that the key stays in `.git/git-crypt/` until `crypt-lock`. The key goes to git-crypt on its standard input: no temporary file, no argument. A repository
already unlocked is left as it is, and genkey says so.

**Lock it again:**

```bash
pixi run genkey crypt-lock ..
```

`crypt-lock` asks no password. It locks every unlocked repository under the folder it is given,
and skips and names any with uncommitted changes (commit or discard them, then run it again).
It never forces, and it exits with status 1 when it skipped a tree that is still unlocked: repeat `crypt-lock` after committing or discarding. `pixi run genkey list --email me@example.org` shows the names the store holds.

## Part 2. On a host

A host is a machine you do not trust for the long term. The twin's account there has an empty
`~/.cgs/.ukey` folder. Copy **both** sealed files into it from your own machine:

```bash
scp ~/.cgs/.ukey/<uid>.ukey ~/.cgs/.ukey/<uid>.crypt.ukey htb1:.cgs/.ukey/
```

Then, on the host, a session is:

```bash
pixi run genkey load --email me@example.org            # your ssh keys, into the agent only
pixi run genkey crypt-unlock ../NAME --email me@example.org  # warns that the key stays until crypt-lock
# ... work ...
pixi run genkey crypt-lock ~                           # every repository under your home
```

`load` puts your ssh keys in the agent and writes nothing to disk. `crypt-unlock` prints, each time, that the key stays in `.git/git-crypt/` until `crypt-lock`.

## Part 3. What a session leaves on a host

| What | During the session | After `crypt-lock` | To remove it |
| --- | --- | --- | --- |
| The two sealed files in `~/.cgs/.ukey/` | yes | yes: they hold if the master password is random | `rm ~/.cgs/.ukey/<uid>.*`; the next session copies them again |
| The git-crypt key in `.git/git-crypt/keys/default` | yes, in clear | no | `genkey crypt-lock` |
| The decrypted files in each work tree | yes | no: encrypted again | `genkey crypt-lock` |
| A repository with uncommitted changes | yes | **yes**: named by `crypt-lock` | commit or discard, then `crypt-lock` again |
| The ssh keys in the agent | yes | until their lifetime ends | `ssh-add -D` |
| A temporary key file | never | never | nothing to remove |

`crypt-lock` prints this list for the machine it runs on.

**The end of a session**, in three lines:

```bash
pixi run genkey crypt-lock ~       # keys out of every repository, files encrypted again
ssh-add -D                         # the agent forgets your ssh keys
rm ~/.cgs/.ukey/<uid>.*            # only if you do not want the sealed files to stay
```

**The honest note.** While a repository is unlocked, git-crypt's key sits **in clear** in
`.git/git-crypt/`. That is the cost of git-crypt's symmetric mode: anyone who can read your home
folder during the session can read it. genkey keeps the key out of every argument, environment
value, log and file of its own, but cannot change that. Lock as soon as you stop working. A mode
based on GPG, which leaves no key on the host, is a later request.

## Part 4. A server block from an inventory

An inventory (a file in a git-crypt repository such as `secrets/hosts.toml`) can hold each host's
address, port and login, so that `ssh htb1` works without you typing them. Unlock the repository
first (Part 1), then:

```bash
pixi run genkey create --email me@example.org --server htb1 --hosts-file ../secrets/hosts.toml --host laptop
```

genkey reads the entry named `HTB1` (any case in your command) and writes a block like this one:

```
Host htb1
    HostName 192.0.2.10
    Port 22
    User admin
    IdentityFile "/home/you/.ssh/id_ed25519_htb1_laptop"
    IdentitiesOnly yes
```

`192.0.2.10` is a documentation address; yours comes from the file. `Port` appears only when the
entry gives one, and `--user` wins over the entry's login. Without a file, give the same values
yourself:

```bash
pixi run genkey create --email me@example.org --server htb1 --address 192.0.2.10 --port 22 --host laptop
```

`--hosts-file` and `--address` or `--port` together are refused: one source per block.

**The address never goes into a tracked file.** If `~/.ssh/config` sits inside a git work tree
(a dotfiles repository), genkey writes no block and prints it for you to paste by hand. A file
still encrypted is refused with the command that unlocks it. A `Host htb1` block that already
exists is never changed: genkey says so and prints the `HostName` and `Port` lines to set.
