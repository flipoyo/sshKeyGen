# Tutorial 3 of 3 — Make an existing key universal

*Created: 2026-11-27*

## Abstract — read this first

**What this document is.** The third tutorial in [`TUTOS/`](README.md): move a key you
already have in `~/.ssh` into your UniversalKey, so you can use it on every machine.

**Why it exists.** You made a key with [Tutorial 1](01_key_for_this_machine.md), or with
`ssh-keygen`, and registered it everywhere. You want it on your other machines without making
and registering a new one.

**Who it is for.** Anyone with a working key in `~/.ssh` who now wants
[Tutorial 2](02_key_for_every_machine.md)'s UniversalKey.

**What you need to do with it.** Run one command per key, then use the key on other machines
as Tutorial 2 shows.

```mermaid
graph LR
    K["~/.ssh/id_ed25519_github_laptop<br/>level 1"] -->|genkey make-universal| G["UniversalKey<br/>level 2"]
    G -->|genkey export / load| M["any machine"]

    classDef here fill:#1565C0,color:#fff,stroke:#111,stroke-width:2px;
    class G here;
```

---

## Step 1. Find the key's name

```bash
ls ~/.ssh                     # e.g. id_ed25519_github_laptop and id_ed25519_github_laptop.pub
```

The name is the file without `.pub`.

## Step 2. Make it universal

```bash
pixi run genkey make-universal --email me@x.org --name id_ed25519_github_laptop
```

genkey asks for two secrets:

1. your **master password**, twice: 16 characters or more. If you have no UniversalKey yet, this
   creates it. If you have one, type the same master password as before.
2. the **passphrase of this key file**, once: the one you chose when you made the key.
   genkey does not ask when the key file has none.

genkey checks the file before asking anything. A missing file, a wrong passphrase, or a key
already in the UniversalKey is refused, and nothing is written. A key file locked by your master
password is refused too: give it another passphrase first with `ssh-keygen -p -f FILE`.

## What changed

| Where | What |
| --- | --- |
| `~/.cgs/.ukey/<uid>.ukey` | now holds a copy of the key, under the same name |
| `~/.ssh/id_ed25519_github_laptop` | unchanged: same file, same passphrase |
| GitHub, GitLab, Codeberg | unchanged: the public key is the same, nothing to register again |

Check it:

```bash
pixi run genkey list --email me@x.org
```

## Step 3. Use it on another machine

Copy your UniversalKey to the other machine and follow [Tutorial 2](02_key_for_every_machine.md),
*Step 2*: `genkey export` on a machine you own, `genkey load` on one you do not trust.

## Good to know

- **Keys made by `ssh-keygen` work too**, with or without a passphrase, as long as the file is
  in OpenSSH format (it starts with `-----BEGIN OPENSSH PRIVATE KEY-----`).
- **The UniversalKey grows with your keys.** It starts at 8 KB, about fifteen Ed25519 keys, and grows
  four times at each step, up to 2 MiB, about 4 500 keys. Past that, genkey refuses the key, and nothing
  is lost.
- **The UniversalKey now matters.** It holds a copy of the key. Keep it private, out of git, and keep a
  backup. If it is lost or stolen, remove the key on each platform.
