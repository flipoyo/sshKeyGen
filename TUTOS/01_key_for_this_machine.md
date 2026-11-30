# Tutorial 1 of 3 — A key for this machine

*Created: 2026-11-27*

## Abstract — read this first

**What this document is.** The first tutorial in [`TUTOS/`](README.md): make an ssh key
on one machine, register it on GitHub, GitLab or Codeberg, and use it with Git. The last
section does the same for any other ssh server.

**Why it exists.** This is what most people need, and it is all `ssh-keygen` would give you,
with the file named, the passphrase checked and ssh set up for you.

**Who it is for.** Anyone. You only need a terminal and genkey installed as the
[README](../README.md) shows.

**What you need to do with it.** Follow the three steps once per machine.

```mermaid
graph LR
    T1["01 — this machine<br/>YOU ARE HERE"] --> T2["02 — every machine"]
    T1 --> T3["03 — make it universal"]

    classDef here fill:#1565C0,color:#fff,stroke:#111,stroke-width:2px;
    class T1 here;
```

---

## Step 1. Make the key

From the `sshKeyGen` folder:

```bash
pixi run genkey --email me@x.org --git-provider github --host laptop
```

| Field | What to put | Example |
| --- | --- | --- |
| `--email` | your e-mail (required). It is written in the public key | `me@x.org` |
| `--git-provider` | `github`, `gitlab` or `codeberg`. For any other server, see [Another ssh server](#another-ssh-server) | `github` |
| `--host` | a name for this machine, so each machine has its own key | `laptop` |
| `--profile` | optional, to tell two accounts on one provider apart | `pro` |

genkey asks for a **key passphrase**, twice. It must have 8 characters or more, and it cannot
be empty. It locks the key file: someone who copies the file cannot use it without it.

You now have two files:

| File | What it is |
| --- | --- |
| `~/.ssh/id_ed25519_github_laptop` | the private key. Never share it, never put it in git |
| `~/.ssh/id_ed25519_github_laptop.pub` | the public key. You give this one to GitHub |

genkey also does the setup for you:

- it adds a `Host github.com` block to `~/.ssh/config`, so ssh uses this key for GitHub. If
  your config already has a `Host github.com` entry, genkey leaves it as it is and tells you
  which line to change. `--no-config` skips this. Settings in an earlier `Host *` entry, such
  as `User`, still win: ssh keeps the first value it reads.
- it loads the key into your ssh-agent, when one is running.
- it ends by printing the public key, the line you need in step 2.

## Step 2. Give the public key to GitHub

genkey's last lines read:

```text
Copy this line and paste it at https://github.com/settings/keys ("New SSH key"):

ssh-ed25519 AAAA... me@x.org
```

Copy the whole `ssh-ed25519 ...` line and paste it on that page, under "New SSH key". For
GitLab or Codeberg, genkey names the right page. Lost it? `cat ~/.ssh/id_ed25519_github_laptop.pub`
prints it again.

## Step 3. Test it

```bash
ssh -T git@github.com
```

GitHub answers "Hi USER! You've successfully authenticated". The first time, ssh asks whether
you trust `github.com`: answer `yes`.

## Every day

- **Clone with ssh:** `git clone git@github.com:USER/REPO.git`.
- **Switch an existing clone to ssh**, from inside it:
  `git remote set-url origin git@github.com:USER/REPO.git`.
- **After a reboot**, ssh asks for the key passphrase at each `git push`. To type it once
  per session: `ssh-add ~/.ssh/id_ed25519_github_laptop`.
- **Something fails?** See [docs/ssh-git-guide.md](../docs/ssh-git-guide.md), *Common failures*.

## Another ssh server

A key can open any machine you reach with ssh: a lab server, a cluster, a Raspberry Pi,
even `localhost`. Name the server with `--server` instead of `--git-provider`:

```bash
pixi run genkey --email me@x.org --server htb1 --user me --host laptop
```

| Field | What to put | Example |
| --- | --- | --- |
| `--server` | the server's name or address, as you would type it after `ssh` | `htb1`, `build.lab.org` |
| `--user` | optional, your login on the server. Left out, ssh uses your login on this machine | `me` |

You give `--git-provider` or `--server`, never both. The key is `~/.ssh/id_ed25519_htb1_laptop`,
and `~/.ssh/config` gets a `Host htb1` block for it. genkey ends with the command that installs
the public key on the server, then the test:

```bash
ssh-copy-id -o PubkeyAuthentication=no -i ~/.ssh/id_ed25519_htb1_laptop.pub me@htb1    # asks your server password, once
ssh me@htb1                                                 # now asks the key passphrase instead
```

If `htb1` is only a short name, change the `HostName` line of the `Host htb1` block in
`~/.ssh/config` to the server's full address; `ssh htb1` keeps working.

## What next

This key lives on this machine only. To have the same keys on every machine, make your next
key with [Tutorial 2](02_key_for_every_machine.md), or move this one with
[Tutorial 3](03_make_a_key_universal.md).
