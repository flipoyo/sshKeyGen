# Tutorial 4 — A deploy key on a server

*Created: 2026-11-30*

## Abstract — read this first

**What this document is.** How to give a **server** read access to **one** private
repository, with a key made on that server and registered as a *deploy key* of the
repository, not in your account.

**Why it exists.** A key in your account keys (Tutorial 1) acts as *you*: it can read and
write **every** repository you can. That is right for your laptop. On a server, it means that
anyone who breaks into the server can push to all your repositories. A deploy key opens one
repository, read-only by default, and you can revoke it without touching your other keys.

**Who it is for.** Anyone who clones a private repository on a server (for example
`flipoyo/adminSys` on a fresh AlmaLinux machine). You have followed Tutorial 1 once.

**What you need to do with it.** Run the three steps **on the server**, once per repository.

```mermaid
graph LR
    L["your laptop<br/>account key (Tutorial 1)<br/>edit + push"] -->|push| G["GitHub<br/>OWNER/REPO"]
    G -->|pull, read-only| S["the server<br/>deploy key (this tutorial)"]
```

---

## Account key or deploy key?

| | Account key (Tutorial 1) | Deploy key (this tutorial) |
| --- | --- | --- |
| Acts as | you | nobody: it belongs to the repository |
| Opens | every repository you can open | one repository |
| Rights | read and write | read-only (write is a checkbox) |
| Where it goes | your machines: laptop, workstation | a server that only needs to `pull` |

GitHub accepts a public key **once**: in one account, or as a deploy key of one repository.
So a server that needs two private repositories needs two deploy keys, one per repository.
That is why genkey gives each deploy key its own `Host` alias.

## Step 1. Make the key, on the server

```bash
pixi run genkey --email you@example.org --git-provider github --deploy-key flipoyo/adminSys --host htb1
```

- `--deploy-key OWNER/REPO` names the repository the key opens.
- `--host` names the **server** the key lives on (here `htb1`).
- The key is `~/.ssh/id_ed25519_github_htb1_adminsys`: provider, server, repository.
- `~/.ssh/config` gets a block with its own alias:

```
Host github-adminsys
    HostName github.com
    User git
    IdentityFile "/home/you/.ssh/id_ed25519_github_htb1_adminsys"
    IdentitiesOnly yes
```

`--git-provider` also takes `gitlab` and `codeberg`; they have deploy keys too.

## Step 2. Register it in the repository

genkey ends with the page to open, for example
`https://github.com/flipoyo/adminSys/settings/keys` (repository → Settings → Deploy keys →
*Add deploy key*). Paste the public line, give it a title that names the server (`htb1`),
and leave **Allow write access** unchecked.

Do **not** paste it in github.com/settings/keys (your account): that is the mistake this
tutorial avoids.

## Step 3. Test, then clone through the alias

```bash
ssh -T git@github-adminsys                          # "Hi flipoyo/adminSys! You've successfully authenticated..."
git clone git@github-adminsys:flipoyo/adminSys.git  # the alias, not github.com
```

The greeting names the **repository**, not your login: that is how you know it is a deploy
key. A repository already cloned with `git@github.com:...` is switched with:

```bash
git remote set-url origin git@github-adminsys:flipoyo/adminSys.git
```

## When the server already has a key in your account

If you made the server's key with Tutorial 1 and pasted it in your account (its title is
often the server's name, e.g. `htb1_pro`):

1. Make the deploy key (Steps 1 to 3) and check that `git pull` works with it.
2. Delete the old key from github.com/settings/keys.
3. On the server, delete the old key files and their `Host github.com` block in
   `~/.ssh/config`, so ssh no longer offers them.

Order matters: the new access works before the old one goes, so you are never locked out.

## Revoke

Repository → Settings → Deploy keys → *Delete*. Only this server loses access to this
repository; your laptop and every other key keep working.
