# Servers, by name

*Created: 2026-12-15*

**What.** Log in with `ssh htb1`, and give a server read access to one repository.
**Why.** Nobody types or tracks an address; a stolen server opens one repository, not all.
**Who.** You, on your laptop, then on the server.
**How.** Name the server, log in, make a deploy key, register it, revoke it.
**You need:** card 01. A key passphrase. **Time:** 10 minutes.

```mermaid
graph LR
    A["your laptop<br/>YOU ARE HERE"] --> B["the server<br/>ssh htb1"]
    B --> C["its deploy key"]
    C --> D["one repository<br/>read only"]
```

## Name the server

```bash
pixi run genkey create --email me@example.org --server htb1 --address 192.0.2.10 --port 22 --host laptop
pixi run genkey create --email me@example.org --server htb1 --hosts-file ../secrets/hosts.toml --host laptop
```

Use one line, not both. The second reads the address from an inventory: unlock it first
(card 05). genkey writes no address into a tracked file.

You should see: `Host htb1` added to `~/.ssh/config`, no address printed.

## Log in

```bash
ssh htb1
```

You should see: the server's prompt.

## Make a deploy key, on the server

```bash
pixi run genkey create --email me@example.org --git-provider github --deploy-key OWNER/REPO --host htb1
```

You should see: a public line and the page `https://github.com/OWNER/REPO/settings/keys`.

## Register it, then clone

Open the page, choose *Add deploy key*, paste the line, leave *Allow write access* unchecked.

```bash
ssh -T git@github-repo
git clone git@github-repo:OWNER/REPO.git
```

You should see: `Hi OWNER/REPO! You've successfully authenticated`. The alias is the
`Host` genkey printed.

| | Account key (card 01) | Deploy key (this card) |
| --- | --- | --- |
| Opens | every repository you can open | one repository |
| Rights | read and write | read only |
| Put it | your machines | a server that only pulls |

## Revoke

On the repository: Settings, Deploy keys, *Delete*.

You should see: `Permission denied` from `ssh -T git@github-repo`. Your other keys still work.

## If it fails

| Message | What to do |
| --- | --- |
| `--hosts-file ... encrypted` | `pixi run genkey crypt-unlock ../secrets --email me@example.org` (card 05) |
| `Host htb1 exists` | genkey never edits it; set the `HostName` lines it prints, or `genkey use` |
| `Permission denied (publickey)` | the public line is not yet registered on the repository |

## Next

Card 05: [git-crypt](05_git_crypt.md). Why it is safe: [docs/concepts.md](../docs/concepts.md).
