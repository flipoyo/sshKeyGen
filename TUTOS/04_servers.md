# Servers, by name

*Created: 2026-12-15*

**What.** Log in with `ssh htb1`, and give a server read access to one repository.
**Why.** Nobody types or tracks an address; a stolen server opens one repository, not all.
**Who.** You, on your laptop, then on the server.
**How.** Name the server, log in, make a deploy key, register it, revoke it.
**You need:** card 01, a key passphrase, plus card 05 if the address is in a git-crypt inventory. genkey must also be installed on the server. **Time:** 10 minutes.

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

You should see: `config  : ~/.ssh/config now sends htb1 to this key`, the public key, then
`Add it to ~/.ssh/authorized_keys on htb1, e.g. with ssh-copy-id ...`. Without `--user`, ssh
uses your local login name: add `--user LOGIN` when it differs.

## Copy the public key to the server

Run the `ssh-copy-id` line genkey printed, or the first `ssh htb1` fails with `Permission denied`.

## Log in

```bash
ssh htb1
```

You should see: the server's prompt.

## Make a key per label

```bash
pixi run genkey create --email me@example.org --server htb1 --host laptop --level a1
ssh htb1-a1
```

You should see: the key `id_ed25519_htb1_laptop_a1`, the alias `Host htb1-a1`, then the
server's prompt. A label is any short word of letters and digits (1 to 16), such as `a1` or `b2`.

A key per label isolates access only if each label logs in as its own account (`--user`), or the
server restricts each key. What a label means is the server administrator's: genkey knows no list.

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
`Host` genkey printed (e.g. `github-repo`).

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
