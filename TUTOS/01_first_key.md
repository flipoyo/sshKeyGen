# A key for this machine

*Created: 2026-12-15*

**What it is.** The first card: make an ssh key, register it on a forge (the site holding your repositories: GitHub, GitLab, Codeberg), use it with Git.
**Why.** One key per machine, named and set up for you.
**Who for.** Anyone with a terminal and genkey installed ([README](../README.md)).
**You need.** Nothing before it. You type one secret: a key passphrase (8 characters or more).
**Time.** 5 minutes.

```mermaid
graph LR
    A["Make the key<br/>YOU ARE HERE"] --> B["Give it to GitHub"]
    B --> C["Test"]
    C --> D["Use it every day"]
    D --> E["Retire it"]
```

## Make the key

```bash
pixi run genkey create --email me@x.org --git-provider github --host laptop
```

You should see: the line `ssh-ed25519 AAAA... me@x.org`, the page where to paste it, and
`config  : ... now sends github.com to this key`.

## Register the public key

```bash
cat ~/.ssh/id_ed25519_github_laptop.pub
```

Paste that line at https://github.com/settings/keys ("New SSH key").
You should see: the key listed on that page.

## Test it

```bash
ssh -T git@github.com
```

You should see: `Hi USER! You've successfully authenticated`. Answer `yes` to the first question.

## Use it every day

```bash
git clone git@github.com:USER/REPO.git
ssh-add ~/.ssh/id_ed25519_github_laptop    # once per session, after a reboot
```

You should see: the clone works, and `Identity added` after `ssh-add`.

## Change which key a forge uses

Never edit `~/.ssh/config`. Name the key; genkey changes the block and tests it.

```bash
pixi run genkey use id_ed25519_github_laptop
```

You should see: `authenticated as USER`. On a first key: `Host github.com already uses NAME:
nothing to change`, because `create` did it; use `use` later, for another key. If the forge
does not know the key, `use` prints the line to paste: paste it, run the command again.

## Retire the key

Remove it on the forge first. Point the forge to another key (`genkey use OTHER`), then:

```bash
ssh-add -d ~/.ssh/id_ed25519_github_laptop
rm ~/.ssh/id_ed25519_github_laptop ~/.ssh/id_ed25519_github_laptop.pub
```

You should see: `ssh-add -l` no longer lists it.

## If it fails

| You see | Do |
| --- | --- |
| `Permission denied (publickey)` | Register the `.pub` line on the forge first. After a reboot try `ssh-add`. NAME is the key file name, e.g. `id_ed25519_github_laptop` (see `genkey list --email E`): `pixi run genkey use NAME` |
| `Host github.com uses ...` | Another key is in use: answer `y` to switch, or run `pixi run genkey use NAME` |
| `an ssh key already exists` | The key is already in `~/.ssh`: nothing to make. Run `pixi run genkey use NAME` |

## Next

[Card 02, a key for every machine](02_universal_key.md). Several accounts on one forge: add
`--profile NAME` to the make command. The why: [docs/concepts.md](../docs/concepts.md).
