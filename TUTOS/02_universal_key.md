# One key for every machine

*Created: 2026-12-15*
**What it is.** Your keys in one sealed file in `~/.cgs/.ukey/`, opened by e-mail and master password.
**Who for.** Anyone with more than one machine.
**You need.** genkey installed, a master password of 16+ characters.
**Time.** 10 minutes.

```mermaid
graph LR
    A["1 One identity<br/>YOU ARE HERE"] --> B["2 First key"]
    B --> C["3 Add a key"] --> D["4 See and show"]
    D --> E["5 Other machine"] --> F["6 Leave it"]
    F --> G["7 Two stores?"]
```

## 1. Keep one e-mail and one master password, always

A second e-mail or password starts a second store; genkey asks first. Count the stores:

```bash
pixi run genkey where
```

You should see: `UniversalKeys: 1` (or `none yet` before the first key).

## 2. Make the first universal key

```bash
pixi run genkey create --email me@x.org --git-provider github --host laptop --universal
```

You should see: the key written to `~/.ssh`, then a line saying it is sealed. Already made the key of [01](01_first_key.md)? Skip to step 3.

## 3. Add a key

New key: the same command with another `--host`. A key you already have in `~/.ssh`:

```bash
pixi run genkey create --email me@x.org --git-provider github --host desk --universal
pixi run genkey make-universal --email me@x.org --name id_ed25519_github_laptop
```

You should see: the key added; an old file in `~/.ssh` is unchanged.

## 4. See what it holds, where it is, and its public keys

```bash
pixi run genkey where
pixi run genkey list --email me@x.org
pixi run genkey list --email me@x.org --file
pixi run genkey list --email me@x.org --public
```

You should see: `store: ~/.cgs/.ukey`, its files, then one line per key; `--public`: one
`ssh-ed25519 AAAA...` line each, to paste on a forge.

`list --file` with no PATH opens YOUR OWN `~/.cgs/.ukey/<uid>.ukey`.
`--file=PATH` opens a restored copy ([03](03_wallet.md)).

## 5. Use it on another machine

Copy your sealed file into `~/.cgs/.ukey/` there. Then choose:

| Command | Writes | For |
|---|---|---|
| `export` | the key and the ssh config | your own machine |
| `load` | nothing: the agent only | a machine not yours |

```bash
pixi run genkey export --email me@x.org --name id_ed25519_github_laptop
pixi run genkey load --email me@x.org
```

You should see: for `export`, the key in `~/.ssh`; for `load`, `ssh-add -l` lists your keys.

## 6. Leave a machine that is not yours

```bash
ssh-add -D
rm ~/.cgs/.ukey/*.ukey
```

You should see: `ssh-add -l` says the agent has no identities.

## 7. Two stores already?

`export` each key from the store to drop, then `make-universal` it into the one you keep.

## If it fails

| Message | Do |
|---|---|
| `No UniversalKey opens with this e-mail and master password` | check both; answer `n` unless you want a new store |
| `<NAME> is already in ~/.ssh: nothing to export.` | nothing to do, or `genkey use NAME` |
| `does not open with this e-mail and master password` | wrong e-mail or password for that copy |

## Next

Save the file: [03 Wallet](03_wallet.md). Why it is safe: [concepts](../docs/concepts.md).
