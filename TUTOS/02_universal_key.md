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

A second e-mail or password starts a second store. Count the stores:

```bash
pixi run genkey where
```

You should see: `UniversalKeys: 1` (or `none yet` before the first key).

## 2. Make the first universal key

```bash
pixi run genkey create --email me@x.org --git-provider github --host laptop --universal
```

It asks the master password and the key passphrase, each twice (`Again:`); `--password-fd` takes one line each (master password, then passphrase), without the `Again:` lines. You should see: the key written to `~/.ssh`, and `UNIVKEY : <path>.ukey`. If a Host block names another key, genkey asks `Switch it to this key? [y/N]`: `y` runs `genkey use`.

## 3. Add a key

New key: `create ... --universal` with another `--host`. Key of [01](01_first_key.md) (made without it): `make-universal`. On a `--universal` key it fails: `the UniversalKey already holds a key named ...`.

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

You should see: `where`: `store: <dir>` and file NAMES (join them); `list`: one line per key;
`--public`: `ssh-ed25519 AAAA...` lines. A value `!github.com` means that Host block uses ANOTHER key:
`pixi run genkey use NAME`.

`list --file`: YOUR OWN file; `--file=PATH`: a restored copy ([03](03_wallet.md)).

## 5. Use it on another machine

Copy your sealed file into `~/.cgs/.ukey/` there (`mkdir -p -m 700 ~/.cgs/.ukey` first), then choose:

| Command | Writes | For |
|---|---|---|
| `export` | the key and the ssh config | your own machine |
| `load` | nothing: the agent only (keys expire after 3600 s) | a machine not yours |

```bash
pixi run genkey export --email me@x.org --name id_ed25519_github_laptop
pixi run genkey load --email me@x.org
```

You should see: for `export` (asks a new key passphrase), the key in `~/.ssh`; for `load`, `ssh-add -l` lists your keys.

## 6. Leave a machine that is not yours

```bash
pixi run genkey local-memory-clean-up --dry-run
```
Next run it for real: add `--email` and drop `--dry-run` (card [06](06_clean_a_machine.md)). It checks your master password against your sealed file, so clean first.
Only then delete your sealed file there: `rm ~/.cgs/.ukey/*.ukey`.
You should see: the report, then `hidden keys found: <N>`.

## 7. Two stores already?

`export` each key from the store to drop (on a clean machine), `make-universal` it into the one you keep,
then delete the old file (`where` lists both). `pixi run genkey where` should say `UniversalKeys: 1`.

## If it fails

| Message | Do |
|---|---|
| `No UniversalKey opens with this e-mail and master password` | check both; answer `n` unless you want a new store |
| `does not open with this e-mail and master password` | wrong e-mail or password for that copy |

## Next

Save the file: [03 Wallet](03_wallet.md). Why: [concepts](../docs/concepts.md).
