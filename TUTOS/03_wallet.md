# Your wallet copy

*Created: 2026-12-15*

**What it is.** A copy of your sealed files in your password manager, so a lost disk loses nothing.
**Who for.** Anyone who made a UniversalKey ([02](02_universal_key.md)).
**You need.** Your master password in your head; for the one command, Bitwarden with its `bw` tool.
**Time.** 1 minute with `genkey wallet`, 5 by hand.
**Result.** A wallet entry you can restore and check on a new machine.

```mermaid
graph LR
    A["1 One command<br/>YOU ARE HERE"] --> B["2 Restore"]
    B --> C["3 Check"]
    A -.->|"or by hand"| M["Manual copy"]
    M --> B
```

genkey never holds the wallet's secret: only your sealed files leave the machine, and your master
password is never stored in the wallet. `push` runs only when you ask, never by itself.

## 1. Copy to the wallet (Bitwarden)

Once: install `bw`, run `bw login`, then unlock it and export the line it prints.

```bash
bw login
bw unlock
export BW_SESSION="..."   # the line bw unlock printed
pixi run genkey wallet push
```

You should see: `pushed <name>` for each file, then `wallet: bitwarden, entry "genkey sealed files", <n> file(s)`.
It asks no password. Run it again after each addition to your UniversalKey (or crypt store, card 05).
`--wallet NAME` picks the wallet; Bitwarden is the only one now.

## 2. Restore on a new machine

With `bw` unlocked as above, pull. It asks your master password once and checks that each file
opens before it replaces anything; a file it replaces stays as `<name>.bak`.

```bash
pixi run genkey wallet pull --email me@x.org
```

You should see: `pulled <name> (new)` or `pulled <name> (replaced; the old one is <name>.bak)`, then
`wallet: bitwarden, <n> file(s); check with: genkey list --email me@x.org --file`.
`--password-fd N` reads the password from a file descriptor. It refuses to write inside a git work tree.

## 3. Check the restored copy opens

```bash
pixi run genkey list --email me@x.org --file
```

You should see: `file: <path>` and `opens: level N, K key(s)`, then your keys
(N is the file level, see [concepts](../docs/concepts.md)).

## By hand, any wallet

`pixi run genkey where` lists the sealed files (`copy to your wallet:`); attach each to a wallet
entry, never a `.bak`, with the e-mail they open with in the note. After an addition,
`pixi run genkey where --since 2026-12-15` lists what changed: replace those.

Two e-mails mean two `.ukey` files: note which opens with which. Never put the master password beside
them. To restore, copy the files into `~/.cgs/.ukey/` (mode 700 for the folder, 600 for each file),
then do step 3 (`--file=PATH` checks a copy elsewhere).

## If it fails

| Message | Do |
|---|---|
| `bw ... was not found` or `Bitwarden is locked` | install `bw`, or `bw unlock` and export the `BW_SESSION` line, then run again |
| `no sealed file to copy` | none made yet: `genkey create --email me@x.org --universal` first (card 02) |
| `does not open with this e-mail and master password: nothing replaced` | wrong e-mail or password, or a damaged copy; `the wallet holds no <name>` means push from the old machine first |

## Next

Servers: [04 Servers](04_servers.md). The reasons: [concepts](../docs/concepts.md).
