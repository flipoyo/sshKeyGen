# Your wallet copy

*Created: 2026-12-15*

**What it is.** One sealed archive of your genkey files in your password manager, so a lost disk loses nothing.
**Who for.** Anyone who made a UniversalKey ([02](02_universal_key.md)).
**You need.** Your master password in your head; Bitwarden with its `bw` tool (the snap or the official binary).
**Time.** 2 minutes.
**Result.** A wallet entry you can restore and check on a new machine.

```mermaid
graph LR
    A["1 Copy<br/>YOU ARE HERE"] --> B["2 Restore"]
    B --> C["3 Check"]
    A -.->|"or a file"| F["Archive file"]
    F --> B
```

genkey never holds the wallet's secret. The archive is one sealed file, `<pseudo>.bck.ukey`, that holds
sealed files only: never a plain key, never `~/.ssh/config`, and your master password is never in the
wallet. It runs only when you ask, never by itself.

## 1. Copy to the wallet (Bitwarden)

Once: install `bw` (the snap or the official binary both work), then `bw login`. Each session, unlock it
and export the line it prints.

```bash
bw login
bw unlock
export BW_SESSION="..."   # the line bw unlock printed
pixi run genkey bck-up create --email me@x.org --to-wallet
```

You should see: `packed <name>` for each file, `archive: <pseudo>.bck.ukey, <n> file(s), sha256 ...`, then
`wallet: bitwarden, entry "genkey sealed files", attachment <pseudo>.bck.ukey`.

It asks your master password once; a typo stops it before anything leaves.
Run it again after each addition.

`genkey wallet push` is the short form. `--out FILE` writes the archive to a file instead.

## 2. Restore on a new machine

With `bw` unlocked as above, load. It asks your master password once and checks the whole archive
before it writes a file; a file it replaces needs `--force` and stays as `<name>.bak`.

```bash
pixi run genkey bck-up load --email me@x.org --from-wallet
```

You should see: `unpacked <name> (written)` for each file, then `made <date>, pseudo <pseudo>`.
`genkey wallet pull` is the short form. `--pseudo NAME` picks one archive when the wallet holds several.
From a file, give its path instead of `--from-wallet`. It refuses to write inside a git work tree.

## 3. Check the restored copy opens

```bash
pixi run genkey list --email me@x.org --file
```

You should see: `file: <path>` and `opens: level N, K key(s)`, then your keys
(N is the file level, see [concepts](../docs/concepts.md)).

## Any other wallet

Make the archive with `--out FILE` (not `--to-wallet`), attach that one file to your wallet by hand,
and keep the master password out of it. To restore, save the file and run `bck-up load PATH`.

## If it fails

| Message | Do |
|---|---|
| `bw ... was not found`, `Bitwarden is locked`, or the snap `bw` has no `~/snap/bw/common` | install `bw`, or `bw unlock` and export the `BW_SESSION` line; for the snap, run `bw` once; then run again |
| `no UniversalKey opens with this e-mail and master password`, or `no sealed file to pack` | wrong e-mail or password, or no file yet: make one with card 02; nothing was made or written |
| `<name> here differs from the one in the archive ... --force` | the file on this machine is not the archived one: run again with `--force` to keep it as `<name>.bak` |

## Next

Servers: [04 Servers](04_servers.md). The reasons: [concepts](../docs/concepts.md).
