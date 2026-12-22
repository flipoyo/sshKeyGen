# Your wallet copy

*Created: 2026-12-15*

**What it is.** One sealed archive of your genkey files in your password manager, so a lost disk loses nothing.
**Who for.** Anyone who made a UniversalKey ([02](02_universal_key.md)).
**You need.** Your master password in your head; Bitwarden with its `bw` tool (the snap or the official binary).
**Time.** 2 minutes.
**Result.** A wallet entry you can restore, check and deploy on a new machine.

```mermaid
graph LR
    A["1 Copy<br/>YOU ARE HERE"] --> B["2 Restore"]
    B --> C["3 Check"]
    B --> D["4 Deploy"]
    A -.->|"or a file"| F["Archive file"]
    F --> B
```

genkey never holds the wallet's secret. The archive is one sealed file, `<TS>-<uid>.bck.ukey` (`uid` is the hash that names your `<uid>.ukey`), that holds
sealed files only: never a plain key, never `~/.ssh/config`, and your master password is never in the
wallet. It runs only when you ask, never by itself.

## 1. Copy to the wallet (Bitwarden)

Once: install `bw`, then `bw login`. Each session, unlock it and export the line it prints.

```bash
bw login
bw unlock
export BW_SESSION="..."   # the line bw unlock printed
pixi run genkey bck-up create --email me@x.org --to-wallet
```

You should see: `packed <name>` for each file, `archive: <TS>-<uid>.bck.ukey, <n> file(s), sha256 ...`, then
`wallet: bitwarden, one item added (made <TS>)`.

Each backup is a new item: a secure note titled `<TS>-<label>.bck.ukey` with one attachment `<TS>-<uid>.bck.ukey`.
`TS` is the UTC time (like `20261222T164500Z`), `label` is your full e-mail, or `--pseudo NAME`: only the title
holds it.

Nothing is replaced: old items stay until you delete them. It asks your master password once; a typo stops it first.
Two identities: give `--email <first e-mail> --email <second e-mail>`, one master password each, in that order. A sealed file
cannot name its own e-mail, so genkey cannot tell which one it is: test one with `genkey list --file --email X`.

`genkey wallet push` is the short form; `--out FILE` writes a file instead.

## 2. Restore on a new machine

With `bw` unlocked as above, load. It asks your master password once and checks the whole archive
before it writes a file; a file it replaces needs `--force` and stays as `<name>.bak`.

```bash
pixi run genkey bck-up load --email me@x.org --from-wallet
```

It takes the newest item of that label and prints `using the archive made at <TS>`. Then: `unpacked <name> (written)` for each
file, and `made <date>`. `genkey wallet pull` is the short form.

Pick another with `--at 20261222` or `--at 20261222T1645` (a date), `--item TITLE` (one exact title),
or `--pseudo LABEL` (another label).

From a file, give its path instead of `--from-wallet`; it refuses to write inside a git work tree.
Any other wallet: make the archive with `--out PATH`, attach it by hand, never with the master password.

## 3. Check the restored copy opens

```bash
pixi run genkey list --email me@x.org --file
```

You should see: `file: <path>` and `opens: level N, K key(s)`, then your keys
(N is the file level, see [concepts](../docs/concepts.md)).

## 4. Set up a new host

The archive also holds your index: the sealed record of each key's `Host` block. Restore and deploy in one run (one master password):

```bash
pixi run genkey bck-up load --email me@x.org --from-wallet --deploy
pixi run genkey deploy --email me@x.org --dry-run
```

You should see: `written <name>` per key, `config: <n> block(s) in genkey's part of ~/.ssh/config`, then `test: ssh <alias>`. `--dry-run` writes nothing and says `would`.

`deploy` writes keys to this disk and warns: on a machine you do not own use `genkey load`. It edits only genkey's marked part of `~/.ssh/config` (backup `config.bak`),
never a `Host` outside it and never a different key file (`kept`).
A key with `no record`: run `genkey adopt --email me@x.org` where it exists, then back up again.

## If it fails

| Message | Do |
|---|---|
| `bw ... was not found`, `Bitwarden is locked`, or the snap `bw` has no `~/snap/bw/common` | install `bw`, or `bw unlock` and export the `BW_SESSION` line; for the snap, run `bw` once; then run again |
| wrong e-mail or password, `no sealed file to pack`, or `sealed under an identity that none of the --email you gave opens` | check them, or make a file with card 02; with two identities give both `--email`; nothing was made or written |
| `the wallet holds no archive of <label>; it holds: ...`, `the wallet already holds <title>`, or `differs ... --force` | use `--pseudo` or `--at` from the list; same second, run again; `--force` keeps the old file as `<name>.bak` |

## Next

Servers: [04 Servers](04_servers.md). The reasons: [concepts](../docs/concepts.md).
