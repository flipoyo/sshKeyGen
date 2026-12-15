# Your wallet copy

*Created: 2026-12-15*

**What it is.** A copy of your sealed files in your password manager, so a lost disk loses nothing.
**Who for.** Anyone who made a UniversalKey ([02](02_universal_key.md)).
**You need.** A wallet with file attachments, and your master password in your head.
**Time.** 5 minutes.
**Result.** A wallet entry you can restore and check on a new machine.

```mermaid
graph LR
    A["1 Find files<br/>YOU ARE HERE"] --> B["2 Fill the entry"]
    B --> C["3 Refresh"]
    C --> D["4 Restore"]
    D --> E["5 Check"]
```

## 1. Find the files

```bash
pixi run genkey where
```

You should see: `copy to your wallet:` then `<uid>.ukey` and `<uid>.crypt.ukey`. Never the `.bak`.

## 2. Fill the wallet entry

Attach the two files `<uid>.ukey` and `<uid>.crypt.ukey`. In the note write the e-mail they open
with and today's date. NEVER put the master password beside them: keep it in your memory, or in
a separate entry under another lock. Never attach a `.bak`.

```bash
ls -l ~/.cgs/.ukey
```

You should see: the two files, mode `-rw-------`.

## 3. Refresh after every addition

```bash
pixi run genkey where --since 2026-12-15
```

You should see: `copy to your wallet: changed since 2026-12-15` and the files to replace.
Replace them in the entry and update the date.

## 4. Restore on a new machine

```bash
mkdir -p ~/.cgs/.ukey && chmod 700 ~/.cgs/.ukey
cp /path/from/wallet/*.ukey ~/.cgs/.ukey/
chmod 600 ~/.cgs/.ukey/*.ukey
```

You should see: the files in `~/.cgs/.ukey/`; `pixi run genkey where` lists them.

## 5. Check the restored copy opens

```bash
pixi run genkey list --email me@x.org --file=/path/from/wallet/UID.ukey
pixi run genkey list --email me@x.org --file
```

You should see: `file: <path>` and `opens: level 1, 3 key(s)`, then the keys.
With a PATH, it checks that copy. With no PATH, `--file` opens YOUR OWN `~/.cgs/.ukey/<uid>.ukey`.

genkey stays outside the wallet. Later: a wallet connector may do steps 2 to 4 for you.

## If it fails

| Message | Do |
|---|---|
| `does not open with this e-mail and master password` | wrong e-mail or password, or a damaged copy: take the previous one |
| `warning: ... has mode 0644, expected 0600` | `chmod 600` that file |
| `none yet: no sealed file here` | the files are not in `~/.cgs/.ukey/`: copy them again |

## Next

Servers: [04 Servers](04_servers.md). The reasons: [concepts](../docs/concepts.md).
