# Repositories by GPG key

*Created: 2026-12-22*

**What.** Give a repository its own GPG key, so each person or account unlocks it with their own key.
**Why.** No shared key file travels to a host, and one person can be removed later.
**Who.** The owner of a git-crypt repository, and whoever is added to it.
**How.** `gpg-create`, `crypt-add-user`, then the usual `crypt-unlock` or `crypt-run`.
**You need:** card 05, `gpg` and `git-crypt` 0.6 or later (the pixi environment has one), a master password. **Time:** 15 minutes.

```mermaid
graph LR
    A["a repository<br/>YOU ARE HERE"] --> B["its GPG key<br/>gpg.ukey"]
    B --> C["users added<br/>public keys"]
    C --> D["unlock by GPG<br/>no shared file"]
```

## Make a key for the repository

```bash
pixi run genkey gpg-create ../NAME --email me@x.org --name OWNER/NAME
```

The secret half is sealed in `~/.cgs/.ukey/<uid>.gpg.ukey`, one key per repository, and has no
passphrase of its own: your master password protects it. You should see: `created a GPG key for
OWNER/NAME`, a fingerprint, and the public key. Give that public key to whoever adds you.

## Add a person or an account

```bash
pixi run genkey crypt-add-user ../NAME --gpg KEYID --email me@x.org
pixi run genkey crypt-add-user ../NAME --public-key FILE --email me@x.org
```

Unlock the repository first. `--gpg` takes a key you hold, `--public-key` the file you were given.
You should see: `added <fingerprint> to OWNER/NAME`. Commit and push as usual.

## Unlock by your GPG key

```bash
pixi run genkey crypt-unlock ../NAME --email me@x.org
pixi run genkey crypt-run ../NAME --email me@x.org -- make deploy
```

With no git-crypt key in your crypt store but a GPG key, genkey uses the GPG key. Same relock as
card 05. You should see: the same lines as card 05, and readable files.

## See the users

```bash
pixi run genkey crypt-users ../NAME --email me@x.org
pixi run genkey gpg-list --email me@x.org
```

You should see: one fingerprint per user, and `(this store)` beside the one this store holds.

## Move a repository to GPG mode

```bash
pixi run genkey crypt-migrate ../NAME --public-key FILE --email me@x.org
```

The repository gets a new key for the users you name, and your symmetric key leaves the crypt
store. You should see: `moved OWNER/NAME to GPG mode` and the removal of the old key.

## Remove a person

```bash
pixi run genkey crypt-remove-user ../NAME --gpg KEYID --email me@x.org
```

Unlock first and commit your changes. You should see: `rotated the repository key` and a warning.

git-crypt has no real removal: the person keeps what they already read, and the old history and
old clones stay readable. Change the secrets inside ([docs/secrets.md](../docs/secrets.md)).

`--no-rotate` removes the file only and revokes nothing.

## If it fails

| Message | What to do |
| --- | --- |
| `is locked: unlock it first` | run `crypt-unlock`, then repeat |
| `no key KEYID ... give --public-key FILE` | ask the person for their public key file |
| `no tmpfs folder is available` | the host has no memory-backed folder: nothing was done |

## Next

Back to the map: [TUTOS/README.md](README.md). Why it is safe: [docs/concepts.md](../docs/concepts.md).
