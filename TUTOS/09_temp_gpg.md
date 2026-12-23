# A GPG key that ends

*Created: 2026-12-23*

**What.** Make a GPG key for one name and one repository that has an end date, and unlock the repository with it.
**Why.** A job or a guest can open a git-crypt repository for a few minutes without the master password.
**Who.** Anyone who gives a script or a person short access to a repository kept in GPG mode.
**How.** `temp create --kind gpg`, the admin adds the key, `temp unlock` or `temp run`, then `temp revoke`.
**You need:** `gpg`, `git-crypt`, a folder of your own (`--dir`, on a tmpfs if you can), no master password. **Time:** 10 minutes.

```mermaid
graph LR
    A["a repository<br/>YOU ARE HERE"] --> B["a temporary GPG key<br/>ends in 12h"]
    B --> C["the admin adds it<br/>crypt-add-user"]
    C --> D["temp unlock<br/>or temp run"]
    D --> E["revoked, then the admin<br/>crypt-remove-user"]
```

## The honest limit

The end date only stops a **new** `crypt-add-user`. An ended key still unlocks a repository it was added to,
because git-crypt does not check the date. genkey refuses an ended key itself, but a copy of the secret does not.
Only `crypt-remove-user` by the repository's admin closes it. What was already read and the old history stay readable.

## Make the key

```bash
pixi run genkey temp create --kind gpg --name ci --repo org1/repo1 --dir ~/tmpkeys
```

No passphrase. The secret is a file of mode 0600 under `~/tmpkeys/ci/org1/repo1/gpg/`, never in the sealed file, the archive or the wallet.
You should see: the fingerprint, the armored public key and `genkey crypt-add-user org1/repo1 --public-key ~/tmpkeys/ci/org1/repo1/gpg/public.gpg`.

## Ask the admin to add it

Send that line, or the public key, to the repository's admin. genkey changes no repository it was not pointed at.
You should see: the admin's commit that adds the key.

## Unlock, or run a command

```bash
pixi run genkey temp unlock repo1 --name ci --dir ~/tmpkeys --remain 10
pixi run genkey temp run repo1 --name ci --dir ~/tmpkeys -- make build
```

`unlock` relocks after 5 minutes, or `--remain`, never later than the end date. `run` exits with the command's status and leaves an open repository open.
You should see: the repository unlocked, then locked again.

## See what is left

```bash
pixi run genkey temp list --dir ~/tmpkeys
```

You should see: one line per key, with `KIND` at the end (`ssh` or `gpg`).

## Take it back

```bash
pixi run genkey temp revoke --kind gpg --name ci --dir ~/tmpkeys
```

The secret is removed. You should see: `warning: <fingerprint> is still a user of org1/repo1 until the repository's admin runs genkey crypt-remove-user ...`.
Ask the admin to run it.

## If it fails

| Message | What to do |
| --- | --- |
| `key of ci ended <date>: nothing unlocked` | make a new key; an ended key is refused |
| `nothing unlocked` with under a minute left | make a new key or wait for none: genkey will not start |
| `is readable by others: chmod 700 it` | run the `chmod` it names, then repeat |

## Next

The layout and the limits: [docs/temp-keys.md](../docs/temp-keys.md). The ssh kind: [card 08](08_temp_keys.md). Back to the map: [TUTOS/README.md](README.md). Why it is safe: [docs/concepts.md](../docs/concepts.md).
