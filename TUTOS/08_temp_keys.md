# Keys that end

*Created: 2026-12-23*

**What.** Make an ssh key for one repository that stops working at an end date.
**Why.** A job or a session can pull a repository without a long-lived key in its home.
**Who.** Anyone who hands a repository to a script, a build or a guest for a few hours.
**How.** `temp create`, register the public key, `temp agent`, then `temp revoke` or `temp expire`.
**You need:** `ssh-keygen`, `ssh-agent` and `ssh-add`, a folder of your own (`--dir`), no master password. **Time:** 10 minutes.

```mermaid
graph LR
    A["a repository<br/>YOU ARE HERE"] --> B["a temporary key<br/>ends in 12h"]
    B --> C["registered<br/>read-only"]
    C --> D["served by an agent"]
    D --> E["revoked or expired"]
```

## Make the key

```bash
pixi run genkey temp create --name ci --repo org1/repo1 --dir ~/tmpkeys
```

Use `--owner org1` and `--repo repo1` for a bare name, or set `GENKEY_TEMP_OWNER`: genkey has no owner of its own.
`--lifetime 7d` changes the 12 hours. You should see: the folder, the public key and the line to register it.

## Register the public key

Paste the public key at the provider as a read-only deploy key of that repository, with the link printed.
genkey holds no provider token and calls no network: you do this step. You should see: the key listed as read-only.

## Serve it to a session

```bash
pixi run genkey temp agent --name ci --dir ~/tmpkeys
```

genkey starts one agent for the name and prints the `ssh_config` lines and `SSH_AUTH_SOCK`. It never writes `~/.ssh/config`.
Put the lines in a file you pass to `ssh -F`, or use `--ssh-config FILE`. You should see: `added org1/repo1 until ...`.

## See what is left

```bash
pixi run genkey temp list --dir ~/tmpkeys
```

You should see: one line per key with its end date, `live`, `expired` or `revoked`, and `serving` or `idle`.

## Take it back

```bash
pixi run genkey temp revoke --name ci --dir ~/tmpkeys
pixi run genkey temp expire --dir ~/tmpkeys
```

`revoke` takes one name now, `expire` every key whose end has passed. Both remove the private key and take it out of the agent.
You should see: `revoked org1/repo1 of ci`, and a warning that the public key stays registered at the provider.
Remove it there yourself.

## If it fails

| Message | What to do |
| --- | --- |
| `has no owner: give --owner OWNER` | write `OWNER/NAME`, or give `--owner` or `GENKEY_TEMP_OWNER` |
| `is readable by others: chmod 700 it` | run the `chmod` it names, then repeat |
| `already exists under ci: revoke it first` | `temp revoke` that repository, then create again |

## Next

Without genkey, and what is and is not guaranteed: [docs/temp-keys.md](../docs/temp-keys.md). Back to the map: [TUTOS/README.md](README.md). Why it is safe: [docs/concepts.md](../docs/concepts.md).
