# Clean a machine

*Created: 2026-12-16*

**What.** Remove the key traces a session leaves on a machine: clipboard, trash, stray key files, shell history.
**Why.** A host that is not yours keeps what you copied and typed.
**Who.** You, on the machine you are leaving; a real clean asks your master password.
**How.** `--explore`, `--dry-run`, the clean-up with one question, `--full` when you want everything emptied.
**You need:** genkey and your sealed UniversalKey file on that machine ([card 02](02_universal_key.md): a real clean checks your master password against it); nothing is installed for you. **Time:** 5 minutes.

```mermaid
graph LR
    A["explore<br/>YOU ARE HERE"] --> B["dry-run<br/>paths shown"]
    B --> C["clean<br/>one question"]
    C --> D["two last lines<br/>counts only"]
    C -.-> E["--full<br/>empties all"]
```

## Look at the machine

```bash
pixi run genkey local-memory-clean-up --explore
```

You should see: the session, the clipboard tools and managers found, the counts, and `nothing changed` at the end.

## Rehearse it

```bash
pixi run genkey local-memory-clean-up --dry-run
```

This is the only run that shows the path of each key file, so you can check them. You should see: lines saying `would clean`, then `hidden keys found: <N>` and `clipboard history would be cleaned: <M> entries`. Nothing is changed.

## Clean it

```bash
pixi run genkey local-memory-clean-up --email me@x.org
```

It asks your master password, then prints the plan, then asks once: `Clean these <N> items? [y/N]` (N counts what will be cleaned: each key file, the agent, the history lines; a `key file(s) out of place` line is printed just before). Only `y` or `yes` goes on. In a script, add `--yes` for the question and `--password-fd N` (a file descriptor that holds the password) for the master password.

You should see: one line per place (`cleaned`, `not found`, `kept` or `could not clean`). It shows the kind of each key file and never its path or content; a kept folder such as `~/.ssh` and a history line with its secret hidden as `****` may appear. It ends with `hidden keys found: <N>` and `clipboard history cleaned: <M> entries`.

By default it removes only ssh keys, git-crypt keys and copies of your sealed files; any other private key (TLS, PGP, another project's) is listed as `other private key: not touched` and left alone unless you name it with `--file PATH`.

A leftover backup archive (`<TS>-<uid>.bck.ukey`) is kept: it may be your only backup (`backup archive: not touched`). Once it is in your wallet, check the entry yourself, then name it with `--archive-in-wallet FILE`: a real clean opens it with your master password and erases it only if it opens. Details: [docs/clean-up.md](../docs/clean-up.md).

A real clean also unloads the keys from the ssh-agent's memory (`ssh-add -D`; no key file is touched). Over `ssh -A` the agent seen on the host is the one of the machine you came from, so its keys are unloaded too.

## Empty everything with --full

```bash
pixi run genkey local-memory-clean-up --full --email me@x.org
```

`--full` empties the whole clipboard history of every manager, the whole trash and every shell history file (bash, zsh, fish, python), not only the secret-like entries. Your own history on that machine goes too. Tracked files of a git repository are never removed. You should see: a line `--full: <n> shell history file(s), the whole clipboard history and the whole trash will be emptied` before the question, then the same two last lines.

## Run it on a host

Run it on the host itself, never from your laptop over ssh. A Red Hat family host needs `--os rhel` (`debian` is the default and only words the hints).

```bash
pixi run genkey local-memory-clean-up --os rhel --repo ~/work --yes --email me@x.org
```

You should see: a line `unlocked repository: --repo 1` (`cleaned` when a git-crypt tree was locked, `not found` when none was unlocked), then the report. Nothing is installed: a missing tool prints a hint such as `dnf install xsel`, and you run it yourself.

## Read the end

Before the two counts, the report lists `not promised:` (swap, other processes, freed disk blocks, a clipboard manager genkey does not know, shells still open, the wallet): type `history -c` in each open shell. The two counts come last. Exit 1 means something could not be cleaned or you did not answer `y`; in a graphical session with no clipboard tool, `--dry-run` also exits 1 (`--explore` exits 0, and a session with no display exits 0).

## If it fails

| Message | What to do |
| --- | --- |
| `could not clean: apt install xsel` | install the tool the hint names (`dnf install xsel` with `--os rhel`), run again |
| `nothing cleaned` | you did not answer `y`, or no UniversalKey here opens with that e-mail and password: run again, or put your sealed file back from the wallet (card 03) |
| `could not clean selectively: use --full` | the manager cannot drop one entry: run with `--full` |

## Next

Back to the map: [TUTOS/README.md](README.md). Limits and managers: [docs/clean-up.md](../docs/clean-up.md), [docs/concepts.md](../docs/concepts.md).
