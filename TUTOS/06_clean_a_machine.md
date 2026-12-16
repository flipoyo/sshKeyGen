# Clean a machine

*Created: 2026-12-16*

**What.** Remove the key traces a session leaves on a machine: clipboard, trash, stray key files, shell history.
**Why.** A host that is not yours keeps what you copied and typed.
**Who.** You, on the machine you are leaving; a real clean asks your master password.
**How.** `--explore`, `--dry-run`, the clean-up with one question, `--full` when you want everything emptied.
**You need:** genkey on that machine (card 01); nothing is installed for you. **Time:** 5 minutes.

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

It asks your master password (checked against your UniversalKey here, so give `--email`), then counts and asks once: `Clean these <N> items? [y/N]`. Only `y` or `yes` goes on. In a script, add `--yes` for the question and `--password-fd N` for the master password. You should see: one line per place (`cleaned`, `not found` or `could not clean`), no path and no text, and the two last lines `hidden keys found: <N>` and `clipboard history cleaned: <M> entries`.

## Empty everything with --full

```bash
pixi run genkey local-memory-clean-up --full --email me@x.org
```

`--full` empties the whole clipboard history of every manager, the whole trash and every shell history file (bash, zsh, fish, python), not only the secret-like entries. Your own history on that machine goes too. Tracked files of a git repository are never removed. You should see: the question names the history files first, then the same two last lines.

## Run it on a host

Run it on the host itself, never from your laptop over ssh. A Red Hat family host needs `--os rhel` (`debian` is the default and only words the hints).

```bash
pixi run genkey local-memory-clean-up --os rhel --repo ~/work --yes --email me@x.org
```

You should see: a line `unlocked repository: --repo 1` (`cleaned` when a git-crypt tree was locked, `not found` when none was unlocked), then the report. Nothing is installed: a missing tool prints a hint such as `dnf install xsel`, and you run it yourself.

## Read the end

The report always ends with `not promised:` (swap, other processes, freed disk blocks, a clipboard manager genkey does not know, shells still open, the wallet). Type `history -c` in each open shell. Exit 1 means something could not be cleaned or you did not answer `y`.

## If it fails

| Message | What to do |
| --- | --- |
| `could not clean: apt install xsel` | install the tool the hint names (`dnf install xsel` with `--os rhel`), run again |
| `nothing cleaned` | you did not answer `y`, or no UniversalKey here opens with that e-mail and password (clean before deleting the sealed file): run again |
| `could not clean selectively: use --full` | the manager cannot drop one entry: run with `--full` |

## Next

Back to the map: [TUTOS/README.md](README.md). Limits and managers: [docs/clean-up.md](../docs/clean-up.md), [docs/concepts.md](../docs/concepts.md).
