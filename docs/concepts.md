# Concepts — why genkey works the way it does

*Created: 2026-12-15*

## Abstract — read this first

**What this document is.** The explanations behind the cards in [`TUTOS/`](../TUTOS/README.md): the
two secrets, why the UniversalKey is safe, where it stops being safe, its five sizes, and how a
script passes secrets.

**Why it exists.** A card tells you what to type. It does not stop to explain. The reasons live
here, once, so a card stays short.

**Who it is for.** Anyone who wants to know what a secret protects, or who must decide how long
a key may stay on a machine.

**What you need to do with it.** Nothing. Read the part a card sends you to.

```mermaid
graph LR
    P["master password<br/>16+ characters"] --> U["UniversalKey<br/>sealed file"]
    U -->|"export"| F["key file in ~/.ssh<br/>locked by a key passphrase"]
    U -->|"load"| A["ssh-agent<br/>memory only"]
```

---

## The two secrets

| Secret | Length | Locks | Where it is used |
| --- | --- | --- | --- |
| key passphrase | 8+ characters | one key file in `~/.ssh`, on one machine | each time ssh loads that key |
| master password | 16+ characters | your UniversalKey, the copy of all your universal keys | each time genkey opens the store |

- Keep the master password in a separate entry from the files, or in memory. With your e-mail, it brings your keys back.
- genkey refuses a master password that is too short, too common, or that contains your e-mail's name.
- The two secrets must differ. genkey refuses a key passphrase equal to the master password:
  a stolen key file would then let someone guess the master password.
- A key passphrase is asked twice and cannot be empty.
- **One e-mail and one master password, always.** A different e-mail or password opens a
  different UniversalKey, or none. genkey says "no UniversalKey for this e-mail and master password".
- **One secret only.** `--derived-passphrase` (on `genkey --universal` or `export`) derives the key
  passphrase from the master password, so genkey never asks for it. `genkey load` does not need it.
  When `ssh-add` asks for it, `genkey passphrase --email E` prints it. It is a secret.

## Why it is safe

| Part | What it does |
| --- | --- |
| Argon2id | turns e-mail and master password into the key that seals the file. One guess costs 256 MiB of memory, 3 passes, about a second on one CPU core |
| ChaCha20-Poly1305 | seals the file and checks it. A changed bit, or a wrong password, makes the file refuse to open |
| HKDF | derives each secret from that one key, one purpose each. The crypt store of git-crypt keys has its own key, so it never opens as a UniversalKey |
| Padding | the file is padded to a fixed size (see the levels), so its length hides how many keys it holds |

Memory, not compute, limits an attacker's graphics card. A 24 GB card tests on the order of
100 guesses a second. A thousand of them, on the order of 100 000. These are orders of magnitude,
not measurements.

| Master password | Guesses to try | Holds? |
| --- | --- | --- |
| 4 random words from a 7 776-word list (about 52 bits) | about 4 x 10^15 | yes: centuries for a thousand GPUs |
| 16 random characters from 70 symbols (about 98 bits) | about 3 x 10^29 | yes |
| A sentence, a quotation, a word with digits, 16+ characters | what a phrase dictionary holds | **no**: length is not randomness |

So the password holds if, and only if, it is random. genkey can check its length, not its randomness.
Draw it at random.

## Its limits

| Risk | What happens | What to do |
| --- | --- | --- |
| A weak master password | a stolen file can be guessed offline | draw it at random (above) |
| A compromised machine | whatever you load or export there is exposed while you use it | use `load` on a machine you do not own, and `ssh-add -D` when you leave |
| A lost or stolen file | with a random password, the file holds; without it, assume the keys are read | remove the public keys on each forge's settings page, make new keys |
| The file inside git | a copy would travel with every clone | keep it outside git. genkey refuses to write one inside a git folder |
| No copy of the file | you lose every universal key | keep a copy in your wallet (card 03) |

**A git-crypt key on a host.** While a repository is unlocked, git-crypt's key sits **in clear** in
`.git/git-crypt/keys/default`. That is the cost of git-crypt's symmetric mode: anyone who can read
your home folder during the session can read it. genkey keeps the key out of every argument,
environment value, log and file of its own, but cannot change that. Lock as soon as you stop
working. A mode based on GPG, which leaves no key on the host, is a later request.

| What | During the session | After `crypt-lock` | To remove it |
| --- | --- | --- | --- |
| The sealed files in `~/.cgs/.ukey/` | yes | yes: they hold if the master password is random | `rm ~/.cgs/.ukey/<uid>.*` |
| The git-crypt key in `.git/git-crypt/keys/default` | yes, in clear | no | `genkey crypt-lock` |
| The decrypted files of each work tree | yes | no: encrypted again | `genkey crypt-lock` |
| A repository with uncommitted changes | yes | **yes**: named by `crypt-lock` | commit or discard, then `crypt-lock` again |
| The ssh keys in the agent | yes | until their lifetime ends | `ssh-add -D` |
| A temporary key file | never | never | nothing to remove |

## The index of Host blocks

Next to the keys, genkey seals one more file, `~/.cgs/.ukey/<uid>.id.ukey`: the index. It records, for each key, the
`Host` block that makes ssh use it (alias, address, port, login). It is sealed like the others, and it holds addresses,
so it is never printed. It is never needed to open a key: lose it and your keys still open, only `deploy` has nothing to write.

- **One key, one name.** The UniversalKey refuses a key it already holds under another name, and says which.
- `genkey adopt` records the blocks of keys made before the index. `genkey deploy` rebuilds this host's keys and blocks from it.
- genkey writes `~/.ssh/config` only between its two marks (`# >>> genkey >>>`, `# <<< genkey <<<`), after a backup `config.bak`.
  A `Host` you wrote outside them is never changed. Inside a git folder, genkey prints the blocks instead.
- `deploy` puts keys on the disk. On a machine you do not own, use `genkey load`: memory only.

## The levels of a UniversalKey

The file is padded to a fixed size. The size is its level. A file grows when it is full and never
shrinks. genkey and atCGS open the same files.

| Level | Size | Holds about |
| --- | --- | --- |
| 0 | 8 KiB | fifteen Ed25519 keys (the kind genkey makes), but only two RSA-4096 keys |
| 1 | 32 KiB | four times more |
| 2 | 128 KiB | four times more again |
| 3 | 512 KiB | four times more again |
| 4 | 2 MiB | the largest |

genkey refuses a key that does not fit at the largest level, and nothing is lost.

Do not confuse these with the **kinds of key**:

| Kind | What it is |
| --- | --- |
| level 1 key | what `ssh-keygen` makes: one file in `~/.ssh`, no store |
| level 2 key (`--universal`) | the same key, also sealed in the UniversalKey. The store is the source of truth; `~/.ssh/NAME` is an export |

Keys made by `ssh-keygen` work too, with or without a passphrase, as long as the file is in
OpenSSH format (it starts with `-----BEGIN OPENSSH PRIVATE KEY-----`). A key file locked by your
master password is refused: give it another passphrase first with `ssh-keygen -p -f FILE`.

## Scripts with --password-fd

Secrets are never command-line arguments. A script passes them with `--password-fd N`, one per line:
the master password first when one is needed, then the key passphrase.

```bash
pixi run genkey load --email me@x.org --password-fd 3 3< secret-file
```

- No question is asked in this mode. A command that would ask "yes or no" refuses, or leaves the
  file alone and prints what to run.
- Starting a second store on purpose needs `--new-store`.
- The key reaches git-crypt on its standard input: no temporary file, no argument.
