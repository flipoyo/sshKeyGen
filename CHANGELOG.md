# Changelog

Versions follow [Semantic Versioning](https://semver.org). The version is written in
`pyproject.toml`, `pixi.toml` and `src/sshKeyGen/keygen.py`; a test keeps the three equal.

## 2.7.0

Nothing breaks: no option, command or file of 2.6.0 changes; the `list` column is appended.

- `genkey temp create --kind gpg` (default `ssh`) makes a temporary GPG key per name and repository, with no passphrase and a key expiry equal to the lifetime. Its secret rests in a
  0600 file `<folder>/gpg/secret.gpg` (created 0600 from the first byte), with `public.gpg` and `meta.toml` (`kind = "gpg"`, `fingerprint`).
- New `genkey temp unlock` and `genkey temp run` open a repository with such a key and relock it by the rules of crypt-unlock, never later than the key's end date; `run` gives the status of
  its command and keeps its fallback timer when a relock was skipped. The secret goes to a throwaway home on a tmpfs by standard input only and is gone after every call.
- `temp list` has a KIND column at the end and a `kind` key in `--json`; `temp revoke` takes `--kind`; `temp expire` removes the secret and prints the exact `crypt-remove-user` command.
- Read this plainly: **an ended GPG key still unlocks a repository it was added to before its end.** git-crypt does not look at the end date, so the end date is genkey's own: genkey
  refuses to unlock with an ended key, but a copy of the secret outside genkey still opens that repository. Only `crypt-remove-user`, which rotates the key, closes the repository to it
  (a fresh clone; an old commit stays readable).
- Card `TUTOS/09_temp_gpg.md`, `docs/temp-keys.md`, AdditionalSpecs 2.9 with S26 to S28 and the digest follow.

## 2.6.0

Nothing breaks, with one change of default to read: **a leftover backup archive is now kept by `genkey local-memory-clean-up` unless you name it.**

- A backup archive `<TS>-<uid>.bck.ukey` found outside the store used to be erased by a real clean-up as if it were a copy of a sealed file; it is not a copy, and
  it may be your only backup. It is now kept and said (`backup archive: not touched (name it with --archive-in-wallet once it is in your wallet)`), not counted, with or without `--full`.
- New `genkey local-memory-clean-up --archive-in-wallet FILE` (repeatable) erases one you say is in your wallet. genkey never asks the wallet: the file must pass the usual checks
  (a regular file, not a link, not tracked by git, not in the store, under your home), its name must end `.bck.ukey`, and **a real clean opens it with your master password first**
  (not opened: kept, said). It is then overwritten once and removed, counted as one hidden key, and the confirmation says `<A> backup archive(s) you say are in your wallet`.
  `--dry-run` plans it and asks nothing; with `--explore` it is a usage error. `--file` never erases an archive.
- `GitCryptError` has a typed flag `stdin_unsupported`, set in one place from a table of git-crypt's own refusal texts, and the tmpfs fallback of the key unlock takes it only then,
  instead of looking for words in a message. Both installed git-crypt versions (0.6.0 and 0.8.0) read `unlock -` from standard input, so no installed version reaches the fallback: the
  flag makes it honest and testable.
- The wallet names are imported directly in `sshKeyGen`, with no `try/except ImportError`. AdditionalSpecs 2.8 and rule S25 hold the contract, and 2.4 and `docs/secrets.md` now say that
  identity here means an e-mail with its master password, never a git identity.

## 2.5.0

Nothing breaks: no command or option of 2.4.0 changes.

- New `genkey temp`, ssh keys that end. `temp create --name N --repo R [--repo R ...] --dir PATH` makes one random ed25519 key per
  repository, with an end date (`--lifetime` 30m, 12h or 7d, from 1 minute to 30 days, 12 hours by default), and prints the public
  key and where to register it as a read-only deploy key: genkey holds no provider token and makes no network call. A bare repository
  name needs `--owner` or the environment value `GENKEY_TEMP_OWNER`: there is no built-in owner.
- The keys live in `<dir>/<name>/<owner>/<repo>/` (`key` 0600, `key.pub`, `meta.toml`) in 0700 folders, with no passphrase; a tmpfs folder is
  advised and not required. `--dir` is required and never inside a git work tree or readable by others. `temp list` shows each key, its end,
  its state and whether an agent serves it (`--json`), `temp revoke` and `temp expire` take keys back.
- `temp agent --name N` starts one `ssh-agent` per name at `<dir>/<name>.sock`, reuses a live one, replaces a stale socket, adds each live
  key with `ssh-add -t` to its end date (or `--lifetime`), and prints the `ssh_config` lines that pick the right key for each repository
  (`IdentityFile <key.pub>`, `IdentitiesOnly yes`, `IdentityAgent <socket>`); `--ssh-config FILE` writes them to a file of your choice, never
  to `~/.ssh/config`. genkey never uses your own `SSH_AUTH_SOCK`.
- **`revoke` and `expire` take a key out of its agent before they delete its files**, stop the agent when no key is left, and always say that the
  public key stays registered at the provider until you remove it there. Every command has `--dry-run`, which writes nothing and prints plain bash.
- `docs/temp-keys.md` and card 08 explain it, with the by-hand way. New modules `sshKeyGen.temp` and `sshKeyGen.tempagent`. AdditionalSpecs 2.7 and
  rules S21 to S24 hold the contract. Temporary GPG keys are not part of this release.

## 2.4.0

Nothing breaks: the symmetric git-crypt commands and every earlier option keep their behaviour.

- git-crypt in GPG mode, one key per repository. New `genkey gpg-create [REPO]` makes a GPG key for a repository and
  seals its secret half in `~/.cgs/.ukey/<uid>.gpg.ukey` (its own file, kind `gpg`, purpose `gk/gpg/v1`; never the
  crypt store, never a git-provider account), and prints its fingerprint and public key. The key has no passphrase of
  its own: your master password protects it, as it protects your UniversalKey. `genkey gpg-list` lists the
  repositories that hold a key.
- `genkey crypt-add-user REPO (--gpg KEYID | --public-key FILE)` adds a person or account as a user of the repository,
  `genkey crypt-users REPO` lists them, and `crypt-unlock` and `crypt-run` unlock with the GPG key when the crypt
  store holds no symmetric key for that repository.
- `genkey crypt-remove-user REPO --gpg KEYID` removes the user's file and rotates the repository key (a new key,
  every encrypted file re-encrypted, the other users re-added, one commit), after refusing, before any change, a
  locked repository, uncommitted changes, an unknown user, no user left or a remaining user whose public key it does
  not hold. It says what it cannot revoke: the removed person keeps what they already read, the old history stays
  readable with the old key, and old clones keep it; change the secrets inside. `--no-rotate` removes the file only
  and says it revokes nothing already granted.
- `genkey crypt-migrate REPO` moves a repository from the symmetric key of your crypt store to GPG users with a new
  repository key and drops the symmetric key from the store.
- Every call that needs the key runs in a throwaway folder on a tmpfs, removed whatever happens with its `gpg-agent`
  stopped; with no tmpfs genkey refuses. The new file travels in the archive and the wallet round trip, and
  `where`, `identity list` and the clean-up know it. Card 07 and `docs/secrets.md` explain it. AdditionalSpecs 2.6
  and rules S18 to S20 hold the contract. New module `sshKeyGen.gpg`; `GitCrypt.unlock_timed` and `run` take an
  optional `unlocker`.

### Fixed

- `genkey where` listed the index file `<uid>.id.ukey` in its files but left it out of the `copy to your wallet` list
  since 2.2.0; the list now holds the keys, crypt, index and GPG files.

## 2.3.0

Nothing breaks: without `--level`, every name, block and message is 2.2.0's, byte for byte.

- New `genkey create ... --server htb1 --host laptop --level NAME`: a key of its own for one server and one
  label, named `id_ed25519_htb1_laptop_<label>`, with its own alias `Host htb1-<label>` (and `IdentitiesOnly yes`)
  in genkey's marked part of `~/.ssh/config`. Three labels on one server give three keys and three aliases, and
  `ssh -G htb1-<label>` names only that label's key. The label is any short word of lower case letters and
  digits (1 to 16, upper case is folded to lower case): genkey knows no list of labels and gives none a meaning.
  The key is recorded in the index with its label, travels in the archive and the wallet, and `genkey deploy`
  rebuilds it on another machine.
- A label is refused before anything is asked or written when it goes without `--server` or with
  `--git-provider` or `--deploy-key`, when its shape is wrong, or when the host or the profile is the same word.
- The registration message of a labelled key sends `ssh-copy-id` to the alias and tests with
  `ssh htb1-<label>`, and says the key is for that label.
- Card 04 gains a step, "Make a key per label", and says a label isolates access only if each label logs in as its
  own account or the server restricts each key. `check_label` and `level_host` are exported from the package.

## 2.2.0

Nothing breaks: no command, option or exported name is removed, no file an older release wrote becomes
unreadable, and a `Host` block that is outside genkey's marks is never touched.

- New sealed file `~/.cgs/.ukey/<uid>.id.ukey`, the index: for each key of the UniversalKey it keeps the
  `Host` block that makes ssh use it (alias, address, port, login, the machine it was made for). It is
  sealed under its own purpose `gk/index/v1`, holds addresses so it is never printed, and is never needed to
  open a key. `create --universal` and `make-universal` record the block in the same run; a failing index
  warns and the key and config stand.
- New `genkey deploy --email EMAIL [--host H] [--name NAME ...] [--dry-run]`: on another machine it writes the
  keys recorded for this host (its short host name by default, printed first) and their blocks into genkey's
  marked part of `~/.ssh/config` (`# >>> genkey >>>` ... `# <<< genkey <<<`, backup `config.bak`). It never
  overwrites a different key file, refuses to write inside a git work tree, warns that it puts keys on disk,
  and says `no record` for a key it cannot place. `--dry-run` writes nothing. `bck-up load --deploy` and
  `wallet pull --deploy` run it right after a restore, with one master password.
- New `genkey adopt --email EMAIL [--name NAME ...]`: records, for keys made before the index, the blocks
  already in `~/.ssh/config`; it changes no block and no key file.
- One key, one name: the UniversalKey now refuses a key it already holds under another name, and says which.
  A file that already holds one key twice still opens.
- New blocks that genkey writes (`create`, `export`, `make-universal`) go into its marked part of
  `~/.ssh/config`; blocks already written outside the marks stay where they are. A `Host` of the same alias
  outside the marks is never changed.
- The archive, the wallet round trip, `genkey where` (kind `id`), `identity list` and the clean-up know the new
  file. Card 03 gains a step to set up a new host; `docs/concepts.md` explains the index. New modules
  `sshKeyGen.index`, `sshKeyGen.sshconfig` and `sshKeyGen.deploy`. AdditionalSpecs 2.5 and rules S16 and S17 hold
  the contract. `--level` (a label per server key) comes in the next release.

## 2.1.0

Nothing breaks: every command of 2.0.1 keeps its options and its output, except the stderr warning of
`crypt-unlock`, which now says when the repository relocks.

- `genkey crypt-add REPO --from-wallet ITEM [--attachment NAME]`: the git-crypt key goes from one
  attachment of a wallet item into your crypt store through memory only, with no file and no clipboard;
  the repository is unlocked to check the key and locked again, and a name already held or a repository
  already unlocked is refused before any change. Your master password still comes from `getpass` or
  `--password-fd`, never from a clipboard.
- `genkey crypt-unlock` now relocks by itself: after 5 minutes, or `--remain MINUTES` (1 to 1440), by a
  systemd user timer, or by a detached helper where systemd is absent. A second `--remain` replaces the
  timer and prints the new time. The relock is `genkey crypt-lock`, which never forces: a tree with
  uncommitted changes stays open and is named. The systemd command carries your `PATH` so `git-crypt` is
  found.
- New `genkey crypt-run REPO --email EMAIL -- COMMAND`: opens the repository, runs the command with
  your environment and folder unchanged, closes it whatever the exit, and exits with the command's
  status (126 cannot be run, 127 not found, 128 plus the signal). A repository found open is left open.
  A fallback timer closes it if genkey is killed, and ends when the repository is closed again.
- New `genkey identity list [--email EMAIL ...]`: read-only; for each e-mail you give, by rank, its keys
  and its crypt repositories, and `<uid>.ukey  belongs to another identity` for each file none opens.
- The wallet commands are tested end to end against a fictitious `bw` (`tests/fakes/bw`, plain and snap), with a real git-crypt in a temporary repository for `crypt-add --from-wallet` and `crypt-run`; no test touches a real vault or starts a real timer. What the fake assumes about the real `bw` is written in AdditionalSpecs 2.4.
- New rule S15 (no printed line pairs an e-mail with a uid), S13 (a repository is closed by default) and
  S14 (a git-crypt key from the wallet never rests on a filesystem). New `docs/secrets.md` says what is
  and is not guaranteed; card 05 follows. New modules `sshKeyGen.secret` and `sshKeyGen.identity`;
  `GitCrypt` gains `unlock_timed`, `schedule_relock`, `cancel_relock` and `run`.

## 2.0.1

Corrections made after the first real use of 2.0.0. The wallet layout of 2.0.0 (one entry
`genkey sealed files` with one attachment per backup) is replaced; nothing needs converting, because
2.0.0 shipped one day earlier. An item or attachment of 2.0.0 is read only with `--item`.

- Names. The archive file you write, and its attachment in the wallet, are `<TS>-<uid>.bck.ukey` (TS
  in UTC, `20261222T164500Z`; uid the hash of your main e-mail, the name `genkey where` shows): no
  e-mail in any file name. In Bitwarden each backup is its own secure-note item, titled
  `<TS>-<label>.bck.ukey` (label: `--pseudo`, by default your full e-mail, at most 229 characters; the
  only place the e-mail is written) and holding that one attachment. The entry `genkey sealed files`
  is no longer used or read. Nothing is replaced or deleted, and a failed push removes only the item it
  just made.
- `bck-up load` and `wallet pull` take the newest backup titled with your e-mail (or `--pseudo`);
  `--at 20261222` or `--at 20261222T1645` picks a moment; `--item TITLE` (it replaces `--attachment`)
  names one backup exactly, also an older item; `using the archive made at <TS>` says which was taken. Lists in a refusal
  show at most 10 titles.
- `bck-up create` says what it is doing without revealing who you are: `main identity: opens its
  UniversalKey` and `identity 2: ...` for each other `--email`, by rank, never an e-mail or a uid.
  When a file of the store is sealed under an e-mail you did not give, one refusal names every such
  file with its change date, says why genkey cannot tell whose it is, and shows the next command
  (`--email <first e-mail> --email <second e-mail>`). `--out` is checked before and after the password.
- Privacy: no line genkey prints shows an e-mail beside a uid (rule S15). The wallet line is `wallet:
  bitwarden, one item added (made <TS>)`; `load` and `wallet pull` print `using the archive made at <TS>`
  and `made <date>`, not the item title or the pseudo. The `archive:` and `packed` lines show uids only.
- `BitwardenAdapter.push` takes a title and an attachment name; `archive_name` takes the uid; new
  `item_title`, `parse_item_title`, `compact_ts`, `select_archives`. AdditionalSpecs 2.4 holds the text.

## 2.0.0

This release breaks the 1.4.0 wallet layout. What breaks: a wallet written by 1.4.0 (two loose
attachments, `<uid>.ukey` and `<uid>.crypt.ukey`, on the entry `genkey sealed files`) is no longer
read by `wallet pull` or `bck-up load`. What to do: the first real `wallet push` of 1.4.0 failed with
the snap `bw` and wrote nothing, so there is nothing to convert; run `genkey bck-up create` once.

- New command `genkey bck-up create --email EMAIL [--email EMAIL2 ...] [--pseudo P] [--out PATH |
  --to-wallet [NAME]]`: it seals every sealed file of the store (`<uid>.ukey`, `<uid>.crypt.ukey`,
  never a `.bak`, never a plain key or `~/.ssh/config`) into one archive `<pseudo>.bck.ukey`, sealed
  again under your master password, and writes it to a file or to your wallet. It asks the master
  password once, opens your UniversalKey before it makes anything, and a file of a second identity is
  packed only if another `--email` opens it. `genkey bck-up load --email EMAIL (PATH | --from-wallet
  [NAME] [--pseudo P]) [--force]` opens the archive, checks the whole of it, then writes the files
  (0600, atomic, never inside a git work tree) and ends as `genkey where` does.
- `genkey wallet push` and `genkey wallet pull` are now the short forms of `bck-up create --to-wallet`
  and `bck-up load --from-wallet`. `wallet push` now asks the master password (give `--email`).
  `wallet pull` now refuses a file that differs from the one already there, unless you give
  `--force`, which keeps the old one as `.bak`.
- The archive is sealed under a new purpose, `gk/backup/v1` (frozen like the others), in a new
  variable-size blob (`GKB1`); it never opens as a UniversalKey or a crypt store. New
  `KeyGen.blob_seal` and `blob_open`, new module `sshKeyGen.archive` (`pack_store`, `unpack_store`,
  `archive_info`, `check_pseudo`, `default_pseudo`, `archive_name`, `ArchiveError`).
- The snap `bw` works: a snap sees only `~/snap/bw/common`, so its temporary folder is made there.
  A push uploads the new attachment first and deletes the old one only after the upload is read
  back, so a failed upload loses nothing; a `bw` that exits 0 and wrote nothing is named as such.
  `BitwardenAdapter` gains `names()`, `read_attachment()` and `is_snap()`; `push_sealed` and
  `pull_sealed` are removed.
- Card 03 is rewritten for `bck-up`. AdditionalSpecs 2.4 and rules S12 to S14 hold the contract.
- Coming in the next release (not in 2.0.0): `crypt-add --from-wallet`, `crypt-unlock --remain`,
  `crypt-run` and `genkey identity list`.

## 1.4.0

- New command `genkey wallet push` and `genkey wallet pull --email EMAIL` (`--wallet NAME`,
  `--password-fd N` for pull): copy your sealed files (`<uid>.ukey`, `<uid>.crypt.ukey`, never a
  `.bak`) to one Bitwarden entry named `genkey sealed files`, and bring them back. Only Bitwarden
  (`bw`) is supported now. `push` asks no password and runs only when you ask. `pull` asks your master
  password once, checks that each file opens before touching anything, keeps the file it replaces as
  `.bak`, and refuses to write inside a git work tree.
- genkey holds no secret of the wallet: it uses the `BW_SESSION` that `bw unlock` already gave your
  shell, never asks, prints or stores it. Sealed bytes pass through `bw` only in a private temporary
  folder, removed whatever happens. Without `bw`, or with it locked, the command says so and does
  nothing. Every other command is unchanged.
- New module `sshKeyGen.wallet` (`WalletAdapter`, `BitwardenAdapter`, `WalletError`, `get_adapter`,
  `push_sealed`, `pull_sealed`); `keygen.py` does not import it. Card 03 and the README follow.
  AdditionalSpecs 2.4 and rule S12 hold the contract.

## 1.3.1

- `genkey local-memory-clean-up` now removes, by default, only ssh keys (an OpenSSH key, or an RSA,
  EC or DSA PEM key named `id_*` or with a `.pub` beside it), git-crypt keys and copies of your sealed
  files. Any other private key (a TLS key, a PGP key, another project's key) is listed as `kept`,
  `other private key: not touched (name it with --file to remove it)`, is not counted in
  `hidden keys found`, and stays where it is, in your files and in the trash, even with `--full`
  (its trash entry and its `.trashinfo` stay too). Name it with `--file PATH` to remove it, with every
  protection of a named file. `--dry-run` shows its path; a real run shows only the kind.
- A clipboard manager history whose real path is outside your home (through `XDG_DATA_HOME`,
  `XDG_CACHE_HOME` or a linked folder) is reported `kept`, `outside this home`, and never removed,
  even with `--full`.
- Card 06 and `docs/clean-up.md` say that a real clean unloads the keys of the ssh-agent
  (`ssh-add -D`; no key file is touched), and that over `ssh -A` these are the keys of the machine you
  came from.
- Why: a real clean with 1.3.0 on a laptop, on 2026-12-17, removed every file starting with a private
  key header, among them the TLS test keys shipped inside Python installations. The two count lines,
  the option names and the exit codes are unchanged.

## 1.3.0

- New command `genkey local-memory-clean-up` (`--explore`, `--dry-run`, `--full`, `--file`, `--repo`,
  `--os`, `--yes`): cleans what handling secrets leaves on the machine it runs on, for the user
  running it. It works through eight places in order: the clipboard selections, the clipboard
  managers' histories (GPaste, CopyQ, ClipIt, Parcellite, Diodon, Klipper, Clipman, cliphist,
  greenclip), the trash, key files out of place (home, `/tmp` and the runtime folder), the `.bak`
  copies in the store, the `--repo` git-crypt folders, the ssh agent and the shell history.
  A key file is overwritten once, then deleted. `--explore` and `--dry-run` change nothing;
  `--dry-run` is the only run that prints the path of a key file. A real run asks one question
  (`--yes` skips it; with no terminal and no `--yes` it refuses). `--full` empties the whole
  clipboard history, the whole trash and every shell history file. The report always ends with
  `hidden keys found: <N>` and `clipboard history cleaned: <M> entries`, and lists what it never
  promises. Exit status 1 when anything could not be cleaned (a manager that cannot drop one entry
  needs `--full`).
- A real clean asks your master password with `--email` (checked by opening the UniversalKey on this
  machine, never stored or put in an argument; `--password-fd` for scripts); `--explore` and `--dry-run`
  ask nothing. A machine with no UniversalKey for that e-mail cannot be cleaned, so clean first and
  delete your sealed file afterwards. Nothing is installed: a missing tool is a hint (`--os rhel` words
  it for `dnf`). `~/.ssh`, the store, `.git/git-crypt/`, the wallet and any file git tracks, or whose
  tracking it cannot tell, are kept.
- Hardening, found by red-team testers before release: a path you give with `--file` is resolved first
  (`..` and every link) and a path outside your home, `/tmp` and the runtime folder is refused; links
  are never followed and a file with several names (a hard link) is unlinked, never overwritten; a
  file that changed since the plan is refused; `--repo` must be a real folder under your home, and a
  repository whose git configuration runs a program (a filter other than git-crypt, a textconv, a hooks
  path, an alias, an include, a credential helper...) is skipped, here and in `genkey crypt-lock`;
  git runs with its fsmonitor, hooks and untracked cache off, so no program from a repository runs
  during `--explore` or `--dry-run`; the trash is emptied through open directory descriptors, never by
  resolving its path again; a `HISTFILE` outside your home is kept; every name printed is stripped of
  raw control characters; `--password-fd` rejects a number out of range with a clear message.
- New card [06](TUTOS/06_clean_a_machine.md), [docs/clean-up.md](docs/clean-up.md), and a last step in
  card 02. No command is removed and no sealed file, derivation string or key name changes.

## 1.2.0

- The tutorials are rewritten as five short cards, and the explanations move to
  [docs/concepts.md](docs/concepts.md) (the two secrets, why it is safe, its limits, the levels of
  a UniversalKey, scripts with `--password-fd`). Where each old tutorial went:
  - 01 (a key for this machine) to card 01, `01_first_key.md`.
  - 02 (a key for every machine) and 03 (make a key universal) to card 02, `02_universal_key.md`.
    The wallet, the copy of your sealed file, is new: card 03, `03_wallet.md`.
  - 04 (a deploy key on a server) to card 04, `04_servers.md`.
  - 05 (git-crypt) parts 1 to 3 to card 05, `05_git_crypt.md`; part 4, the server block from an
    inventory, to card 04.
  The old files are deleted.
- New commands: `genkey where` (which sealed files you have and what to copy to your wallet),
  `genkey use NAME` (point a forge or server `Host` block to a key, then test it),
  `genkey list --public` (the public line of each key, to paste on a forge) and
  `genkey list --file [PATH]` (open a given copy, a restored one for example; with no PATH, your own
  UniversalKey).
- The new-store guard: `create --universal` and `make-universal` ask before starting a second
  UniversalKey from another e-mail or master password, and refuse under `--password-fd` unless
  `--new-store` is given.
- `export` checks the key file and the `Host` block before it asks any secret.
- `genkey list` adds three columns after the fingerprint: `SSH` (the key is in `~/.ssh`), `ALIAS` (the
  `Host` that uses it, or `!<alias>` when the provider block names another key) and `AGENT` (loaded).
- `create`, `export` and `make-universal` offer to switch a provider `Host` block that names another
  key (`[y/N]`); under `--password-fd` or with no terminal they ask nothing and print the `genkey use`
  command. The change is only the `IdentityFile` line, with `IdentitiesOnly yes`, after a backup
  `config.bak`; `HostName`, `Port` and `User` are never changed.
- Nothing breaks: no command or option is removed, and no sealed file, derivation string or key name
  changes. An older sealed file opens as before.

## 1.1.0

- git-crypt keys: `genkey crypt-init`, `crypt-add` and `crypt-unlock` keep each repository's
  key in a sealed file beside your UniversalKey, `~/.cgs/.ukey/<uid>.crypt.ukey`, and hand it to
  git-crypt without leaving a copy. `genkey crypt-lock` locks every unlocked repository under a
  folder and says what remains on the machine. `--name OWNER/NAME` overrides a repository's
  name. `genkey list` also lists the stored names.
- A server block from an inventory: `genkey create --server htb1 --hosts-file PATH` takes
  address, port and login from the host's entry; `--address` and `--port` give them without a
  file. The address never goes into a tracked file.
- New [TUTOS/05_unlock_a_git_crypt_repository.md](TUTOS/05_unlock_a_git_crypt_repository.md),
  and a server block with `Port` in `docs/ssh-git-guide.md`.
- `genkey crypt-lock` exits with status 1 when it skipped a tree that is still unlocked. Nothing a 1.0.0 release wrote changes: the UniversalKey is read and written byte for byte as before, and a server block without the new options is the same.
- The `--deploy-key` help text, Tutorial 4 and the examples use the placeholder `OWNER/adminSys` instead of a real account name.

## 1.0.0

This release **breaks** names and the place of the UniversalKey file, not its bytes. What to change:

- The package and distribution `gk` are now **`sshKeyGen`**: write `from sshKeyGen import KeyGen`
  instead of `from gk import KeyGen`.
- The installed command `gk` is now **`genkey`** (`genkey --version` prints `genkey 1.0.0`).
  `pixi run genkey` and `./genkey.sh` are unchanged.
- `GkError` is now `KeyGenError`.
- The GLYPH is now called the **UniversalKey**, in the commands' help, the messages and the API:
  `GlyphError` is `UniversalKeyError`, the `KeyGen.glyph_*` methods are `universal_*`
  (`universal_add`, `universal_keys`, `universal_open`, `universal_seal`, `universal_path`,
  `universal_seal_key`), and `GLYPH_BYTES`, `GLYPH_VERSION`, `GLYPH_INFO` and `GLYPHS_ENV` are `UNIVERSAL_KEY_BYTES`,
  `UNIVERSAL_KEY_VERSION`, `UNIVERSAL_KEY_INFO` and `UNIVERSAL_KEY_DIR_ENV`.
- The hidden `--glyph` option is gone: use `--universal`.
- `GK_ALLOW_TEST_PROFILE` is now `SSHKEYGEN_ALLOW_TEST_PROFILE`.
- The UniversalKey file is now `~/.cgs/.ukey/<uid>.ukey` (ukey: universal key), and its folder
  is set with `ATCGS_UKEYS` instead of `ATCGS_GLYPHS`. genkey no longer looks in `~/.cgs/.glyph/`.
  Move an existing file once, its content is unchanged:
  `mkdir -m 700 -p ~/.cgs/.ukey && mv ~/.cgs/.glyph/<uid>.glyph ~/.cgs/.ukey/<uid>.ukey`.
  atCGS reads the new place once it is renamed on its side too.

What does not change, and what is added:

- The bytes do not change: an existing key file, and a UniversalKey file once moved, open as before.
  Tests now prove it with files written by genkey 0.4.3 and by atCGS.
- A UniversalKey now grows as atCGS's does: 8 KB, then four times larger per level, up to 2 MiB
  (about 4 500 keys). genkey opens a file of any level and never shrinks one. Before, it refused
  any file larger than 8 KB and stopped at about fifteen keys.

## 0.4.3

- License: **Apache-2.0**, instead of MIT, as the other low-level tools of the ecosystem
  (ComplexGitSync, adminSys). New `NOTICE`; `pyproject.toml` and `pixi.toml` declare
  `Apache-2.0`. Releases up to and including 0.4.2 remain available under MIT. No change to
  the code.

## 0.4.2

- `--deploy-key OWNER/REPO` (with `--git-provider`): a key for a **server** that opens one
  repository, read-only. It is named `id_ed25519_<provider>_<host>_<repo>`, gets its own
  `Host <provider>-<repo>` alias in `~/.ssh/config` (each deploy key needs its own), and genkey
  prints the repository's deploy-key page instead of the account's, then the test and the
  `git clone` through the alias. A malformed repository is refused before any key is written.
- New [TUTOS/04_deploy_key_on_a_server.md](TUTOS/04_deploy_key_on_a_server.md): account key or
  deploy key, the three steps, and how to move a server key out of your account.

## 0.4.1

- The `ssh-copy-id` command that genkey prints (and the tutorial shows) now has
  `-o PubkeyAuthentication=no`, so the password step does not fail with
  `Too many authentication failures` when the agent holds several keys.

## 0.4.0

- `--platform` is replaced by two explicit fields: `--git-provider` (github, gitlab or codeberg)
  and `--server` (any other ssh host, e.g. `htb1` or `localhost`), with `--user` for the login
  there. Give one or neither, never both; `--platform` now says which one to use.
  A `--server` named after a git provider (`github`, `github.com`) and a `--user` starting
  with `-` are refused before any key is written.
- A `--server` key is named `id_ed25519_<server>[_host][_profile]`, gets its own `Host` block in
  `~/.ssh/config`, and genkey prints the `ssh-copy-id` command that installs it, then the test.
  Export from the GLYPH writes a config for git providers only, as the key name does not carry the login.
- The positional short form keeps its third field for a git provider, as `genkey.sh` had it.

## 0.3.0

- One Pixi entry point, `pixi run genkey ...`, named after the old script and shaped like `pixi run cgitsync ...` in ComplexGitSync.
  It replaces the `gk` task; `gk` itself stays the command name for `pipx` installs.
- Two levels. `genkey` alone makes a key for this machine: one key passphrase, typed by you
  as with `ssh-keygen`, and no master password or GLYPH. `genkey --universal` also seals the
  key in the GLYPH under the master password, for every machine.
- `--derived-passphrase` (implies `--universal`) derives the key passphrase from the master
  password. `--own-passphrase` and `--glyph` are still accepted.
- `KeyGen.write_key`, `KeyGen.add_to_agent` and `KeyGen.ssh_key` work without an identity.
- Every field has a name: `--email`, `--platform`, `--host`, `--profile`, `--name`.
  The positional form of `genkey.sh` still works.
- `--password-fd` carries the secrets one per line (master password, then key passphrase).
- Prompts say which secret they want: "Master password (16+ characters)", "Key passphrase (8+ characters)".
- `genkey make-universal --email E --name N` moves an existing `~/.ssh` key, made by genkey
  or by `ssh-keygen`, into the GLYPH. The key file is left as it is (`KeyGen.read_key`).
- genkey writes the `Host` block to `~/.ssh/config` itself (mode 600), at creation and export,
  and never changes an existing entry for the same server; `--no-config` skips it. It ends by
  printing the public key on stderr with the page where it must be pasted.
- A key passphrase equal to the master password is refused, at creation, export and
  `make-universal`: a stolen key file must not let anyone test guesses at the master password.
- A leftover `.pub` file stops a new key before the GLYPH changes, so no key is left orphaned there.
- `list`, `load` and `export` say plainly when no GLYPH matches the e-mail and master password.
- Three tutorials in `TUTOS/`: a key for this machine, a key for every machine, and making an
  existing key universal. The README keeps only what genkey is, the install and the links.

## 0.2.0

The Bash script becomes the Python package `gk`.

- One class, `KeyGen`, and a thin `gk` command. `./genkey.sh` stays as a shim for one release.
- Identity is atCGS's, byte for byte: Argon2id, same salt, same costs. A shared
  `tests/vectors.toml` and a GLYPH that opens in both tools keep the two in step.
- Private keys live in the GLYPH. `~/.ssh/<key>` is an export, encrypted with a
  passphrase derived from your password (HKDF), not a bare `sha256`.
- `gk load` puts keys in the ssh-agent through stdin, with nothing written to disk.
- Password policy: 16 characters or more for the master password; 8 or more, typed twice,
  never empty, for a passphrase you choose for a key file.
- Codeberg now gets a config snippet and registration link.
- The password is read with `getpass` or `--password-fd`; never an argument, and never an
  environment value (stricter than the ticket's first draft, which allowed one).

## 0.1.0

`genkey.sh` with a README.
