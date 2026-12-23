# genkey v2.7.0
## pixi CLI for secured ssh keys generation
*Created: 2026-10-30*

genkey creates the ssh key you need to use Git with GitHub, GitLab or Codeberg, or to log in to any ssh server.

```bash
# 1. A key for this machine: asks for a key passphrase
pixi run genkey create --email you@example.org --git-provider github --host laptop

# 2. A key for every machine: also asks for a master password, and keeps the key in your UniversalKey
pixi run genkey --universal --email you@example.org --git-provider github --host laptop

# For another ssh server, name it with --server instead of --git-provider
pixi run genkey create --email you@example.org --server myserver --user you --host laptop

# On a server, for one private repository: a read-only deploy key (TUTOS/04_servers.md)
pixi run genkey create --email you@example.org --git-provider github --deploy-key OWNER/REPO --host myserver

# Unlock a git-crypt repository from your sealed key, then lock it again (TUTOS/05_git_crypt.md)
pixi run genkey crypt-unlock ../NAME --email you@example.org
pixi run genkey crypt-lock ..
# or open it for one command only: pixi run genkey crypt-run ../NAME --email you@example.org -- COMMAND
```

Put your e-mail, where the key goes (`--git-provider github`, `gitlab` or `codeberg`, or
`--server` and its name) and a name for this machine.
genkey writes the key and the ssh config, then prints where the public key goes.
A level 1 key can become universal later with `pixi run genkey make-universal`.

## Install, once per machine

Run these lines, then run the commands above from the `sshKeyGen` folder.

```bash
sudo apt install git openssh-client            # Debian/Ubuntu; use your distribution's tool
curl -fsSL https://pixi.sh/install.sh | sh     # installs Pixi; then open a new terminal
git clone https://github.com/flipoyo/sshKeyGen
cd sshKeyGen
```

## Tutorials

Eight short cards, in [TUTOS/](TUTOS/README.md). Start with the first one.

1. [A first key](TUTOS/01_first_key.md): make, register and test a key.
2. [A universal key](TUTOS/02_universal_key.md): the master password and the UniversalKey.
3. [The wallet](TUTOS/03_wallet.md): keep a copy of your sealed file, and restore it.
4. [Servers](TUTOS/04_servers.md): a server by name, and a deploy key for one repository.
5. [git-crypt](TUTOS/05_git_crypt.md): keep a repository's key sealed, unlock, lock.
6. [Clean a machine](TUTOS/06_clean_a_machine.md): remove the clipboard, trash and history traces of your keys.
7. [GPG mode](TUTOS/07_gpg_mode.md): unlock a repository by GPG key, add or remove a person.
8. [Keys that end](TUTOS/08_temp_keys.md): a read-only key for one repository that stops at an end date.
9. [A GPG key that ends](TUTOS/09_temp_gpg.md): the same for a git-crypt repository, by GPG key.

Five lines you may be looking for:

- **Where is my UniversalKey?** `pixi run genkey where` names the sealed files and what to copy to your wallet.
- **Leaving a machine that is not yours?** `pixi run genkey local-memory-clean-up --dry-run` shows what it would clean; [what it cannot do](docs/clean-up.md).
- **Keep a copy in Bitwarden.** `pixi run genkey bck-up create --email me@x.org --to-wallet` (one dated item per backup) and `bck-up load --email me@x.org --from-wallet`: see [TUTOS/03_wallet.md](TUTOS/03_wallet.md).
- **One key per label on a server.** `pixi run genkey create --email you@example.org --server myserver --host laptop --level a1` makes the alias `myserver-a1` ([card 04](TUTOS/04_servers.md)).
- **Point a forge to a key.** `pixi run genkey use NAME` changes which key `github.com` (or a server) uses, then tests it.
- **Set up a new host.** `pixi run genkey bck-up load --email me@x.org --from-wallet --deploy` restores your keys and writes their `Host` blocks: [TUTOS/03_wallet.md](TUTOS/03_wallet.md).

Why it is safe, and where it stops: [docs/concepts.md](docs/concepts.md), [docs/secrets.md](docs/secrets.md).
For ssh and Git themselves, see [docs/ssh-git-guide.md](docs/ssh-git-guide.md).

## How it is built

genkey is the command of the Python package `sshKeyGen`, built around one class, `KeyGen`, which holds all the logic.
The command line is a thin layer over it, with a single Pixi entry point, `pixi run genkey`,
as `pixi run cgitsync` is for ComplexGitSync. [atCGS](https://github.com/flipoyo/atCGS) derives
the same identity and opens the same UniversalKey file. The design and its security rules come from
[issue #1](https://github.com/flipoyo/sshKeyGen/issues/1).

## Authorship

- AUTH: Nicolas Flipo

## LLM assistance

Parts of this project were written with the help of large language models,
used as a paid service under the author's direction. They are acknowledged
here rather than credited as co-authors on commits, merges or pull requests.

Main assistance:

- **Claude** (Anthropic) — Claude Code with Claude Sonnet 5.5, Claude Opus 5.5

Responsibility for everything in this repository rests under the license terms.

## License

Distributed under the [Apache License 2.0](LICENSE) (see [NOTICE](NOTICE)): free to use,
modify and redistribute, provided as is, without warranty or liability. It is the license
of the low-level tools of the same ecosystem (ComplexGitSync, adminSys). Releases up to and
including 0.4.2 were distributed under the MIT License.
