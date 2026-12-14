# genkey v1.1.0
## pixi CLI for secured ssh keys generation
*Created: 2026-10-30*

genkey creates the ssh key you need to use Git with GitHub, GitLab or Codeberg, or to log in to any ssh server.

```bash
# 1. A key for this machine: asks for a key passphrase
pixi run genkey --email you@example.org --git-provider github --host laptop

# 2. A key for every machine: also asks for a master password, and keeps the key in your UniversalKey
pixi run genkey --universal --email you@example.org --git-provider github --host laptop

# For another ssh server, name it with --server instead of --git-provider
pixi run genkey --email you@example.org --server myserver --user you --host laptop

# On a server, for one private repository: a read-only deploy key (TUTOS/04)
pixi run genkey --email you@example.org --git-provider github --deploy-key OWNER/REPO --host myserver

# Unlock a git-crypt repository from your sealed key, then lock it again (TUTOS/05)
pixi run genkey crypt-unlock ../NAME --email you@example.org
pixi run genkey crypt-lock ..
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

Every step is in [TUTOS/](TUTOS/README.md). Start with the first one.

1. [A key for this machine](TUTOS/01_key_for_this_machine.md): make, register and test a key.
2. [A key for every machine](TUTOS/02_key_for_every_machine.md): the master password and the UniversalKey.
3. [Make an existing key universal](TUTOS/03_make_a_key_universal.md): move a key into the UniversalKey.
4. [A deploy key on a server](TUTOS/04_deploy_key_on_a_server.md): a read-only key for one repository.
5. [Unlock a git-crypt repository](TUTOS/05_unlock_a_git_crypt_repository.md): keep its key sealed, unlock, lock.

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
