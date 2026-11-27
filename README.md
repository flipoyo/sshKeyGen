# genkey v0.3.0

*Created: 2026-10-30*

genkey creates the ssh key you need to use Git with GitHub, GitLab or Codeberg, without typing
your web password every time.

| Level | Command | You get |
| --- | --- | --- |
| **1. This machine** | `pixi run genkey --email me@x.org --platform github --host laptop` | a key in `~/.ssh`, as `ssh-keygen` makes it |
| **2. Every machine** | `pixi run genkey --universal ...` | the same, plus a copy in your GLYPH, for any machine |

A level 1 key can become universal later with `pixi run genkey make-universal`.

## Install

```bash
sudo apt install git openssh-client            # Debian/Ubuntu; use your distribution's tool
curl -fsSL https://pixi.sh/install.sh | sh     # installs Pixi; then open a new terminal
git clone https://github.com/flipoyo/sshKeyGen
cd sshKeyGen                                   # run every "pixi run genkey" from this folder
```

## Tutorials

Every step is in [TUTOS/](TUTOS/README.md). Start with the first one.

1. [A key for this machine](TUTOS/01_key_for_this_machine.md): make, register and test a key.
2. [A key for every machine](TUTOS/02_key_for_every_machine.md): the master password and the GLYPH.
3. [Make an existing key universal](TUTOS/03_make_a_key_universal.md): move a key into the GLYPH.

For ssh and Git themselves, see [docs/ssh-git-guide.md](docs/ssh-git-guide.md).

## How it is built

genkey is the Python package `gk`, built around one class, `KeyGen`, which holds all the logic.
The command line is a thin layer over it, with a single Pixi entry point, `pixi run genkey`,
as `pixi run cgitsync` is for ComplexGitSync. [atCGS](https://github.com/flipoyo/atCGS) uses
the class and opens the same GLYPH. Design and security rules are in the
[ticket](.localSpec/DevTickets/openTickets/1-gk_1-1_KeyGenPackage_DevPlanTicket.md).

## Authorship

- AUTH: Nicolas Flipo

## LLM assistance

Parts of this project were written with the help of large language models,
used as a paid service under the author's direction. They are acknowledged
here rather than credited as co-authors on commits, merges or pull requests.

Main assistance:

- **Claude** (Anthropic) — Claude Code with Claude Sonnet 5.5, Claude Opus 5.5 and Claude Fable 5.1

Responsibility for everything in this repository rests under the license terms.

## License

Distributed under the [MIT License](LICENSE): free to use, modify and
redistribute, provided as is, without warranty or liability.
