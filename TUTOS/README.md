# Tutorials

*Created: 2026-11-27*

## Abstract — read this first

**What this document is.** The index of genkey's five tutorials, from the simplest to the
most advanced.

**Why it exists.** The root [README.md](../README.md) only says what genkey is and how to
install it. Every step and every detail lives here.

**Who it is for.** Anyone who needs an ssh key for GitHub, GitLab, Codeberg or another ssh server. No prior
knowledge of ssh is needed for Tutorial 1.

**What you need to do with it.** Start with Tutorial 1. Go on to Tutorial 2 or 3 only when
you want the same keys on several machines, and to Tutorial 4 when a **server** must
clone a private repository, and to Tutorial 5 for a git-crypt repository.

```mermaid
graph LR
    README["README.md<br/>install"] --> T1["01<br/>a key for this machine"]
    T1 --> T2["02<br/>a key for every machine"]
    T1 --> T3["03<br/>make an existing key universal"]
    T3 --> T2
    T1 --> T4["04<br/>a deploy key on a server"]
    T2 --> T5["05<br/>unlock a git-crypt repository"]
```

---

| Tutorial | You learn to | Secrets you type |
| --- | --- | --- |
| [1. A key for this machine](01_key_for_this_machine.md) | make an ssh key, register it, use it with Git or another ssh server | a key passphrase |
| [2. A key for every machine](02_key_for_every_machine.md) | keep your keys in a UniversalKey and use them anywhere | a master password and a key passphrase |
| [3. Make an existing key universal](03_make_a_key_universal.md) | move a key you already have into your UniversalKey | the same two |
| [4. A deploy key on a server](04_deploy_key_on_a_server.md) | let a server read one private repository, and nothing else | a key passphrase |
| [5. Unlock a git-crypt repository](05_unlock_a_git_crypt_repository.md) | keep a repository's git-crypt key sealed, unlock and lock it, on your machine and on a host | the master password |

Every command is run from the `sshKeyGen` folder, as `pixi run genkey ...`. For ssh and Git
themselves, from the agent to common failures, see [docs/ssh-git-guide.md](../docs/ssh-git-guide.md).
