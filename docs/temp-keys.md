# Temporary ssh keys

*Created: 2026-12-23*

## Abstract — read this first

**What this document is.** The reference for `genkey temp`: ssh keys that end, one per name and
repository, with an end date.

**Why it exists.** A script or a session needs to read a repository for a few hours. A long-lived
key in its home is the wrong tool; a random key that ends, served by an ssh agent, is the right one.

**What you need to do with it.** Read what is guaranteed and what is not, then use
[card 08](../TUTOS/08_temp_keys.md). The by-hand path shows that genkey is only a convenience.

```mermaid
graph LR
    C["temp create<br/>random key"] --> R["you register<br/>the public key"]
    R --> A["temp agent<br/>serves it"]
    A --> E["revoke or expire<br/>files removed"]
    E -.->|"you remove"| P["the public key<br/>at the provider"]
```

---

## What a temporary key is

A random ed25519 key for one repository, made under a short word, the **name** (1 to 16 lower case
letters and digits, for example `ci`). It belongs to no UniversalKey, is never in the archive or the
wallet, and needs no master password. It lives 1 minute to 30 days, 12 hours by default.
genkey knows no meaning of a name.

## The layout

`--dir PATH` is required. It must exist or have a parent that does, must not sit in a git work
tree, and must not be readable by others (a new one is made 0700).

```
PATH/<name>/<owner>/<repo>/key        private key, mode 0600, no passphrase
PATH/<name>/<owner>/<repo>/key.pub    public key
PATH/<name>/<owner>/<repo>/meta.toml  name, repo, provider, created, expires, serial
PATH/<name>.sock, PATH/<name>.pid     the agent of the name
```

Every folder is 0700. When a key is taken back, `key` and `key.pub` are removed and `meta.toml`
stays, with `revoked` or `expired` added. It holds no secret.

## The commands

```
genkey temp create --name N --repo R [--repo R ...] [--owner OWNER] [--provider github|gitlab|codeberg] [--lifetime T] --dir PATH [--dry-run]
genkey temp list [--name N] --dir PATH [--json]
genkey temp revoke --name N [--repo R ...] [--owner OWNER] --dir PATH [--dry-run]
genkey temp expire --dir PATH [--dry-run]
genkey temp agent --name N [--name M ...] --dir PATH [--lifetime T] [--ssh-config FILE] [--dry-run]
```

- `create` makes the keys and prints each public key, the repository and where to register it as a
  read-only deploy key. A bare repository name needs `--owner` or `GENKEY_TEMP_OWNER`: there is no
  built-in owner.
- `list` shows name, repository, fingerprint, end, state and whether an agent serves it.
- `revoke` takes a name (and repositories) back now. `expire` takes back every key whose end has passed.
- `agent` starts one `ssh-agent` per name at `PATH/<name>.sock` (a path over 100 bytes is refused),
  reuses a live one, replaces a stale socket, and adds each live key with `ssh-add -t` to its end
  date or to `--lifetime`.

## The ssh_config lines

`temp agent` prints one block per repository. genkey never writes `~/.ssh/config`: use `--ssh-config FILE`
(a file outside a git work tree) or paste the lines where you want them.

```
Host github-ci-org1-repo1
    HostName github.com
    User git
    IdentityFile "<PATH>/ci/org1/repo1/key.pub"
    IdentitiesOnly yes
    IdentityAgent "<PATH>/ci.sock"
```

ssh then offers only that key, taken from that agent. Test with
`ssh -F FILE -G github-ci-org1-repo1`, then `git clone git@github-ci-org1-repo1:org1/repo1.git`.

## By hand, when genkey is out of service

`--dry-run` prints plain bash for every command. Without it, the same effect is:

```bash
mkdir -p -m 700 ~/tmpkeys/ci/org1/repo1
ssh-keygen -q -t ed25519 -N '' -C temp-ci-org1-repo1 -f ~/tmpkeys/ci/org1/repo1/key
eval "$(ssh-agent -a ~/tmpkeys/ci.sock -s)"
ssh-add -t 43200 ~/tmpkeys/ci/org1/repo1/key
```

Write a `meta.toml` beside the key with `name`, `repo`, `provider`, `created`, `expires` (UTC, for
example `2026-12-23T22:00:00Z`) and optionally `serial`. A key made like this is read by `list` and
served by `agent`. To take it back:

```bash
SSH_AUTH_SOCK=~/tmpkeys/ci.sock ssh-add -d ~/tmpkeys/ci/org1/repo1/key.pub
rm -f ~/tmpkeys/ci/org1/repo1/key ~/tmpkeys/ci/org1/repo1/key.pub
kill "$SSH_AGENT_PID"     # when no key is left in the agent
```

## What is guaranteed, and what is not

- The private key is a **plain file**, mode 0600 in a 0700 folder, with **no passphrase**. Anyone who
  can read that folder as you can use the key until it ends. A **tmpfs** folder is advised (genkey says
  so when `--dir` is not on one) and not required.
- The agent runs as the user who works and serves only that user. genkey never changes an owner,
  a group or an ACL.
- genkey never uses your `SSH_AUTH_SOCK`: each agent is its own.
- `revoke` and `expire` remove the local files and take the key out of its agent, and stop the agent
  when no key is left. **The public key stays registered at the provider until you remove it there.**
  Register it as read-only, and delete it at the provider when you revoke.
- genkey holds no provider token and makes no network call. It prints the public key; you register it.
- A key that ended and was removed cannot be served again, but a copy of the private key taken while
  it lived still opens the repository until the public key is removed at the provider.
- There is no built-in owner: give `--owner` or set `GENKEY_TEMP_OWNER`.

## GPG keys (`--kind gpg`)

`temp create --kind gpg --name N --repo R --dir PATH [--owner OWNER] [--lifetime T]` makes a GPG key for a
name and one repository, with an end date (1 minute to 30 days, 12 hours by default), as `--kind ssh`
(the default) makes an ssh key. See [card 09](../TUTOS/09_temp_gpg.md).

```
PATH/<name>/<owner>/<repo>/gpg/secret.gpg   secret key, mode 0600, no passphrase
PATH/<name>/<owner>/<repo>/gpg/public.gpg   public key, mode 0644
PATH/<name>/<owner>/<repo>/gpg/meta.toml    mode 0600
```

The secret is never in the sealed `<uid>.gpg.ukey`, the archive or the wallet. It enters a throwaway home on
a tmpfs from stdin only. `create` prints the fingerprint, the armored public key and the line for the
repository's admin: `genkey crypt-add-user REPO --public-key <folder>/gpg/public.gpg`. A tmpfs `--dir` is
advised, not required.

**The honest limit.** The key's own end date only stops a new `crypt-add-user`. **An ended key still unlocks a
repository it was added to**, because git-crypt does not check the date. genkey refuses an ended key itself.
`revoke` and `expire` remove the secret and print `warning: <fingerprint> is still a user of <owner>/<repo>
until the repository's admin runs genkey crypt-remove-user REPO --gpg <fingerprint> ...`. Only that rotation
closes the repository to a copy of the key. What the person already read and the old history stay readable:
change the secrets inside if that matters. genkey never touches a repository it was not pointed at.

```
genkey temp unlock [REPO] --name N --dir PATH [--remain MINUTES]
genkey temp run [REPO] --name N --dir PATH -- COMMAND
```

Neither asks for a master password or a crypt store. `unlock` relocks after 5 minutes, or `--remain`, never
later than the key's end date. Both refuse when under a minute is left or the key has ended
(`<owner>/<repo> key of <name> ended <date>: nothing unlocked`). `run` exits with the command's status and
leaves an already-open repository open.

`temp list` shows both kinds, with a KIND column at the end and `kind` in `--json`. `temp agent` serves ssh
keys only. `temp revoke` takes `--kind`, both kinds by default.

Related: [concepts.md](concepts.md), [secrets.md](secrets.md), [clean-up.md](clean-up.md).
