"""Deploy and adopt (H3): rebuild a host's keys and its part of ``~/.ssh/config`` from the UniversalKey and its index.

``deploy`` writes the keys of one machine to disk, as ``export`` does, and their ``Host`` blocks into genkey's marked
part of the ssh config. ``adopt`` goes the other way: it records, in the index, the blocks this machine's config
already has for keys of the UniversalKey. No line, no message and no exception text holds an address, an e-mail or a
uid (S15, S16).

Imports ``keygen``, ``index`` and ``sshconfig``; ``keygen`` never imports this module.
"""

from __future__ import annotations

import re
import socket
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from sshKeyGen.cleanup.report import safe_text
from sshKeyGen.keygen import PLATFORMS, KeyGen, KeyGenError, SshKey, inside_git_worktree

if TYPE_CHECKING:
    from sshKeyGen.index import HostRecord, UkeyIndex

__all__ = ["DeployLine", "adopt", "block_text", "deploy", "record", "short_host"]

_HOST_NAME_CHARS = re.compile(r"[^a-z0-9._-]")
_LABEL = re.compile(r"^[a-z0-9]{1,16}$")
_KEPT_OTHER_FILE = "another key file is in ~/.ssh"


@dataclass(frozen=True)
class DeployLine:
    """One line of the report: a status, a key name, its alias and, for ``kept``, the reason."""

    status: str  # "written" | "already there" | "kept" | "no record" | "no key" | "recorded" | "no block"
    name: str
    alias: str = ""
    detail: str = ""


def short_host() -> str:
    """The machine's host name up to the first dot, lower case, characters outside ``[a-z0-9._-]`` removed (D1)."""
    return _HOST_NAME_CHARS.sub("", socket.gethostname().split(".")[0].lower())


def block_text(name: str, record: HostRecord, key_path: Path) -> str:
    """The ``Host`` block of a record, lines in the order ``KeyGen.ssh_config`` writes them."""
    if '"' in str(key_path):
        raise KeyGenError("a key path with a double quote cannot go in an ssh config")
    lines = [f"Host {record.alias}"]
    if record.hostname:
        lines.append(f"    HostName {record.hostname}")
    if record.port is not None:
        lines.append(f"    Port {record.port}")
    if record.user:
        lines.append(f"    User {record.user}")
    lines.append(f'    IdentityFile "{key_path}"')
    lines.append("    IdentitiesOnly yes")
    return "\n".join(lines) + "\n"


def _ssh_dir(ssh_dir: Path | None) -> Path:
    return Path(ssh_dir).expanduser() if ssh_dir else Path.home() / ".ssh"


def _shown(path: Path) -> str:
    """A path as the other messages show it: ``~`` for the home folder, through ``safe_text``."""
    try:
        text = "~/" + str(path.relative_to(Path.home()))
    except ValueError:
        text = str(path)
    return safe_text(text)


def _normal(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.strip().splitlines())


def _same_public(pub_path: Path, key: SshKey) -> bool:
    try:
        have = pub_path.read_text(encoding="utf-8").split()[:2]
    except (OSError, UnicodeDecodeError):
        return False
    return have == key.public.split()[:2]


# --- deploy ------------------------------------------------------------------------------------------------------

def deploy(kg: KeyGen, index: UkeyIndex, *, host: str, names: Sequence[str] = (), ssh_dir: Path | None = None,
           dry_run: bool = False) -> list[DeployLine]:
    """Write the keys of ``host`` (and each of ``names``) and their blocks; a second run changes nothing.

    Never overwrites a different key file, never writes a block outside genkey's marked part, never changes
    a ``Host`` outside it. A key removed from the UniversalKey leaves the index and the marked part (D4).

    The index changes **in memory only** (a dropped key is forgotten): the caller saves it once, so ``config.bak``'s
    sibling ``.bak`` of the index stays the true previous file. When ``ssh_dir`` sits in a git work tree and this is not
    a dry run, ``deploy`` raises ``KeyGenError`` before the first write: no key, no block, no index change. A dry run
    there writes nothing and still returns its lines.
    """
    from sshKeyGen import sshconfig

    directory = _ssh_dir(ssh_dir)
    config = directory / "config"
    if not dry_run and inside_git_worktree(directory):
        raise KeyGenError(f"deploy: {_shown(directory)} sits inside a git work tree: nothing was written. "
                          "Use --ssh-dir with a folder outside it")
    held = {key.repo: key for key in kg.universal_keys()}
    records = index.hosts()

    dropped: list[str] = []
    if kg.universal_path().exists() and held:
        dropped = sorted(name for name in records if name not in held)

    chosen = {name for name, rec in records.items() if rec.machine == host and name in held}
    chosen.update(names)

    part = sshconfig.read_part(config)
    blocks = dict(part)
    lines: list[DeployLine] = []
    for name in sorted(chosen):
        key = held.get(name)
        if key is None:
            lines.append(DeployLine("no key", name))
            continue
        rec = records.get(name)
        path = directory / name
        pub_path = path.with_name(path.name + ".pub")
        exists = path.exists() or pub_path.exists()
        if exists and not (path.exists() and _same_public(pub_path, key)):
            lines.append(DeployLine("kept", name, rec.alias if rec else "", _KEPT_OTHER_FILE))
            continue
        wrote_key = not exists
        if wrote_key and not dry_run:
            kg.write(key, directory)
        if rec is None:
            lines.append(DeployLine("no record", name))
            continue
        if sshconfig.outside_part(config, rec.alias):
            lines.append(DeployLine("kept", name, rec.alias, f"Host {rec.alias} exists outside genkey's part"))
            continue
        text = block_text(name, rec, path)
        block_new = rec.alias not in blocks or _normal(blocks[rec.alias]) != _normal(text)
        blocks[rec.alias] = text
        lines.append(DeployLine("written" if wrote_key or block_new else "already there", name, rec.alias))

    if dropped:
        alive = {rec.alias for name, rec in records.items() if name not in dropped}
        for name in dropped:
            if records[name].alias not in alive:
                blocks.pop(records[name].alias, None)

    if not dry_run:
        for name in dropped:
            index.forget(name)
        changed = {a: _normal(t) for a, t in blocks.items()} != {a: _normal(t) for a, t in part.items()}
        if changed and sshconfig.write_part(config, blocks) is None:
            raise KeyGenError(f"deploy: {_shown(config)} could not be written: nothing was changed there")
    return lines


# --- adopt -------------------------------------------------------------------------------------------------------

_HOST_LINE = re.compile(r"^\s*host(?:\s*=\s*|\s+)(.*?)\s*$", re.IGNORECASE)
_MATCH_LINE = re.compile(r"^\s*match(?:\s|$)", re.IGNORECASE)
_OPTION_LINE = re.compile(r"^\s*(\w+)(?:\s*=\s*|\s+)(.*?)\s*$")
_MARKS = ("# >>> genkey >>>", "# <<< genkey <<<")


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    return value


def _blocks_of(text: str) -> list[list[str]]:
    """Every ``Host`` block of a config, as its lines (the Host line first), without trailing blanks or comments."""
    blocks: list[list[str]] = []
    current: list[str] | None = None
    for line in text.splitlines():
        if line.strip() in _MARKS or _MATCH_LINE.match(line):
            current = None
        elif _HOST_LINE.match(line):
            current = [line]
            blocks.append(current)
        elif current is not None:
            current.append(line)
    for block in blocks:
        while block and (not block[-1].strip() or block[-1].lstrip().startswith("#")):
            block.pop()
    return blocks


def _alias_of(block: list[str]) -> str:
    match = _HOST_LINE.match(block[0])
    tokens = [t for t in (match.group(1).split() if match else []) if not any(c in t for c in "*?!")]
    return tokens[0] if tokens else ""


def _same_path(value: str, target: Path) -> bool:
    spelled = Path(_unquote(value)).expanduser()
    if spelled == target:
        return True
    try:
        return spelled.resolve() == target.resolve()
    except OSError:
        return False


def _block_for(text: str, key_path: Path) -> list[str] | None:
    for block in _blocks_of(text):
        for line in block[1:]:
            option = _OPTION_LINE.match(line)
            if option and option.group(1).lower() == "identityfile" and _same_path(option.group(2), key_path):
                return block
    return None


def _kind(name: str, alias: str) -> str:
    platform = KeyGen.platform_of(name)
    if platform and alias.lower() == PLATFORMS[platform][0]:
        return "provider"
    if platform and alias.lower().startswith(platform + "-"):
        return "deploy"
    return "server"


def _level(name: str, alias: str) -> str:
    """The label when the name is ``id_ed25519_<server>_<host>_<label>[_<profile>]`` and the alias ``<server>-<label>``."""
    parts = name.split("_")
    if len(parts) < 4 or parts[:2] != ["id", "ed25519"]:
        return ""
    server = parts[2]
    prefix = server + "-"
    if not alias.startswith(prefix):
        return ""
    label = alias[len(prefix):]
    if not _LABEL.match(label) or label not in parts[3:]:
        return ""
    return label


def _parse(name: str, block_lines: list[str], machine: str) -> HostRecord:
    from sshKeyGen.index import HostRecord

    alias = _alias_of(block_lines)
    if not alias:
        raise KeyGenError("the block has no Host line naming one alias")
    options: dict[str, str] = {}
    for line in block_lines[1:]:
        option = _OPTION_LINE.match(line)
        if option and option.group(1).lower() not in options:
            options[option.group(1).lower()] = _unquote(option.group(2))
    port: int | None = None
    if "port" in options:
        try:
            port = int(options["port"])
        except ValueError:
            raise KeyGenError("the block has a Port that is not a number") from None
    return HostRecord(machine=machine or short_host(), alias=alias, hostname=options.get("hostname", ""),
                      port=port, user=options.get("user", ""), kind=_kind(name, alias), level=_level(name, alias))


def record(kg: KeyGen, index: UkeyIndex, name: str, block: str, *, machine: str = "") -> None:
    """Parse ``block`` into a ``HostRecord`` of key ``name`` (machine: this host by default) and put it in the index.

    Changes the index in memory only: the caller saves it, once.
    """
    lines = block.splitlines()
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines or not _HOST_LINE.match(lines[0]):
        raise KeyGenError("the block has no Host line naming one alias")
    index.record(name, _parse(name, lines, machine))


def adopt(kg: KeyGen, index: UkeyIndex, *, names: Sequence[str] = (), ssh_dir: Path | None = None) -> list[DeployLine]:
    """Record the blocks of this machine's config whose ``IdentityFile`` names a key of the UniversalKey.

    Changes no block and no key file. A key with no such block is listed, not guessed. An existing record keeps
    its ``machine``. The index changes in memory only: the caller saves it.
    """
    directory = _ssh_dir(ssh_dir)
    config = directory / "config"
    text = config.read_text(encoding="utf-8", errors="replace") if config.is_file() else ""
    held = {key.repo for key in kg.universal_keys()}
    wanted = sorted(set(names)) if names else sorted(held)
    existing = index.hosts()
    lines: list[DeployLine] = []
    for name in wanted:
        if name not in held:
            lines.append(DeployLine("no key", name))
            continue
        block = _block_for(text, directory / name)
        if block is None:
            lines.append(DeployLine("no block", name))
            continue
        machine = existing[name].machine if name in existing else short_host()
        rec = _parse(name, block, machine)
        index.record(name, rec)
        lines.append(DeployLine("recorded", name, rec.alias))
    return lines
