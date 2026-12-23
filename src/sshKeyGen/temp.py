"""Temporary ssh keys that end (AdditionalSpecs 2.7, I1 and I2; rules S21, S22, S24).

One random ed25519 key per name and repository, in ``<dir>/<name>/<owner>/<repo>/{key,key.pub,meta.toml}``
(0600 in 0700 folders, no passphrase), with an end date. ``revoke`` and ``expire`` take a key out of its agent
before they delete its files, keep ``meta.toml`` as a reminder and never claim the provider forgot the public key.

genkey holds no provider token and makes no network call: it makes keys and the caller registers the public half.
A name is an opaque label (the shape of ``check_label``) that genkey never interprets. The clock and the runner are
injected, so no test sleeps and none needs a real tool.
"""

from __future__ import annotations

import os
import re
import secrets
import shlex
import subprocess
import tomllib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType

from .cleanup.report import safe_text
from .keygen import (
    PLATFORMS,
    KeyGenError,
    _write_private,
    check_label,
    check_repo,
    fingerprint,
    inside_git_worktree,
)

__all__ = [
    "LIFETIME_DEFAULT",
    "LIFETIME_MAX",
    "LIFETIME_MIN",
    "OWNER_ENV",
    "SOCKET_LIMIT",
    "Runner",
    "TempError",
    "TempKey",
    "alias",
    "check_dir",
    "create",
    "expire",
    "list_keys",
    "parse_lifetime",
    "plan_create",
    "plan_expire",
    "plan_revoke",
    "resolve_repos",
    "revoke",
]

LIFETIME_DEFAULT = timedelta(hours=12)
LIFETIME_MAX = timedelta(days=30)
LIFETIME_MIN = timedelta(minutes=1)
OWNER_ENV = "GENKEY_TEMP_OWNER"
SOCKET_LIMIT = 100  # bytes: a unix socket path over 107 cannot be bound, 100 leaves room

Runner = Callable[..., subprocess.CompletedProcess]

_LIFETIME = re.compile(r"[1-9][0-9]*[mhd]")
_UNITS = {"m": timedelta(minutes=1), "h": timedelta(hours=1), "d": timedelta(days=1)}
_DATE = "%Y-%m-%dT%H:%M:%SZ"
_PROVIDER = re.compile(r"[a-z][a-z0-9]*")


class TempError(KeyGenError):
    """A refusal of ``genkey temp``: raised before any write, so nothing is left half made."""


@dataclass(frozen=True)
class TempKey:
    """One temporary key, as read from its folder."""

    name: str
    owner: str
    repo: str
    provider: str
    created: datetime
    expires: datetime
    serial: str
    folder: Path  # PATH/<name>/<owner>/<repo>
    state: str  # "live" | "expired" | "revoked"
    public: str = ""  # the public line, "" when the files are gone
    fingerprint: str = ""  # keygen.fingerprint(public), "" when gone


def _utc(moment: datetime) -> datetime:
    """The moment in UTC, to the second (a naive one is taken as UTC)."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).replace(microsecond=0)


def _fmt(moment: datetime) -> str:
    return _utc(moment).strftime(_DATE)


def parse_lifetime(text: str) -> timedelta:
    """``30m``, ``12h`` or ``7d``, from one minute to thirty days."""
    bad = TempError("the lifetime is 30m, 12h or 7d, from 1m to 30d")
    if not _LIFETIME.fullmatch(text):
        raise bad
    value = int(text[:-1]) * _UNITS[text[-1]]
    if not LIFETIME_MIN <= value <= LIFETIME_MAX:
        raise bad
    return value


def check_dir(path: Path | str, *, create: bool) -> Path:
    """The key folder (I2): absolute, outside a git work tree, not readable by others, its parent present.

    With ``create`` a missing last folder is made 0700; without it nothing is written.
    """
    target = Path(os.path.abspath(Path(path).expanduser()))
    shown = safe_text(target)
    if inside_git_worktree(target):
        raise TempError(f"{shown} sits inside a git work tree: nothing was written")
    if target.exists():
        if not target.is_dir():
            raise TempError(f"{shown} is not a folder: nothing was written")
        if target.stat().st_mode & 0o077:
            raise TempError(f"{shown} is readable by others: chmod 700 it")
        return target
    if not target.parent.is_dir():
        raise TempError(f"the parent of {shown} does not exist: nothing was written")
    if create:
        target.mkdir(mode=0o700)
        target.chmod(0o700)
    return target


def resolve_repos(repos: Sequence[str], owner: str) -> list[tuple[str, str]]:
    """``(owner, repo)`` pairs: ``OWNER/NAME`` as given, a bare name under ``owner`` (refused when ``owner`` is empty)."""
    pairs: list[tuple[str, str]] = []
    for item in repos:
        if "/" in item:
            full = check_repo(item)
        else:
            if not owner:
                raise TempError(f"the repository {safe_text(item)} has no owner: give --owner OWNER or write OWNER/NAME")
            full = check_repo(f"{owner}/{item}")
        pair = tuple(full.split("/"))
        if pair in pairs:
            raise TempError(f"the repository {full} is given twice")
        pairs.append(pair)  # type: ignore[arg-type]
    return pairs


def alias(provider: str, name: str, owner: str, repo: str) -> str:
    """The ssh alias of a key: ``<provider>-<name>-<owner>-<repo>``, lower case."""
    return f"{provider}-{name}-{owner}-{repo}".lower()


def _owner(owner: str) -> str:
    return owner or os.environ.get(OWNER_ENV, "")


def _socket(directory: Path, name: str) -> Path:
    return directory / f"{name}.sock"


def _check_socket(directory: Path, name: str) -> None:
    size = len(os.fsencode(_socket(directory, name)))
    if size > SOCKET_LIMIT:
        raise TempError(f"the socket path would be {size} bytes: the limit is {SOCKET_LIMIT}; use a shorter --dir")


def _comment(name: str, owner: str, repo: str) -> str:
    return f"temp-{name}-{owner}-{repo}"


def _meta_text(name: str, owner: str, repo: str, provider: str, created: datetime, expires: datetime, serial: str) -> str:
    return (f'name = "{name}"\nrepo = "{owner}/{repo}"\nprovider = "{provider}"\n'
            f'created = "{_fmt(created)}"\nexpires = "{_fmt(expires)}"\nserial = "{serial}"\n')


# ---------------------------------------------------------------- reading


def _moment(value: object) -> datetime:
    if isinstance(value, datetime):
        return _utc(value)
    if isinstance(value, str):
        return _utc(datetime.fromisoformat(value))
    raise ValueError("not a date")


def _read_folder(folder: Path, name: str, owner: str, repo: str, now: datetime) -> tuple[TempKey, bool]:
    """The key of a folder and whether it was already taken back. ``ValueError`` when ``meta.toml`` is unusable."""
    try:
        with (folder / "meta.toml").open("rb") as handle:
            meta = tomllib.load(handle)
        if meta.get("name") != name or meta.get("repo") != f"{owner}/{repo}":
            raise ValueError("meta.toml names another key")
        provider = str(meta.get("provider") or "github")
        if not _PROVIDER.fullmatch(provider):
            raise ValueError("bad provider")
        created, expires = _moment(meta["created"]), _moment(meta["expires"])
        serial = str(meta.get("serial") or "")
    except (OSError, tomllib.TOMLDecodeError, KeyError, TypeError) as error:
        raise ValueError("meta.toml is not readable") from error
    tombstone = "revoked" if meta.get("revoked") else "expired" if meta.get("expired") else ""
    state = tombstone or ("expired" if expires <= now else "live")
    public = ""
    try:
        public = (folder / "key.pub").read_text(encoding="utf-8").strip().splitlines()[0]
    except (OSError, IndexError, UnicodeDecodeError):
        public = ""
    finger = ""
    if public:
        try:
            finger = fingerprint(public)
        except (ValueError, IndexError):
            public = ""
    return TempKey(name, owner, repo, provider, created, expires, serial, folder, state, public, finger), bool(tombstone)


def _scan(directory: Path, name: str | None, now: datetime, notes: list[str] | None) -> list[tuple[TempKey, bool]]:
    found: list[tuple[TempKey, bool]] = []
    if not directory.is_dir():
        return found
    for name_dir in sorted(directory.iterdir()):
        if not name_dir.is_dir() or name_dir.is_symlink() or (name is not None and name_dir.name != name):
            continue
        for owner_dir in sorted(p for p in name_dir.iterdir() if p.is_dir() and not p.is_symlink()):
            for repo_dir in sorted(p for p in owner_dir.iterdir() if p.is_dir() and not p.is_symlink()):
                if not (repo_dir / "meta.toml").is_file():
                    continue
                try:
                    found.append(_read_folder(repo_dir, name_dir.name, owner_dir.name, repo_dir.name, now))
                except ValueError as error:
                    if notes is not None:
                        label = safe_text(f"{name_dir.name}/{owner_dir.name}/{repo_dir.name}")
                        notes.append(f"skipped {label}: {error}")
    found.sort(key=lambda item: (item[0].name, item[0].owner, item[0].repo))
    return found


def list_keys(directory: Path, name: str | None = None, *, now: Callable[[], datetime],
              notes: list[str] | None = None) -> list[TempKey]:
    """Every key under ``directory`` (of ``name`` when given), sorted by name, owner and repository.

    A folder whose ``meta.toml`` cannot be read is skipped, and said in ``notes`` when a list is given.
    """
    root = Path(os.path.abspath(Path(directory).expanduser()))
    return [key for key, _ in _scan(root, name, _utc(now()), notes)]


# ---------------------------------------------------------------- create


@dataclass(frozen=True)
class _Plan:
    directory: Path
    name: str
    pairs: list[tuple[str, str]]
    provider: str
    created: datetime
    expires: datetime


def _prepare(directory: Path, name: str, repos: Sequence[str], lifetime: timedelta, provider: str, owner: str,
             now: Callable[[], datetime]) -> _Plan:
    """Every refusal of ``create``, before anything is written."""
    name = check_label(name)
    provider = provider.lower()
    if provider not in PLATFORMS:
        raise TempError(f"the provider is one of {', '.join(sorted(PLATFORMS))}")
    if not LIFETIME_MIN <= lifetime <= LIFETIME_MAX:
        raise TempError("the lifetime is 30m, 12h or 7d, from 1m to 30d")
    if not repos:
        raise TempError("give at least one repository")
    root = check_dir(directory, create=False)
    _check_socket(root, name)
    pairs = resolve_repos(repos, _owner(owner))
    seen: dict[str, tuple[str, str]] = {}
    for pair in pairs:
        label = alias(provider, name, *pair)
        if label in seen:
            raise TempError(f"{seen[label][0]}/{seen[label][1]} and {pair[0]}/{pair[1]} give one alias: {label}")
        seen[label] = pair
    for pair in pairs:
        folder = root / name / pair[0] / pair[1]
        if (folder / "key").exists() or (folder / "key.pub").exists():
            raise TempError(f"a key for {pair[0]}/{pair[1]} already exists under {name}: revoke it first")
    created = _utc(now())
    return _Plan(root, name, pairs, provider, created, created + lifetime)


def _keys_of(plan: _Plan, serial: str = "") -> list[TempKey]:
    return [TempKey(plan.name, o, r, plan.provider, plan.created, plan.expires, serial,
                    plan.directory / plan.name / o / r, "live") for o, r in plan.pairs]


def _first_line(text: str) -> str:
    for line in (text or "").splitlines():
        if line.strip():
            return safe_text(line.strip())
    return "no message"


def _undo(files: list[Path], folders: list[Path]) -> None:
    for path in files:
        path.unlink(missing_ok=True)
    for folder in reversed(folders):
        try:
            folder.rmdir()
        except OSError:
            pass


def create(directory: Path, name: str, repos: Sequence[str], lifetime: timedelta = LIFETIME_DEFAULT, *,
           provider: str = "github", owner: str = "", now: Callable[[], datetime],
           runner: Runner = subprocess.run, dry_run: bool = False) -> list[TempKey]:
    """Make one key per repository under ``name``; ``dry_run`` checks everything and writes nothing."""
    plan = _prepare(directory, name, repos, lifetime, provider, owner, now)
    if dry_run:
        return _keys_of(plan)
    made_files: list[Path] = []
    made_dirs: list[Path] = []
    keys: list[TempKey] = []
    try:
        if not plan.directory.exists():  # _prepare saw the parent, check_dir makes the last folder
            check_dir(plan.directory, create=True)
            made_dirs.append(plan.directory)
        for owner_, repo in plan.pairs:
            folder = plan.directory
            for part in (plan.name, owner_, repo):
                folder = folder / part
                if not folder.exists():
                    folder.mkdir(mode=0o700)
                    folder.chmod(0o700)
                    made_dirs.append(folder)
            made_files.append(folder / "key")
            made_files.append(folder / "key.pub")
            try:
                result = runner(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", _comment(plan.name, owner_, repo),
                                 "-f", str(folder / "key")], capture_output=True, text=True, check=False)
            except OSError:
                raise TempError("ssh-keygen failed: it could not be run") from None
            if result.returncode != 0:
                raise TempError(f"ssh-keygen failed: {_first_line(result.stderr)}")
            (folder / "key").chmod(0o600)
            (folder / "key.pub").chmod(0o644)
            serial = secrets.token_hex(4)
            meta = folder / "meta.toml"
            meta.unlink(missing_ok=True)  # a tombstone of an earlier key
            made_files.append(meta)
            _write_private(meta, _meta_text(plan.name, owner_, repo, plan.provider, plan.created, plan.expires,
                                            serial).encode())
            public = (folder / "key.pub").read_text(encoding="utf-8").strip().splitlines()[0]
            keys.append(TempKey(plan.name, owner_, repo, plan.provider, plan.created, plan.expires, serial, folder,
                                "live", public, fingerprint(public)))
    except BaseException:
        _undo(made_files, made_dirs)
        raise
    return keys


def _mkdirs(plan_dir: Path, name: str, owner: str, repo: str) -> list[str]:
    lines = []
    for folder in (plan_dir, plan_dir / name, plan_dir / name / owner, plan_dir / name / owner / repo):
        lines.append(f"mkdir -p -m 700 {shlex.quote(str(folder))}")
    return lines


def plan_create(directory: Path, name: str, repos: Sequence[str], lifetime: timedelta = LIFETIME_DEFAULT, *,
                provider: str = "github", owner: str = "", now: Callable[[], datetime],
                runner: Runner = subprocess.run, dry_run: bool = False) -> list[str]:
    """The plain bash of a dry run of ``create``, one command per line; nothing is written."""
    plan = _prepare(directory, name, repos, lifetime, provider, owner, now)
    lines: list[str] = []
    for owner_, repo in plan.pairs:
        folder = plan.directory / plan.name / owner_ / repo
        key, meta = shlex.quote(str(folder / "key")), shlex.quote(str(folder / "meta.toml"))
        lines += _mkdirs(plan.directory, plan.name, owner_, repo)
        lines.append(f"ssh-keygen -q -t ed25519 -N '' -C {shlex.quote(_comment(plan.name, owner_, repo))} -f {key}")
        lines.append(f"cat > {meta} <<'EOF'")
        lines.extend(_meta_text(plan.name, owner_, repo, plan.provider, plan.created, plan.expires,
                                secrets.token_hex(4)).splitlines())
        lines.append("EOF")
        lines.append(f"chmod 600 {key} {meta}")
    return lines


# ---------------------------------------------------------------- revoke and expire


def _agent_module(agent: ModuleType | None) -> ModuleType:
    if agent is not None:
        return agent
    from . import tempagent  # L2's module, imported only when a key is taken back

    return tempagent


def _tombstone(key: TempKey, field: str, when: datetime) -> None:
    meta = key.folder / "meta.toml"
    text = meta.read_text(encoding="utf-8")
    if text and not text.endswith("\n"):
        text += "\n"
    _write_private(meta, (text + f'{field} = "{_fmt(when)}"\n').encode(), replace=True)


def _bash_take_back(directory: Path, key: TempKey) -> list[str]:
    sock = shlex.quote(str(_socket(directory, key.name)))
    folder = key.folder
    return [f"SSH_AUTH_SOCK={sock} ssh-add -d {shlex.quote(str(folder / 'key.pub'))}",
            f"rm -f {shlex.quote(str(folder / 'key'))} {shlex.quote(str(folder / 'key.pub'))}"]


def _take_back(directory: Path, keys: list[TempKey], field: str, when: datetime, runner: Runner,
               agent: ModuleType | None, notes: list[str] | None) -> list[TempKey]:
    """Each key out of its agent, then its files removed, then ``meta.toml`` marked; the agent stopped when empty."""
    mod = _agent_module(agent)
    done: list[TempKey] = []
    names: list[str] = []
    for key in keys:
        outcome = mod.take_out(directory, key.name, key, runner=runner)  # before any file is removed
        if notes is not None and outcome == "removed":
            notes.append(f"taken out of the agent of {key.name}")
        elif notes is not None and outcome == "agent stopped":
            notes.append(f"stopped the agent of {key.name}: a key could not be taken out of it")
        (key.folder / "key").unlink(missing_ok=True)
        (key.folder / "key.pub").unlink(missing_ok=True)
        _tombstone(key, field, when)
        done.append(TempKey(key.name, key.owner, key.repo, key.provider, key.created, key.expires, key.serial,
                            key.folder, field, "", ""))
        if key.name not in names:
            names.append(key.name)
    for name in names:
        if mod.stop_if_empty(directory, name, runner=runner) and notes is not None:
            notes.append(f"stopped the agent of {name}: no key is left")
    return done


def _takeable(directory: Path, name: str | None, now: datetime) -> list[TempKey]:
    return [key for key, back in _scan(directory, name, now, None) if not back]


def _existing_dir(directory: Path) -> Path:
    root = check_dir(directory, create=False)
    if not root.is_dir():
        raise TempError(f"{safe_text(root)} does not exist: nothing to take back")
    return root


def _revoke_targets(directory: Path, name: str, repos: Sequence[str], owner: str, now: datetime) -> tuple[Path, list[TempKey]]:
    name = check_label(name)
    root = _existing_dir(directory)
    if not (root / name).is_dir():
        raise TempError(f"the key folder of {name} does not exist: nothing to serve")
    keys = _takeable(root, name, now)
    if repos:
        wanted = resolve_repos(repos, _owner(owner))
        for pair in wanted:
            if not any((k.owner, k.repo) == pair for k in keys):
                raise TempError(f"the name {name} has no live key for {pair[0]}/{pair[1]}")
        keys = [k for k in keys if (k.owner, k.repo) in wanted]
    return root, keys


def plan_revoke(directory: Path, name: str, repos: Sequence[str] = (), *, owner: str = "",
                now: Callable[[], datetime]) -> list[str]:
    """The plain bash of a dry run of ``revoke``."""
    root, keys = _revoke_targets(directory, name, repos, owner, _utc(now()))
    return [line for key in keys for line in _bash_take_back(root, key)]


def revoke(directory: Path, name: str, repos: Sequence[str] = (), *, owner: str = "",
           now: Callable[[], datetime], runner: Runner = subprocess.run, dry_run: bool = False,
           agent: ModuleType | None = None, notes: list[str] | None = None) -> list[TempKey]:
    """Take back the keys of ``name`` (every one, or the given repositories) at once.

    Each key leaves its agent before its files go; ``meta.toml`` stays with ``revoked`` and a date. The returned
    keys carry state ``revoked``. ``agent`` is the module that holds ``take_out`` and ``stop_if_empty`` (tempagent by
    default); ``notes`` receives the lines about the agent. The public key stays registered at the provider.
    """
    moment = _utc(now())
    root, keys = _revoke_targets(directory, name, repos, owner, moment)
    if dry_run:
        return keys
    return _take_back(root, keys, "revoked", moment, runner, agent, notes)


def _due(directory: Path, now: datetime) -> list[TempKey]:
    return [k for k in _takeable(directory, None, now) if k.expires <= now]


def plan_expire(directory: Path, *, now: Callable[[], datetime]) -> list[str]:
    """The plain bash of a dry run of ``expire``."""
    root = _existing_dir(directory)
    return [line for key in _due(root, _utc(now())) for line in _bash_take_back(root, key)]


def expire(directory: Path, *, now: Callable[[], datetime], runner: Runner = subprocess.run,
           dry_run: bool = False, agent: ModuleType | None = None, notes: list[str] | None = None) -> list[TempKey]:
    """Take back every key, of every name, whose end date is not after now. Same order and notes as ``revoke``."""
    moment = _utc(now())
    root = _existing_dir(directory)
    keys = _due(root, moment)
    if dry_run:
        return keys
    return _take_back(root, keys, "expired", moment, runner, agent, notes)
