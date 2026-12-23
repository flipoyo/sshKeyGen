"""The local memory clean-up of ``genkey local-memory-clean-up`` (AdditionalSpecs 2.3).

``clean_up(env, options, *, seams=None, confirm=None)`` plans, asks once through ``confirm`` and then
cleans the eight places in their frozen order: 1 and 2 the clipboard, 3 the trash, 4 key files out of
place, 5 the store's ``.bak``, 6 the ``--repo`` folders, 7 the ssh-agent, 8 the shell history. It asks
no secret and prints nothing: the command prints the report.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from sshKeyGen.cleanup import clipboard, files, history
from sshKeyGen.cleanup.explore import explore
from sshKeyGen.cleanup.report import NEVER_PROMISED, CleanItem, CleanReport, LocalEnv, Seams
from sshKeyGen.gitcrypt import GitCrypt, GitCryptError
from sshKeyGen.keygen import KeyGenError

__all__ = ["CleanCancelled", "CleanItem", "CleanOptions", "CleanReport", "LocalEnv", "clean_up", "explore", "plan"]


class CleanCancelled(KeyGenError):
    """The user did not confirm: nothing was cleaned."""


@dataclass(frozen=True)
class CleanOptions:
    """What a run does: ``dry_run``, ``full`` (whole histories), ``files`` and ``repos`` to add,
    ``history`` False to skip place 8 (callers such as crypt-run)."""

    dry_run: bool = False
    full: bool = False
    files: tuple[Path, ...] = ()
    repos: tuple[Path, ...] = ()
    history: bool = True
    archives: tuple[Path, ...] = ()
    check_archive: Callable[[Path], str] | None = None
    """Backup archives named with --archive-in-wallet; ``check_archive`` answers \"\" when one opens with the master password (None under --dry-run)."""


def _home_name(path: Path, seams: Seams) -> str:
    try:
        return "~/" + str(path.relative_to(seams.home))
    except ValueError:
        return str(path)


def _repos(options: CleanOptions, dry_run: bool, seams: Seams) -> list[CleanItem]:
    items = []
    rhome = Path(os.path.realpath(seams.home))
    for number, directory in enumerate(options.repos, 1):
        target = f"--repo {number}"
        raw = Path(directory).expanduser()
        if not os.path.lexists(raw):
            items.append(CleanItem("repo", target, "could-not", "no such folder"))
            continue
        real = Path(os.path.realpath(raw))
        if raw.is_symlink() or not raw.is_dir() or not (real == rhome or rhome in real.parents):
            items.append(CleanItem("repo", target, "could-not", "not a folder under your home"))
            continue
        if dry_run:
            items.append(CleanItem("repo", target, "would-clean", "git-crypt lock"))
            continue
        try:
            report = GitCrypt.lock_all(real)
        except (GitCryptError, OSError) as error:
            items.append(CleanItem("repo", target, "could-not", str(error)))
            continue
        counts = f"locked {len(report.locked)}, skipped {len(report.skipped)}"
        if report.skipped:
            items.append(CleanItem("repo", target, "could-not", counts))
        elif report.locked:
            items.append(CleanItem("repo", target, "cleaned", counts))
        else:
            items.append(CleanItem("repo", target, "not-found", "nothing was unlocked here"))
    return items


def _agent(env: LocalEnv, dry_run: bool, seams: Seams) -> list[CleanItem]:
    if not env.agent or env.agent_keys <= 0:
        return [CleanItem("agent", "SSH_AUTH_SOCK", "not-found", "no key in an agent")]
    if dry_run:
        return [CleanItem("agent", "SSH_AUTH_SOCK", "would-clean", f"{env.agent_keys} key(s)")]
    if seams.run(["ssh-add", "-D"]).returncode == 0:
        return [CleanItem("agent", "SSH_AUTH_SOCK", "cleaned", f"{env.agent_keys} key(s)")]
    return [CleanItem("agent", "SSH_AUTH_SOCK", "could-not", "ssh-add -D failed")]


def _history(env: LocalEnv, options: CleanOptions, dry_run: bool, hits: list, seams: Seams) -> list[CleanItem]:
    if not options.history:
        return []
    out = list(history.outside_items(seams))
    if options.full:
        return out + list(history.empty_all(env, dry_run, seams=seams))
    if dry_run:
        return out + [CleanItem("history", f"{_home_name(hit.path, seams)}:{hit.line_no}", "would-clean", hit.masked)
                      for hit in hits]
    return out + list(history.remove(hits, seams=seams))


def _pass(env: LocalEnv, options: CleanOptions, dry_run: bool, hits: list, seams: Seams,
          planned: CleanReport | None = None) -> CleanReport:
    """One pass over the places; ``planned`` (the plan the user confirmed) gives what each file looked like."""
    kw: dict = {}
    if planned is not None:
        expect = {(i.ekey or i.target): i.ident for i in planned.items if i.ident}
        if expect:
            kw = {"expect": expect}
    hide = {"show_paths": False} if dry_run and not options.dry_run else {}  # the plan before a real run's confirmation
    items: list[CleanItem] = []
    shown, entries = clipboard.clean(env, dry_run, options.full, seams=seams)
    items += shown
    items += files.trash(env, dry_run, options.full, seams=seams, **kw)
    found = files.out_of_place(env, list(options.files), dry_run, seams=seams, **kw, **hide,
                                archives=options.archives,
                                check_archive=None if options.dry_run else options.check_archive)
    unreadable = getattr(found, "unreadable", 0)
    items += found
    items += files.store_backups(dry_run, seams=seams, **kw, **hide)
    items += _repos(options, dry_run, seams)
    items += _agent(env, dry_run, seams)
    items += _history(env, options, dry_run, hits, seams)
    hidden = sum(1 for i in items if i.key and i.status not in ("kept", "not-found"))
    return CleanReport(items, list(NEVER_PROMISED), hidden, entries, dry_run, unreadable)


def _find(env: LocalEnv, options: CleanOptions, seams: Seams) -> list:
    if options.history and not options.full:
        return list(history.find(env, seams=seams))
    return []


def plan(env: LocalEnv, options: CleanOptions, *, seams: Seams | None = None) -> CleanReport:
    """The dry run: every place with ``dry_run=True``; nothing is changed."""
    seams = seams or Seams.real()
    return _pass(env, options, True, _find(env, options, seams), seams)


def clean_up(env: LocalEnv, options: CleanOptions, *, seams: Seams | None = None,
             confirm: Callable[[CleanReport], bool] | None = None) -> CleanReport:
    """Plan, ask ``confirm(plan)`` once (``None`` means yes), then clean; ``CleanCancelled`` on a no.

    With ``options.dry_run`` it returns the plan and changes nothing.
    """
    seams = seams or Seams.real()
    hits = _find(env, options, seams)
    wanted = _pass(env, options, True, hits, seams)
    if options.dry_run:
        return wanted
    if confirm is not None and not confirm(wanted):
        raise CleanCancelled("nothing cleaned")
    return _pass(env, options, False, hits, seams, wanted)
