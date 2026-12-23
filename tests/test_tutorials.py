"""The tutorials are tested (ticket UkeyErgonomics, 2.5; AdditionalSpecs 2.2).

Cards TUTOS/01..05, the map TUTOS/README.md, docs/ and README.md: the parts and
budgets of a card, every `pixi run genkey ...` line parsed by genkey's own parser,
every relative link, the diagram size, no hand edit of ~/.ssh/config.
"""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest

try:
    from sshKeyGen.cli import _parser
except ImportError:  # a checkout from before the rename of the package
    from gk.cli import _parser  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parent.parent
CARDS = ["01_first_key.md", "02_universal_key.md", "03_wallet.md", "04_servers.md", "05_git_crypt.md",
         "06_clean_a_machine.md", "07_gpg_mode.md", "08_temp_keys.md", "09_temp_gpg.md"]
OLD_FILES = [
    "01_key_for_this_machine.md",
    "02_key_for_every_machine.md",
    "03_make_a_key_universal.md",
    "04_deploy_key_on_a_server.md",
    "05_unlock_a_git_crypt_repository.md",
]
CARD_LINES, MAP_LINES, README_LINES = 100, 80, 150
PARAGRAPH_LINES, BASH_LINES, CARD_NODES = 3, 5, 8

# Remove at merge of L1/L3/L4/L5/L6: the cards, the map and the commands do not exist before.

FENCE = re.compile(r"^```(\w*)\s*$")
LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _blocks(text: str) -> list[tuple[str, list[str]]]:
    """(language, lines) of every fenced block."""
    out, current, lang = [], None, ""
    for line in text.splitlines():
        m = FENCE.match(line)
        if m and current is None:
            lang, current = m.group(1), []
        elif line.strip() == "```" and current is not None:
            out.append((lang, current))
            current = None
        elif current is not None:
            current.append(line)
    return out


def _outside_blocks(text: str) -> list[str]:
    keep, inside = [], False
    for line in text.splitlines():
        if line.startswith("```"):
            inside = not inside
        elif not inside:
            keep.append(line)
    return keep


def _doc_files() -> list[Path]:
    files = sorted((ROOT / "TUTOS").glob("*.md")) + sorted((ROOT / "docs").glob("*.md")) + [ROOT / "README.md"]
    return [f for f in files if f.exists()]


# --- the parts and the budgets of a card ---------------------------------------------------

@pytest.mark.parametrize("card", CARDS)
def test_card_exists_with_its_budget(card):
    path = ROOT / "TUTOS" / card
    assert path.exists(), f"missing card {card}"
    assert len(_read(path).splitlines()) <= CARD_LINES


@pytest.mark.parametrize("card", CARDS)
def test_card_parts_in_order(card):
    text = _read(ROOT / "TUTOS" / card)
    lines = text.splitlines()
    assert lines and lines[0].startswith("# "), "part 1: a title"
    assert len(lines[0][2:].split()) <= 5, "part 1: five words or fewer"
    heads = [(i, l) for i, l in enumerate(lines) if l.startswith("## ")]
    pos = {}
    for i, l in enumerate(lines):
        low = l.lower()
        if "mermaid" not in pos and l.strip() == "```mermaid":
            pos["mermaid"] = i
        if "fail" not in pos and l.startswith("#") and "if it fails" in low:
            pos["fail"] = i
        if "next" not in pos and l.startswith("#") and low.lstrip("# ").startswith("next"):
            pos["next"] = i
        if "need" not in pos and "you need" in low:
            pos["need"] = i
        if "time" not in pos and re.search(r"\btime\b", low) and "need" in pos:
            pos["time"] = i
        if "see" not in pos and "you should see" in low:
            pos["see"] = i
    for key in ("need", "time", "mermaid", "see", "fail", "next"):
        assert key in pos, f"missing part: {key}"
    assert pos["need"] < pos["mermaid"] < pos["see"] < pos["fail"] < pos["next"], "parts out of order"
    steps = [l for i, l in heads if pos["mermaid"] < i < pos["fail"]]
    assert steps, "part 4: no step heading"
    assert text.count("YOU ARE HERE") >= 1
    after_next = "\n".join(lines[pos["next"]:])
    assert "concepts.md" in after_next, "part 6: link to docs/concepts.md"


@pytest.mark.parametrize("card", CARDS)
def test_card_paragraphs_and_bash_blocks(card):
    text = _read(ROOT / "TUTOS" / card)
    run = 0
    for line in _outside_blocks(text) + [""]:
        plain = line.strip() and not line.lstrip().startswith(("|", "#", "-", "*", ">", "<", "!"))
        labelled = line.lstrip().startswith("**")  # the abstract's labelled lines are items, not one paragraph
        if line.strip() and not labelled and (plain or line.lstrip().startswith(("-", "*"))):
            run += 1
            assert run <= PARAGRAPH_LINES, f"paragraph over {PARAGRAPH_LINES} lines near: {line[:50]}"
        else:
            run = 0
    for lang, body in _blocks(text):
        if lang == "bash":
            assert len([l for l in body if l.strip()]) <= BASH_LINES, "a bash block over five lines"


@pytest.mark.parametrize("card", CARDS)
def test_card_if_it_fails_table_has_three_rows_at_most(card):
    lines = _read(ROOT / "TUTOS" / card).splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("#") and "if it fails" in l.lower())
    rows = []
    for l in lines[start + 1:]:
        if l.startswith("#"):
            break
        if l.startswith("|") and not re.match(r"^\|[\s:|-]+\|$", l):
            rows.append(l)
    assert 2 <= len(rows) <= 4, "a header and three rows at most"


@pytest.mark.parametrize("card", CARDS)
def test_card_diagram_has_eight_nodes_at_most(card):
    text = _read(ROOT / "TUTOS" / card)
    graphs = [body for lang, body in _blocks(text) if lang == "mermaid"]
    assert len(graphs) == 1, "one mermaid diagram per card"
    nodes = set()
    for line in graphs[0]:
        nodes.update(re.findall(r"\b([A-Za-z_]\w*)\s*(?:\[|\(|\{)", line))
    assert len(nodes) <= CARD_NODES, f"{len(nodes)} nodes"
    for line in graphs[0]:
        for label in re.findall(r"\|\"?([^|\"]+)\"?\|", line):
            assert len(label.split()) <= 3, f"arrow label over three words: {label}"


@pytest.mark.parametrize("card", CARDS)
def test_card_never_asks_to_edit_ssh_config(card):
    for line in _read(ROOT / "TUTOS" / card).splitlines():
        low = line.lower()
        forbids = any(w in low for w in ("never", "do not", "don't", "no need"))
        assert not ("edit" in low and "ssh/config" in low and not forbids), f"hand edit of ssh config: {line}"


def test_map_budget_and_cards():
    path = ROOT / "TUTOS" / "README.md"
    text = _read(path)
    assert len(text.splitlines()) <= MAP_LINES
    for card in CARDS:
        assert card in text, f"the map does not link {card}"


def test_readme_stays_a_front_page():
    assert len(_read(ROOT / "README.md").splitlines()) < README_LINES


# --- the genkey lines parse with genkey's own parser -----------------------------------------

def _genkey_lines(path: Path) -> list[str]:
    found = []
    for lang, body in _blocks(_read(path)):
        if lang not in ("bash", "sh", "shell", ""):
            continue
        joined = re.sub(r"\\\n", " ", "\n".join(body))
        for line in joined.splitlines():
            line = line.strip().lstrip("$ ").strip()
            if line.startswith("pixi run genkey"):
                found.append(line)
    return found


def _parse_genkey(line: str) -> None:
    line = re.split(r"\s+[|;&]|\s+#", line)[0]  # drop a pipe, a second command, a comment
    argv = shlex.split(line)[3:]
    if argv[:2] == ["temp", "run"] and "--" in argv:  # cli.main cuts the command after the first -- before parsing
        argv = argv[: argv.index("--")]
    parser = _parser()
    commands = set(next(a for a in parser._actions if a.dest == "command").choices)
    if argv and argv[0] not in commands and argv[0] not in {"-h", "--help", "--version"}:
        argv.insert(0, "create")
    try:
        parser.parse_args(argv)
    except SystemExit as error:
        raise AssertionError(f"genkey refuses: {line}") from error


@pytest.mark.parametrize("path", [p for p in _doc_files() if p.name != "concepts.md"] or [None],
                         ids=lambda p: p.name if p else "none")
def test_existing_genkey_lines_parse_for_the_old_commands(path):
    """Every documented line parses; a line with a command or option not yet there waits for L1."""
    if path is None:
        pytest.skip("no documents")
    for line in _genkey_lines(path):
        _parse_genkey(line)


@pytest.mark.parametrize("card", CARDS)
def test_card_genkey_lines_parse(card):
    lines = _genkey_lines(ROOT / "TUTOS" / card)
    assert lines, "a card shows at least one genkey command"
    for line in lines:
        _parse_genkey(line)


@pytest.mark.parametrize("line", [
    "pixi run genkey where",
    "pixi run genkey where --since 2026-12-01",
    "pixi run genkey use id_ed25519_github_laptop --email me@x.org",
    "pixi run genkey use id_ed25519_github_laptop --host github.com --email me@x.org",
    "pixi run genkey list --public --email me@x.org",
    "pixi run genkey list --file --email me@x.org",
    "pixi run genkey list --file backup.ukey --email me@x.org",
])
def test_frozen_commands_exist(line):
    _parse_genkey(line)


# --- the links --------------------------------------------------------------------------

def _links(path: Path) -> list[str]:
    text = "\n".join(_outside_blocks(_read(path)))
    return LINK.findall(text)


@pytest.mark.parametrize("path", _doc_files(), ids=lambda p: str(p.relative_to(ROOT)))
def test_relative_links_resolve(path):
    for target in _links(path):
        if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
            continue
        file_part = target.split("#", 1)[0]
        assert (path.parent / file_part).resolve().exists(), f"{path.name} links to missing {target}"


def test_no_link_to_the_deleted_tutorials():
    for path in _doc_files():
        for target in _links(path):
            assert Path(target.split("#", 1)[0]).name not in OLD_FILES, f"{path.name} links to {target}"
    for old in OLD_FILES:
        assert not (ROOT / "TUTOS" / old).exists(), f"{old} should be deleted"
