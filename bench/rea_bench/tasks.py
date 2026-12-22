"""Loading task cards from bench/tasks and checking an answer key against its card."""

from __future__ import annotations

import hashlib
import re
import tomllib
from pathlib import Path

from pydantic import ValidationError

from rea_bench.models import AnswerKey, TaskCard, Tier
from rea_bench.pe import PeFacts, pe_facts
from rea_bench.strings_scan import strings


class CardError(ValueError):
    """A task card or answer key is malformed or inconsistent."""


def load_cards(bench_root: Path) -> list[TaskCard]:
    """Read every bench/tasks/*/task.toml, sorted by id. A missing tasks folder means no cards."""
    tasks = bench_root / "tasks"
    if not tasks.is_dir():
        return []
    cards: list[TaskCard] = []
    for folder in sorted(p for p in tasks.iterdir() if p.is_dir()):
        path = folder / "task.toml"
        if not path.is_file():
            continue
        try:
            card = TaskCard.model_validate(tomllib.loads(path.read_text(encoding="utf-8")))
        except (tomllib.TOMLDecodeError, ValidationError, OSError, UnicodeDecodeError) as error:
            raise CardError(f"task folder {folder.name}: {error}") from error
        if card.id != folder.name:
            raise CardError(f"task folder {folder.name}: id {card.id!r} must equal the folder name")
        cards.append(card)
    return sorted(cards, key=lambda c: c.id)


def check_key_matches_card(card: TaskCard, key: AnswerKey) -> None:
    """Raise CardError unless the key is for this card and uses exactly the card's field names."""
    if key.task_id != card.id:
        raise CardError(f"task {card.id}: key is for {key.task_id!r}")
    if set(key.fields) != set(card.fields):
        raise CardError(f"task {card.id}: key fields {sorted(key.fields)} differ from card fields {sorted(card.fields)}")
    for example in key.wrong_examples:
        if set(example) != set(card.fields):
            raise CardError(f"task {card.id}: a wrong example does not use exactly the card's fields")


REQUIRED_COUNTS: dict[Tier, int] = {"crackme": 10, "crypto_id": 8, "real_app": 6, "packed": 6, "dynamic": 1}

_FORBIDDEN_TEXT: tuple[tuple[str, str], ...] = (
    ("yazz9", "a user name"),
    ("rea-data", "a private-store path"),
    ("bench-private", "a private-store path"),
    ("c:" + chr(92) + "users","a user-profile path"),
)
_FORBIDDEN_ENDINGS = (".pdb", ".c", ".cpp", ".h", ".cs")
_FILE_NAME_STEM = re.compile(r"[a-z0-9_.-]{3,}$")
_ALLOWED_DEBUG_TYPES = frozenset({12, 13, 14, 16, 20})


def _text_problem(text: str) -> str | None:
    """Name the rule a string breaks, or None. The string itself is never returned."""
    lowered = text.lower()
    for needle, rule in _FORBIDDEN_TEXT:
        if needle in lowered:
            return rule
    for ending in _FORBIDDEN_ENDINGS:
        if not lowered.endswith(ending):
            continue
        if "\\" in lowered or "/" in lowered or _FILE_NAME_STEM.search(lowered[: -len(ending)]):
            return "a source or symbol file name"
    return None


def _debug_problems(card: TaskCard, name: str, facts: PeFacts) -> list[str]:
    """Problems with the debug directory: unreadable, or an entry that is not on the allowed list."""
    if facts.debug_unreadable:
        return [f"{card.id}: file {name} has a debug directory that cannot be read"]
    if len(facts.debug_types) != len(facts.debug_blank):
        return [f"{card.id}: file {name} has a debug directory that cannot be read"]
    bad: set[int] = set()
    for kind, blank in zip(facts.debug_types, facts.debug_blank):
        if kind in _ALLOWED_DEBUG_TYPES or (kind == 0 and blank):
            continue
        bad.add(kind)
    return [f"{card.id}: file {name} has a debug entry of type {kind}" for kind in sorted(bad)]


def _check_file(card: TaskCard, name: str, folder: Path) -> tuple[list[str], bool, tuple[str, ...]]:
    """Check one listed file. Returns its problems, whether it is a PE, and its section names."""
    path = folder / name
    if not path.is_file():
        return [f"{card.id}: file {name} is missing"], False, ()
    data = path.read_bytes()
    problems: list[str] = []
    if hashlib.sha256(data).hexdigest() != card.sha256[name]:
        problems.append(f"{card.id}: file {name} does not match its sha256")
    facts = pe_facts(data)
    problems.extend(_debug_problems(card, name, facts))
    if facts.is_pe and facts.pdb_path is not None:
        problems.append(f"{card.id}: file {name} names a PDB path")
    rules = sorted({rule for rule in map(_text_problem, strings(data)) if rule})
    problems.extend(f"{card.id}: file {name} contains text that looks like {rule}" for rule in rules)
    return problems, facts.is_pe, facts.section_names


def _check_card(card: TaskCard, folder: Path) -> list[str]:
    problems: list[str] = []
    main_sections: tuple[str, ...] | None = None
    for name in card.files:
        found, is_pe, sections = _check_file(card, name, folder)
        problems.extend(found)
        if is_pe and main_sections is None:
            main_sections = sections
    if card.packer is not None and card.tier != "packed":
        problems.append(f"{card.id}: only a packed task may name a packer")
    if card.tier == "packed" and card.packer != "custom":
        if main_sections is None or not {"UPX0", "UPX1"} <= set(main_sections):
            problems.append(f"{card.id}: a packed task needs UPX0/UPX1 sections or packer = \"custom\"")
    return problems


def validate_tree(bench_root: Path, *, complete: bool = False) -> list[str]:
    """Check every public task under bench_root; return human-readable problems (empty means pass).

    With complete=True the number of tasks per tier must also match the finished benchmark.
    """
    try:
        cards = load_cards(bench_root)
    except CardError as error:
        return [f"tree: {error}"]
    problems: list[str] = []
    for card in cards:
        problems.extend(_check_card(card, bench_root / "tasks" / card.id))
    if complete:
        for tier, wanted in REQUIRED_COUNTS.items():
            have = sum(1 for card in cards if card.tier == tier)
            if have != wanted:
                problems.append(f"tree: expected {wanted} {tier} tasks, found {have}")
    return problems
