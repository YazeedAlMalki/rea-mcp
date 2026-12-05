"""Loading task cards from bench/tasks and checking an answer key against its card."""

from __future__ import annotations

import tomllib
from pathlib import Path

from pydantic import ValidationError

from rea_bench.models import AnswerKey, TaskCard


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
