"""The benchmark package is importable, runnable, and inside the repository's hygiene scan."""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError
from rea_bench.models import AgentAnswer, AnswerKey, FieldRule, TaskCard, Usage
from rea_bench.tasks import CardError, check_key_matches_card, load_cards

BENCH = Path(__file__).resolve().parents[1] / "bench"


def test_hygiene_scan_covers_bench() -> None:
    from test_phase4 import python_files

    assert any(p.parts[-3:] == ("bench", "rea_bench", "__init__.py") for p in python_files())


def test_cli_lists_every_subcommand() -> None:
    out = subprocess.run(
        [sys.executable, "-m", "rea_bench", "--help"], capture_output=True, text=True, check=True, cwd=BENCH
    ).stdout
    for name in ("validate", "init-private", "selftest", "rebuild", "run", "report", "holds"):
        assert name in out


# --- task cards, answer keys and agent answers ---


HEX = hashlib.sha256(b"sample").hexdigest()

CARD_TOML = f"""\
id = "sample-one"
tier = "crackme"
question = "What does the program accept?"
files = ["prog.exe"]
deterministic_build = true

[fields]
secret = "the accepted input"

[sha256]
"prog.exe" = "{HEX}"
"""


def write_card(root: Path, folder: str, text: str) -> None:
    (root / "tasks" / folder).mkdir(parents=True)
    (root / "tasks" / folder / "task.toml").write_text(text, encoding="utf-8")


def make_card(**changes: object) -> TaskCard:
    base: dict[str, object] = {
        "id": "sample-one",
        "tier": "crackme",
        "question": "q",
        "fields": {"secret": "d"},
        "files": ["prog.exe"],
        "sha256": {"prog.exe": HEX},
        "deterministic_build": True,
    }
    base.update(changes)
    return TaskCard.model_validate(base)


def make_key(**changes: object) -> AnswerKey:
    base: dict[str, object] = {
        "task_id": "sample-one",
        "fields": {"secret": FieldRule(match="exact", accept=["x"])},
        "wrong_examples": [{"secret": "nope"}],
    }
    base.update(changes)
    return AnswerKey.model_validate(base)


def test_card_round_trips_from_toml(tmp_path: Path) -> None:
    write_card(tmp_path, "sample-one", CARD_TOML)
    cards = load_cards(tmp_path)
    assert [c.id for c in cards] == ["sample-one"]
    assert cards[0].fields == {"secret": "the accepted input"}
    assert cards[0].sha256 == {"prog.exe": HEX}
    assert TaskCard.model_validate(cards[0].model_dump()) == cards[0]


def test_cards_load_sorted_and_missing_folder_is_empty(tmp_path: Path) -> None:
    assert load_cards(tmp_path) == []
    write_card(tmp_path, "b-two", CARD_TOML.replace("sample-one", "b-two"))
    write_card(tmp_path, "a-one", CARD_TOML.replace("sample-one", "a-one"))
    assert [c.id for c in load_cards(tmp_path)] == ["a-one", "b-two"]


def test_card_id_must_equal_folder_name(tmp_path: Path) -> None:
    write_card(tmp_path, "other-name", CARD_TOML)
    with pytest.raises(CardError, match="other-name"):
        load_cards(tmp_path)


def test_bad_toml_names_the_folder(tmp_path: Path) -> None:
    write_card(tmp_path, "broken", "id = [")
    with pytest.raises(CardError, match="broken"):
        load_cards(tmp_path)


def test_invalid_card_names_the_folder(tmp_path: Path) -> None:
    write_card(tmp_path, "sample-one", CARD_TOML.replace('tier = "crackme"', 'tier = "nope"'))
    with pytest.raises(CardError, match="sample-one"):
        load_cards(tmp_path)


def test_card_rejects_unknown_keys() -> None:
    with pytest.raises(ValidationError):
        make_card(hint="look here")


def test_card_rejects_bad_id() -> None:
    with pytest.raises(ValidationError):
        make_card(id="Bad_Id")


def test_card_sha256_keys_must_match_files() -> None:
    with pytest.raises(ValidationError):
        make_card(sha256={"other.exe": HEX})


def test_card_sha256_values_must_be_lowercase_hex() -> None:
    with pytest.raises(ValidationError):
        make_card(sha256={"prog.exe": "ABC"})
    with pytest.raises(ValidationError):
        make_card(sha256={"prog.exe": HEX.upper()})


def test_key_needs_at_least_one_wrong_example() -> None:
    with pytest.raises(ValidationError):
        make_key(wrong_examples=[])


def test_key_field_names_must_match_card() -> None:
    card = make_card()
    check_key_matches_card(card, make_key())
    with pytest.raises(CardError, match="sample-one"):
        check_key_matches_card(card, make_key(fields={"other": FieldRule(match="exact", accept=["x"])}))
    with pytest.raises(CardError):
        check_key_matches_card(card, make_key(task_id="different"))
    with pytest.raises(CardError):
        check_key_matches_card(card, make_key(wrong_examples=[{"other": "x"}]))


def test_rule_validation() -> None:
    FieldRule(match="int_range", lo=1, hi=5)
    with pytest.raises(ValidationError):
        FieldRule(match="int_range", lo=5, hi=1)
    with pytest.raises(ValidationError):
        FieldRule(match="int_range", lo=1)
    for kind in ("exact", "token", "int"):
        with pytest.raises(ValidationError):
            FieldRule.model_validate({"match": kind})


def test_answer_rejects_unknown_status() -> None:
    assert AgentAnswer.model_validate({"status": "solved", "fields": {"a": "b"}}).status == "solved"
    with pytest.raises(ValidationError):
        AgentAnswer.model_validate({"status": "maybe"})


def test_usage_is_frozen_and_strict() -> None:
    fields = {
        "input_tokens": 1,
        "output_tokens": 2,
        "cache_creation_input_tokens": 3,
        "cache_read_input_tokens": 4,
        "cost_usd": 0.5,
        "turns": 6,
        "duration_ms": 7,
    }
    usage = Usage.model_validate(fields)
    assert usage.turns == 6
    with pytest.raises(ValidationError):
        setattr(usage, "turns", 9)
    with pytest.raises(ValidationError):
        Usage.model_validate({**fields, "extra": 1})


def test_int_rule_entries_must_parse_as_integers() -> None:
    assert FieldRule(match="int", accept=["10", "0x1f"]).accept == ["10", "0x1f"]
    with pytest.raises(ValidationError, match="twelve"):
        FieldRule(match="int", accept=["10", "twelve"])


def test_rule_rejects_fields_of_another_kind() -> None:
    for kind in ("exact", "token", "int"):
        with pytest.raises(ValidationError):
            FieldRule.model_validate({"match": kind, "accept": ["1"], "lo": 1})
        with pytest.raises(ValidationError):
            FieldRule.model_validate({"match": kind, "accept": ["1"], "hi": 1})
    with pytest.raises(ValidationError):
        FieldRule(match="int_range", lo=1, hi=2, accept=["1"])


@pytest.mark.parametrize(
    "bad", ["..\\x.exe", "../x.exe", "a/../x.exe", "a//x.exe", "/x.exe", "\\x.exe", "C:x.exe", "C:\\x.exe", "", "a/.. /x.exe", "...\\x.exe", "a/./x.exe", "dir./x.exe"]
)
def test_card_files_must_be_plain_relative_paths(bad: str) -> None:
    with pytest.raises(ValidationError):
        make_card(files=[bad], sha256={bad: HEX})


def test_card_accepts_nested_relative_file() -> None:
    assert make_card(files=["sub/prog.exe"], sha256={"sub/prog.exe": HEX}).files == ["sub/prog.exe"]


def test_unreadable_card_names_the_folder(tmp_path: Path) -> None:
    (tmp_path / "tasks" / "binary-card").mkdir(parents=True)
    (tmp_path / "tasks" / "binary-card" / "task.toml").write_bytes(b"id = \"\xff\xfe\"")
    with pytest.raises(CardError, match="binary-card"):
        load_cards(tmp_path)


def test_key_rejects_empty_fields() -> None:
    with pytest.raises(ValidationError):
        make_key(fields={})


def test_card_rejects_empty_fields_and_files() -> None:
    with pytest.raises(ValidationError):
        make_card(fields={})
    with pytest.raises(ValidationError):
        make_card(files=[], sha256={})
