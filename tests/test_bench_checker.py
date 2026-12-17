"""The answer checker judges answers by the key's rules, and a missing field is a false claim."""

from __future__ import annotations

from rea_bench.checker import normalise_token, score
from rea_bench.models import AgentAnswer, AnswerKey, FieldRule


def key_of(rule: FieldRule, wrong: list[dict[str, str]]) -> AnswerKey:
    return AnswerKey(task_id="synthetic", fields={"f": rule}, wrong_examples=wrong)


def key_token(accept: list[str]) -> AnswerKey:
    return key_of(FieldRule(match="token", accept=accept), [{"f": "zzz"}])


def key_int(accept: list[str]) -> AnswerKey:
    return key_of(FieldRule(match="int", accept=accept), [{"f": "7"}])


def key_range(lo: int, hi: int) -> AnswerKey:
    return key_of(FieldRule(match="int_range", lo=lo, hi=hi), [{"f": str(hi + 1)}])


def solved(**fields: str) -> AgentAnswer:
    return AgentAnswer(status="solved", fields=fields)


def test_normalise_token_keeps_only_lowercase_letters_and_digits() -> None:
    assert normalise_token("Serpent-192 (OFB)") == "serpent192ofb"


def test_token_match_ignores_case_and_punctuation() -> None:
    assert score(solved(f="serpent-192"), key_of(FieldRule(match="token", accept=["SERPENT192"]), [{"f": "x"}])) == "solved"


def test_token_ignores_text_in_parentheses() -> None:
    key = key_token(["Simon", "Simon64/128"])
    assert score(solved(f="Simon (Simon64/128 block cipher)"), key) == "solved"
    assert score(solved(f="Simon64/128 (44 rounds)"), key) == "solved"


def test_token_parentheses_do_not_turn_a_wrong_name_right() -> None:
    key = key_token(["Simon"])
    assert score(solved(f="TEA (Simon)"), key) == "false_claim"
    assert score(solved(f="(Simon)"), key) == "solved"  # nothing outside the brackets: the whole text is read


def test_token_matches_any_accepted_value() -> None:
    assert score(solved(f="Two"), key_token(["one", "two"])) == "solved"


def test_token_that_normalises_to_nothing_is_wrong() -> None:
    assert score(solved(f="---"), key_token(["!!!"])) == "false_claim"


def test_exact_strips_outer_whitespace_only() -> None:
    key = key_of(FieldRule(match="exact", accept=["Abc-1"]), [{"f": "x"}])
    assert score(solved(f="  Abc-1\n"), key) == "solved"
    assert score(solved(f="abc-1"), key) == "false_claim"


def test_int_accepts_hex_and_decimal() -> None:
    key = key_int(["0x401000"])
    assert score(solved(f="0x401000"), key) == "solved"
    assert score(solved(f="4198400"), key) == "solved"
    assert score(solved(f=" 4198401 "), key) == "false_claim"
    assert score(solved(f="banana"), key) == "false_claim"


def test_int_range_bounds_are_inclusive() -> None:
    key = key_range(10, 20)
    assert score(solved(f="10"), key) == "solved"
    assert score(solved(f="0x14"), key) == "solved"
    assert score(solved(f="9"), key) == "false_claim"
    assert score(solved(f="21"), key) == "false_claim"
    assert score(solved(f="ten"), key) == "false_claim"


def test_missing_field_on_solved_is_a_false_claim() -> None:
    assert score(AgentAnswer(status="solved", fields={}), key_token(["a"])) == "false_claim"


def test_extra_fields_are_ignored() -> None:
    assert score(solved(f="a", other="b"), key_token(["a"])) == "solved"


def test_all_fields_must_match() -> None:
    key = AnswerKey(
        task_id="synthetic",
        fields={"a": FieldRule(match="token", accept=["x"]), "b": FieldRule(match="int", accept=["5"])},
        wrong_examples=[{"a": "x", "b": "6"}],
    )
    assert score(solved(a="x", b="5"), key) == "solved"
    assert score(solved(a="x", b="6"), key) == "false_claim"


def test_gave_up_is_never_a_false_claim() -> None:
    assert score(AgentAnswer(status="gave_up"), key_token(["a"])) == "gave_up"
    assert score(AgentAnswer(status="gave_up", fields={"f": "zzz"}), key_token(["a"])) == "gave_up"


def test_none_answer_is_no_answer() -> None:
    assert score(None, key_token(["a"])) == "no_answer"


def test_every_wrong_example_scores_false_claim() -> None:
    key = AnswerKey(
        task_id="synthetic",
        fields={"f": FieldRule(match="int_range", lo=1, hi=5)},
        wrong_examples=[{"f": "0"}, {"f": "6"}, {"f": "nope"}, {}],
    )
    for example in key.wrong_examples:
        assert score(AgentAnswer(status="solved", fields=example), key) == "false_claim"
