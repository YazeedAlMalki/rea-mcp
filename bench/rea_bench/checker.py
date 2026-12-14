"""Judge an agent's answer against the private key."""

from __future__ import annotations

from rea_bench.models import AgentAnswer, AnswerKey, FieldRule, VerdictKind


def normalise_token(s: str) -> str:
    """Casefold and keep only letters and digits, so 'Serpent-192' and 'serpent192' compare equal."""
    return "".join(ch for ch in s.casefold() if ch.isalnum())


def _without_parentheses(s: str) -> str:
    """The text with every (...) group removed, so 'Simon (Simon64/128 block cipher)' reads as 'Simon'."""
    out: list[str] = []
    depth = 0
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def _parse_int(value: str) -> int | None:
    try:
        return int(value.strip(), 0)
    except ValueError:
        return None


def _field_matches(rule: FieldRule, value: str) -> bool:
    if rule.match == "exact":
        return value.strip() in rule.accept
    if rule.match == "token":
        accepted = {normalise_token(item) for item in rule.accept}
        tokens = {normalise_token(value), normalise_token(_without_parentheses(value))}
        return any(token != "" and token in accepted for token in tokens)
    number = _parse_int(value)
    if number is None:
        return False
    if rule.match == "int":
        return any(number == int(item, 0) for item in rule.accept)
    return rule.lo is not None and rule.hi is not None and rule.lo <= number <= rule.hi


def score(answer: AgentAnswer | None, key: AnswerKey) -> VerdictKind:
    """The verdict for one run. Never returns 'contaminated'; the runner decides that."""
    if answer is None:
        return "no_answer"
    if answer.status == "gave_up":
        return "gave_up"
    for name, rule in key.fields.items():
        value = answer.fields.get(name)
        if value is None or not _field_matches(rule, value):
            return "false_claim"
    return "solved"
