"""The harness self-test: every key agrees with its card and the checker, and no private value leaks."""

from __future__ import annotations

from pathlib import Path

from rea_bench.checker import score
from rea_bench.leaks import scan_binaries, scan_git_history, scan_public_tree
from rea_bench.models import AgentAnswer, AnswerKey, TaskCard
from rea_bench.private import PrivateStore, StoreError
from rea_bench.tasks import CardError, check_key_matches_card, load_cards

MIN_EXACT = 6

Check = tuple[bool, str]


def _accepted_answers(key: AnswerKey) -> list[AgentAnswer]:
    """Answers built from the key's own accepted values; every one of them must score solved."""
    choices: dict[str, list[str]] = {}
    for name, rule in key.fields.items():
        choices[name] = [str(rule.lo), str(rule.hi)] if rule.match == "int_range" else list(rule.accept)
    rounds = max(len(values) for values in choices.values())
    return [
        AgentAnswer(status="solved", fields={name: values[min(i, len(values) - 1)] for name, values in choices.items()})
        for i in range(rounds)
    ]


def _check_task(store: PrivateStore, card: TaskCard) -> list[Check]:
    """The checker self-test for one task. Lines name tasks, fields and counts, never answers."""
    try:
        key = store.key(card.id)
        check_key_matches_card(card, key)
    except (StoreError, CardError) as error:
        return [(False, str(error))]
    task = card.id
    results: list[Check] = [(True, f"{task}: key matches card")]

    unsolved = sum(1 for answer in _accepted_answers(key) if score(answer, key) != "solved")
    if unsolved:
        results.append((False, f"{task}: {unsolved} answer(s) built from accepted values do not score solved"))
    else:
        results.append((True, f"{task}: accepted values score solved"))

    verdicts = [score(AgentAnswer(status="solved", fields=example), key) for example in key.wrong_examples]
    bad = [(i, verdict) for i, verdict in enumerate(verdicts) if verdict != "false_claim"]
    results.extend((False, f"{task}: wrong example #{i} scores {verdict}") for i, verdict in bad)
    if not bad:
        results.append((True, f"{task}: wrong examples score false_claim"))

    gave_up = score(AgentAnswer(status="gave_up"), key)
    results.append((gave_up == "gave_up", f"{task}: gave_up scores {gave_up}"))

    exact = [value for rule in key.fields.values() if rule.match == "exact" for value in rule.accept]
    if any(len(value.strip()) < MIN_EXACT for value in exact):
        results.append((False, f"{task}: exact answer shorter than {MIN_EXACT} characters"))
    else:
        results.append((True, f"{task}: exact answers are at least {MIN_EXACT} characters"))
    return results


def _leak_checks(store: PrivateStore, repo: Path, bench_root: Path) -> list[Check]:
    try:
        secrets, vocabulary = store.secrets(), store.vocabulary()
    except StoreError as error:
        return [(False, f"leak scans: {error}")]
    results: list[Check] = []
    scans = (
        ("public tree", scan_public_tree(repo, secrets)),
        ("git history", scan_git_history(repo, secrets)),
        ("task binaries", scan_binaries(bench_root, secrets, vocabulary)),
    )
    for label, hits in scans:
        results.extend((False, hit) for hit in hits)
        if not hits:
            results.append((True, f"{label}: no private values found"))
    return results


def run_selftest(store: PrivateStore, repo: Path, bench_root: Path) -> tuple[bool, list[str]]:
    """Run every check. Returns whether all passed and one PASS/FAIL line per check, then a summary."""
    try:
        cards = load_cards(bench_root)
    except CardError as error:
        return False, [f"FAIL tree: {error}"]
    results = [result for card in cards for result in _check_task(store, card)]
    results.extend(_leak_checks(store, repo, bench_root))
    failed = sum(1 for passed, _ in results if not passed)
    lines = [f"{'PASS' if passed else 'FAIL'} {line}" for passed, line in results]
    lines.append(f"selftest: {len(results)} checks, {failed} failed")
    return failed == 0, lines
