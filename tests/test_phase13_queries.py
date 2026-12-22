"""Phase 13.2: the 20 search test queries, written and committed before the search is built.

This file only checks the *shape* of ``tests/data/search_queries.json``: the queries are fixed first, so the later
search cannot be fitted to them. The 20/20-in-the-top-3 test is added with the search in task 13.3.
"""

from __future__ import annotations

import json
from pathlib import Path

from rea_mcp.registry.prompts import PLAYBOOKS

QUERIES_FILE = Path(__file__).parent / "data" / "search_queries.json"


def load_queries() -> list[dict[str, object]]:
    loaded: object = json.loads(QUERIES_FILE.read_text(encoding="utf-8"))
    assert isinstance(loaded, list)
    return [item for item in loaded if isinstance(item, dict)]


def test_there_are_exactly_twenty_queries_with_unique_ids_and_texts() -> None:
    queries = load_queries()
    assert len(queries) == 20
    assert len({q["id"] for q in queries}) == 20
    assert len({str(q["query"]).lower() for q in queries}) == 20
    assert all(set(q) == {"id", "query", "expected_uris"} for q in queries)


def test_every_expected_document_is_a_built_in_playbook() -> None:
    known = {f"rea://prompts/{playbook.name}" for playbook in PLAYBOOKS}
    for q in load_queries():
        expected = q["expected_uris"]
        assert isinstance(expected, list) and 1 <= len(expected) <= 2
        assert set(map(str, expected)) <= known, q["id"]


def test_every_playbook_is_asked_about_at_least_three_times() -> None:
    counts = {f"rea://prompts/{playbook.name}": 0 for playbook in PLAYBOOKS}
    for q in load_queries():
        for uri in map(str, q["expected_uris"] if isinstance(q["expected_uris"], list) else []):
            counts[uri] += 1
    assert min(counts.values()) >= 3, counts


def test_no_query_is_a_playbook_title_or_description_and_none_uses_search_operators() -> None:
    phrases = {playbook.title.lower() for playbook in PLAYBOOKS} | {playbook.description.lower() for playbook in PLAYBOOKS}
    for q in load_queries():
        text = str(q["query"])
        assert text.lower() not in phrases, q["id"]
        assert 20 <= len(text) <= 200, q["id"]
        assert not any(mark in text for mark in ('"', "'", "*", "(", ")", ":", "^")), q["id"]
