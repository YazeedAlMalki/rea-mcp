"""Full-text search for the ``rea://search/`` resource: an in-memory SQLite FTS5 table ranked by BM25 (Phase 13).

Nothing here is a new dependency: ``sqlite3`` ships with Python. The index lives only in memory and is rebuilt from
the Markdown on every start, so it can never be stale and nothing is written to disk.

Queries are built by this module, never by the caller: each word is wrapped in double quotes and the words are joined
with ``OR``, so FTS5 operators, ``NEAR``, column filters, ``*`` and stray quotes in what a person typed are searched as
plain words (or dropped) and cannot change what the query means. BM25 ranks documents that match more of the words,
and match them more often in a shorter text, higher; a title match counts for more than a body match.
"""

from __future__ import annotations

import re
import sqlite3
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

__all__ = ["BODY_WEIGHT", "Found", "Hit", "SearchIndex", "SearchUnavailable", "TITLE_WEIGHT", "fts5_available"]

TITLE_WEIGHT: Final = 5.0
BODY_WEIGHT: Final = 1.0
_TOKEN: Final = re.compile(r"[a-z0-9_]+")


class SearchUnavailable(Exception):
    """This Python's SQLite was built without FTS5."""


def fts5_available() -> bool:
    try:
        probe = sqlite3.connect(":memory:")
    except sqlite3.Error:
        return False
    try:
        probe.execute("CREATE VIRTUAL TABLE probe USING fts5(x)")
    except sqlite3.Error:
        return False
    finally:
        probe.close()
    return True


@dataclass(frozen=True, slots=True)
class Hit:
    uri: str
    score: float  # BM25 as FTS5 reports it: lower (more negative) is a better match


@dataclass(frozen=True, slots=True)
class Found:
    hits: tuple[Hit, ...]
    total: int


class SearchIndex:
    def __init__(self) -> None:
        if not fts5_available():
            raise SearchUnavailable(
                f"this Python's SQLite ({sqlite3.sqlite_version}) was built without FTS5, which search needs; "
                "use a Python from python.org or a distribution build that includes it"
            )
        self._db = sqlite3.connect(":memory:", check_same_thread=False)
        self._db.execute(
            "CREATE VIRTUAL TABLE docs USING fts5(uri UNINDEXED, boost UNINDEXED, title, body, tokenize = 'unicode61 remove_diacritics 2')"
        )
        self._lock = threading.Lock()
        self._count = 0

    def __len__(self) -> int:
        return self._count

    def add(self, uri: str, title: str, body: str, *, boost: float = 1.0) -> None:
        with self._lock:
            self._db.execute("INSERT INTO docs(uri, boost, title, body) VALUES (?, ?, ?, ?)", (uri, boost, title, body))
            self._count += 1

    def search(self, words: Sequence[str], limit: int) -> Found:
        clean = [word for word in dict.fromkeys(w.lower() for w in words) if _TOKEN.fullmatch(word)]
        if not clean or limit < 1:
            return Found((), 0)
        expression = " OR ".join(f'"{word}"' for word in clean)
        with self._lock:
            rows = self._db.execute(
                "SELECT uri, bm25(docs, 0.0, 0.0, ?, ?) * CAST(boost AS REAL) AS score FROM docs WHERE docs MATCH ? ORDER BY score, uri LIMIT ?",
                (TITLE_WEIGHT, BODY_WEIGHT, expression, limit),
            ).fetchall()
            total = self._db.execute("SELECT count(*) FROM docs WHERE docs MATCH ?", (expression,)).fetchone()
        return Found(tuple(Hit(str(uri), float(score)) for uri, score in rows), int(total[0]))
