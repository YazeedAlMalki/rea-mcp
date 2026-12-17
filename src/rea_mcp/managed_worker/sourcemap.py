"""Recover the original sources a JavaScript source map carries (``sourcesContent``), as plain text, safely.

A source map is JSON from the target. Its source names are untrusted paths: every one is cleaned and then checked
with ``names.check_relative``; a name that fails is reported and skipped, never written.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final

from .names import UnsafePathError, check_relative

MAX_SOURCES: Final = 50_000
_WEBPACK: Final = re.compile(r"^webpack://[^/]*/(.*)$", re.DOTALL)
_SCHEME: Final = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
# The suffixes ``source_read`` opens (``evidence.leantoken_index.READABLE_SUFFIXES``; a test keeps the two equal). The
# worker image does not carry the evidence engine, so the list is repeated here.
READABLE_SUFFIXES: Final = frozenset({
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".cs", ".java", ".js", ".mjs", ".cjs",
    ".ts", ".tsx", ".go", ".rs", ".m", ".mm", ".kt", ".swift", ".php", ".py",
    ".xml", ".smali", ".wat", ".json", ".html", ".yml", ".csproj", ".htm", ".css", ".map", ".txt", ".md",
})


@dataclass(frozen=True, slots=True)
class Recovered:
    path: str  # under ``sourcemaps/<map>/``
    data: bytes


@dataclass(frozen=True, slots=True)
class SourceRefused:
    path: str
    why: str


def clean_source_name(source: str) -> str:
    """``webpack:///./src/a.js?x`` becomes ``src/a.js``; anything with another scheme, a drive or a ``..`` raises."""
    name = source.split("?", 1)[0]
    match = _WEBPACK.match(name)
    if match is not None:
        name = match.group(1)
    elif _SCHEME.match(name):
        raise UnsafePathError(f"unsafe source name {source[:80]!r}: it names a scheme or a drive")
    while name.startswith("./"):
        name = name[2:]
    check_relative(name)
    return name


def readable_name(name: str) -> str:
    """``src/App.vue`` becomes ``src/App.vue.txt``: a source whose suffix ``source_read`` does not open stays readable."""
    leaf = name.rsplit("/", 1)[-1]
    dot = leaf.rfind(".")
    if (leaf[dot:].lower() if dot > 0 else "") in READABLE_SUFFIXES:
        return name
    renamed = f"{name}.txt"
    check_relative(renamed)  # the suffix can push a long name over the limit
    return renamed


def recover(map_name: str, raw: bytes) -> Iterator[Recovered | SourceRefused]:
    """The sources of one map (``map_name`` is its safe path in the app). A map that is not usable is one refusal."""
    try:
        parsed: object = json.loads(raw)
    except (ValueError, RecursionError):
        yield SourceRefused(map_name, "not valid JSON; no sources were recovered")
        return
    if not isinstance(parsed, dict):
        yield SourceRefused(map_name, "not a source map; no sources were recovered")
        return
    sources, contents = parsed.get("sources"), parsed.get("sourcesContent")
    if not isinstance(sources, list) or not isinstance(contents, list):
        return  # a map with no embedded sources has nothing to recover
    for source, content in list(zip(sources, contents, strict=False))[:MAX_SOURCES]:
        if not isinstance(source, str) or not isinstance(content, str):
            continue
        try:
            name = readable_name(clean_source_name(source))
        except UnsafePathError as exc:
            yield SourceRefused(source[:200], str(exc))
            continue
        yield Recovered(f"sourcemaps/{map_name}/{name}", content.encode("utf-8", "replace"))
