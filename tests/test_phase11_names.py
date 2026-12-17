"""Phase 11, task 2: the one function that decides whether an archive entry name is safe to write."""

from __future__ import annotations

import pytest

from rea_mcp.managed_worker.names import UnsafePathError, check_relative

HOSTILE = [
    "..\\x", "../x", "a/../../b", "a/..", "/abs", "\\abs", "C:\\x", "C:x", "\\\\srv\\share\\x", "a:stream", "a/b:c",
    "CON", "con.txt", "NUL", "nul.tar.gz", "com1", "COM9.x", "LPT9.log", "lpt1", "PRN", "aux.js", "dir/CON/x",
    "x.", "x ", "dir./x", "dir /x", "a//b", "a/./b", ".", "", "a\x00b", "a\x1fb", "a\x7fb", "a\nb", "a" * 256,
    "CONIN$", "conout$.txt", "COM\u00b9", "lpt\u00b2.x", "CON .txt", "nul  .js", "a\udc80b", "dir/\udcff.js",
    "/".join(["a"] * 600), "a<b", "a>b", "a|b", "a?b", "a*b", 'a"b', "a\\b",
]


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_names_are_refused(name: str) -> None:
    with pytest.raises(UnsafePathError):
        check_relative(name)


def test_a_path_one_character_over_the_cap_is_refused_and_at_the_cap_passes() -> None:
    at_cap = "/".join(["a" * 100] * 11)[:1024]
    assert len(at_cap) == 1024 and check_relative(at_cap)
    with pytest.raises(UnsafePathError):
        check_relative(at_cap + "b")


def test_ordinary_names_pass() -> None:
    assert check_relative("src/app/main.js") == ("src", "app", "main.js")
    assert check_relative("a b/c-d_e.min.js") == ("a b", "c-d_e.min.js")
    assert check_relative("src/日本語/файл.txt") == ("src", "日本語", "файл.txt")
    assert check_relative("node_modules/.bin/x") == ("node_modules", ".bin", "x")
    assert check_relative("console.log.txt")  # only the first dotted part of a device name matters, and "console" is not one
    assert check_relative("a" * 255) == ("a" * 255,)


def test_the_error_names_the_reason_without_echoing_a_huge_name() -> None:
    with pytest.raises(UnsafePathError) as caught:
        check_relative("a" * 5000)
    assert len(str(caught.value)) < 300
