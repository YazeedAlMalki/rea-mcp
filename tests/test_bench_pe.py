"""The PE and strings readers report facts about a binary and never raise on junk."""

from __future__ import annotations

from bench_fakes import make_pe
from rea_bench.pe import pe_facts
from rea_bench.strings_scan import strings


def test_stripped_pe_has_no_debug_directory() -> None:
    facts = pe_facts(make_pe(debug_pdb=None, sections=[".text"], payload=b"abc"))
    assert facts.is_pe
    assert not facts.has_debug_directory
    assert facts.pdb_path is None
    assert facts.section_names == (".text",)


def test_pdb_path_is_read_from_rsds() -> None:
    facts = pe_facts(make_pe(debug_pdb="C:\\x\\demo.pdb", sections=[".text"], payload=b"abc"))
    assert facts.has_debug_directory
    assert facts.pdb_path == "C:\\x\\demo.pdb"


def test_upx_sections_are_listed() -> None:
    facts = pe_facts(make_pe(debug_pdb=None, sections=["UPX0", "UPX1"], payload=b"abc"))
    assert facts.section_names == ("UPX0", "UPX1")


def test_junk_bytes_are_not_pe() -> None:
    facts = pe_facts(b"hello this is not a PE file at all" * 10)
    assert not facts.is_pe
    assert facts.section_names == ()
    assert not pe_facts(b"").is_pe


def test_truncated_header_is_not_pe() -> None:
    image = make_pe(debug_pdb="a.pdb", sections=[".text"], payload=b"abc")
    for cut in (2, 0x40, 0x84, 0x100, 0x200):
        facts = pe_facts(image[:cut])
        assert not facts.is_pe
        assert facts.pdb_path is None


def test_utf16_strings_are_found() -> None:
    found = strings(b"\x00\x00" + "hello".encode("utf-16-le") + b"\xff\xff" + b"plain!" + b"\x01")
    assert "hello" in found
    assert "plain!" in found


def test_strings_respect_min_len() -> None:
    data = b"ab\x00abcd\x01" + "xy".encode("utf-16-le") + b"\x00"
    assert strings(data, min_len=4) == {"abcd"}
    assert {"ab", "abcd", "xy"} <= strings(data, min_len=2)
