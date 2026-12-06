"""The PE and strings readers report facts about a binary and never raise on junk."""

from __future__ import annotations

import struct

import pytest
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


def test_wide_run_after_ascii_terminator_still_yields_the_word() -> None:
    data = b"abc\x00" + "hello".encode("utf-16-le") + b"\x01"
    assert "hello" in strings(data)


def test_wide_run_after_ascii_string_offers_clipped_variant() -> None:
    found = strings(b"ab" + b"c\x00" + "Word".encode("utf-16-le"))
    assert "cWord" in found
    assert "Word" in found


def test_wide_run_after_nul_is_not_clipped() -> None:
    found = strings(b"\x00\x00" + "Xyz-Abc".encode("utf-16-le"))
    assert "Xyz-Abc" in found
    assert "yz-Abc" not in found


def test_wide_run_at_start_is_not_clipped() -> None:
    found = strings("Xyz-Abc".encode("utf-16-le"))
    assert "Xyz-Abc" in found
    assert "yz-Abc" not in found


def test_wide_run_after_a_non_printable_non_nul_byte_is_not_clipped() -> None:
    found = strings(b"\x01" + "Xyz-Abc".encode("utf-16-le"))
    assert "Xyz-Abc" in found
    assert "yz-Abc" not in found


def test_clipped_variant_below_min_len_is_not_offered() -> None:
    data = b"x" + "Abcd".encode("utf-16-le")
    assert strings(data, min_len=4) == {"Abcd"}
    assert "bcd" in strings(data, min_len=3)


def test_pe32_stripped_image() -> None:
    facts = pe_facts(make_pe(debug_pdb=None, sections=[".text"], payload=b"abc", pe32=True))
    assert facts.is_pe
    assert not facts.has_debug_directory
    assert facts.section_names == (".text",)


def test_pe32_pdb_path_is_read_from_rsds() -> None:
    image = make_pe(debug_pdb="C:\\x\\demo.pdb", sections=[".text"], payload=b"abc", pe32=True)
    facts = pe_facts(image)
    assert facts.has_debug_directory
    assert facts.pdb_path == "C:\\x\\demo.pdb"


def _good() -> bytearray:
    return bytearray(make_pe(debug_pdb="a.pdb", sections=[".text"], payload=b"abc"))


def test_sanity_of_patch_offsets() -> None:
    assert pe_facts(bytes(_good())).pdb_path == "a.pdb"


def test_unmapped_debug_rva_is_not_pe() -> None:
    image = _good()
    struct.pack_into("<I", image, 0x138, 0x90000)
    assert not pe_facts(bytes(image)).is_pe


def test_out_of_range_codeview_pointer_is_not_pe() -> None:
    image = _good()
    struct.pack_into("<I", image, 0x600 + 24, 0xFFFFFF)
    assert not pe_facts(bytes(image)).is_pe


def test_non_rsds_codeview_record_has_no_pdb_path() -> None:
    image = _good()
    image[0x600 + 28 : 0x600 + 32] = b"NB10"
    facts = pe_facts(bytes(image))
    assert facts.is_pe
    assert facts.has_debug_directory
    assert facts.pdb_path is None


def test_unknown_optional_header_magic_is_not_pe() -> None:
    image = _good()
    struct.pack_into("<H", image, 0x98, 0x1234)
    assert not pe_facts(bytes(image)).is_pe


def test_e_lfanew_past_the_end_is_not_pe() -> None:
    image = _good()
    struct.pack_into("<I", image, 0x3C, 0xFFFFFF)
    assert not pe_facts(bytes(image)).is_pe


def test_optional_header_too_small_for_directories_is_not_pe() -> None:
    image = _good()
    struct.pack_into("<H", image, 0x84 + 16, 112 + 8 * 3)
    assert not pe_facts(bytes(image)).is_pe


def test_empty_rsds_path_gives_no_pdb_path() -> None:
    facts = pe_facts(make_pe(debug_pdb="", sections=[".text"], payload=b"abc"))
    assert facts.has_debug_directory
    assert facts.pdb_path is None


def test_section_span_uses_the_larger_of_virtual_and_raw_size() -> None:
    image = _good()
    # debug directory RVA lies past the section's virtual size but inside its raw size
    struct.pack_into("<I", image, 0x188 + 40 + 8, 4)
    struct.pack_into("<I", image, 0x138, 0x2000 + 0x100)
    assert pe_facts(bytes(image)).is_pe


def test_truncation_at_every_offset_never_raises() -> None:
    image = bytes(_good())
    for cut in range(len(image)):
        pe_facts(image[:cut])


def test_make_pe_needs_a_section() -> None:
    with pytest.raises(ValueError):
        make_pe(debug_pdb=None, sections=[], payload=b"")


def _with_types(types: list[int]) -> bytes:
    return make_pe(debug_pdb=None, sections=[".text"], payload=b"abc", debug_types=types)


def test_debug_types_are_listed() -> None:
    facts = pe_facts(_with_types([16, 13, 2]))
    assert facts.debug_types == (16, 13, 2)
    assert pe_facts(make_pe(debug_pdb=None, sections=[".text"], payload=b"abc")).debug_types == ()


def test_all_zero_entry_is_marked_blank() -> None:
    facts = pe_facts(_with_types([0, 16]))
    assert facts.debug_types == (0, 16)
    assert facts.debug_blank == (True, False)


def test_nonzero_type_zero_entry_is_not_blank() -> None:
    image = bytearray(_with_types([0]))
    image[0x600 + 4 : 0x600 + 8] = b"\x01\x00\x00\x00"
    facts = pe_facts(bytes(image))
    assert facts.debug_types == (0,)
    assert facts.debug_blank == (False,)


def test_unreadable_debug_directory_is_flagged() -> None:
    image = _good()
    struct.pack_into("<I", image, 0x138, 0x90000)
    assert pe_facts(bytes(image)).debug_unreadable
    assert not pe_facts(bytes(_good())).debug_unreadable
