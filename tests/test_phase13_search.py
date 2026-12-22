"""Phase 13.3: search on SQLite FTS5 with BM25, and the 20 queries committed in 13.2."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from pathlib import Path
from urllib.parse import quote

import pytest

from rea_mcp.registry.catalog import Catalog, RegistryError
from rea_mcp.registry.search_index import SearchIndex, SearchUnavailable, fts5_available

QUERIES_FILE = Path(__file__).parent / "data" / "search_queries.json"
LOCK_FILE = Path(__file__).parent.parent / "requirements-dev.lock"
HIT_LINE = re.compile(r"^\d+\. .* \[(?:prompt|builtin|corpus)\] — (rea://\S+) \(blake3 ", re.MULTILINE)

DOCUMENTS = {
    "malware/upx-unpacking": "# Unpacking UPX by hand\n\nA UPX packed binary has few imports and a tiny code section. Run it in a debugger, break at the original entry point and dump the unpacked image. Check the entropy of each section first.\n",
    "malware/ransomware-notes": "# Notes on a ransomware sample\n\nThe sample encrypts files with AES in CBC mode and wraps the key with RSA. The key is generated at run time, so there is no hard-coded key to find. Look at how the random numbers are produced.\n",
    "malware/c2-beacon": "# Command and control beacon\n\nThe beacon sends a network message every sixty seconds. The message format has a magic value, a length and a type field. The server replies with a task id.\n",
    "malware/string-obfuscation": "# String obfuscation\n\nStrings are built on the stack one byte at a time and decoded with an xor loop. A plain strings listing finds nothing. Emulate the decoder to recover the text.\n",
    "protocols/tls-handshake": "# Watching a TLS handshake\n\nCapture the traffic in Wireshark and read the client hello. The cipher suites and extensions tell you which library the client uses. Certificates are exchanged in clear text in older versions.\n",
    "protocols/game-network-format": "# A game's network packets\n\nEach packet starts with a two byte length and a one byte opcode. The opcode selects a handler. Strings are length prefixed and little endian integers are used for ids.\n",
    "protocols/modbus-notes": "# Modbus frames\n\nA Modbus request has a function code and a data block. The device answers with the same function code or an exception. There is no authentication in the protocol.\n",
    "formats/png-chunks": "# PNG chunk layout\n\nA PNG file is a signature followed by chunks. Each chunk has a length, a type, data and a checksum. Parsers that trust the length can read past the end of the buffer.\n",
    "formats/save-file-format": "# Reversing a save file\n\nThe save file has a header with a version number and a table of offsets. Fields are little endian. The checksum at the end covers everything before it.\n",
    "formats/elf-sections": "# ELF sections and segments\n\nSections are for the linker and segments are for the loader. A stripped binary keeps its segments but loses symbol names. Read the program headers to see what is writable and executable.\n",
    "tools/ghidra-scripting": "# Scripting Ghidra\n\nUse a script to rename functions in bulk, list all imports and export the decompiler output. Scripts run inside the analysis session and can read the program listing.\n",
    "tools/frida-hooks": "# Hooking with Frida\n\nFrida injects a script into a running process. Hook a function by address, log its arguments and return values. This is dynamic analysis and needs the program to run.\n",
    "tools/ida-tips": "# Disassembler tips\n\nLabel strings first, then follow the cross references to the functions that use them. Rename as you go and keep a list of open questions. Use the graph view for long functions.\n",
    "tools/binwalk-firmware": "# Extracting firmware\n\nbinwalk finds embedded file systems in a firmware image. Extract the squashfs, then look at the web server binary and the init scripts for hard-coded credentials.\n",
    "vulns/stack-overflow": "# A classic stack overflow\n\nThe function copies user input into a fixed buffer with strcpy and never checks the length. The saved return address is overwritten. Mitigations such as canaries and ASLR change what an attacker can do.\n",
    "vulns/format-string": "# Format string bugs\n\nPassing user input as the format argument of printf lets an attacker read and write memory. Search the binary for calls to printf family functions with a non-constant first argument.\n",
    "vulns/command-injection": "# Command injection\n\nA web handler builds a shell command from a request parameter and calls system. Trace the parameter back from the call to the place the request is parsed.\n",
    "vulns/integer-overflow": "# Integer overflow in allocation sizes\n\nA count multiplied by an element size wraps around, a small buffer is allocated, and the copy loop writes past its end. Review every allocation whose size comes from input.\n",
    "crypto/aes-constants": "# Recognising AES\n\nThe AES S-box begins with 63 7c 77 7b. Search the binary for that byte sequence. Key schedule code uses the round constants 01 02 04 08.\n",
    "crypto/hard-coded-keys": "# Hard-coded keys\n\nA 16 byte constant passed to the key setup function is a hard-coded key. Anyone with the binary can decrypt the data. Rotate keys and never ship them in the program.\n",
    "crypto/custom-cipher": "# Home-made ciphers\n\nA loop of xor, rotate and add on every byte is not a real cipher. It can be broken by known plaintext. Write the loop in Python and invert it.\n",
    "android/apk-decompile": "# Decompiling an APK\n\nUnzip the APK, convert the dex files to jar and open them in a decompiler. The manifest lists the activities and permissions. Look for native libraries in the lib folder.\n",
    "windows/anti-debug": "# Anti-debugging checks\n\nThe program calls IsDebuggerPresent and reads the PEB flag. It also measures the time between two instructions. Patch the checks or hide the debugger.\n",
    "windows/pe-imports": "# Reading the import table\n\nThe imports show which operating system functions the program uses. A tiny import table with LoadLibrary and GetProcAddress means the real imports are resolved at run time.\n",
    "notes/reporting": "# Writing up findings\n\nSeparate what you saw from what you guessed. List the evidence for each claim and the parts you did not examine. A short report that a reader can check is better than a long one.\n",
}

TRICKY_QUERIES = [
    'AES AND OR NOT NEAR', '"unbalanced', "it's", "*", "a*", "(", ")", "()", "^key", "title:aes", "aes -rsa", "aes + rsa",
    "NEAR(aes rsa, 5)", "- - -", "\\", "a" * 150, "ünïcödé wörds", "aes\nrsa", "OR", "NOT", "'; DROP TABLE x; --", "{}[]", "rea://search/x",
]


def fixture_corpus(tmp_path: Path) -> Path:
    root = tmp_path / "knowledge"
    for name, text in DOCUMENTS.items():
        target = root / f"{name}.md"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return root


def ranked(catalog: Catalog, query: str) -> list[str]:
    return HIT_LINE.findall(catalog.read(f"rea://search/{quote(query, safe='')}").text)


def load_queries() -> list[dict[str, object]]:
    loaded: object = json.loads(QUERIES_FILE.read_text(encoding="utf-8"))
    assert isinstance(loaded, list)
    return [item for item in loaded if isinstance(item, dict)]


def misses(catalog: Catalog) -> list[str]:
    bad: list[str] = []
    for item in load_queries():
        expected = {str(uri) for uri in (item["expected_uris"] if isinstance(item["expected_uris"], list) else [])}
        if not expected & set(ranked(catalog, str(item["query"]))[:3]):
            bad.append(f"{item['id']}: {item['query']!r} -> {ranked(catalog, str(item['query']))[:3]}")
    return bad


# ---- FTS5 and BM25 ----------------------------------------------------------------------------------------------------


def test_fts5_is_present_in_this_pythons_sqlite() -> None:
    """Runs on every CI job: if one lacks FTS5 the plan stops and asks (no search library may be added)."""
    assert fts5_available(), f"SQLite {sqlite3.sqlite_version} has no FTS5"
    index = SearchIndex()
    index.add("rea://x/1", "t", "b")
    assert len(index) == 1


def test_a_shorter_document_that_repeats_the_term_ranks_above_a_long_one_that_mentions_it_once() -> None:
    index = SearchIndex()
    index.add("rea://x/long", "Notes", "intro " * 400 + "ciphers appear once here")
    index.add("rea://x/short", "Notes", "ciphers ciphers ciphers explained")
    index.add("rea://x/none", "Notes", "nothing relevant at all")
    found = index.search(["ciphers"], 10)
    assert [hit.uri for hit in found.hits] == ["rea://x/short", "rea://x/long"] and found.total == 2


def test_a_boosted_document_outranks_an_equal_one_and_a_boost_never_adds_a_match() -> None:
    index = SearchIndex()
    index.add("rea://x/plain", "T", "alpha beta gamma")
    index.add("rea://x/boosted", "T", "alpha beta gamma", boost=1.5)
    index.add("rea://x/other", "T", "delta", boost=3.0)
    found = index.search(["alpha"], 10)
    assert [h.uri for h in found.hits] == ["rea://x/boosted", "rea://x/plain"] and found.total == 2


def test_a_title_match_counts_for_more_than_a_body_match() -> None:
    index = SearchIndex()
    index.add("rea://x/body", "Something else", "protocol " + "filler " * 20)
    index.add("rea://x/title", "Protocol", "filler " * 20)
    assert [h.uri for h in index.search(["protocol"], 10).hits][0] == "rea://x/title"


def test_more_matching_words_beat_fewer_and_ties_break_by_uri() -> None:
    index = SearchIndex()
    index.add("rea://x/b", "T", "alpha beta")
    index.add("rea://x/a", "T", "alpha beta")
    index.add("rea://x/c", "T", "alpha only")
    assert [h.uri for h in index.search(["alpha", "beta"], 10).hits] == ["rea://x/a", "rea://x/b", "rea://x/c"]


@pytest.mark.parametrize("query", TRICKY_QUERIES)
def test_queries_with_operators_quotes_and_punctuation_never_error(tmp_path: Path, query: str) -> None:
    catalog = Catalog.build(fixture_corpus(tmp_path), [tmp_path.resolve()], lambda s: s)
    try:
        text = catalog.read(f"rea://search/{quote(query, safe='')}").text
    except RegistryError as exc:
        assert exc.kind == "invalid", "only 'no searchable words' or 'too long' may be refused"
    else:
        assert text.startswith("rea-resource: rea://search/")


def test_operator_words_are_searched_as_words_not_as_operators() -> None:
    index = SearchIndex()
    index.add("rea://x/1", "T", "this and that")
    index.add("rea://x/2", "T", "only this")
    assert {h.uri for h in index.search(["this", "and", "or", "not"], 10).hits} == {"rea://x/1", "rea://x/2"}


def test_a_search_index_without_fts5_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("rea_mcp.registry.search_index.fts5_available", lambda: False)
    with pytest.raises(SearchUnavailable):
        SearchIndex()


# ---- the 20 queries -----------------------------------------------------------------------------------------------------


def test_all_twenty_queries_find_a_relevant_playbook_in_the_top_three_on_the_fixture_corpus(tmp_path: Path) -> None:
    catalog = Catalog.build(fixture_corpus(tmp_path), [tmp_path.resolve()], lambda s: s)
    assert catalog.document_count() == len(DOCUMENTS)
    assert misses(catalog) == []


def test_all_twenty_queries_also_pass_with_no_corpus_mounted() -> None:
    assert misses(Catalog.build(None, [], lambda s: s)) == []


@pytest.mark.skipif(os.environ.get("REA_CORPUS_CONTRACT") != "1", reason="real-corpus search test runs on ym-dell with REA_CORPUS_CONTRACT=1 and REA_KNOWLEDGE_DIR set")
def test_all_twenty_queries_pass_on_the_real_pinned_corpus() -> None:
    folder = Path(os.environ["REA_KNOWLEDGE_DIR"])
    catalog = Catalog.build(folder, [folder.resolve()], lambda s: s)
    assert catalog.document_count() == 4058
    assert misses(catalog) == []


# ---- no new libraries -----------------------------------------------------------------------------------------------------


def test_the_lock_file_gained_no_search_or_embedding_library() -> None:
    text = LOCK_FILE.read_text(encoding="utf-8").lower()
    for name in ("whoosh", "tantivy", "rank-bm25", "rank_bm25", "bm25", "sentence-transformers", "faiss", "chromadb", "numpy", "scikit", "torch", "lucene", "elasticsearch", "meilisearch", "xapian"):
        assert name not in text, name
