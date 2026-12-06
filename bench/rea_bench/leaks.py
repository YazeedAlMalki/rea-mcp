"""Leak scans: look for private values in the public repo, its git history and the task binaries.

Reports name where a value was found and its index in the list that was searched, never the value.
"""

from __future__ import annotations

import os
import re
import string
import subprocess
from pathlib import Path

from rea_bench.checker import normalise_token
from rea_bench.strings_scan import strings
from rea_bench.tasks import CardError, load_cards

_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_SUBMODULE_MODE = b"160000"


def _fold(text: str) -> str:
    """Lower-case ASCII letters only, the same way bytes.lower() does."""
    return text.translate(_ASCII_LOWER)


def _needles(secrets: list[str]) -> list[tuple[bytes, bytes]]:
    """Each secret, ASCII-lower-cased, as UTF-8 and as UTF-16LE bytes."""
    return [(secret.encode("utf-8").lower(), secret.encode("utf-16-le").lower()) for secret in secrets]


def _hits(data: bytes, needles: list[tuple[bytes, bytes]]) -> list[int]:
    lowered = data.lower()
    return [index for index, (utf8, wide) in enumerate(needles) if utf8 in lowered or wide in lowered]


def _git(repo: Path, *args: str, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", "-C", str(repo), *args], input=stdin, capture_output=True, check=False)


def _index_entries(listing: bytes) -> list[tuple[str, str]]:
    """(path, object id) for each file in `git ls-files -s -z` output, submodules left out."""
    entries: list[tuple[str, str]] = []
    for record in listing.split(b"\x00"):
        if not record:
            continue
        info, _, raw_path = record.partition(b"\t")
        mode, oid, _stage = info.split(b" ")
        if mode != _SUBMODULE_MODE:
            entries.append((os.fsdecode(raw_path), oid.decode("ascii")))
    return entries


def _read_objects(repo: Path, oids: list[str]) -> list[bytes | None] | None:
    """The contents of each object, in order (None for one git cannot find); None if git fails."""
    batch = _git(repo, "cat-file", "--batch", stdin="".join(f"{oid}\n" for oid in oids).encode("ascii"))
    if batch.returncode != 0:
        return None
    out = batch.stdout
    contents: list[bytes | None] = []
    pos = 0
    for _ in oids:
        end = out.index(b"\n", pos)
        header = out[pos:end].split(b" ")
        if len(header) != 3:
            contents.append(None)
            pos = end + 1
            continue
        size = int(header[2])
        contents.append(out[end + 1 : end + 1 + size])
        pos = end + 1 + size + 1
    return contents


def _working_copy(repo: Path, name: str) -> bytes | None:
    """A file's bytes in the working tree, or None when it is absent, a link or unreadable."""
    path = repo / name
    if path.is_symlink():
        return None
    try:
        return path.read_bytes()
    except OSError:
        return None


def scan_public_tree(repo: Path, secrets: list[str]) -> list[str]:
    """Search what is, or could next be, committed in repo, text or binary, case-insensitively.

    That is the staged content of every tracked file, its working-tree content when that is
    readable and differs, and every untracked file that is not ignored.
    """
    listed = _git(repo, "ls-files", "-s", "-z")
    if listed.returncode != 0:
        return [f"public tree: git ls-files failed (exit {listed.returncode})"]
    others = _git(repo, "ls-files", "--others", "--exclude-standard", "-z")
    if others.returncode != 0:
        return [f"public tree: git ls-files --others failed (exit {others.returncode})"]
    entries = _index_entries(listed.stdout)
    contents = _read_objects(repo, [oid for _, oid in entries])
    if contents is None:
        return ["public tree: git cat-file failed"]
    needles = _needles(secrets)
    hits: dict[str, set[int]] = {}
    unreadable: set[str] = set()
    for (name, _), staged in zip(entries, contents, strict=True):
        if staged is None:
            unreadable.add(name)
        else:
            hits.setdefault(name, set()).update(_hits(staged, needles))
        working = _working_copy(repo, name)
        if working is not None and working != staged:
            hits.setdefault(name, set()).update(_hits(working, needles))
    for raw in others.stdout.split(b"\x00"):
        if not raw:
            continue
        name = os.fsdecode(raw)
        data = _working_copy(repo, name)
        if data is None:
            unreadable.add(name)
        else:
            hits.setdefault(name, set()).update(_hits(data, needles))
    reports: list[str] = []
    for name in sorted(hits.keys() | unreadable):
        if name in unreadable:
            reports.append(f"{name}: cannot be read")
        reports.extend(f"{name}: secret #{index}" for index in sorted(hits.get(name, set())))
    return reports


def scan_git_history(repo: Path, secrets: list[str]) -> list[str]:
    """Search every change on every ref (merges included) and every tag message, case-insensitively."""
    needles = _needles(secrets)
    log = _git(repo, "log", "-p", "--cc", "--all", "--text", "--no-color", "--no-ext-diff", "--no-textconv")
    if log.returncode != 0:
        return [f"git history: git log failed (exit {log.returncode})"]
    reports = [f"git history: secret #{index}" for index in _hits(log.stdout, needles)]
    tags = _git(repo, "for-each-ref", "refs/tags", "--format=%(contents)")
    if tags.returncode != 0:
        return [*reports, f"git tags: git for-each-ref failed (exit {tags.returncode})"]
    reports.extend(f"git tags: secret #{index}" for index in _hits(tags.stdout, needles))
    return reports


def _word_pattern(word: str) -> re.Pattern[str] | None:
    """A whole-word pattern for every spelling the checker would accept for word, or None if it has none."""
    token = normalise_token(word)
    if not token:
        return None
    body = "[^0-9a-z]*".join(re.escape(ch) for ch in token)
    return re.compile(r"(?<![0-9a-z])" + body + r"(?![0-9a-z])", re.IGNORECASE)


def folded_immediates(data: bytes, secrets: list[str], *, gap: int = 8) -> list[int]:
    """Indexes of secrets that appear split across instruction immediates rather than as one string.

    A compiler can put an 8+ character value into two or more dword moves; each move then leaves only a
    4-character printable run, so the whole value never shows up in one run. Splitting each secret into
    4-byte blocks and allowing up to `gap` arbitrary bytes between blocks (the opcode, modrm and displacement
    bytes of the next move) catches that. The blocks must appear in answer order and untransformed; a value
    that is XORed or reordered at build time needs a disassembly pass, not this scan.
    """
    found: list[int] = []
    for index, secret in enumerate(secrets):
        raw = secret.encode("utf-8")
        if len(raw) < 4:
            continue
        blocks = [raw[start : start + 4] for start in range(0, len(raw), 4)]
        if len(blocks) > 1 and len(blocks[-1]) < 2:
            blocks = blocks[:-2] + [blocks[-2] + blocks[-1]]
        separator = b".{0,%d}" % gap
        pattern = separator.join(re.escape(block) for block in blocks)
        if re.search(pattern, data, re.DOTALL):
            found.append(index)
    return found


def scan_binaries(bench_root: Path, secrets: list[str], vocabulary: list[str]) -> list[str]:
    """Search the printable strings of every task file: secrets anywhere, vocabulary as whole words."""
    try:
        cards = load_cards(bench_root)
    except CardError as error:
        return [f"binaries: {error}"]
    folded = [_fold(secret) for secret in secrets]
    words = [(index, pattern) for index, word in enumerate(vocabulary) if (pattern := _word_pattern(word))]
    reports: list[str] = []
    for card in cards:
        for name in card.files:
            where = f"{card.id}/{name}"
            try:
                data = (bench_root / "tasks" / card.id / name).read_bytes()
            except OSError:
                reports.append(f"{where}: cannot be read")
                continue
            texts = list(strings(data))
            lowered = [_fold(text) for text in texts]
            direct = {index for index, secret in enumerate(folded) if any(secret in t for t in lowered)}
            reports.extend(f"{where}: secret #{index}" for index in sorted(direct))
            reports.extend(
                f"{where}: folded secret #{index}"
                for index in folded_immediates(data, secrets)
                if index not in direct
            )
            reports.extend(
                f"{where}: word #{index}" for index, pattern in words if any(pattern.search(t) for t in texts)
            )
    return reports
