"""Leak scans: look for private values in the public repo, its git history and the task binaries.

Reports name where a value was found and its index in the list that was searched, never the value.
"""

from __future__ import annotations

import os
import re
import string
import subprocess
from pathlib import Path

from rea_bench.strings_scan import strings
from rea_bench.tasks import CardError, load_cards

_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def _fold(text: str) -> str:
    """Lower-case ASCII letters only, the same way bytes.lower() does."""
    return text.translate(_ASCII_LOWER)


def _needles(secrets: list[str]) -> list[tuple[bytes, bytes]]:
    """Each secret, ASCII-lower-cased, as UTF-8 and as UTF-16LE bytes."""
    return [(secret.encode("utf-8").lower(), secret.encode("utf-16-le").lower()) for secret in secrets]


def _hits(data: bytes, needles: list[tuple[bytes, bytes]]) -> list[int]:
    lowered = data.lower()
    return [index for index, (utf8, wide) in enumerate(needles) if utf8 in lowered or wide in lowered]


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=False)


def scan_public_tree(repo: Path, secrets: list[str]) -> list[str]:
    """Search every file git tracks in repo, text or binary, case-insensitively."""
    listed = _git(repo, "ls-files", "-z")
    if listed.returncode != 0:
        return [f"public tree: git ls-files failed (exit {listed.returncode})"]
    needles = _needles(secrets)
    reports: list[str] = []
    for raw in sorted(name for name in listed.stdout.split(b"\x00") if name):
        name = os.fsdecode(raw)
        try:
            data = (repo / name).read_bytes()
        except OSError:
            continue
        reports.extend(f"{name}: secret #{index}" for index in _hits(data, needles))
    return reports


def scan_git_history(repo: Path, secrets: list[str]) -> list[str]:
    """Search every change on every ref in repo's history, case-insensitively."""
    log = _git(repo, "log", "-p", "--all", "--text", "--no-color", "--no-ext-diff", "--no-textconv")
    if log.returncode != 0:
        return [f"git history: git log failed (exit {log.returncode})"]
    return [f"git history: secret #{index}" for index in _hits(log.stdout, _needles(secrets))]


def _word_pattern(word: str) -> re.Pattern[str]:
    return re.compile(r"(?<![0-9a-z])" + re.escape(_fold(word)) + r"(?![0-9a-z])")


def scan_binaries(bench_root: Path, secrets: list[str], vocabulary: list[str]) -> list[str]:
    """Search the printable strings of every task file: secrets anywhere, vocabulary as whole words."""
    try:
        cards = load_cards(bench_root)
    except CardError as error:
        return [f"binaries: {error}"]
    folded = [_fold(secret) for secret in secrets]
    words = [_word_pattern(word) for word in vocabulary]
    reports: list[str] = []
    for card in cards:
        for name in card.files:
            try:
                data = (bench_root / "tasks" / card.id / name).read_bytes()
            except OSError:
                continue
            texts = [_fold(text) for text in strings(data)]
            where = f"tasks/{card.id}/{name}"
            reports.extend(
                f"{where}: secret #{index}" for index, secret in enumerate(folded) if any(secret in t for t in texts)
            )
            reports.extend(
                f"{where}: word #{index}" for index, word in enumerate(words) if any(word.search(t) for t in texts)
            )
    return reports
