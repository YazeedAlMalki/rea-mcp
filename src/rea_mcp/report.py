"""``rea-mcp-report``: one episode's evidence ledger as Markdown, with the cited slices beside it.

    rea-mcp-report --episode main --out ~/workspace/rea-data/reports/main
        [--session ID] [--host-config ~/workspace/rea-data/mcp.host.json]

It reads the ledger journal (verifying its hash chain, so a tampered journal is refused) and the source files the
proofs point at, and writes ``report.md`` plus ``evidence/<fragment>.md`` files into ``--out``. It is a command, not a
capability: the server gains no new way to write. The folder must not exist or must be empty, and nothing in it is
ever overwritten. Everything is built before the first file is written, so a refusal leaves nothing behind.

What the report can and cannot say about a cited slice: the ledger keeps the file's path below the allowed root and
the BLAKE3 of the whole file as it was read (``SourceLocator``), not the text. So the slice written here is read from
the file as it is now, and the report says whether that file is ``unchanged since recorded`` or ``changed since
recorded``. In the second case the slice is not what was cited and is marked so.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from blake3 import blake3
from pydantic import ValidationError

from rea_mcp import hostconfig
from rea_mcp.core import fsafe
from rea_mcp.core.models import SourceLocator
from rea_mcp.core.security import (
    LEDGER_DIR_ENV,
    RedactionPipeline,
    SecurityDenied,
    SecurityPolicy,
    resolve_under_roots,
)
from rea_mcp.evidence.ledger import (
    EpisodeLedger,
    FactView,
    FragmentProof,
    GapView,
    HypothesisView,
    ImportProof,
    ImportView,
    Journal,
    JournalHeader,
    LedgerRejected,
    Proof,
    RangeLocator,
    ReceiptProof,
)
from rea_mcp.evidence.leantoken_index import (
    MAX_LINE_READ_BYTES,
    SourceSkipped,
    index_source,
    read_capped,
    reader_language,
)

_EPISODE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
_SESSION = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_MD_SPECIAL = re.compile(r"([\\`*\[\]|<>])")

UNCHANGED = "unchanged since recorded"
CHANGED = "changed since recorded"
NOT_FOUND = "source file not found"


class ReportError(Exception):
    """A reason no report was written."""


@dataclass(slots=True)
class Report:
    markdown: str
    evidence: dict[str, str] = field(default_factory=dict)  # file name -> Markdown
    changed: int = 0
    missing: int = 0


def _escape(text: str) -> str:
    """One line of analyst text, safe to put in Markdown: no layout from it, no raw HTML."""
    return _MD_SPECIAL.sub(r"\\\1", " ".join(text.split()))


def _code(text: str) -> str:
    """``text`` as one inline code span that nothing inside it can end (the span uses more backticks than any run inside)."""
    one_line = " ".join(text.split())
    longest = max((len(run) for run in re.findall(r"`+", one_line)), default=0)
    if longest == 0:
        return f"`{one_line}`"
    tick = "`" * (longest + 1)
    return f"{tick} {one_line} {tick}"


def evidence_name(fragment_hash: str, source: SourceLocator) -> str:
    """The file below ``evidence/`` for one cited slice: the same text cited from another place is another file."""
    place = f"{fragment_hash}\n{source.path}\n{source.start_line}\n{source.end_line}"
    return f"{blake3(place.encode()).hexdigest()[:16]}.md"


def _span(first: int, last: int) -> str:
    return f"line {first}" if first == last else f"lines {first}-{last}"


def _fence(text: str) -> str:
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


# --------------------------------------------------------------------------- #
# Reading the cited source file
# --------------------------------------------------------------------------- #


def _candidates(path: str, roots: Sequence[Path]) -> list[Path]:
    """The files ``path`` (below *a* root) can be: one per allowed root where it exists and stays inside that root."""
    parts = PurePosixPath(path).parts
    if not parts or PurePosixPath(path).is_absolute() or ".." in parts or any(":" in part for part in parts):
        return []
    found: list[Path] = []
    for root in roots:
        try:
            found.append(resolve_under_roots(str(root.joinpath(*parts)), (root,)))
        except SecurityDenied:
            continue
    return found


@dataclass(frozen=True, slots=True)
class _Seen:
    status: str
    text: str | None  # the lines as the file has them now
    note: str = ""


def _look(source: SourceLocator, roots: Sequence[Path], redaction: RedactionPipeline) -> _Seen:
    best: _Seen | None = None
    for file in _candidates(source.path, roots):
        try:
            data = read_capped(file, MAX_LINE_READ_BYTES)
        except SourceSkipped as skip:
            best = best or _Seen("source file could not be read", None, skip.detail)
            continue
        status = UNCHANGED if blake3(data).hexdigest() == source.file_hash else CHANGED
        language = reader_language(file.suffix.lower(), len(data))
        if language is None:
            return _Seen(status, None, f"{file.suffix or 'this'} files cannot be shown here")
        try:
            indexed = index_source(source.path, data, language, max_bytes=MAX_LINE_READ_BYTES)
        except SourceSkipped as skip:
            return _Seen(status, None, skip.detail)
        text = indexed.slice_lines(source.start_line, source.end_line)
        note = "" if text or indexed.line_count >= source.start_line else f"the file now has only {indexed.line_count} line(s)"
        seen = _Seen(status, redaction.scrub_artifact(text).text, note)
        if status == UNCHANGED:
            return seen
        best = seen if best is None or best.text is None else best
    return best or _Seen(NOT_FOUND, None)


def _evidence_file(proof: FragmentProof, label: str, source: SourceLocator, seen: _Seen) -> str:
    lines = [
        f"# Cited slice: {_escape(source.path)}, {_span(source.start_line, source.end_line)}",
        "",
        f"- Fragment: `{proof.hash}` ({label})",
        f"- File: {_code(source.path)}",
        f"- File hash when recorded (BLAKE3): `{source.file_hash}`",
        f"- Status: **{seen.status}**",
    ]
    if seen.status == CHANGED:
        lines += ["", "> The file differs from the one that was cited. The lines below are the file as it is now,"
                  " not the text that was cited."]
    if seen.note:
        lines += ["", f"> {_escape(seen.note)}"]
    if seen.text is not None:
        fence = _fence(seen.text)
        lines += ["", f"{fence}text", seen.text, fence]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# The report
# --------------------------------------------------------------------------- #


class _Builder:
    def __init__(self, ledger: EpisodeLedger, session: str, roots: Sequence[Path], redaction: RedactionPipeline) -> None:
        self._ledger = ledger
        self._session = session
        self._roots = roots
        self._redaction = redaction
        self._evidence: dict[str, str] = {}
        self._changed: set[str] = set()
        self._missing: set[str] = set()

    def _text(self, text: str) -> str:
        return _escape(self._redaction.scrub_host_channel(text).text)

    def build(self) -> Report:
        ledger = self._ledger
        s = ledger.summary()
        facts = [e for e in ledger.entries("facts", "any") if isinstance(e, FactView)]
        hypotheses = [e for e in ledger.entries("hypotheses", "any") if isinstance(e, HypothesisView)]
        gaps = [e for e in ledger.entries("gaps", "any") if isinstance(e, GapView)]
        imports = [e for e in ledger.entries("imports", "any") if isinstance(e, ImportView)]
        body = [f"## Confirmed facts ({len(facts)})", ""]
        body += self._facts(facts) or ["None recorded.", ""]
        body += [f"## Hypotheses ({len(hypotheses)})", "", "Hypotheses are unverified: each one is NOT a fact until promoted with new verified evidence.", ""]
        body += self._hypotheses(hypotheses) or ["None recorded.", ""]
        body += [f"## Unanalyzed gaps ({len(gaps)})", ""]
        body += self._gaps(gaps) or ["None recorded.", ""]
        if imports:
            body += [f"## SARIF imports ({len(imports)})", ""]
            body += [
                f"- `{i.import_id}` tool {self._text(i.tool)}, file `{i.file_hash}`: {i.results_seen} seen, "
                f"{i.results_imported} imported, {i.results_rejected} rejected"
                for i in imports
            ] + [""]
        open_gaps = s.gaps_open
        head = [
            f"# Evidence report: episode `{ledger.episode}`",
            "",
            f"- Session: `{self._session}`",
            f"- Ledger: {s.events} events, head `{s.head}`",
            f"- Coverage: **{'HAS OPEN GAPS' if open_gaps else 'COMPLETE'}** ({open_gaps} open gap(s))",
            f"- Confirmed facts: {s.facts}; hypotheses: {s.hypotheses_open} open, {s.hypotheses_promoted} promoted, "
            f"{s.hypotheses_refuted} refuted; gaps: {s.gaps_open} open, {s.gaps_closed} closed",
            f"- Cited source files: {len(self._changed)} changed, {len(self._missing)} not found",
            "",
        ]
        return Report(
            "\n".join(head + body),
            dict(self._evidence),
            changed=len(self._changed), missing=len(self._missing),
        )

    def _facts(self, facts: Sequence[FactView]) -> list[str]:
        out: list[str] = []
        for fact in facts:
            origin = fact.origin + (f" from {fact.promoted_from}" if fact.promoted_from else "")
            out += [f"### `{fact.id}`: {self._text(fact.claim)}", "", f"- Origin: {origin} (event #{fact.seq})"]
            if fact.binaries:
                out += ["- Binaries:"] + [f"  - {_code(self._redaction.scrub_host_channel(b.name).text)} sha256 `{b.sha256}`" for b in fact.binaries]
            else:
                out += ["- Binaries: not stated"]
            out += ["- Evidence:"] + [f"  - {self._proof(p)}" for p in fact.proofs] + [""]
        return out

    def _hypotheses(self, hypotheses: Sequence[HypothesisView]) -> list[str]:
        out: list[str] = []
        for hyp in hypotheses:
            out += [f"### `{hyp.id}` [{hyp.status}]: {self._text(hyp.claim)}", ""]
            for index, need in enumerate(hyp.requirements):
                mark = "x" if index in hyp.satisfied_indexes else " "
                out.append(f"- [{mark}] needs: {self._text(need.description)}")
            if hyp.basis:
                out += ["- Basis (what suggested it):"] + [f"  - {self._proof(p)}" for p in hyp.basis]
            if hyp.fact_id:
                out.append(f"- Promoted to fact `{hyp.fact_id}`")
            if hyp.refutation:
                out.append(f"- Refuted: {self._text(hyp.refutation)}")
            out.append("")
        return out

    def _gaps(self, gaps: Sequence[GapView]) -> list[str]:
        out: list[str] = []
        for gap in gaps:
            span = f" 0x{gap.start:x}-0x{gap.end:x}" if gap.start is not None and gap.end is not None else ""
            out += [f"### `{gap.id}` [{gap.status}]: {self._text(gap.scope)}", "", f"- Reason: {gap.reason}{span}"]
            if gap.closed_note:
                out.append(f"- Closed: {self._text(gap.closed_note)}")
            out.append("")
        return out

    def _proof(self, proof: Proof) -> str:
        if isinstance(proof, FragmentProof):
            return self._fragment(proof)
        if isinstance(proof, ReceiptProof):
            return f"receipt `{proof.receipt_id}` covering {proof.fragments} fragment(s); no slice is kept for a receipt"
        if isinstance(proof, ImportProof):
            return f"SARIF import `{proof.import_id}`, record `{proof.record_hash[:16]}`"
        assert isinstance(proof, RangeLocator)
        symbol = f" ({self._text(proof.symbol)})" if proof.symbol else ""
        return f"address range 0x{proof.start:x}-0x{proof.end:x}{symbol}: says where to look, not proof"

    def _fragment(self, proof: FragmentProof) -> str:
        label = self._text(proof.label)
        source = proof.source
        if source is None:
            return f"fragment `{proof.hash[:16]}` {label}: no source file recorded (decompiler text, or recorded by an earlier version)"
        seen = _look(source, self._roots, self._redaction)
        where = f"{_escape(source.path)} {_span(source.start_line, source.end_line)}"
        if seen.status == CHANGED:
            self._changed.add(source.path)
        if seen.status == NOT_FOUND:
            self._missing.add(source.path)
            return f"fragment `{proof.hash[:16]}` {where}: {NOT_FOUND}"
        if seen.text is None and seen.note:
            return f"fragment `{proof.hash[:16]}` {where}: {seen.status} ({_escape(seen.note)})"
        name = evidence_name(proof.hash, source)
        self._evidence.setdefault(name, _evidence_file(proof, label, source, seen))
        flag = f"**{CHANGED}**" if seen.status == CHANGED else UNCHANGED
        return f"[{where}](evidence/{name}): {flag}"


def build_report(ledger: EpisodeLedger, session: str, roots: Sequence[Path], redaction: RedactionPipeline) -> Report:
    return _Builder(ledger, session, roots, redaction).build()


# --------------------------------------------------------------------------- #
# Writing (never over anything)
# --------------------------------------------------------------------------- #


def _check_target(out: Path) -> None:
    if fsafe.path_is_link(out):
        raise ReportError(f"{out}: is a link; give a real folder")
    if out.exists():
        if not out.is_dir():
            raise ReportError(f"{out}: exists and is not a folder")
        if any(out.iterdir()):
            raise ReportError(f"{out}: is not empty; nothing is overwritten, pick a new folder")


def _write_new(path: Path, text: str) -> None:
    """Create ``path`` (it must not exist, and is never a followed link), owner-only."""
    fd = fsafe.open_nofollow(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(text.encode("utf-8"))


def _remove_all(made: Sequence[Path]) -> None:
    for path in reversed(made):
        try:
            path.rmdir() if path.is_dir() else path.unlink()
        except OSError:
            continue


def write_report(report: Report, out: Path) -> None:
    """The report and its slices, owner-only. If a write fails, what this call made is removed again."""
    _check_target(out)
    made: list[Path] = []
    try:
        if not out.exists():
            out.mkdir(parents=True)
            made.append(out)
        fsafe.make_private(out)  # a new file in it starts private too
        evidence = out / "evidence"
        evidence.mkdir()
        made.append(evidence)
        fsafe.make_private(evidence)
        for name, markdown in report.evidence.items():
            made.append(evidence / name)
            _write_new(evidence / name, markdown)
        made.append(out / "report.md")
        _write_new(out / "report.md", report.markdown)
    except BaseException:
        _remove_all(made)
        raise


# --------------------------------------------------------------------------- #
# Finding and loading the journal
# --------------------------------------------------------------------------- #


def _header(path: Path) -> JournalHeader | None:
    try:
        with path.open("rb") as handle:
            return JournalHeader.model_validate_json(handle.readline())
    except (OSError, ValidationError):
        return None


def _find_journal(directory: Path, episode: str, session: str | None) -> tuple[Path, JournalHeader]:
    if session is not None:
        candidates = [directory / f"{session}__{episode}.jsonl"]
    else:
        candidates = sorted(directory.glob(f"*__{episode}.jsonl"))
    found = [(p, h) for p in candidates if p.is_file() and (h := _header(p)) is not None and h.episode == episode]
    if not found:
        raise ReportError(f"no ledger for episode {episode!r}" + (f" and session {session!r}" if session else "") + f" in {directory}")
    if len(found) > 1:
        names = ", ".join(sorted(h.session for _, h in found))
        raise ReportError(f"episode {episode!r} has several sessions ({names}); choose one with --session")
    return found[0]


def load_ledger(policy: SecurityPolicy, episode: str, session: str | None) -> tuple[EpisodeLedger, str]:
    if policy.ledger_dir is None:
        raise ReportError(f"{LEDGER_DIR_ENV} is not set (or pass --host-config); there is no ledger folder to read")
    if not policy.ledger_dir.is_dir():
        raise ReportError(f"{policy.ledger_dir}: no such ledger folder")
    path, header = _find_journal(policy.ledger_dir, episode, session)
    journal = Journal(
        path, session=header.session, episode=episode, workspace_fingerprint=policy.workspace_fingerprint(),
        allow_foreign_workspace=policy.ledger_allow_foreign_workspace,
    )
    try:
        return journal.load(episode), header.session
    except LedgerRejected as rejected:
        raise ReportError(f"journal {path.name}: {rejected.message}") from rejected


# --------------------------------------------------------------------------- #
# Command line
# --------------------------------------------------------------------------- #


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rea-mcp-report", description="Write one episode's evidence ledger as a Markdown report.")
    parser.add_argument("--episode", required=True, help="the ledger episode (default in the tools: main)")
    parser.add_argument("--out", type=Path, required=True, help="a new or empty folder; report.md and evidence/ are written into it")
    parser.add_argument("--session", help="which session's ledger, when the episode has more than one")
    parser.add_argument("--host-config", type=Path, help="mcp.host.json written by rea-mcp-bootstrap (REA_* settings are taken from it)")
    return parser


def _environment(host_config: Path | None, environ: Mapping[str, str]) -> dict[str, str]:
    env = dict(environ)
    if host_config is not None:
        server = hostconfig.load(host_config)
        env.update({k: v for k, v in server.env.items() if k.startswith("REA_")})
    return env


def main(
    argv: Sequence[str] | None = None,
    *,
    emit: Callable[[str], None] = print,
    environ: Mapping[str, str] | None = None,
) -> int:
    args = build_parser().parse_args(argv)

    def refuse(message: str) -> int:
        emit(f"rea-mcp-report: {message}")
        return 2

    episode: str = args.episode
    session: str | None = args.session
    if not _EPISODE.fullmatch(episode):
        return refuse(f"bad episode name {episode!r} (letters, digits, '_', '.', '-'; at most 32 characters)")
    if session is not None and not _SESSION.fullmatch(session):
        return refuse(f"bad session id {session!r}")
    try:
        env = _environment(args.host_config, os.environ if environ is None else environ)
        policy = SecurityPolicy.from_environ(env)
        _check_target(args.out)
        ledger, found_session = load_ledger(policy, episode, session)
        report = build_report(ledger, found_session, policy.allowed_roots, RedactionPipeline.from_policy(policy, env))
        write_report(report, args.out)
    except (ReportError, hostconfig.HostConfigError, ValueError, OSError) as exc:
        return refuse(str(exc))
    emit(f"rea-mcp-report: wrote {args.out / 'report.md'} and {len(report.evidence)} slice(s) in {args.out / 'evidence'}")
    if report.changed:
        emit(f"rea-mcp-report: {report.changed} cited source file(s) {CHANGED}; marked in the report")
    if report.missing:
        emit(f"rea-mcp-report: {report.missing} cited source file(s) not found; marked in the report")
    return 0


if __name__ == "__main__":
    sys.exit(main())
