"""One request to one stream (or one reply): check the request, run the tool, shape its output into frames.

Everything the tools read came from a hostile target, so names are checked here (``names.check_relative``) and again by
the server, strings are cut, sizes are bounded, and JavaScript is never executed: the only program ever run on a
target's text is Prettier, which parses it from stdin.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import BinaryIO, Final, Literal, Protocol

from . import cap_record
from .asar import AsarError, read_entries
from .manifest import ManifestError, parse_manifest
from .frames import FileOut, Frame, NoteOut, RefusedOut, fits_header, write_end, write_frame
from .namebook import NameBook
from .names import UnsafePathError, check_relative
from .sourcemap import Recovered, SourceRefused, recover

Record = dict[str, object]
MAX_LINE_BYTES: Final = 1 << 16
MAX_RECORDS: Final = 5_000
OUT_WORK: Final = "/out/work"  # the tools write their output here (the container's /out tmpfs), never under /target
DECOMPILED_SUFFIXES: Final = frozenset({".cs", ".csproj"})
JAVA_SUFFIXES: Final = frozenset({".java"})
APK_SUFFIXES: Final = frozenset({".smali", ".xml", ".yml"})
APK_SKIPPED_FOLDERS: Final = ("original/",)  # Apktool's packed copy of the binary manifest
TYPE_FLAGS: Final = (("c", "class"), ("i", "interface"), ("s", "struct"), ("d", "delegate"), ("e", "enum"))
TOOL_MARGIN_S: Final = 5.0
MAX_MANIFEST: Final = 4 << 20
TARGET_DIR: Final = "/target"
TEXT_SUFFIXES: Final = frozenset({".js", ".mjs", ".cjs", ".json", ".html", ".htm", ".css", ".map", ".txt", ".md", ".xml"})
FORMAT_SUFFIXES: Final = frozenset({".js", ".mjs", ".cjs", ".json", ".css", ".html", ".htm"})
MAX_FORMAT_BYTES: Final = 8 << 20
FORMAT_TIMEOUT_S: Final = 20.0
FORMAT_SHARE: Final = 0.5  # of max_seconds; the files after that come out unformatted, and say so
ASAR_MAGIC: Final = b"\x04\x00\x00\x00"


class WorkerError(Exception):
    """Reported to the server as an ``end`` frame with ``ok: false``, or as ``{"ok": false, "kind": "error"}``."""


@dataclass(frozen=True, slots=True)
class WalkEntry:
    path: str  # relative to the folder, "/"-separated
    kind: Literal["file", "link", "other"]
    size: int


class Tools(Protocol):
    """What the worker needs from the image: the real one reads ``/target`` and runs Prettier; tests pass a stand-in."""

    def kind(self, path: str) -> Literal["file", "dir", "link", "missing"]: ...
    def open(self, path: str) -> BinaryIO: ...
    def walk(self, path: str) -> Iterator[WalkEntry]: ...
    def prettier(self, name: str, source: bytes, timeout_s: float) -> bytes: ...
    def run(self, program: str, args: Sequence[str], timeout_s: float) -> str:
        """Run one of the image's programs (``ilspycmd`` ...) with fixed options and no network; its stdout comes back."""
        ...


@dataclass(frozen=True, slots=True)
class Limits:
    max_file_bytes: int = 32 << 20
    max_seconds: float = 600.0


def _int(args: Mapping[str, object], key: str, default: int, low: int, high: int) -> int:
    value = args.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise WorkerError(f"{key} must be a whole number from {low} to {high}")
    return value


def _name(args: Mapping[str, object]) -> str:
    name = args.get("name")
    if not isinstance(name, str):
        raise WorkerError("the request names no target")
    try:
        check_relative(name)
    except UnsafePathError as exc:
        raise WorkerError(str(exc)) from exc
    return name


def clean_text(text: str, limit: int = 300) -> str:
    """Text from a target's metadata for a record: control characters replaced, length cut."""
    return "".join(c if c >= " " and c != "\x7f" else "?" for c in text[:limit])


def _suffix(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    dot = name.rfind(".")
    return name[dot:].lower() if dot > 0 else ""


@dataclass(slots=True)
class Handler:
    tools: Tools
    clock: Callable[[], float] = time.monotonic
    book: NameBook = field(default_factory=NameBook)

    # ---- the operations -----------------------------------------------------

    def write_ops(self) -> dict[str, Callable[[str, Limits], Iterator[Frame]]]:
        return {"app_extract": self.app_extract, "dotnet_decompile": self.dotnet_decompile,
                "jvm_decompile": self.jvm_decompile, "apk_resources": self.apk_resources, "wasm_text": self.wasm_text}

    def input_sha256(self, name: str) -> str | None:
        path = f"{TARGET_DIR}/{name}"
        if self.tools.kind(path) != "file":
            return None
        digest = hashlib.sha256()
        with self.tools.open(path) as handle:
            while chunk := handle.read(1 << 20):
                digest.update(chunk)
        return digest.hexdigest()

    def handle(self, op: str, args: Mapping[str, object]) -> list[Record]:
        if op == "dotnet_types":
            return self.dotnet_types(args)
        if op == "apk_info":
            return self.apk_info(args)
        raise WorkerError(f"the managed worker has no read-only operation {op!r}")

    def _input_file(self, name: str) -> str:
        path = f"{TARGET_DIR}/{name}"
        if self.tools.kind(path) != "file":
            raise WorkerError("the target must be a single file for this operation")
        return path

    def _timeout(self, limits: Limits, started: float) -> float:
        return max(1.0, limits.max_seconds - (self.clock() - started) - TOOL_MARGIN_S)

    # ---- .NET ---------------------------------------------------------------

    def dotnet_types(self, args: Mapping[str, object]) -> list[Record]:
        path = self._input_file(_name(args))
        records: list[Record] = []
        started, limits = self.clock(), Limits()
        for flag, type_kind in TYPE_FLAGS:
            # the five listings share the call's time: each gets what is left, not the whole limit again
            if self.clock() - started >= limits.max_seconds - TOOL_MARGIN_S:
                raise WorkerError(f"ilspycmd ran out of time ({limits.max_seconds:.0f} s) before it had listed every kind of type")
            for line in self.tools.run("ilspycmd", ["-l", flag, path], self._timeout(limits, started)).splitlines():
                full = line.split(" ", 1)[1].strip() if " " in line else ""
                if not full or full.startswith("<"):
                    continue  # blank, or the compiler-made <Module>
                namespace, _, short = full.rpartition(".")
                records.append({"kind": "type", "namespace": clean_text(namespace, 500), "name": clean_text(short, 500),
                                "type_kind": type_kind})
        return records

    def dotnet_decompile(self, name: str, limits: Limits) -> Iterator[Frame]:
        path = self._input_file(name)
        started = self.clock()
        log = self.tools.run("ilspycmd", ["-p", "-o", OUT_WORK, path], self._timeout(limits, started))
        yield from self._produced(OUT_WORK, DECOMPILED_SUFFIXES, limits, started, log=log)

    # ---- WebAssembly --------------------------------------------------------

    def wasm_text(self, name: str, limits: Limits) -> Iterator[Frame]:
        path = self._input_file(name)
        started = self.clock()
        text = self.tools.run("wasm2wat", ["--enable-all", path], self._timeout(limits, started)).encode("utf-8", "replace")
        base = name.rsplit("/", 1)[-1]
        stem = base[:base.rfind(".")] if base.rfind(".") > 0 else base
        out_name = f"{stem}.wat"
        note: str | None = None
        if len(text) > limits.max_file_bytes:
            cut = text[:limits.max_file_bytes]
            text = cut[:cut.rfind(b"\n") + 1] if b"\n" in cut else cut
            note = f"cut at {limits.max_file_bytes} bytes: the module's text is longer than the file limit"
        yield from self._emit(out_name, text, limits, started, fmt=False)
        if note is not None:
            yield NoteOut(out_name, note)

    # ---- JVM and Android ----------------------------------------------------

    def apk_info(self, args: Mapping[str, object]) -> list[Record]:
        path = self._input_file(_name(args))
        self.tools.run("apktool", ["d", "-s", "-o", OUT_WORK, path], Limits().max_seconds)
        try:
            manifest = self._read_output(f"{OUT_WORK}/AndroidManifest.xml", MAX_MANIFEST + 1)
            yml = self._read_output(f"{OUT_WORK}/apktool.yml", 1 << 20)
            return parse_manifest(manifest, yml)
        except ManifestError as exc:
            raise WorkerError(str(exc)) from exc

    def _read_output(self, path: str, limit: int) -> bytes:
        if self.tools.kind(path) != "file":
            return b""
        with self.tools.open(path) as handle:
            return handle.read(limit)

    def jvm_decompile(self, name: str, limits: Limits) -> Iterator[Frame]:
        path = self._input_file(name)
        started = self.clock()
        args = ["--no-res", "-j", "2", "--log-level", "error", "-d", OUT_WORK, path]
        log = self.tools.run("jadx", args, self._timeout(limits, started))
        yield from self._produced(OUT_WORK, JAVA_SUFFIXES, limits, started, log=log)

    def apk_resources(self, name: str, limits: Limits) -> Iterator[Frame]:
        path = self._input_file(name)
        started = self.clock()
        log = self.tools.run("apktool", ["d", "-o", OUT_WORK, path], self._timeout(limits, started))
        yield from self._produced(OUT_WORK, APK_SUFFIXES, limits, started, skip=APK_SKIPPED_FOLDERS, log=log)

    def _produced(
        self, root: str, suffixes: frozenset[str], limits: Limits, started: float, skip: tuple[str, ...] = (),
        log: str = "",
    ) -> Iterator[Frame]:
        """What a tool wrote under ``root``: text files with the given suffixes become frames; links and odd names are refused."""
        skipped: Counter[str] = Counter()
        if self.tools.kind(root) != "dir":
            lines = [ln.strip() for ln in log.splitlines() if ln.strip() and "progress:" not in ln]
            raise WorkerError(f"the tool wrote no output: {clean_text(lines[-1], 200) if lines else 'it said nothing'}")
        for entry in self.tools.walk(root):
            try:
                check_relative(entry.path)
            except UnsafePathError as exc:
                yield RefusedOut(entry.path, str(exc))
                continue
            if entry.kind != "file":
                yield RefusedOut(entry.path, "a link or special file; never followed")
            elif entry.path.startswith(skip):
                continue
            elif _suffix(entry.path) not in suffixes:
                skipped[_suffix(entry.path)] += 1
            elif entry.size > limits.max_file_bytes:
                yield RefusedOut(entry.path, f"{entry.size} bytes is over the {limits.max_file_bytes}-byte file limit")
            else:
                with self.tools.open(f"{root}/{entry.path}") as handle:
                    data = handle.read(limits.max_file_bytes + 1)
                yield from self._emit(entry.path, data, limits, started, fmt=False)
        if skipped:
            shown = ", ".join(f"{suffix or '(none)'} x{n}" for suffix, n in skipped.most_common(8))
            yield RefusedOut("(other file types)", f"{sum(skipped.values())} files were not kept: {shown}")

    # ---- app_extract --------------------------------------------------------

    def app_extract(self, name: str, limits: Limits) -> Iterator[Frame]:
        path = f"{TARGET_DIR}/{name}"
        started = self.clock()
        skipped: Counter[str] = Counter()
        kind = self.tools.kind(path)
        if kind == "missing" or kind == "link":
            raise WorkerError("the target is missing or is a link")
        if kind == "dir":
            frames = self._folder(path, limits, started, skipped)
        else:
            frames = self._file_input(path, name, limits, started, skipped)
        yield from frames
        if skipped:
            shown = ", ".join(f"{suffix or '(none)'} x{n}" for suffix, n in skipped.most_common(8))
            yield RefusedOut("(other file types)", f"{sum(skipped.values())} files are not text and were skipped: {shown}")

    def _file_input(self, path: str, name: str, limits: Limits, started: float, skipped: Counter[str]) -> Iterator[Frame]:
        with self.tools.open(path) as handle:
            head = handle.read(4)
        if head == ASAR_MAGIC:
            yield from self._asar(path, "", None, limits, started, skipped)
        elif _suffix(name) in TEXT_SUFFIXES:
            with self.tools.open(path) as handle:
                data = handle.read(limits.max_file_bytes + 1)
            yield from self._text(name, data, limits, started)
        else:
            raise WorkerError("the target is not an .asar archive, a folder or a text file")

    def _folder(self, root: str, limits: Limits, started: float, skipped: Counter[str]) -> Iterator[Frame]:
        entries = list(self.tools.walk(root))
        asars = {e.path for e in entries if e.kind == "file" and e.path.endswith(".asar")}
        for entry in entries:
            if any(entry.path.startswith(f"{a}.unpacked/") for a in asars):
                continue  # read through the archive that lists it
            try:
                check_relative(entry.path)
            except UnsafePathError as exc:
                yield RefusedOut(entry.path, str(exc))
                continue
            if entry.kind != "file":
                yield RefusedOut(entry.path, "a link or special file; never followed")
            elif entry.path in asars:
                yield from self._asar(f"{root}/{entry.path}", f"{entry.path}/", f"{root}/{entry.path}.unpacked",
                                      limits, started, skipped)
            elif _suffix(entry.path) not in TEXT_SUFFIXES:
                skipped[_suffix(entry.path)] += 1
            elif entry.size > limits.max_file_bytes:
                yield RefusedOut(entry.path, f"{entry.size} bytes is over the {limits.max_file_bytes}-byte file limit")
            else:
                with self.tools.open(f"{root}/{entry.path}") as handle:
                    data = handle.read(limits.max_file_bytes + 1)
                yield from self._text(entry.path, data, limits, started)

    def _asar(
        self, path: str, prefix: str, unpacked_dir: str | None, limits: Limits, started: float, skipped: Counter[str]
    ) -> Iterator[Frame]:
        with self.tools.open(path) as handle:
            handle.seek(0, 2)
            size = handle.tell()
            try:
                for entry in read_entries(handle, size):
                    shown = f"{prefix}{entry.path}"
                    if entry.kind == "refused":
                        yield RefusedOut(shown, entry.why)
                        continue
                    if _suffix(entry.path) not in TEXT_SUFFIXES:
                        skipped[_suffix(entry.path)] += 1
                        continue
                    if entry.size > limits.max_file_bytes:
                        yield RefusedOut(shown, f"{entry.size} bytes is over the {limits.max_file_bytes}-byte file limit")
                        continue
                    if entry.kind == "unpacked":
                        data = self._unpacked(unpacked_dir, entry.path, limits)
                        if data is None:
                            why = ("it is stored outside the archive (in .asar.unpacked), which was not given: "
                                   "give the folder that holds both" if unpacked_dir is None
                                   else "it is listed as unpacked but the .asar.unpacked file is missing or is a link")
                            yield RefusedOut(shown, why)
                            continue
                    else:
                        handle.seek(entry.offset)
                        data = handle.read(entry.size)
                        if len(data) != entry.size:
                            yield RefusedOut(shown, "the archive ends before this file does")
                            continue
                    yield from self._text(shown, data, limits, started)
            except AsarError as exc:
                yield RefusedOut(prefix.rstrip("/") or path.rsplit("/", 1)[-1], f"not read: {exc}")

    def _unpacked(self, unpacked_dir: str | None, relative: str, limits: Limits) -> bytes | None:
        if unpacked_dir is None:
            return None
        # Every folder on the way must be a real folder: a link in the middle of the path would be followed by open().
        parts = relative.split("/")
        for depth in range(len(parts)):
            prefix = "/".join([unpacked_dir, *parts[:depth]])
            if self.tools.kind(prefix) != "dir":
                return None
        path = f"{unpacked_dir}/{relative}"
        if self.tools.kind(path) != "file":
            return None
        with self.tools.open(path) as handle:
            return handle.read(limits.max_file_bytes + 1)

    # ---- one text file ------------------------------------------------------

    def _text(self, path: str, data: bytes, limits: Limits, started: float) -> Iterator[Frame]:
        if len(data) > limits.max_file_bytes:
            yield RefusedOut(path, f"over the {limits.max_file_bytes}-byte file limit")
            return
        if _suffix(path) == ".map":
            recovered = list(recover(path, data))
            sources = [r for r in recovered if isinstance(r, Recovered)]
            for refusal in (r for r in recovered if isinstance(r, SourceRefused)):
                yield RefusedOut(path if refusal.path == path else f"{path} -> {refusal.path}", refusal.why)
            if sources:
                for source in sources:
                    yield from self._emit(source.path, source.data, limits, started, fmt=False)
                yield RefusedOut(path, f"replaced by its {len(sources)} recovered sources under sourcemaps/{path}/")
                return
        yield from self._emit(path, data, limits, started, fmt=True)

    def _emit(self, path: str, data: bytes, limits: Limits, started: float, *, fmt: bool) -> Iterator[Frame]:
        try:
            check_relative(path)
        except UnsafePathError as exc:
            yield RefusedOut(path, str(exc))
            return
        if not fits_header(path):
            yield RefusedOut(path, "the name is too long to send (its header would pass the stream's header limit)")
            return
        clash = self.book.claim(path)
        if clash is not None:
            yield RefusedOut(path, clash)
            return
        note: str | None = None
        if fmt and _suffix(path) in FORMAT_SUFFIXES:
            data, note = self._format(path, data, limits, started)
        yield FileOut(path, data)
        if note is not None:
            yield NoteOut(path, note)

    def _format(self, path: str, data: bytes, limits: Limits, started: float) -> tuple[bytes, str | None]:
        if len(data) > MAX_FORMAT_BYTES:
            return data, f"not formatted: over {MAX_FORMAT_BYTES >> 20} MiB"
        if self.clock() - started > limits.max_seconds * FORMAT_SHARE:
            return data, "not formatted: the time set aside for formatting was used up"
        try:
            formatted = self.tools.prettier(path.rsplit("/", 1)[-1], data, FORMAT_TIMEOUT_S)
        except WorkerError as exc:
            return data, f"not formatted: {exc}"[:300]
        if not formatted or len(formatted) > limits.max_file_bytes:
            return data, "not formatted: Prettier gave no usable output"
        return formatted, None


# --------------------------------------------------------------------------- #
# Serving one request
# --------------------------------------------------------------------------- #


def _parse(line: bytes) -> tuple[int, str, Mapping[str, object]]:
    try:
        request = json.loads(line)
    except ValueError as exc:
        raise WorkerError("the request is not JSON") from exc
    if not isinstance(request, dict):
        raise WorkerError("the request is not an object")
    request_id, op, args = request.get("id"), request.get("op"), request.get("args")
    if not isinstance(request_id, int) or not isinstance(op, str) or not isinstance(args, dict):
        raise WorkerError("the request needs an integer id, an op and arguments")
    return request_id, op, args


def serve_one(handler: Handler, reader: BinaryIO, writer: BinaryIO) -> None:
    """Read one request line; answer a writer operation with a frame stream, a reader with one JSON line."""
    line = reader.readline(MAX_LINE_BYTES + 1)
    request_id = 0
    try:
        if len(line) > MAX_LINE_BYTES:
            raise WorkerError("request line is too long")
        request_id, op, args = _parse(line)
    except WorkerError as exc:
        _reply(writer, {"id": request_id, "ok": False, "kind": "error", "error": str(exc)[:400]})
        return
    writer_op = handler.write_ops().get(op)
    if writer_op is None:
        _read_reply(handler, writer, request_id, op, args)
    else:
        _stream(handler, writer, writer_op, args)


def _reply(writer: BinaryIO, body: dict[str, object]) -> None:
    writer.write(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "backslashreplace") + b"\n")
    writer.flush()


def _read_reply(handler: Handler, writer: BinaryIO, request_id: int, op: str, args: Mapping[str, object]) -> None:
    try:
        found = handler.handle(op, args)
        records = [cap_record(r) for r in found[:MAX_RECORDS]]
        if len(found) > MAX_RECORDS:
            records.append({"kind": "truncated", "note": f"{len(found) - MAX_RECORDS} more records were not sent"})
        body: dict[str, object] = {"id": request_id, "ok": True, "records": records}
    except WorkerError as exc:
        body = {"id": request_id, "ok": False, "kind": "error", "error": str(exc)[:400]}
    except Exception as exc:  # a tool or library failed: report the class and message
        body = {"id": request_id, "ok": False, "kind": "error", "error": f"{type(exc).__name__}: {exc}"[:400]}
    _reply(writer, body)


def _stream(
    handler: Handler, writer: BinaryIO, operation: Callable[[str, Limits], Iterator[Frame]], args: Mapping[str, object]
) -> None:
    error: str | None = None
    sha: str | None = None
    name = ""
    try:
        name = _name(args)
        limits = Limits(
            max_file_bytes=_int(args, "max_file_bytes", 32 << 20, 1, 1 << 30),
            max_seconds=float(_int(args, "max_seconds", 600, 1, 86_400)),
        )
        for frame in operation(name, limits):
            write_frame(writer, frame)
        sha = handler.input_sha256(name)
    except WorkerError as exc:
        error = str(exc)
    except BrokenPipeError:
        return  # the server stopped reading: it has what it wanted
    except Exception as exc:  # a tool or library failed: report the class and message
        error = f"{type(exc).__name__}: {exc}"
    try:
        write_end(writer, ok=error is None, input_sha256=sha, error=error)
    except BrokenPipeError:
        return  # the server stopped reading before the end frame: nothing is left to tell it
